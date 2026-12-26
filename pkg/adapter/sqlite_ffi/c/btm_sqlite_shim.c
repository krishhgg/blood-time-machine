#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "btm_sqlite_shim.h"

#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* ============================================================================
 * Owned Heap Buffer Passing (zero truncation, zero raw pointer arithmetic in Blood)
 * ============================================================================ */

typedef struct BtmOwnedBuf {
    uint8_t *data;
    size_t len;
} BtmOwnedBuf;

typedef struct BtmDynBuf {
    uint8_t *data;
    size_t len;
    size_t cap;
    int oom;
} BtmDynBuf;

static void dyn_init(BtmDynBuf *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static void dyn_free(BtmDynBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    b->oom = 0;
}

static int dyn_reserve(BtmDynBuf *b, size_t extra) {
    if (b->oom) {
        return 0;
    }
    if (extra > SIZE_MAX - b->len) {
        b->oom = 1;
        return 0;
    }
    size_t needed = b->len + extra;
    if (needed <= b->cap) {
        return 1;
    }
    size_t new_cap = b->cap == 0 ? 128 : b->cap;
    while (new_cap < needed) {
        if (new_cap > SIZE_MAX / 2) {
            new_cap = needed;
            break;
        }
        new_cap *= 2;
    }
    uint8_t *next = (uint8_t *)realloc(b->data, new_cap);
    if (next == NULL) {
        b->oom = 1;
        return 0;
    }
    b->data = next;
    b->cap = new_cap;
    return 1;
}

static void dyn_push_bytes(BtmDynBuf *b, const void *src, size_t n) {
    if (n == 0 || b->oom) {
        return;
    }
    if (!dyn_reserve(b, n)) {
        return;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
}

static void dyn_push_byte(BtmDynBuf *b, uint8_t c) {
    if (!dyn_reserve(b, 1)) {
        return;
    }
    b->data[b->len++] = c;
}

static void dyn_push_cstr(BtmDynBuf *b, const char *s) {
    if (s == NULL) {
        return;
    }
    dyn_push_bytes(b, s, strlen(s));
}

static void dyn_push_hex(BtmDynBuf *b, const uint8_t *bytes, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    if (n == 0 || b->oom) {
        return;
    }
    if (n > SIZE_MAX / 2 || !dyn_reserve(b, n * 2)) {
        b->oom = 1;
        return;
    }
    for (size_t i = 0; i < n; i++) {
        uint8_t v = bytes[i];
        b->data[b->len++] = (uint8_t)HEX[(v >> 4) & 0x0F];
        b->data[b->len++] = (uint8_t)HEX[v & 0x0F];
    }
}

static void dyn_push_json_str(BtmDynBuf *b, const uint8_t *bytes, size_t n) {
    static const char HEX[] = "0123456789abcdef";
    dyn_push_byte(b, '"');
    for (size_t i = 0; i < n && !b->oom; i++) {
        uint8_t c = bytes[i];
        switch (c) {
            case '"':  dyn_push_cstr(b, "\\\""); break;
            case '\\': dyn_push_cstr(b, "\\\\"); break;
            case '\b': dyn_push_cstr(b, "\\b");  break;
            case '\f': dyn_push_cstr(b, "\\f");  break;
            case '\n': dyn_push_cstr(b, "\\n");  break;
            case '\r': dyn_push_cstr(b, "\\r");  break;
            case '\t': dyn_push_cstr(b, "\\t");  break;
            default:
                if (c < 0x20) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = HEX[(c >> 4) & 0x0F];
                    esc[5] = HEX[c & 0x0F];
                    dyn_push_bytes(b, esc, 6);
                } else {
                    dyn_push_byte(b, c);
                }
                break;
        }
    }
    dyn_push_byte(b, '"');
}

static void dyn_push_sql_ident(BtmDynBuf *b, const char *ident) {
    dyn_push_byte(b, '"');
    if (ident != NULL) {
        for (const char *p = ident; *p != '\0' && !b->oom; p++) {
            if (*p == '"') {
                dyn_push_cstr(b, "\"\"");
            } else {
                dyn_push_byte(b, (uint8_t)*p);
            }
        }
    }
    dyn_push_byte(b, '"');
}

static uint64_t buf_from_bytes(const uint8_t *src, size_t n) {
    BtmOwnedBuf *ob = (BtmOwnedBuf *)malloc(sizeof(BtmOwnedBuf));
    if (ob == NULL) {
        return 0;
    }
    if (n == 0) {
        ob->data = NULL;
        ob->len = 0;
        return (uint64_t)(uintptr_t)ob;
    }
    ob->data = (uint8_t *)malloc(n);
    if (ob->data == NULL) {
        free(ob);
        return 0;
    }
    memcpy(ob->data, src, n);
    ob->len = n;
    return (uint64_t)(uintptr_t)ob;
}

static uint64_t buf_from_cstr(const char *s) {
    if (s == NULL) {
        return 0;
    }
    return buf_from_bytes((const uint8_t *)s, strlen(s));
}

static uint64_t dyn_into_handle(BtmDynBuf *b) {
    if (b->oom) {
        dyn_free(b);
        return 0;
    }
    BtmOwnedBuf *ob = (BtmOwnedBuf *)malloc(sizeof(BtmOwnedBuf));
    if (ob == NULL) {
        dyn_free(b);
        return 0;
    }
    ob->data = b->data;
    ob->len = b->len;
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
    return (uint64_t)(uintptr_t)ob;
}

uint64_t btm_sqlite_buf_len(uint64_t handle) {
    if (handle == 0) {
        return 0;
    }
    const BtmOwnedBuf *ob = (const BtmOwnedBuf *)(uintptr_t)handle;
    return (uint64_t)ob->len;
}

int32_t btm_sqlite_buf_copy(uint64_t handle, uint8_t *dst, size_t dst_len) {
    if (handle == 0) {
        return SQLITE_OK;
    }
    const BtmOwnedBuf *ob = (const BtmOwnedBuf *)(uintptr_t)handle;
    if (ob->len == 0 || dst_len == 0) {
        return SQLITE_OK;
    }
    if (dst == NULL) {
        return SQLITE_MISUSE;
    }
    size_t n = ob->len < dst_len ? ob->len : dst_len;
    memcpy(dst, ob->data, n);
    return SQLITE_OK;
}

void btm_sqlite_buf_free(uint64_t handle) {
    if (handle == 0) {
        return;
    }
    BtmOwnedBuf *ob = (BtmOwnedBuf *)(uintptr_t)handle;
    free(ob->data);
    free(ob);
}

/* ============================================================================
 * Input String Validation (rejects embedded NULs and unreasonable lengths)
 * ============================================================================ */

static char *copy_validated_cstr(const uint8_t *bytes, size_t len, int allow_empty) {
    const size_t MAX_INPUT_LEN = 16u * 1024u * 1024u;
    if (!allow_empty && len == 0) {
        return NULL;
    }
    if (len > MAX_INPUT_LEN) {
        return NULL;
    }
    if (len > 0 && bytes == NULL) {
        return NULL;
    }
    if (len > 0 && memchr(bytes, '\0', len) != NULL) {
        return NULL;
    }
    char *out = (char *)malloc(len + 1);
    if (out == NULL) {
        return NULL;
    }
    if (len > 0) {
        memcpy(out, bytes, len);
    }
    out[len] = '\0';
    return out;
}

static int close_db_safely(sqlite3 *db) {
    if (db == NULL) {
        return SQLITE_OK;
    }
    int rc = sqlite3_close(db);
    if (rc == SQLITE_BUSY) {
        sqlite3_close_v2(db);
    }
    return rc;
}

/* ============================================================================
 * Open / Close (explicit flags + busy_timeout)
 * ============================================================================ */

BtmSqliteOpenResult btm_sqlite_open(
    const uint8_t *path,
    size_t path_len,
    int32_t mode,
    int32_t busy_timeout_ms
) {
    BtmSqliteOpenResult res;
    memset(&res, 0, sizeof(res));

    char *cpath = copy_validated_cstr(path, path_len, 0);
    if (cpath == NULL) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid or empty SQLite path");
        return res;
    }

    int flags = 0;
    switch (mode) {
        case BTM_SQLITE_OPEN_READONLY:
        case BTM_SQLITE_OPEN_READONLY_WAL_SAFE:
            flags = SQLITE_OPEN_READONLY;
            break;
        case BTM_SQLITE_OPEN_READWRITE:
            flags = SQLITE_OPEN_READWRITE;
            break;
        case BTM_SQLITE_OPEN_READWRITE_CREATE:
            flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE;
            break;
        default:
            free(cpath);
            res.rc = SQLITE_MISUSE;
            res.extended_rc = SQLITE_MISUSE;
            res.err_buf = buf_from_cstr("unknown SQLite open mode");
            return res;
    }

    int timeout = busy_timeout_ms < 0 ? 0 : busy_timeout_ms;
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(cpath, &db, flags, NULL);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = db != NULL ? sqlite3_extended_errcode(db) : rc;
        res.err_buf = buf_from_cstr(db != NULL ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        if (db != NULL) {
            sqlite3_close_v2(db);
        }
        free(cpath);
        return res;
    }

    sqlite3_busy_timeout(db, timeout);

    if (mode == BTM_SQLITE_OPEN_READONLY_WAL_SAFE) {
        sqlite3_stmt *stmt = NULL;
        int prep_rc = sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master LIMIT 1;", -1, &stmt, NULL);
        int ext_rc = sqlite3_extended_errcode(db);
        if (stmt != NULL) {
            sqlite3_finalize(stmt);
        }
        if ((prep_rc & 0xFF) == SQLITE_CANTOPEN || ext_rc == SQLITE_READONLY_RECOVERY) {
            /* WAL-mode database with no live -shm on disk: reopen RW + NO_CKPT_ON_CLOSE + query_only=ON. */
            close_db_safely(db);
            db = NULL;
            rc = sqlite3_open_v2(cpath, &db, SQLITE_OPEN_READWRITE, NULL);
            if (rc != SQLITE_OK) {
                res.rc = rc;
                res.extended_rc = db != NULL ? sqlite3_extended_errcode(db) : rc;
                res.err_buf = buf_from_cstr(db != NULL ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
                if (db != NULL) {
                    sqlite3_close_v2(db);
                }
                free(cpath);
                return res;
            }
            int ckpt_cfg_rc = sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, NULL);
            if (ckpt_cfg_rc != SQLITE_OK) {
                res.rc = ckpt_cfg_rc;
                res.extended_rc = sqlite3_extended_errcode(db);
                res.err_buf = buf_from_cstr("failed to disable WAL checkpoint-on-close for read-only connection");
                close_db_safely(db);
                free(cpath);
                return res;
            }
            sqlite3_wal_autocheckpoint(db, 0);
            sqlite3_busy_timeout(db, timeout);
            char *errmsg = NULL;
            int qo_rc = sqlite3_exec(db, "PRAGMA query_only = ON;", NULL, NULL, &errmsg);
            if (qo_rc != SQLITE_OK) {
                res.rc = qo_rc;
                res.extended_rc = sqlite3_extended_errcode(db);
                res.err_buf = buf_from_cstr(errmsg != NULL ? errmsg : sqlite3_errmsg(db));
                sqlite3_free(errmsg);
                close_db_safely(db);
                free(cpath);
                return res;
            }
        }
    }

    free(cpath);
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    res.conn_handle = (uint64_t)(uintptr_t)db;
    return res;
}

int32_t btm_sqlite_close(uint64_t conn_handle) {
    if (conn_handle == 0) {
        return SQLITE_OK;
    }
    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;
    return close_db_safely(db);
}

/* ============================================================================
 * Active-Writer Probe (BEGIN IMMEDIATE / ROLLBACK on a SEPARATE connection)
 * ============================================================================ */

/* Returns 1 iff a non-empty hot SQLite rollback journal (<path>-journal starting with the
 * 8-byte rollback journal header magic) exists on disk, so probing refuses without triggering
 * mutating hot-journal recovery on the live source database. */
static int has_hot_rollback_journal(const char *cpath, size_t path_len) {
    static const uint8_t JOURNAL_MAGIC[8] = {
        0xd9u, 0xd5u, 0x05u, 0xf9u, 0x20u, 0xa1u, 0x63u, 0xd7u
    };
    if (path_len > SIZE_MAX - 9u) {
        return 0;
    }
    char *jpath = (char *)malloc(path_len + 9u);
    if (jpath == NULL) {
        return 0;
    }
    memcpy(jpath, cpath, path_len);
    memcpy(jpath + path_len, "-journal", 9u);
    FILE *jfp = fopen(jpath, "rb");
    free(jpath);
    if (jfp == NULL) {
        return 0;
    }
    uint8_t magic[8];
    size_t n = fread(magic, 1, sizeof(magic), jfp);
    fclose(jfp);
    return (n == sizeof(magic) && memcmp(magic, JOURNAL_MAGIC, sizeof(magic)) == 0) ? 1 : 0;
}

BtmSqliteProbeResult btm_sqlite_probe_writer(
    const uint8_t *path,
    size_t path_len,
    int32_t busy_timeout_ms
) {
    BtmSqliteProbeResult res;
    memset(&res, 0, sizeof(res));

    char *cpath = copy_validated_cstr(path, path_len, 0);
    if (cpath == NULL) {
        res.status = BTM_SQLITE_PROBE_ERROR;
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid or empty SQLite path");
        return res;
    }

    /* Detect a hot rollback journal strictly read-only BEFORE opening RW so probing never
     * triggers mutating hot-journal rollback recovery on a crashed live source database. */
    if (has_hot_rollback_journal(cpath, path_len)) {
        free(cpath);
        res.status = BTM_SQLITE_PROBE_ACTIVE_WRITER;
        res.rc = SQLITE_BUSY;
        res.extended_rc = SQLITE_BUSY;
        res.err_buf = buf_from_cstr("hot rollback journal present on source database; refusing mutating recovery during probe");
        return res;
    }

    /* Strictly open a SEPARATE connection without SQLITE_OPEN_CREATE. */
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(cpath, &db, SQLITE_OPEN_READWRITE, NULL);
    free(cpath);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = db != NULL ? sqlite3_extended_errcode(db) : rc;
        res.err_buf = buf_from_cstr(db != NULL ? sqlite3_errmsg(db) : sqlite3_errstr(rc));
        if ((rc & 0xFF) == SQLITE_CANTOPEN) {
            res.status = BTM_SQLITE_PROBE_NOT_FOUND;
        } else {
            res.status = BTM_SQLITE_PROBE_ERROR;
        }
        if (db != NULL) {
            sqlite3_close_v2(db);
        }
        return res;
    }

    /* Prevent checkpoint-on-close and auto-checkpoint so probing a WAL database with
     * uncheckpointed frames (e.g., after writer crash) NEVER checkpoints or mutates source files. */
    int ckpt_cfg_rc = sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, NULL);
    if (ckpt_cfg_rc != SQLITE_OK) {
        res.status = BTM_SQLITE_PROBE_ERROR;
        res.rc = ckpt_cfg_rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr("failed to disable WAL checkpoint-on-close on writer probe connection");
        close_db_safely(db);
        return res;
    }
    sqlite3_wal_autocheckpoint(db, 0);
    sqlite3_busy_timeout(db, busy_timeout_ms < 0 ? 0 : busy_timeout_ms);

    char *errmsg = NULL;
    rc = sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, &errmsg);
    if (rc == SQLITE_OK) {
        /* Immediately roll back: zero mutations, zero writes. */
        int rb_rc = sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        int close_rc = close_db_safely(db);
        if (rb_rc != SQLITE_OK) {
            res.status = BTM_SQLITE_PROBE_ERROR;
            res.rc = rb_rc;
            res.extended_rc = rb_rc;
            res.err_buf = buf_from_cstr("failed to rollback writer probe transaction");
            return res;
        }
        if (close_rc != SQLITE_OK) {
            res.status = BTM_SQLITE_PROBE_ERROR;
            res.rc = close_rc;
            res.extended_rc = close_rc;
            res.err_buf = buf_from_cstr("failed to close writer probe connection");
            return res;
        }
        res.status = BTM_SQLITE_PROBE_IDLE;
        res.rc = SQLITE_OK;
        res.extended_rc = SQLITE_OK;
        return res;
    }

    int ext_rc = sqlite3_extended_errcode(db);
    int primary = rc & 0xFF;
    res.rc = rc;
    res.extended_rc = ext_rc;
    res.err_buf = buf_from_cstr(errmsg != NULL ? errmsg : sqlite3_errmsg(db));
    sqlite3_free(errmsg);

    if (!sqlite3_get_autocommit(db)) {
        (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
    }
    close_db_safely(db);

    if (primary == SQLITE_BUSY || primary == SQLITE_LOCKED) {
        res.status = BTM_SQLITE_PROBE_ACTIVE_WRITER;
    } else if (primary == SQLITE_CORRUPT || primary == SQLITE_NOTADB) {
        res.status = BTM_SQLITE_PROBE_CORRUPT;
    } else {
        /* sqlite3_open_v2 already succeeded on cpath; a subsequent SQLITE_CANTOPEN during
         * BEGIN IMMEDIATE indicates an unreadable/invalid companion (e.g., directory at -wal)
         * or I/O permission error, so report PROBE_ERROR (Unavailable) rather than NOT_FOUND. */
        res.status = BTM_SQLITE_PROBE_ERROR;
    }
    return res;
}

/* ============================================================================
 * Online Backup API (bounded retries + EXACTLY ONE sqlite3_backup_finish)
 * ============================================================================ */

BtmSqliteBackupResult btm_sqlite_backup_conns(
    uint64_t src_handle,
    uint64_t dst_handle,
    int32_t pages_per_step,
    int32_t max_retries,
    int32_t retry_sleep_ms
) {
    BtmSqliteBackupResult res;
    memset(&res, 0, sizeof(res));

    if (src_handle == 0 || dst_handle == 0 || src_handle == dst_handle) {
        res.step_rc = SQLITE_MISUSE;
        res.finish_rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.init_ok = 0;
        res.finish_calls = 0;
        res.err_buf = buf_from_cstr("invalid or aliased source/destination SQLite handles");
        return res;
    }

    sqlite3 *src_db = (sqlite3 *)(uintptr_t)src_handle;
    sqlite3 *dst_db = (sqlite3 *)(uintptr_t)dst_handle;
    int step_pages = pages_per_step == 0 ? 64 : pages_per_step;
    int retry_limit = max_retries < 0 ? 0 : max_retries;
    int sleep_ms = retry_sleep_ms < 0 ? 0 : retry_sleep_ms;

    sqlite3_backup *bk = sqlite3_backup_init(dst_db, "main", src_db, "main");
    if (bk == NULL) {
        res.init_ok = 0;
        res.finish_calls = 0;
        res.step_rc = sqlite3_errcode(dst_db);
        res.finish_rc = res.step_rc;
        res.extended_rc = sqlite3_extended_errcode(dst_db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(dst_db));
        return res;
    }

    res.init_ok = 1;
    int step_rc = SQLITE_OK;
    int retries = 0;

    for (;;) {
        step_rc = sqlite3_backup_step(bk, step_pages);
        res.pages_total = sqlite3_backup_pagecount(bk);
        res.pages_remaining = sqlite3_backup_remaining(bk);

        if (step_rc == SQLITE_OK) {
            continue;
        }
        int primary = step_rc & 0xFF;
        if (primary == SQLITE_BUSY || primary == SQLITE_LOCKED) {
            if (retries >= retry_limit) {
                break;
            }
            retries++;
            if (sleep_ms > 0) {
                sqlite3_sleep(sleep_ms);
            }
            continue;
        }
        /* SQLITE_DONE or fatal error: exit loop immediately. */
        break;
    }

    res.step_rc = step_rc;
    res.retries_used = retries;

    /* CRITICAL INVARIANT: call sqlite3_backup_finish EXACTLY ONCE for every non-NULL bk. */
    int finish_rc = sqlite3_backup_finish(bk);
    bk = NULL;
    res.finish_calls = 1;
    res.finish_rc = finish_rc;

    if (step_rc != SQLITE_DONE || finish_rc != SQLITE_OK) {
        int dst_err = sqlite3_extended_errcode(dst_db);
        int src_err = sqlite3_extended_errcode(src_db);
        if (dst_err != SQLITE_OK) {
            res.extended_rc = dst_err;
            res.err_buf = buf_from_cstr(sqlite3_errmsg(dst_db));
        } else if (src_err != SQLITE_OK) {
            res.extended_rc = src_err;
            res.err_buf = buf_from_cstr(sqlite3_errmsg(src_db));
        } else {
            res.extended_rc = step_rc != SQLITE_DONE ? step_rc : finish_rc;
            res.err_buf = buf_from_cstr(sqlite3_errstr(res.extended_rc));
        }
        return res;
    }

    /* Normalize ONLY the disposable backup destination to journal_mode=DELETE so
     * backups of WAL-mode source DBs are self-contained and strictly SQLITE_OPEN_READONLY safe. */
    char *errmsg = NULL;
    int norm_rc = sqlite3_exec(dst_db, "PRAGMA journal_mode=DELETE;", NULL, NULL, &errmsg);
    res.normalize_rc = norm_rc;
    if (norm_rc != SQLITE_OK) {
        res.extended_rc = sqlite3_extended_errcode(dst_db);
        res.err_buf = buf_from_cstr(errmsg != NULL ? errmsg : sqlite3_errmsg(dst_db));
        sqlite3_free(errmsg);
    } else {
        res.extended_rc = SQLITE_OK;
    }
    return res;
}

/* ============================================================================
 * PRAGMA integrity_check
 * ============================================================================ */

BtmSqliteTextResult btm_sqlite_integrity_check(uint64_t conn_handle) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, "PRAGMA integrity_check;", -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        return res;
    }

    BtmDynBuf out;
    dyn_init(&out);
    int rows = 0;

    for (;;) {
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (rows > 0) {
                dyn_push_byte(&out, '\n');
            }
            const unsigned char *txt = sqlite3_column_text(stmt, 0);
            int nbytes = sqlite3_column_bytes(stmt, 0);
            if (txt != NULL && nbytes > 0) {
                dyn_push_bytes(&out, txt, (size_t)nbytes);
            }
            rows++;
        } else if (rc == SQLITE_DONE) {
            rc = SQLITE_OK;
            break;
        } else {
            res.rc = rc;
            res.extended_rc = sqlite3_extended_errcode(db);
            res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            dyn_free(&out);
            return res;
        }
    }

    sqlite3_finalize(stmt);
    if (out.oom) {
        dyn_free(&out);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory collecting integrity_check output");
        return res;
    }

    res.out_buf = dyn_into_handle(&out);
    if (res.out_buf == 0) {
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory allocating integrity_check result buffer");
        return res;
    }
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    return res;
}

/* ============================================================================
 * Canonical Read-Only Schema Extraction (sqlite_master, excluding sqlite_stat*)
 * ============================================================================ */

BtmSqliteTextResult btm_sqlite_extract_schema(uint64_t conn_handle) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    static const char *SCHEMA_SQL =
        "SELECT type, name, tbl_name, COALESCE(sql, '') "
        "FROM sqlite_master "
        "WHERE substr(name, 1, 11) != 'sqlite_stat' "
        "  AND substr(tbl_name, 1, 11) != 'sqlite_stat' "
        "  AND name != '_btm_sentinels' "
        "  AND tbl_name != '_btm_sentinels' "
        "  AND type IN ('table', 'index', 'trigger', 'view') "
        "ORDER BY type ASC, name ASC, tbl_name ASC, COALESCE(sql, '') ASC;";

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, SCHEMA_SQL, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        return res;
    }

    BtmDynBuf out;
    dyn_init(&out);
    dyn_push_byte(&out, '[');
    int first = 1;

    for (;;) {
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (!first) {
                dyn_push_byte(&out, ',');
            }
            first = 0;
            const unsigned char *obj_type = sqlite3_column_text(stmt, 0);
            int obj_type_len = sqlite3_column_bytes(stmt, 0);
            const unsigned char *name = sqlite3_column_text(stmt, 1);
            int name_len = sqlite3_column_bytes(stmt, 1);
            const unsigned char *tbl_name = sqlite3_column_text(stmt, 2);
            int tbl_name_len = sqlite3_column_bytes(stmt, 2);
            const unsigned char *sql_txt = sqlite3_column_text(stmt, 3);
            int sql_len = sqlite3_column_bytes(stmt, 3);

            dyn_push_cstr(&out, "{\"object_type\":");
            dyn_push_json_str(&out, obj_type ? (const uint8_t *)obj_type : (const uint8_t *)"", (size_t)(obj_type_len > 0 ? obj_type_len : 0));
            dyn_push_cstr(&out, ",\"name\":");
            dyn_push_json_str(&out, name ? (const uint8_t *)name : (const uint8_t *)"", (size_t)(name_len > 0 ? name_len : 0));
            dyn_push_cstr(&out, ",\"tbl_name\":");
            dyn_push_json_str(&out, tbl_name ? (const uint8_t *)tbl_name : (const uint8_t *)"", (size_t)(tbl_name_len > 0 ? tbl_name_len : 0));
            dyn_push_cstr(&out, ",\"sql\":");
            dyn_push_json_str(&out, sql_txt ? (const uint8_t *)sql_txt : (const uint8_t *)"", (size_t)(sql_len > 0 ? sql_len : 0));
            dyn_push_byte(&out, '}');
        } else if (rc == SQLITE_DONE) {
            rc = SQLITE_OK;
            break;
        } else {
            res.rc = rc;
            res.extended_rc = sqlite3_extended_errcode(db);
            res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            dyn_free(&out);
            return res;
        }
    }

    sqlite3_finalize(stmt);
    dyn_push_byte(&out, ']');
    if (out.oom) {
        dyn_free(&out);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory extracting schema");
        return res;
    }

    res.out_buf = dyn_into_handle(&out);
    if (res.out_buf == 0) {
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory allocating schema result buffer");
        return res;
    }
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    return res;
}

/* ============================================================================
 * Read-Only User Table Listing & PK-Ordered Row Snapshot
 * ============================================================================ */

BtmSqliteTextResult btm_sqlite_list_user_tables(uint64_t conn_handle) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    static const char *TABLES_SQL =
        "SELECT name FROM sqlite_master "
        "WHERE type = 'table' "
        "  AND substr(name, 1, 7) != 'sqlite_' "
        "  AND name != '_btm_sentinels' "
        "ORDER BY name ASC;";

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, TABLES_SQL, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        return res;
    }

    BtmDynBuf out;
    dyn_init(&out);
    dyn_push_byte(&out, '[');
    int first = 1;

    for (;;) {
        rc = sqlite3_step(stmt);
        if (rc == SQLITE_ROW) {
            if (!first) {
                dyn_push_byte(&out, ',');
            }
            first = 0;
            const unsigned char *name = sqlite3_column_text(stmt, 0);
            int name_len = sqlite3_column_bytes(stmt, 0);
            dyn_push_json_str(&out, name ? (const uint8_t *)name : (const uint8_t *)"", (size_t)(name_len > 0 ? name_len : 0));
        } else if (rc == SQLITE_DONE) {
            rc = SQLITE_OK;
            break;
        } else {
            res.rc = rc;
            res.extended_rc = sqlite3_extended_errcode(db);
            res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            dyn_free(&out);
            return res;
        }
    }

    sqlite3_finalize(stmt);
    dyn_push_byte(&out, ']');
    if (out.oom) {
        dyn_free(&out);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory listing user tables");
        return res;
    }

    res.out_buf = dyn_into_handle(&out);
    if (res.out_buf == 0) {
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory allocating user table list buffer");
        return res;
    }
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    return res;
}

typedef struct BtmColInfo {
    char *name;
    int pk_order;
    int col_index;
    int hidden;
} BtmColInfo;

static void free_col_infos(BtmColInfo *cols, size_t n) {
    if (cols == NULL) {
        return;
    }
    for (size_t i = 0; i < n; i++) {
        free(cols[i].name);
    }
    free(cols);
}

static void push_typed_column_value(BtmDynBuf *b, sqlite3_stmt *stmt, int col_idx) {
    int col_type = sqlite3_column_type(stmt, col_idx);
    switch (col_type) {
        case SQLITE_NULL:
            dyn_push_cstr(b, "N");
            break;
        case SQLITE_INTEGER: {
            sqlite3_int64 v = sqlite3_column_int64(stmt, col_idx);
            char numbuf[32];
            int n = snprintf(numbuf, sizeof(numbuf), "I:%" PRId64, (int64_t)v);
            if (n > 0) {
                dyn_push_bytes(b, numbuf, (size_t)n);
            }
            break;
        }
        case SQLITE_FLOAT: {
            double d = sqlite3_column_double(stmt, col_idx);
            uint64_t bits = 0;
            memcpy(&bits, &d, sizeof(bits));
            if (d != d) {
                bits = UINT64_C(0x7ff8000000000000);
            }
            char fltbuf[32];
            int n = snprintf(fltbuf, sizeof(fltbuf), "F:%016" PRIx64, bits);
            if (n > 0) {
                dyn_push_bytes(b, fltbuf, (size_t)n);
            }
            break;
        }
        case SQLITE_TEXT: {
            const unsigned char *txt = sqlite3_column_text(stmt, col_idx);
            int nbytes = sqlite3_column_bytes(stmt, col_idx);
            dyn_push_cstr(b, "T:");
            if (txt != NULL && nbytes > 0) {
                dyn_push_bytes(b, txt, (size_t)nbytes);
            }
            break;
        }
        case SQLITE_BLOB: {
            const void *blob = sqlite3_column_blob(stmt, col_idx);
            int nbytes = sqlite3_column_bytes(stmt, col_idx);
            dyn_push_cstr(b, "B:");
            if (blob != NULL && nbytes > 0) {
                dyn_push_hex(b, (const uint8_t *)blob, (size_t)nbytes);
            }
            break;
        }
        default:
            dyn_push_cstr(b, "?");
            break;
    }
}

BtmSqliteTextResult btm_sqlite_snapshot_table_rows(
    uint64_t conn_handle,
    const uint8_t *table_name,
    size_t table_name_len
) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    char *ctable = copy_validated_cstr(table_name, table_name_len, 0);
    if (ctable == NULL) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid or empty table name");
        return res;
    }

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;

    /* 1. Verify table actually exists in sqlite_master. */
    sqlite3_stmt *exists_stmt = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1;",
        -1,
        &exists_stmt,
        NULL
    );
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(ctable);
        return res;
    }
    rc = sqlite3_bind_text(exists_stmt, 1, ctable, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        sqlite3_finalize(exists_stmt);
        free(ctable);
        return res;
    }
    rc = sqlite3_step(exists_stmt);
    sqlite3_finalize(exists_stmt);
    if (rc != SQLITE_ROW) {
        res.rc = rc == SQLITE_DONE ? SQLITE_NOTFOUND : rc;
        res.extended_rc = rc == SQLITE_DONE ? SQLITE_NOTFOUND : sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(rc == SQLITE_DONE ? "table not found" : sqlite3_errmsg(db));
        free(ctable);
        return res;
    }

    /* 2. Inspect PRAGMA table_xinfo("<table_name>") so BOTH normal and generated/hidden columns
     *    are seen (catching generated columns named _rowid_/rowid/oid that shadow hidden rowid). */
    BtmDynBuf pragma_sql;
    dyn_init(&pragma_sql);
    dyn_push_cstr(&pragma_sql, "PRAGMA table_xinfo(");
    dyn_push_sql_ident(&pragma_sql, ctable);
    dyn_push_cstr(&pragma_sql, ");");
    dyn_push_byte(&pragma_sql, '\0');
    if (pragma_sql.oom) {
        dyn_free(&pragma_sql);
        free(ctable);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory building PRAGMA table_xinfo");
        return res;
    }

    sqlite3_stmt *info_stmt = NULL;
    rc = sqlite3_prepare_v2(db, (const char *)pragma_sql.data, -1, &info_stmt, NULL);
    dyn_free(&pragma_sql);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(ctable);
        return res;
    }

    /* all_cols tracks every column in table_xinfo (including generated/hidden) for rowid alias
     * shadowing checks; cols tracks normal stored columns (hidden == 0) for PK & row snapshots. */
    BtmColInfo *all_cols = NULL;
    size_t all_col_count = 0;
    size_t all_col_cap = 0;
    BtmColInfo *cols = NULL;
    size_t col_count = 0;
    size_t col_cap = 0;
    int max_pk = 0;

    for (;;) {
        rc = sqlite3_step(info_stmt);
        if (rc == SQLITE_ROW) {
            const unsigned char *cname = sqlite3_column_text(info_stmt, 1);
            int cname_len = sqlite3_column_bytes(info_stmt, 1);
            int pk_ord = sqlite3_column_int(info_stmt, 5);
            int hidden_flag = sqlite3_column_int(info_stmt, 6);
            size_t clen = cname_len > 0 ? (size_t)cname_len : 0;

            if (all_col_count == all_col_cap) {
                size_t next_cap = all_col_cap == 0 ? 16 : all_col_cap * 2;
                BtmColInfo *next = (BtmColInfo *)realloc(all_cols, next_cap * sizeof(BtmColInfo));
                if (next == NULL) {
                    sqlite3_finalize(info_stmt);
                    free_col_infos(all_cols, all_col_count);
                    free_col_infos(cols, col_count);
                    free(ctable);
                    res.rc = SQLITE_NOMEM;
                    res.extended_rc = SQLITE_NOMEM;
                    res.err_buf = buf_from_cstr("out of memory reading table_xinfo columns");
                    return res;
                }
                all_cols = next;
                all_col_cap = next_cap;
            }
            char *all_copied = (char *)malloc(clen + 1);
            if (all_copied == NULL) {
                sqlite3_finalize(info_stmt);
                free_col_infos(all_cols, all_col_count);
                free_col_infos(cols, col_count);
                free(ctable);
                res.rc = SQLITE_NOMEM;
                res.extended_rc = SQLITE_NOMEM;
                res.err_buf = buf_from_cstr("out of memory copying table_xinfo column name");
                return res;
            }
            if (cname != NULL && clen > 0) {
                memcpy(all_copied, cname, clen);
            }
            all_copied[clen] = '\0';
            all_cols[all_col_count].name = all_copied;
            all_cols[all_col_count].pk_order = pk_ord;
            all_cols[all_col_count].col_index = (int)all_col_count;
            all_cols[all_col_count].hidden = hidden_flag;
            all_col_count++;

            if (hidden_flag != 0) {
                continue;
            }

            if (col_count == col_cap) {
                size_t next_cap = col_cap == 0 ? 16 : col_cap * 2;
                BtmColInfo *next = (BtmColInfo *)realloc(cols, next_cap * sizeof(BtmColInfo));
                if (next == NULL) {
                    sqlite3_finalize(info_stmt);
                    free_col_infos(all_cols, all_col_count);
                    free_col_infos(cols, col_count);
                    free(ctable);
                    res.rc = SQLITE_NOMEM;
                    res.extended_rc = SQLITE_NOMEM;
                    res.err_buf = buf_from_cstr("out of memory reading table columns");
                    return res;
                }
                cols = next;
                col_cap = next_cap;
            }
            char *copied = (char *)malloc(clen + 1);
            if (copied == NULL) {
                sqlite3_finalize(info_stmt);
                free_col_infos(all_cols, all_col_count);
                free_col_infos(cols, col_count);
                free(ctable);
                res.rc = SQLITE_NOMEM;
                res.extended_rc = SQLITE_NOMEM;
                res.err_buf = buf_from_cstr("out of memory copying column name");
                return res;
            }
            if (cname != NULL && clen > 0) {
                memcpy(copied, cname, clen);
            }
            copied[clen] = '\0';
            cols[col_count].name = copied;
            cols[col_count].pk_order = pk_ord;
            cols[col_count].col_index = (int)col_count;
            cols[col_count].hidden = hidden_flag;
            if (pk_ord > max_pk) {
                max_pk = pk_ord;
            }
            col_count++;
        } else if (rc == SQLITE_DONE) {
            break;
        } else {
            res.rc = rc;
            res.extended_rc = sqlite3_extended_errcode(db);
            res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
            sqlite3_finalize(info_stmt);
            free_col_infos(all_cols, all_col_count);
            free_col_infos(cols, col_count);
            free(ctable);
            return res;
        }
    }
    sqlite3_finalize(info_stmt);

    /* Collect PK column indices in pk_order ascending (1..=max_pk). */
    int *pk_indices = NULL;
    size_t pk_count = 0;
    if (max_pk > 0) {
        pk_indices = (int *)malloc(col_count * sizeof(int));
        if (pk_indices == NULL) {
            free_col_infos(all_cols, all_col_count);
            free_col_infos(cols, col_count);
            free(ctable);
            res.rc = SQLITE_NOMEM;
            res.extended_rc = SQLITE_NOMEM;
            res.err_buf = buf_from_cstr("out of memory allocating PK indices");
            return res;
        }
        for (int p = 1; p <= max_pk; p++) {
            for (size_t i = 0; i < col_count; i++) {
                if (cols[i].pk_order == p) {
                    pk_indices[pk_count++] = (int)i;
                }
            }
        }
    }

    /* Detect an unshadowed SQLite rowid alias (_rowid_, rowid, oid) across ALL table_xinfo
     * columns (including virtual/stored generated columns!) so nullable PKs get stable keys. */
    static const char *ROWID_ALIASES[3] = { "_rowid_", "rowid", "oid" };
    const char *rowid_alias = NULL;
    for (size_t a = 0; a < 3; a++) {
        int shadowed = 0;
        for (size_t i = 0; i < all_col_count; i++) {
            const char *ca = ROWID_ALIASES[a];
            const char *cb = all_cols[i].name;
            while (*ca != '\0' && *cb != '\0') {
                unsigned char ua = (unsigned char)*ca++;
                unsigned char ub = (unsigned char)*cb++;
                if (ua >= 'A' && ua <= 'Z') ua = (unsigned char)(ua + 32u);
                if (ub >= 'A' && ub <= 'Z') ub = (unsigned char)(ub + 32u);
                if (ua != ub) {
                    ca = NULL;
                    break;
                }
            }
            if (ca != NULL && *ca == '\0' && *cb == '\0') {
                shadowed = 1;
                break;
            }
        }
        if (shadowed) {
            continue;
        }
        BtmDynBuf probe_sql;
        dyn_init(&probe_sql);
        dyn_push_cstr(&probe_sql, "SELECT ");
        dyn_push_cstr(&probe_sql, ROWID_ALIASES[a]);
        dyn_push_cstr(&probe_sql, " FROM ");
        dyn_push_sql_ident(&probe_sql, ctable);
        dyn_push_cstr(&probe_sql, " LIMIT 0;");
        dyn_push_byte(&probe_sql, '\0');
        if (probe_sql.oom) {
            dyn_free(&probe_sql);
            free(pk_indices);
            free_col_infos(all_cols, all_col_count);
            free_col_infos(cols, col_count);
            free(ctable);
            res.rc = SQLITE_NOMEM;
            res.extended_rc = SQLITE_NOMEM;
            res.err_buf = buf_from_cstr("out of memory probing rowid alias");
            return res;
        }
        sqlite3_stmt *probe_stmt = NULL;
        if (sqlite3_prepare_v2(db, (const char *)probe_sql.data, -1, &probe_stmt, NULL) == SQLITE_OK) {
            sqlite3_finalize(probe_stmt);
            rowid_alias = ROWID_ALIASES[a];
            dyn_free(&probe_sql);
            break;
        }
        dyn_free(&probe_sql);
    }
    free_col_infos(all_cols, all_col_count);
    all_cols = NULL;
    all_col_count = 0;

    int use_rowid_only = (pk_count == 0);
    int select_rowid = (rowid_alias != NULL);
    if (use_rowid_only && !select_rowid) {
        /* Fallback: order by all columns if every rowid alias is shadowed on a keyless table. */
        use_rowid_only = 0;
    }

    /* 3. Build deterministic PK-ordered SELECT statement. */
    BtmDynBuf sel_sql;
    dyn_init(&sel_sql);
    dyn_push_cstr(&sel_sql, "SELECT ");
    if (select_rowid) {
        dyn_push_cstr(&sel_sql, rowid_alias);
        for (size_t i = 0; i < col_count; i++) {
            dyn_push_cstr(&sel_sql, ", ");
            dyn_push_sql_ident(&sel_sql, cols[i].name);
        }
    } else {
        for (size_t i = 0; i < col_count; i++) {
            if (i > 0) {
                dyn_push_cstr(&sel_sql, ", ");
            }
            dyn_push_sql_ident(&sel_sql, cols[i].name);
        }
    }
    dyn_push_cstr(&sel_sql, " FROM ");
    dyn_push_sql_ident(&sel_sql, ctable);
    dyn_push_cstr(&sel_sql, " ORDER BY ");
    if (use_rowid_only) {
        dyn_push_cstr(&sel_sql, rowid_alias);
        dyn_push_cstr(&sel_sql, " ASC;");
    } else if (pk_count > 0) {
        for (size_t i = 0; i < pk_count; i++) {
            if (i > 0) {
                dyn_push_cstr(&sel_sql, ", ");
            }
            dyn_push_sql_ident(&sel_sql, cols[pk_indices[i]].name);
            dyn_push_cstr(&sel_sql, " ASC");
        }
        if (select_rowid) {
            dyn_push_cstr(&sel_sql, ", ");
            dyn_push_cstr(&sel_sql, rowid_alias);
            dyn_push_cstr(&sel_sql, " ASC");
        }
        dyn_push_byte(&sel_sql, ';');
    } else {
        for (size_t i = 0; i < col_count; i++) {
            if (i > 0) {
                dyn_push_cstr(&sel_sql, ", ");
            }
            dyn_push_sql_ident(&sel_sql, cols[i].name);
            dyn_push_cstr(&sel_sql, " ASC");
        }
        dyn_push_byte(&sel_sql, ';');
    }
    dyn_push_byte(&sel_sql, '\0');

    if (sel_sql.oom) {
        dyn_free(&sel_sql);
        free(pk_indices);
        free_col_infos(cols, col_count);
        free(ctable);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory building SELECT query");
        return res;
    }

    sqlite3_stmt *sel_stmt = NULL;
    rc = sqlite3_prepare_v2(db, (const char *)sel_sql.data, -1, &sel_stmt, NULL);
    dyn_free(&sel_sql);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(pk_indices);
        free_col_infos(cols, col_count);
        free(ctable);
        return res;
    }

    BtmDynBuf out;
    dyn_init(&out);
    dyn_push_byte(&out, '[');
    int first_row = 1;
    int col_offset = select_rowid ? 1 : 0;

    BtmDynBuf cell_buf;
    dyn_init(&cell_buf);
    BtmDynBuf pk_buf;
    dyn_init(&pk_buf);
    BtmDynBuf prev_pk_buf;
    dyn_init(&prev_pk_buf);
    BtmDynBuf row_buf;
    dyn_init(&row_buf);
    uint64_t dup_pk_seq = 0;

    for (;;) {
        rc = sqlite3_step(sel_stmt);
        if (rc == SQLITE_ROW) {
            if (!first_row) {
                dyn_push_byte(&out, ',');
            }
            first_row = 0;

            /* Build canonical PK tuple JSON string. For nullable PK tuples in rowid tables,
             * append "R:<rowid>" so multiple NULL-containing PK rows never collide. */
            pk_buf.len = 0;
            dyn_push_byte(&pk_buf, '[');
            if (use_rowid_only) {
                cell_buf.len = 0;
                push_typed_column_value(&cell_buf, sel_stmt, 0);
                dyn_push_json_str(&pk_buf, cell_buf.data, cell_buf.len);
            } else if (pk_count > 0) {
                int pk_has_null = 0;
                for (size_t i = 0; i < pk_count; i++) {
                    if (i > 0) {
                        dyn_push_byte(&pk_buf, ',');
                    }
                    int stmt_col = pk_indices[i] + col_offset;
                    if (sqlite3_column_type(sel_stmt, stmt_col) == SQLITE_NULL) {
                        pk_has_null = 1;
                    }
                    cell_buf.len = 0;
                    push_typed_column_value(&cell_buf, sel_stmt, stmt_col);
                    dyn_push_json_str(&pk_buf, cell_buf.data, cell_buf.len);
                }
                if (pk_has_null && select_rowid) {
                    char rbuf[48];
                    int rn = snprintf(rbuf, sizeof(rbuf), "R:%" PRId64, (int64_t)sqlite3_column_int64(sel_stmt, 0));
                    if (rn > 0) {
                        dyn_push_byte(&pk_buf, ',');
                        dyn_push_json_str(&pk_buf, (const uint8_t *)rbuf, (size_t)rn);
                    }
                }
            } else {
                for (size_t i = 0; i < col_count; i++) {
                    if (i > 0) {
                        dyn_push_byte(&pk_buf, ',');
                    }
                    cell_buf.len = 0;
                    push_typed_column_value(&cell_buf, sel_stmt, (int)i + col_offset);
                    dyn_push_json_str(&pk_buf, cell_buf.data, cell_buf.len);
                }
            }

            /* Defense-in-depth: if every rowid alias was shadowed and identical keys occur
             * consecutively, disambiguate multiplicity so rows_to_pk_map never collapses them. */
            if (!select_rowid
                && prev_pk_buf.len == pk_buf.len
                && pk_buf.len > 0
                && memcmp(prev_pk_buf.data, pk_buf.data, pk_buf.len) == 0)
            {
                dup_pk_seq++;
                char dbuf[48];
                int dn = snprintf(dbuf, sizeof(dbuf), "D:%" PRIu64, dup_pk_seq);
                if (dn > 0) {
                    dyn_push_byte(&pk_buf, ',');
                    dyn_push_json_str(&pk_buf, (const uint8_t *)dbuf, (size_t)dn);
                }
            } else {
                prev_pk_buf.len = 0;
                dyn_push_bytes(&prev_pk_buf, pk_buf.data, pk_buf.len);
                dup_pk_seq = 0;
            }
            dyn_push_byte(&pk_buf, ']');

            /* Build canonical row tuple JSON string (all user columns in cid order). */
            row_buf.len = 0;
            dyn_push_byte(&row_buf, '[');
            for (size_t i = 0; i < col_count; i++) {
                if (i > 0) {
                    dyn_push_byte(&row_buf, ',');
                }
                cell_buf.len = 0;
                push_typed_column_value(&cell_buf, sel_stmt, (int)i + col_offset);
                dyn_push_json_str(&row_buf, cell_buf.data, cell_buf.len);
            }
            dyn_push_byte(&row_buf, ']');

            dyn_push_cstr(&out, "{\"pk\":");
            dyn_push_json_str(&out, pk_buf.data, pk_buf.len);
            dyn_push_cstr(&out, ",\"row_repr\":");
            dyn_push_json_str(&out, row_buf.data, row_buf.len);
            dyn_push_byte(&out, '}');

            /* Fail closed immediately if ANY inner or outer buffer hit OOM (never emit truncated JSON). */
            if (cell_buf.oom || pk_buf.oom || prev_pk_buf.oom || row_buf.oom || out.oom) {
                sqlite3_finalize(sel_stmt);
                dyn_free(&cell_buf);
                dyn_free(&pk_buf);
                dyn_free(&prev_pk_buf);
                dyn_free(&row_buf);
                dyn_free(&out);
                free(pk_indices);
                free_col_infos(cols, col_count);
                free(ctable);
                res.rc = SQLITE_NOMEM;
                res.extended_rc = SQLITE_NOMEM;
                res.err_buf = buf_from_cstr("out of memory serializing row snapshot");
                return res;
            }
        } else if (rc == SQLITE_DONE) {
            rc = SQLITE_OK;
            break;
        } else {
            res.rc = rc;
            res.extended_rc = sqlite3_extended_errcode(db);
            res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
            sqlite3_finalize(sel_stmt);
            dyn_free(&cell_buf);
            dyn_free(&pk_buf);
            dyn_free(&prev_pk_buf);
            dyn_free(&row_buf);
            dyn_free(&out);
            free(pk_indices);
            free_col_infos(cols, col_count);
            free(ctable);
            return res;
        }
    }

    int any_inner_oom = cell_buf.oom || pk_buf.oom || prev_pk_buf.oom || row_buf.oom;
    sqlite3_finalize(sel_stmt);
    dyn_free(&cell_buf);
    dyn_free(&pk_buf);
    dyn_free(&prev_pk_buf);
    dyn_free(&row_buf);
    free(pk_indices);
    free_col_infos(cols, col_count);
    free(ctable);

    dyn_push_byte(&out, ']');
    if (any_inner_oom || out.oom) {
        dyn_free(&out);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory serializing row snapshot");
        return res;
    }

    res.out_buf = dyn_into_handle(&out);
    if (res.out_buf == 0) {
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory allocating row snapshot result buffer");
        return res;
    }
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    return res;
}

/* ============================================================================
 * Isolation Sentinel Read / Write Helpers (for disposable fork verification)
 * ============================================================================ */

BtmSqliteTextResult btm_sqlite_write_sentinel(
    uint64_t conn_handle,
    const uint8_t *key,
    size_t key_len,
    const uint8_t *val,
    size_t val_len,
    const uint8_t *source_id,
    size_t source_id_len,
    const uint8_t *fork_id,
    size_t fork_id_len
) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    char *ckey = copy_validated_cstr(key, key_len, 0);
    char *cval = copy_validated_cstr(val, val_len, 0);
    char *csrc = copy_validated_cstr(source_id, source_id_len, 0);
    char *cfork = copy_validated_cstr(fork_id, fork_id_len, 0);
    if (ckey == NULL || cval == NULL || csrc == NULL || cfork == NULL) {
        free(ckey);
        free(cval);
        free(csrc);
        free(cfork);
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid sentinel field");
        return res;
    }

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;
    static const char *DDL =
        "CREATE TABLE IF NOT EXISTS \"_btm_sentinels\" ("
        "  sentinel_key TEXT PRIMARY KEY NOT NULL,"
        "  sentinel_value TEXT NOT NULL,"
        "  source_identity TEXT NOT NULL,"
        "  fork_identity TEXT NOT NULL"
        ");";

    char *errmsg = NULL;
    int rc = sqlite3_exec(db, DDL, NULL, NULL, &errmsg);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(errmsg != NULL ? errmsg : sqlite3_errmsg(db));
        sqlite3_free(errmsg);
        free(ckey);
        free(cval);
        free(csrc);
        free(cfork);
        return res;
    }

    static const char *UPSERT =
        "INSERT OR REPLACE INTO \"_btm_sentinels\" "
        "(sentinel_key, sentinel_value, source_identity, fork_identity) "
        "VALUES (?1, ?2, ?3, ?4);";

    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(db, UPSERT, -1, &stmt, NULL);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(ckey);
        free(cval);
        free(csrc);
        free(cfork);
        return res;
    }

    rc = sqlite3_bind_text(stmt, 1, ckey, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) {
        rc = sqlite3_bind_text(stmt, 2, cval, -1, SQLITE_TRANSIENT);
    }
    if (rc == SQLITE_OK) {
        rc = sqlite3_bind_text(stmt, 3, csrc, -1, SQLITE_TRANSIENT);
    }
    if (rc == SQLITE_OK) {
        rc = sqlite3_bind_text(stmt, 4, cfork, -1, SQLITE_TRANSIENT);
    }
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        free(ckey);
        free(cval);
        free(csrc);
        free(cfork);
        return res;
    }

    rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    free(ckey);
    free(cval);
    free(csrc);
    free(cfork);

    if (rc != SQLITE_DONE) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        return res;
    }

    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    return res;
}

BtmSqliteSentinelReadResult btm_sqlite_read_sentinel(
    uint64_t conn_handle,
    const uint8_t *key,
    size_t key_len
) {
    BtmSqliteSentinelReadResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    char *ckey = copy_validated_cstr(key, key_len, 0);
    if (ckey == NULL) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid sentinel key");
        return res;
    }

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;

    /* Check if _btm_sentinels exists first so read-only queries on source DB return found=0 cleanly. */
    sqlite3_stmt *chk = NULL;
    int rc = sqlite3_prepare_v2(
        db,
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_btm_sentinels';",
        -1,
        &chk,
        NULL
    );
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(ckey);
        return res;
    }
    rc = sqlite3_step(chk);
    sqlite3_finalize(chk);
    if (rc == SQLITE_DONE) {
        free(ckey);
        res.rc = SQLITE_OK;
        res.extended_rc = SQLITE_OK;
        res.found = 0;
        return res;
    }
    if (rc != SQLITE_ROW) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(ckey);
        return res;
    }

    sqlite3_stmt *stmt = NULL;
    rc = sqlite3_prepare_v2(
        db,
        "SELECT sentinel_value, source_identity, fork_identity "
        "FROM \"_btm_sentinels\" WHERE sentinel_key = ?1;",
        -1,
        &stmt,
        NULL
    );
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        free(ckey);
        return res;
    }

    rc = sqlite3_bind_text(stmt, 1, ckey, -1, SQLITE_TRANSIENT);
    free(ckey);
    if (rc != SQLITE_OK) {
        res.rc = rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return res;
    }
    rc = sqlite3_step(stmt);

    if (rc == SQLITE_ROW) {
        const unsigned char *v = sqlite3_column_text(stmt, 0);
        int v_len = sqlite3_column_bytes(stmt, 0);
        const unsigned char *s = sqlite3_column_text(stmt, 1);
        int s_len = sqlite3_column_bytes(stmt, 1);
        const unsigned char *f = sqlite3_column_text(stmt, 2);
        int f_len = sqlite3_column_bytes(stmt, 2);

        uint64_t vb = buf_from_bytes(v ? (const uint8_t *)v : (const uint8_t *)"", (size_t)(v_len > 0 ? v_len : 0));
        uint64_t sb = buf_from_bytes(s ? (const uint8_t *)s : (const uint8_t *)"", (size_t)(s_len > 0 ? s_len : 0));
        uint64_t fb = buf_from_bytes(f ? (const uint8_t *)f : (const uint8_t *)"", (size_t)(f_len > 0 ? f_len : 0));
        sqlite3_finalize(stmt);
        if (vb == 0 || sb == 0 || fb == 0) {
            btm_sqlite_buf_free(vb);
            btm_sqlite_buf_free(sb);
            btm_sqlite_buf_free(fb);
            res.found = 0;
            res.rc = SQLITE_NOMEM;
            res.extended_rc = SQLITE_NOMEM;
            res.err_buf = buf_from_cstr("out of memory allocating sentinel read buffers");
            return res;
        }
        res.found = 1;
        res.rc = SQLITE_OK;
        res.extended_rc = SQLITE_OK;
        res.value_buf = vb;
        res.source_id_buf = sb;
        res.fork_id_buf = fb;
        return res;
    }

    sqlite3_finalize(stmt);
    if (rc == SQLITE_DONE) {
        res.rc = SQLITE_OK;
        res.extended_rc = SQLITE_OK;
        res.found = 0;
        return res;
    }

    res.rc = rc;
    res.extended_rc = sqlite3_extended_errcode(db);
    res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
    return res;
}

/* ============================================================================
 * Minimal SQL Exec Helper (used by fixtures & integration tests)
 * ============================================================================ */

BtmSqliteTextResult btm_sqlite_exec(
    uint64_t conn_handle,
    const uint8_t *sql,
    size_t sql_len
) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    if (conn_handle == 0) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("null SQLite handle");
        return res;
    }

    char *csql = copy_validated_cstr(sql, sql_len, 0);
    if (csql == NULL) {
        res.rc = SQLITE_MISUSE;
        res.extended_rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid or empty SQL statement");
        return res;
    }

    sqlite3 *db = (sqlite3 *)(uintptr_t)conn_handle;
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, csql, NULL, NULL, &errmsg);
    free(csql);
    res.rc = rc;
    res.extended_rc = rc == SQLITE_OK ? SQLITE_OK : sqlite3_extended_errcode(db);
    if (rc != SQLITE_OK) {
        res.err_buf = buf_from_cstr(errmsg != NULL ? errmsg : sqlite3_errmsg(db));
    }
    sqlite3_free(errmsg);
    return res;
}

/* ============================================================================
 * Read-Only SQLite Write Watermark (Main Header Change Counter + WAL Frame State)
 * ============================================================================ */

static uint32_t read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24)
         | ((uint32_t)p[1] << 16)
         | ((uint32_t)p[2] << 8)
         | (uint32_t)p[3];
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

/* SQLite WAL cumulative checksum per SQLite File Format Specification §4.1. */
static void wal_checksum_bytes(
    int big_endian,
    const uint8_t *data,
    size_t nbytes,
    uint32_t *s0_io,
    uint32_t *s1_io
) {
    uint32_t s0 = *s0_io;
    uint32_t s1 = *s1_io;
    for (size_t i = 0; i + 8u <= nbytes; i += 8u) {
        uint32_t x0 = big_endian ? read_be32(data + i) : read_le32(data + i);
        uint32_t x1 = big_endian ? read_be32(data + i + 4u) : read_le32(data + i + 4u);
        s0 += x0 + s1;
        s1 += x1 + s0;
    }
    *s0_io = s0;
    *s1_io = s1;
}

static int is_valid_sqlite_page_size(uint32_t sz) {
    if (sz < 512u || sz > 65536u) {
        return 0;
    }
    return (sz & (sz - 1u)) == 0u;
}

BtmSqliteWatermarkResult btm_sqlite_read_write_watermark(
    const uint8_t *path,
    size_t path_len
) {
    BtmSqliteWatermarkResult res;
    memset(&res, 0, sizeof(res));

    char *cpath = copy_validated_cstr(path, path_len, 0);
    if (cpath == NULL) {
        res.rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("invalid or empty SQLite path for write watermark");
        return res;
    }

    errno = 0;
    FILE *fp = fopen(cpath, "rb");
    if (fp == NULL) {
        int err = errno;
        free(cpath);
        res.rc = (err == ENOENT) ? SQLITE_CANTOPEN : SQLITE_IOERR;
        res.err_buf = buf_from_cstr(
            err == ENOENT
                ? "SQLite database file not found for write watermark"
                : "failed to open SQLite database file for write watermark"
        );
        return res;
    }

    struct stat mst;
    if (fstat(fileno(fp), &mst) != 0 || !S_ISREG(mst.st_mode)) {
        fclose(fp);
        free(cpath);
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("SQLite database path is not a readable regular file");
        return res;
    }

    uint8_t hdr[100];
    size_t nread = fread(hdr, 1, sizeof(hdr), fp);
    int main_io_err = ferror(fp);
    fclose(fp);

    if (main_io_err) {
        free(cpath);
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("I/O error reading SQLite database header for write watermark");
        return res;
    }
    if (nread < sizeof(hdr) || mst.st_size < 100 || memcmp(hdr, "SQLite format 3\0", 16) != 0) {
        free(cpath);
        res.rc = SQLITE_NOTADB;
        res.err_buf = buf_from_cstr("SQLite database file is truncated or missing SQLite 3 header magic");
        return res;
    }

    res.file_change_counter = read_be32(hdr + 24);
    res.db_page_count = read_be32(hdr + 28);
    res.schema_cookie = read_be32(hdr + 40);
    res.version_valid_for = read_be32(hdr + 92);
    res.main_file_size = (uint64_t)mst.st_size;

    /* Inspect companion -wal file strictly read-only when present. Fail closed on any
     * non-ENOENT open error, non-regular file, truncated/corrupt WAL header, or short read,
     * and validate SQLite WAL header + cumulative frame checksums per WAL specification. */
    size_t wal_path_len = path_len + 4u;
    char *wal_path = (char *)malloc(wal_path_len + 1u);
    if (wal_path == NULL) {
        free(cpath);
        res.rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory building WAL path");
        return res;
    }
    memcpy(wal_path, cpath, path_len);
    memcpy(wal_path + path_len, "-wal", 5u);
    free(cpath);

    errno = 0;
    FILE *wfp = fopen(wal_path, "rb");
    int wal_open_err = errno;
    free(wal_path);
    if (wfp == NULL) {
        if (wal_open_err == ENOENT) {
            res.rc = SQLITE_OK;
            return res;
        }
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("failed to open SQLite -wal file for write watermark");
        return res;
    }

    struct stat wst;
    if (fstat(fileno(wfp), &wst) != 0 || !S_ISREG(wst.st_mode)) {
        fclose(wfp);
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("SQLite -wal companion path is not a readable regular file");
        return res;
    }

    /* Treat a 0-byte transient -wal file (created when a read-only WAL connection
     * attaches on Linux without a live -shm) identically to an absent -wal file. */
    if (wst.st_size == 0) {
        fclose(wfp);
        res.rc = SQLITE_OK;
        return res;
    }

    res.has_wal = 1;
    res.wal_file_size = (uint64_t)wst.st_size;
    if (res.wal_file_size < 32u) {
        fclose(wfp);
        res.rc = SQLITE_CORRUPT;
        res.err_buf = buf_from_cstr("SQLite -wal file is truncated (< 32-byte WAL header)");
        return res;
    }

    uint8_t whdr[32];
    if (fread(whdr, 1, sizeof(whdr), wfp) != sizeof(whdr) || ferror(wfp)) {
        fclose(wfp);
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("short or failed read while inspecting SQLite -wal header");
        return res;
    }

    uint32_t magic = read_be32(whdr + 0);
    uint32_t format_ver = read_be32(whdr + 4);
    uint32_t page_size = read_be32(whdr + 8);
    if ((magic != 0x377f0682u && magic != 0x377f0683u)
        || format_ver != 3007000u
        || !is_valid_sqlite_page_size(page_size))
    {
        fclose(wfp);
        res.rc = SQLITE_CORRUPT;
        res.err_buf = buf_from_cstr("SQLite -wal header has invalid magic, format version, or page size");
        return res;
    }

    int big_endian_cksum = (magic == 0x377f0683u);
    uint32_t c0 = 0;
    uint32_t c1 = 0;
    wal_checksum_bytes(big_endian_cksum, whdr, 24u, &c0, &c1);
    if (c0 != read_be32(whdr + 24) || c1 != read_be32(whdr + 28)) {
        fclose(wfp);
        res.rc = SQLITE_CORRUPT;
        res.err_buf = buf_from_cstr("SQLite -wal header failed checksum verification");
        return res;
    }

    res.wal_checkpoint_seq = read_be32(whdr + 12);
    res.wal_salt1 = read_be32(whdr + 16);
    res.wal_salt2 = read_be32(whdr + 20);

    uint8_t *page_buf = (uint8_t *)malloc((size_t)page_size);
    if (page_buf == NULL) {
        fclose(wfp);
        res.rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory allocating WAL frame verification buffer");
        return res;
    }

    uint64_t stride = 24u + (uint64_t)page_size;
    uint64_t offset = 32u;
    while (offset + stride <= res.wal_file_size) {
        uint8_t fhdr[24];
        if (fread(fhdr, 1, sizeof(fhdr), wfp) != sizeof(fhdr) || ferror(wfp)) {
            free(page_buf);
            fclose(wfp);
            res.rc = SQLITE_IOERR;
            res.err_buf = buf_from_cstr("short or failed read while reading SQLite -wal frame header");
            return res;
        }
        if (fread(page_buf, 1, (size_t)page_size, wfp) != (size_t)page_size || ferror(wfp)) {
            free(page_buf);
            fclose(wfp);
            res.rc = SQLITE_IOERR;
            res.err_buf = buf_from_cstr("short or failed read while reading SQLite -wal frame payload");
            return res;
        }
        uint32_t f_salt1 = read_be32(fhdr + 8);
        uint32_t f_salt2 = read_be32(fhdr + 12);
        if (f_salt1 != res.wal_salt1 || f_salt2 != res.wal_salt2) {
            break;
        }
        uint32_t next_c0 = c0;
        uint32_t next_c1 = c1;
        wal_checksum_bytes(big_endian_cksum, fhdr, 8u, &next_c0, &next_c1);
        wal_checksum_bytes(big_endian_cksum, page_buf, (size_t)page_size, &next_c0, &next_c1);
        if (next_c0 != read_be32(fhdr + 16) || next_c1 != read_be32(fhdr + 20)) {
            break;
        }
        c0 = next_c0;
        c1 = next_c1;
        res.wal_valid_frames++;
        if (read_be32(fhdr + 4) != 0u) {
            res.wal_commit_frames++;
        }
        res.wal_last_cksum1 = c0;
        res.wal_last_cksum2 = c1;
        offset += stride;
    }

    free(page_buf);
    fclose(wfp);
    res.rc = SQLITE_OK;
    return res;
}
