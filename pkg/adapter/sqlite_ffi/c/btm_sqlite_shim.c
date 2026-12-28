#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "btm_sqlite_shim.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef O_NOFOLLOW
#define BTM_OPEN_NOFOLLOW O_NOFOLLOW
#else
#define BTM_OPEN_NOFOLLOW 0
#endif

/* Forward declarations for fork-isolated raw file/companion inspection helpers
 * (SQLite How To Corrupt §2.2: never close a raw fd for a live DB/companion in-process). */
static int check_no_untrusted_symlinks_raw(const char *cpath, size_t path_len);
static int validate_sqlite_file_family(
    const char *cpath,
    size_t path_len,
    int require_main_exists,
    int check_unrecovered,
    const char **reason_out
);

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

    /* Strictly validate main DB path, ancestor symlinks, and ALL companion files (-wal, -shm,
     * -journal) via lstat BEFORE calling sqlite3_open_v2 (rejecting symlinks, non-regular files,
     * cross-family inode aliases, hard-linked family members, and in WAL-safe RO
     * mode any hot journal or unrecovered non-empty -wal without -shm). */
    {
        const char *comp_reason = NULL;
        int require_main = (mode != BTM_SQLITE_OPEN_READWRITE_CREATE);
        int check_unrec = (mode == BTM_SQLITE_OPEN_READONLY_WAL_SAFE);
        int comp_rc = validate_sqlite_file_family(cpath, path_len, require_main, check_unrec, &comp_reason);
        if (comp_rc != 0) {
            free(cpath);
            if (comp_rc == -2) {
                res.rc = SQLITE_CANTOPEN;
            } else if (comp_rc > 0) {
                res.rc = SQLITE_BUSY;
            } else {
                res.rc = SQLITE_IOERR;
            }
            res.extended_rc = res.rc;
            res.err_buf = buf_from_cstr(
                comp_reason != NULL
                    ? comp_reason
                    : "SQLite file family preflight failed; refusing open"
            );
            return res;
        }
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
            /* WAL-mode database with no live -shm on disk (empty/absent WAL): re-validate family
             * then reopen RW + NO_CKPT_ON_CLOSE + query_only=ON. */
            close_db_safely(db);
            db = NULL;
            const char *re_reason = NULL;
            int re_rc = validate_sqlite_file_family(cpath, path_len, 1, 1, &re_reason);
            if (re_rc != 0) {
                free(cpath);
                res.rc = (re_rc == -2) ? SQLITE_CANTOPEN : (re_rc > 0 ? SQLITE_BUSY : SQLITE_IOERR);
                res.extended_rc = res.rc;
                res.err_buf = buf_from_cstr(
                    re_reason != NULL
                        ? re_reason
                        : "SQLite file family preflight failed before WAL-safe reopen"
                );
                return res;
            }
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
 * Async-Signal-Safe POSIX Fd Helpers & Pure-C FIPS 180-4 SHA-256 (for fork() child)
 * ============================================================================ */

static int read_exact_fd(int fd, void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
    size_t total = 0;
    while (total < n) {
        ssize_t r = read(fd, p + total, n - total);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return 0; /* unexpected EOF */
        }
        total += (size_t)r;
    }
    return 1;
}

static int write_all_fd(int fd, const void *src, size_t n) {
    const uint8_t *p = (const uint8_t *)src;
    size_t total = 0;
    while (total < n) {
        ssize_t w = write(fd, p + total, n - total);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        total += (size_t)w;
    }
    return 0;
}

static void set_fd_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

typedef struct BtmSha256Ctx {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t buffer[64];
    size_t buflen;
} BtmSha256Ctx;

static uint32_t sha_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void btm_sha256_init(BtmSha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
    ctx->bitcount = 0;
    ctx->buflen = 0;
}

static void btm_sha256_transform(BtmSha256Ctx *ctx, const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };

    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        size_t o = (size_t)i * 4u;
        w[i] = ((uint32_t)block[o] << 24)
             | ((uint32_t)block[o + 1u] << 16)
             | ((uint32_t)block[o + 2u] << 8)
             | (uint32_t)block[o + 3u];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = sha_rotr32(w[i - 15], 7u) ^ sha_rotr32(w[i - 15], 18u) ^ (w[i - 15] >> 3u);
        uint32_t s1 = sha_rotr32(w[i - 2], 17u) ^ sha_rotr32(w[i - 2], 19u) ^ (w[i - 2] >> 10u);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (int i = 0; i < 64; i++) {
        uint32_t s1 = sha_rotr32(e, 6u) ^ sha_rotr32(e, 11u) ^ sha_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + K[i] + w[i];
        uint32_t s0 = sha_rotr32(a, 2u) ^ sha_rotr32(a, 13u) ^ sha_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void btm_sha256_update(BtmSha256Ctx *ctx, const uint8_t *data, size_t len) {
    size_t i = 0;
    ctx->bitcount += (uint64_t)len * 8u;
    if (ctx->buflen > 0) {
        while (i < len && ctx->buflen < 64u) {
            ctx->buffer[ctx->buflen++] = data[i++];
        }
        if (ctx->buflen == 64u) {
            btm_sha256_transform(ctx, ctx->buffer);
            ctx->buflen = 0;
        }
    }
    while (i + 64u <= len) {
        btm_sha256_transform(ctx, data + i);
        i += 64u;
    }
    while (i < len) {
        ctx->buffer[ctx->buflen++] = data[i++];
    }
}

static void btm_sha256_final(BtmSha256Ctx *ctx, uint8_t out[32]) {
    ctx->buffer[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56u) {
        while (ctx->buflen < 64u) {
            ctx->buffer[ctx->buflen++] = 0x00u;
        }
        btm_sha256_transform(ctx, ctx->buffer);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56u) {
        ctx->buffer[ctx->buflen++] = 0x00u;
    }
    for (int i = 0; i < 8; i++) {
        ctx->buffer[56 + i] = (uint8_t)((ctx->bitcount >> (56u - (uint32_t)i * 8u)) & 0xFFu);
    }
    btm_sha256_transform(ctx, ctx->buffer);
    for (int i = 0; i < 8; i++) {
        out[i * 4 + 0] = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8) & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

static uint64_t buf_from_sha256_digest(const uint8_t digest[32]) {
    static const char HEX[] = "0123456789abcdef";
    char formatted[7u + 64u];
    memcpy(formatted, "sha256:", 7u);
    for (int i = 0; i < 32; i++) {
        formatted[7 + i * 2] = HEX[(digest[i] >> 4) & 0x0Fu];
        formatted[7 + i * 2 + 1] = HEX[digest[i] & 0x0Fu];
    }
    return buf_from_bytes((const uint8_t *)formatted, sizeof(formatted));
}

/* ============================================================================
 * Symlink, Companion Safety, & Active-Writer / Exclusive-Access Probes
 * ============================================================================ */

static int same_stat_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* Async-signal-safe symlink walk over raw path components (zero malloc, safe in fork() child).
 * Rejects any symlink at the final leaf AND any symlinked ancestor directory beyond depth-1 OS
 * root aliases (such as macOS /var -> /private/var or /tmp -> /private/tmp).
 * Walks raw prefixes left-to-right WITHOUT lexically collapsing `..` so `sym_dir/../db` is caught.
 * Returns:
 *   0  -> clean (no untrusted symlink)
 *   1  -> untrusted symlink or symlink loop detected
 *  -1  -> path too long or unexpected lstat error (fail closed) */
static int check_no_untrusted_symlinks_raw(const char *cpath, size_t path_len) {
    char buf[4096];
    if (cpath == NULL || path_len == 0 || path_len >= sizeof(buf)) {
        return -1;
    }

    int is_abs = (cpath[0] == '/');
    size_t pos = 0;
    while (pos < path_len && cpath[pos] == '/') {
        pos++;
    }
    if (pos == path_len) {
        /* Path is just "/" (not a valid regular DB file). */
        return -1;
    }

    size_t comp_idx = 0;
    while (pos < path_len) {
        size_t end = pos;
        while (end < path_len && cpath[end] != '/') {
            end++;
        }
        size_t next = end;
        while (next < path_len && cpath[next] == '/') {
            next++;
        }
        int is_final = (next == path_len);

        if (!(is_abs && comp_idx == 0 && !is_final)) {
            memcpy(buf, cpath, end);
            buf[end] = '\0';
            struct stat st;
            errno = 0;
            if (lstat(buf, &st) == 0) {
                if (S_ISLNK(st.st_mode)) {
                    return 1;
                }
            } else {
                int err = errno;
                if (err == ELOOP) {
                    return 1;
                }
                if (err == ENOENT) {
                    /* Missing component; deeper prefixes will also be ENOENT. */
                    break;
                }
                return -1;
            }
        }

        comp_idx++;
        pos = next;
    }
    return 0;
}

/* Unified strict lstat preflight over main DB AND ALL THREE SQLite companions (-wal, -shm,
 * -journal) BEFORE any SQLite open/attachment (regardless of whether -wal is absent, empty,
 * or non-empty).
 * Enforces:
 *   1. No untrusted symlinks on main DB path or any ancestor directory.
 *   2. Every existing member of {main, -wal, -shm, -journal} is a regular file (S_ISREG).
 *   3. Zero pairwise (st_dev, st_ino) aliases among {main, -wal, -shm, -journal}.
 *   4. Every existing member (main, -wal, -shm, -journal) has st_nlink == 1 (never hard-linked to
 *      an unrelated file or another member that SQLite could mmap-overwrite).
 *   5. When `check_unrecovered` is non-zero, refuses hot rollback -journal (fork-isolated 8-byte
 *      magic check) and unrecovered non-empty -wal without -shm.
 * Returns:
 *   0  -> safe to proceed
 *   1  -> hot rollback journal present (refuse without triggering mutating recovery)
 *   2  -> non-empty -wal without -shm present (refuse without creating -shm / mutating recovery)
 *  -2  -> main DB does not exist (ENOENT) when `require_main_exists` is non-zero
 *  -1  -> symlink, non-regular file, cross-family inode alias, hard-linked companion, or I/O error
 *
 * Never opens/closes any raw fd for the main DB or companions in the parent process. */
static int validate_sqlite_file_family(
    const char *cpath,
    size_t path_len,
    int require_main_exists,
    int check_unrecovered,
    const char **reason_out
) {
    static const uint8_t JOURNAL_MAGIC[8] = {
        0xd9u, 0xd5u, 0x05u, 0xf9u, 0x20u, 0xa1u, 0x63u, 0xd7u
    };
    if (reason_out != NULL) {
        *reason_out = NULL;
    }
    if (path_len == 0 || path_len > SIZE_MAX - 9u) {
        if (reason_out != NULL) {
            *reason_out = "SQLite path invalid or too long for file family inspection";
        }
        return -1;
    }

    int sym_rc = check_no_untrusted_symlinks_raw(cpath, path_len);
    if (sym_rc != 0) {
        if (reason_out != NULL) {
            *reason_out = sym_rc > 0
                ? "SQLite database path or ancestor directory is a symbolic link; refusing open"
                : "failed validating SQLite database path components via lstat";
        }
        return -1;
    }

    char *jpath = (char *)malloc(path_len + 9u);
    char *wpath = (char *)malloc(path_len + 5u);
    char *spath = (char *)malloc(path_len + 5u);
    if (jpath == NULL || wpath == NULL || spath == NULL) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "out of memory inspecting SQLite file family";
        }
        return -1;
    }
    memcpy(jpath, cpath, path_len);
    memcpy(jpath + path_len, "-journal", 9u);
    memcpy(wpath, cpath, path_len);
    memcpy(wpath + path_len, "-wal", 5u);
    memcpy(spath, cpath, path_len);
    memcpy(spath + path_len, "-shm", 5u);

    /* Independently lstat main DB and ALL THREE companions (-wal, -shm, -journal). */
    struct stat mst;
    int has_m = 0;
    errno = 0;
    if (lstat(cpath, &mst) == 0) {
        if (!S_ISREG(mst.st_mode)) {
            free(jpath);
            free(wpath);
            free(spath);
            if (reason_out != NULL) {
                *reason_out = "SQLite main database path is not a regular file (refusing symlink, directory, or special file)";
            }
            return -1;
        }
        has_m = 1;
    } else if (errno != ENOENT) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "failed stating SQLite main database path";
        }
        return -1;
    }

    struct stat wst;
    int has_w = 0;
    errno = 0;
    if (lstat(wpath, &wst) == 0) {
        if (!S_ISREG(wst.st_mode)) {
            free(jpath);
            free(wpath);
            free(spath);
            if (reason_out != NULL) {
                *reason_out = "SQLite -wal companion is not a regular file";
            }
            return -1;
        }
        has_w = 1;
    } else if (errno != ENOENT) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "failed stating SQLite -wal companion";
        }
        return -1;
    }

    struct stat sst;
    int has_s = 0;
    errno = 0;
    if (lstat(spath, &sst) == 0) {
        if (!S_ISREG(sst.st_mode)) {
            free(jpath);
            free(wpath);
            free(spath);
            if (reason_out != NULL) {
                *reason_out = "SQLite -shm companion is not a regular file";
            }
            return -1;
        }
        has_s = 1;
    } else if (errno != ENOENT) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "failed stating SQLite -shm companion";
        }
        return -1;
    }

    struct stat jst;
    int has_j = 0;
    errno = 0;
    if (lstat(jpath, &jst) == 0) {
        if (!S_ISREG(jst.st_mode)) {
            free(jpath);
            free(wpath);
            free(spath);
            if (reason_out != NULL) {
                *reason_out = "SQLite -journal companion is not a regular file";
            }
            return -1;
        }
        has_j = 1;
    } else if (errno != ENOENT) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "failed stating SQLite -journal companion";
        }
        return -1;
    }

    /* Check ALL 6 pairwise (st_dev, st_ino) aliases across {main, -wal, -shm, -journal}. */
    if ((has_m && has_w && same_stat_inode(&mst, &wst))
        || (has_m && has_s && same_stat_inode(&mst, &sst))
        || (has_m && has_j && same_stat_inode(&mst, &jst))
        || (has_w && has_s && same_stat_inode(&wst, &sst))
        || (has_w && has_j && same_stat_inode(&wst, &jst))
        || (has_s && has_j && same_stat_inode(&sst, &jst)))
    {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "SQLite file family contains cross-family hard-link inode alias among main/-wal/-shm/-journal; refusing to open or corrupt database";
        }
        return -1;
    }

    /* Reject hard-linked main DBs (st_nlink > 1) and hard-linked companions (st_nlink > 1) so
     * SQLite can never read a stale main DB separated from its active WAL or mmap-overwrite an
     * unrelated hard-linked file via -shm, -wal, or -journal attachment. */
    if (has_m && mst.st_nlink > 1) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "SQLite main database file has multiple hard links (st_nlink > 1); refusing access to avoid stale WAL or aliased database reads";
        }
        return -1;
    }
    if (has_w && wst.st_nlink > 1) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "SQLite -wal companion has multiple hard links (st_nlink > 1); refusing unsafe companion attachment";
        }
        return -1;
    }
    if (has_s && sst.st_nlink > 1) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "SQLite -shm companion has multiple hard links (st_nlink > 1); refusing unsafe companion attachment";
        }
        return -1;
    }
    if (has_j && jst.st_nlink > 1) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "SQLite -journal companion has multiple hard links (st_nlink > 1); refusing unsafe companion attachment";
        }
        return -1;
    }

    if (require_main_exists && !has_m) {
        free(jpath);
        free(wpath);
        free(spath);
        if (reason_out != NULL) {
            *reason_out = "SQLite database file not found";
        }
        return -2;
    }

    if (check_unrecovered) {
        /* 1. Fork-isolated 8-byte header inspection when <path>-journal is present. */
        if (has_j && jst.st_size >= 8) {
            int pfd[2];
            if (pipe(pfd) != 0) {
                free(jpath);
                free(wpath);
                free(spath);
                if (reason_out != NULL) {
                    *reason_out = "failed creating pipe for fork-isolated journal inspection";
                }
                return -1;
            }
            set_fd_cloexec(pfd[0]);
            set_fd_cloexec(pfd[1]);
            pid_t pid = fork();
            if (pid < 0) {
                close(pfd[0]);
                close(pfd[1]);
                free(jpath);
                free(wpath);
                free(spath);
                if (reason_out != NULL) {
                    *reason_out = "fork failed during isolated journal inspection";
                }
                return -1;
            }
            if (pid == 0) {
                close(pfd[0]);
                uint8_t status_byte = 2u; /* 0 = not hot, 1 = hot, 2 = io error */
                struct stat ljst;
                if (lstat(jpath, &ljst) != 0) {
                    if (errno == ENOENT) {
                        status_byte = 0u;
                    }
                } else if (S_ISREG(ljst.st_mode) && ljst.st_nlink == 1) {
                    int fd = open(jpath, O_RDONLY | BTM_OPEN_NOFOLLOW);
                    if (fd < 0) {
                        if (errno == ENOENT) {
                            status_byte = 0u;
                        }
                    } else {
                        struct stat fjst;
                        if (fstat(fd, &fjst) == 0 && S_ISREG(fjst.st_mode) && fjst.st_nlink == 1
                            && same_stat_inode(&fjst, &ljst))
                        {
                            uint8_t magic[8];
                            int rr = read_exact_fd(fd, magic, sizeof(magic));
                            if (rr == 1) {
                                status_byte = (memcmp(magic, JOURNAL_MAGIC, sizeof(magic)) == 0) ? 1u : 0u;
                            } else if (rr == 0) {
                                status_byte = 0u;
                            }
                        }
                        close(fd);
                    }
                }
                (void)write_all_fd(pfd[1], &status_byte, 1u);
                close(pfd[1]);
                _exit(0);
            }
            close(pfd[1]);
            uint8_t status_byte = 2u;
            int rr = read_exact_fd(pfd[0], &status_byte, 1u);
            close(pfd[0]);
            int wstatus = 0;
            while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
            }
            if (rr != 1 || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0 || status_byte == 2u) {
                free(jpath);
                free(wpath);
                free(spath);
                if (reason_out != NULL) {
                    *reason_out = "failed reading SQLite -journal header in isolated child";
                }
                return -1;
            }
            if (status_byte == 1u) {
                free(jpath);
                free(wpath);
                free(spath);
                if (reason_out != NULL) {
                    *reason_out = "hot rollback journal present on SQLite database; refusing mutating recovery during probe";
                }
                return 1;
            }
        }

        /* 2. Refuse unrecovered non-empty -wal without -shm (would create -shm and run recovery). */
        if (has_w && wst.st_size > 0 && !has_s) {
            free(jpath);
            free(wpath);
            free(spath);
            if (reason_out != NULL) {
                *reason_out = "unrecovered non-empty -wal without -shm present; refusing mutating WAL recovery during probe";
            }
            return 2;
        }
    }

    free(jpath);
    free(wpath);
    free(spath);
    return 0;
}

/* BEGIN EXCLUSIVE on a WAL database can create an empty -wal, even after
 * ROLLBACK. Ask the fresh connection's SQLite VFS for the same main-file
 * exclusion instead. A WAL user holds a shared main-file lock. Use SQLite's
 * own lock bookkeeping (never a raw fd) and release even a partial lock. */
static int probe_wal_exclusion(sqlite3 *db, int timeout_ms, int *handled) {
    sqlite3_file *file = NULL;
    int rc = sqlite3_file_control(db, "main", SQLITE_FCNTL_FILE_POINTER, &file);
    if (rc != SQLITE_OK || file == NULL || file->pMethods == NULL) {
        return SQLITE_IOERR;
    }
    unsigned char header[20];
    rc = file->pMethods->xRead(file, header, sizeof(header), 0);
    if (rc == SQLITE_IOERR_SHORT_READ) return SQLITE_OK;
    if (rc != SQLITE_OK) return rc;
    if (memcmp(header, "SQLite format 3", 16) != 0 || header[18] != 2 || header[19] != 2) {
        return SQLITE_OK;
    }
    *handled = 1;
    for (int elapsed = 0; ; ++elapsed) {
        rc = file->pMethods->xLock(file, SQLITE_LOCK_SHARED);
        if (rc == SQLITE_OK) {
            rc = file->pMethods->xLock(file, SQLITE_LOCK_EXCLUSIVE);
        }
        int unlock_rc = file->pMethods->xUnlock(file, SQLITE_LOCK_NONE);
        if (unlock_rc != SQLITE_OK) return unlock_rc;
        if (rc != SQLITE_BUSY || elapsed >= timeout_ms) return rc;
        sqlite3_sleep(1);
    }
}

static BtmSqliteProbeResult probe_lock_internal(
    const uint8_t *path,
    size_t path_len,
    int32_t busy_timeout_ms,
    int exclusive_mode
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

    /* Validate main DB, ancestor symlinks, ALL companions (-wal/-shm/-journal), cross-family
     * aliases, hard-linked companions, and hot/unrecovered journals strictly BEFORE opening RW. */
    const char *comp_reason = NULL;
    int comp_rc = validate_sqlite_file_family(cpath, path_len, 1, 1, &comp_reason);
    if (comp_rc != 0) {
        free(cpath);
        if (comp_rc > 0) {
            res.status = BTM_SQLITE_PROBE_ACTIVE_WRITER;
            res.rc = SQLITE_BUSY;
            res.extended_rc = SQLITE_BUSY;
        } else if (comp_rc == -2) {
            res.status = BTM_SQLITE_PROBE_NOT_FOUND;
            res.rc = SQLITE_CANTOPEN;
            res.extended_rc = SQLITE_CANTOPEN;
        } else {
            res.status = BTM_SQLITE_PROBE_ERROR;
            res.rc = SQLITE_IOERR;
            res.extended_rc = SQLITE_IOERR;
        }
        res.err_buf = buf_from_cstr(
            comp_reason != NULL
                ? comp_reason
                : "unrecovered or invalid SQLite file family detected during probe"
        );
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
        res.err_buf = buf_from_cstr("failed to disable WAL checkpoint-on-close on probe connection");
        close_db_safely(db);
        return res;
    }
    sqlite3_wal_autocheckpoint(db, 0);
    sqlite3_busy_timeout(db, busy_timeout_ms < 0 ? 0 : busy_timeout_ms);

    if (exclusive_mode) {
        int handled = 0;
        rc = probe_wal_exclusion(db, busy_timeout_ms, &handled);
        if (handled || rc != SQLITE_OK) {
            int close_rc = close_db_safely(db);
            if (close_rc != SQLITE_OK) rc = close_rc;
            res.rc = res.extended_rc = rc;
            res.status = rc == SQLITE_OK ? BTM_SQLITE_PROBE_IDLE :
                (rc == SQLITE_BUSY || rc == SQLITE_LOCKED) ? BTM_SQLITE_PROBE_ACTIVE_WRITER :
                BTM_SQLITE_PROBE_ERROR;
            if (rc != SQLITE_OK) res.err_buf = buf_from_cstr(sqlite3_errstr(rc));
            return res;
        }
    }

    char *errmsg = NULL;
    if (exclusive_mode) {
        rc = sqlite3_exec(db, "PRAGMA locking_mode = EXCLUSIVE;", NULL, NULL, &errmsg);
        if (rc == SQLITE_OK) {
            sqlite3_free(errmsg);
            errmsg = NULL;
            rc = sqlite3_exec(db, "BEGIN EXCLUSIVE;", NULL, NULL, &errmsg);
        }
    } else {
        rc = sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, &errmsg);
    }

    if (rc == SQLITE_OK) {
        /* Immediately roll back: zero mutations, zero writes. */
        int rb_rc = sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
        int close_rc = close_db_safely(db);
        if (rb_rc != SQLITE_OK) {
            res.status = BTM_SQLITE_PROBE_ERROR;
            res.rc = rb_rc;
            res.extended_rc = rb_rc;
            res.err_buf = buf_from_cstr("failed to rollback probe transaction");
            return res;
        }
        if (close_rc != SQLITE_OK) {
            res.status = BTM_SQLITE_PROBE_ERROR;
            res.rc = close_rc;
            res.extended_rc = close_rc;
            res.err_buf = buf_from_cstr("failed to close probe connection");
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
         * BEGIN indicates an unreadable/invalid companion or I/O error -> PROBE_ERROR. */
        res.status = BTM_SQLITE_PROBE_ERROR;
    }
    return res;
}

BtmSqliteProbeResult btm_sqlite_probe_writer(
    const uint8_t *path,
    size_t path_len,
    int32_t busy_timeout_ms
) {
    return probe_lock_internal(path, path_len, busy_timeout_ms, 0);
}

BtmSqliteProbeResult btm_sqlite_probe_exclusive(
    const uint8_t *path,
    size_t path_len,
    int32_t busy_timeout_ms
) {
    return probe_lock_internal(path, path_len, busy_timeout_ms, 1);
}

/* ============================================================================
 * Online Backup API (bounded retries + EXACTLY ONE sqlite3_backup_finish)
 * ============================================================================ */

/* Check the open VFS file as well as the path. A pathname-only check can be
 * fooled if a different database was opened and the original name put back.
 * Fail closed on VFSes without HAS_MOVED support. Never close a raw DB fd. */
static int current_write_target(sqlite3 *db, struct stat *st) {
    const char *name = sqlite3_db_filename(db, "main");
    int moved = 1;
    return name != NULL && name[0] != '\0'
        && validate_sqlite_file_family(name, strlen(name), 1, 0, NULL) == 0
        && lstat(name, st) == 0 && S_ISREG(st->st_mode) && st->st_nlink == 1
        && sqlite3_file_control(db, "main", SQLITE_FCNTL_HAS_MOVED, &moved) == SQLITE_OK
        && moved == 0;
}

int32_t btm_sqlite_write_target_matches(uint64_t conn_handle, uint64_t dev, uint64_t ino) {
    struct stat st;
    return conn_handle != 0 && current_write_target((sqlite3 *)(uintptr_t)conn_handle, &st)
        && (uint64_t)st.st_dev == dev && (uint64_t)st.st_ino == ino;
}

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

    struct stat target;
    if (!current_write_target(dst_db, &target)) {
        res.step_rc = res.finish_rc = res.extended_rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("SQLite backup target changed before backup_init");
        return res;
    }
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

    struct stat target;
    if (!current_write_target((sqlite3 *)(uintptr_t)conn_handle, &target)) {
        res.rc = res.extended_rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("SQLite sentinel target changed before write");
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

/* Fixed-size wire message written by the fork()-isolated child back to parent.
 * Strictly POD with zero pointers; child uses ONLY async-signal-safe POSIX syscalls
 * (open/fstat/read/write/close/_exit) and zero heap allocations so closing raw fds on
 * live SQLite files NEVER releases parent-process POSIX fcntl locks (SQLite How To Corrupt §2.2). */
enum BtmWmErrCode {
    BTM_WM_ERR_NONE = 0,
    BTM_WM_ERR_MAIN_ENOENT = 1,
    BTM_WM_ERR_MAIN_OPEN = 2,
    BTM_WM_ERR_MAIN_NOT_REG = 3,
    BTM_WM_ERR_MAIN_IO = 4,
    BTM_WM_ERR_MAIN_MAGIC = 5,
    BTM_WM_ERR_WAL_OPEN = 6,
    BTM_WM_ERR_WAL_NOT_REG = 7,
    BTM_WM_ERR_WAL_TRUNC = 8,
    BTM_WM_ERR_WAL_HDR_READ = 9,
    BTM_WM_ERR_WAL_HDR_INVALID = 10,
    BTM_WM_ERR_WAL_HDR_CKSUM = 11,
    BTM_WM_ERR_WAL_FRAME_READ = 12,
    BTM_WM_ERR_WAL_TAIL_READ = 13,
    BTM_WM_ERR_SYMLINK = 14,
    BTM_WM_ERR_COMPANION_INVALID = 15,
    BTM_WM_ERR_COMPANION_ALIAS = 16,
    BTM_WM_ERR_COMPANION_NLINK = 17,
    BTM_WM_ERR_MAIN_NLINK = 18
};

typedef struct BtmWatermarkWire {
    int32_t rc;
    int32_t err_code;
    int32_t has_wal;
    uint32_t file_change_counter;
    uint32_t db_page_count;
    uint32_t schema_cookie;
    uint32_t version_valid_for;
    uint64_t main_file_size;
    uint32_t wal_checkpoint_seq;
    uint32_t wal_salt1;
    uint32_t wal_salt2;
    uint32_t _pad;
    uint64_t wal_file_size;
    uint64_t wal_valid_frames;
    uint64_t wal_commit_frames;
    uint32_t wal_last_cksum1;
    uint32_t wal_last_cksum2;
    uint8_t main_sha256[32];
    uint8_t wal_sha256[32];
} BtmWatermarkWire;

/* Child-private static WAL page buffer (max valid SQLite page size = 65536 bytes).
 * Touched ONLY inside pid == 0 after fork(), so zero heap allocation occurs in the child
 * and parent address space is completely untouched. */
static uint8_t g_child_wal_page_buf[65536];

static const char *wm_err_message(int32_t code) {
    switch (code) {
        case BTM_WM_ERR_MAIN_ENOENT:     return "SQLite database file not found for write watermark";
        case BTM_WM_ERR_MAIN_OPEN:       return "failed to open SQLite database file for write watermark";
        case BTM_WM_ERR_MAIN_NOT_REG:    return "SQLite database path is not a readable regular file";
        case BTM_WM_ERR_MAIN_IO:         return "I/O error or concurrent size change reading SQLite database file";
        case BTM_WM_ERR_MAIN_MAGIC:      return "SQLite database file is truncated or missing SQLite 3 header magic";
        case BTM_WM_ERR_WAL_OPEN:        return "failed to open SQLite -wal file for write watermark";
        case BTM_WM_ERR_WAL_NOT_REG:     return "SQLite -wal companion path is not a readable regular file";
        case BTM_WM_ERR_WAL_TRUNC:       return "SQLite -wal file is truncated (< 32-byte WAL header)";
        case BTM_WM_ERR_WAL_HDR_READ:    return "short or failed read while inspecting SQLite -wal header";
        case BTM_WM_ERR_WAL_HDR_INVALID: return "SQLite -wal header has invalid magic, format version, or page size";
        case BTM_WM_ERR_WAL_HDR_CKSUM:   return "SQLite -wal header failed checksum verification";
        case BTM_WM_ERR_WAL_FRAME_READ:  return "short or failed read while reading SQLite -wal frame";
        case BTM_WM_ERR_WAL_TAIL_READ:   return "short read or concurrent size change reading SQLite -wal bytes";
        case BTM_WM_ERR_SYMLINK:         return "SQLite database path or ancestor directory is a symbolic link; refusing watermark read";
        case BTM_WM_ERR_COMPANION_INVALID: return "SQLite companion (-wal/-shm/-journal) is not a readable regular file";
        case BTM_WM_ERR_COMPANION_ALIAS: return "SQLite companion (-wal/-shm/-journal) aliases another member of the database file family";
        case BTM_WM_ERR_COMPANION_NLINK: return "SQLite companion (-wal/-shm/-journal) has multiple hard links (st_nlink > 1)";
        case BTM_WM_ERR_MAIN_NLINK:      return "SQLite main database file has multiple hard links (st_nlink > 1); refusing watermark read";
        default:                         return "failed reading SQLite write watermark";
    }
}

static void child_compute_watermark(
    const char *cpath,
    size_t cpath_len,
    const char *wal_path,
    const char *shm_path,
    const char *jrn_path,
    BtmWatermarkWire *out
) {
    memset(out, 0, sizeof(*out));

    /* 0. Reject symbolic links on main DB path or any untrusted ancestor directory. */
    if (check_no_untrusted_symlinks_raw(cpath, cpath_len) != 0) {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_SYMLINK;
        return;
    }

    /* 1. Strictly lstat + O_NOFOLLOW open + fstat inode match for main SQLite database file. */
    struct stat lmst;
    errno = 0;
    if (lstat(cpath, &lmst) != 0) {
        int err = errno;
        out->rc = (err == ENOENT) ? SQLITE_CANTOPEN : SQLITE_IOERR;
        out->err_code = (err == ENOENT) ? BTM_WM_ERR_MAIN_ENOENT : BTM_WM_ERR_MAIN_OPEN;
        return;
    }
    if (!S_ISREG(lmst.st_mode)) {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_MAIN_NOT_REG;
        return;
    }
    if (lmst.st_nlink > 1) {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_MAIN_NLINK;
        return;
    }

    errno = 0;
    int mfd = open(cpath, O_RDONLY | BTM_OPEN_NOFOLLOW);
    if (mfd < 0) {
        int err = errno;
        out->rc = (err == ENOENT) ? SQLITE_CANTOPEN : SQLITE_IOERR;
        out->err_code = (err == ENOENT) ? BTM_WM_ERR_MAIN_ENOENT : BTM_WM_ERR_MAIN_OPEN;
        return;
    }

    struct stat mst;
    if (fstat(mfd, &mst) != 0 || !S_ISREG(mst.st_mode) || mst.st_size < 0
        || !same_stat_inode(&mst, &lmst))
    {
        close(mfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_MAIN_NOT_REG;
        return;
    }
    if (mst.st_nlink > 1) {
        close(mfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_MAIN_NLINK;
        return;
    }

    /* Inspect -shm and -journal companions via lstat to catch cross-family aliases & hard links. */
    struct stat lsst;
    int has_shm = 0;
    errno = 0;
    if (lstat(shm_path, &lsst) == 0) {
        if (!S_ISREG(lsst.st_mode)) {
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_COMPANION_INVALID;
            return;
        }
        if (same_stat_inode(&lsst, &mst)) {
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_COMPANION_ALIAS;
            return;
        }
        if (lsst.st_nlink > 1) {
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_COMPANION_NLINK;
            return;
        }
        has_shm = 1;
    } else if (errno != ENOENT) {
        close(mfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_COMPANION_INVALID;
        return;
    }

    struct stat ljst;
    int has_jrn = 0;
    errno = 0;
    if (lstat(jrn_path, &ljst) == 0) {
        if (!S_ISREG(ljst.st_mode)) {
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_COMPANION_INVALID;
            return;
        }
        if (same_stat_inode(&ljst, &mst) || (has_shm && same_stat_inode(&ljst, &lsst))) {
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_COMPANION_ALIAS;
            return;
        }
        if (ljst.st_nlink > 1) {
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_COMPANION_NLINK;
            return;
        }
        has_jrn = 1;
    } else if (errno != ENOENT) {
        close(mfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_COMPANION_INVALID;
        return;
    }

    uint64_t expected_main_sz = (uint64_t)mst.st_size;
    uint8_t hdr[100];
    size_t hdr_got = 0;
    uint64_t total_main = 0;
    BtmSha256Ctx main_sha;
    btm_sha256_init(&main_sha);

    uint8_t chunk[8192];
    for (;;) {
        ssize_t r = read(mfd, chunk, sizeof(chunk));
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(mfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_MAIN_IO;
            return;
        }
        if (r == 0) {
            break;
        }
        size_t nr = (size_t)r;
        if (hdr_got < sizeof(hdr)) {
            size_t need = sizeof(hdr) - hdr_got;
            size_t take = nr < need ? nr : need;
            memcpy(hdr + hdr_got, chunk, take);
            hdr_got += take;
        }
        btm_sha256_update(&main_sha, chunk, nr);
        total_main += (uint64_t)nr;
    }
    close(mfd);

    if (total_main != expected_main_sz) {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_MAIN_IO;
        return;
    }
    if (hdr_got < sizeof(hdr) || total_main < 100u || memcmp(hdr, "SQLite format 3\0", 16u) != 0) {
        out->rc = SQLITE_NOTADB;
        out->err_code = BTM_WM_ERR_MAIN_MAGIC;
        return;
    }

    btm_sha256_final(&main_sha, out->main_sha256);
    out->file_change_counter = read_be32(hdr + 24);
    out->db_page_count = read_be32(hdr + 28);
    out->schema_cookie = read_be32(hdr + 40);
    out->version_valid_for = read_be32(hdr + 92);
    out->main_file_size = total_main;

    /* 2. Inspect and SHA-256 hash companion -wal strictly read-only when present.
     *    Fail closed on any non-ENOENT open error, non-regular file, truncated/corrupt WAL header,
     *    or short/changed read, and validate SQLite WAL header + cumulative frame checksums. */
    struct stat lwst;
    errno = 0;
    if (lstat(wal_path, &lwst) != 0) {
        if (errno == ENOENT) {
            out->rc = SQLITE_OK;
            return;
        }
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_WAL_OPEN;
        return;
    }
    if (!S_ISREG(lwst.st_mode)) {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_WAL_NOT_REG;
        return;
    }
    if (same_stat_inode(&lwst, &mst)
        || (has_shm && same_stat_inode(&lwst, &lsst))
        || (has_jrn && same_stat_inode(&lwst, &ljst)))
    {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_COMPANION_ALIAS;
        return;
    }
    if (lwst.st_nlink > 1) {
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_COMPANION_NLINK;
        return;
    }

    errno = 0;
    int wfd = open(wal_path, O_RDONLY | BTM_OPEN_NOFOLLOW);
    if (wfd < 0) {
        if (errno == ENOENT) {
            out->rc = SQLITE_OK;
            return;
        }
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_WAL_OPEN;
        return;
    }

    struct stat wst;
    if (fstat(wfd, &wst) != 0 || !S_ISREG(wst.st_mode) || wst.st_size < 0
        || wst.st_dev != lwst.st_dev || wst.st_ino != lwst.st_ino)
    {
        close(wfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_WAL_NOT_REG;
        return;
    }
    if (wst.st_nlink > 1) {
        close(wfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_COMPANION_NLINK;
        return;
    }

    /* Normalize a genuinely 0-byte transient -wal file identically to an absent -wal file. */
    if (wst.st_size == 0) {
        uint8_t probe_byte = 0;
        ssize_t pr = read(wfd, &probe_byte, 1u);
        while (pr < 0 && errno == EINTR) {
            pr = read(wfd, &probe_byte, 1u);
        }
        close(wfd);
        if (pr != 0) {
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_WAL_TAIL_READ;
            return;
        }
        out->rc = SQLITE_OK;
        return;
    }

    out->has_wal = 1;
    out->wal_file_size = (uint64_t)wst.st_size;
    if (out->wal_file_size < 32u) {
        close(wfd);
        out->rc = SQLITE_CORRUPT;
        out->err_code = BTM_WM_ERR_WAL_TRUNC;
        return;
    }

    uint8_t whdr[32];
    if (read_exact_fd(wfd, whdr, sizeof(whdr)) != 1) {
        close(wfd);
        out->rc = SQLITE_IOERR;
        out->err_code = BTM_WM_ERR_WAL_HDR_READ;
        return;
    }

    BtmSha256Ctx wal_sha;
    btm_sha256_init(&wal_sha);
    btm_sha256_update(&wal_sha, whdr, sizeof(whdr));

    uint32_t magic = read_be32(whdr + 0);
    uint32_t format_ver = read_be32(whdr + 4);
    uint32_t page_size = read_be32(whdr + 8);
    if ((magic != 0x377f0682u && magic != 0x377f0683u)
        || format_ver != 3007000u
        || !is_valid_sqlite_page_size(page_size))
    {
        close(wfd);
        out->rc = SQLITE_CORRUPT;
        out->err_code = BTM_WM_ERR_WAL_HDR_INVALID;
        return;
    }

    int big_endian_cksum = (magic == 0x377f0683u);
    uint32_t c0 = 0;
    uint32_t c1 = 0;
    wal_checksum_bytes(big_endian_cksum, whdr, 24u, &c0, &c1);
    if (c0 != read_be32(whdr + 24) || c1 != read_be32(whdr + 28)) {
        close(wfd);
        out->rc = SQLITE_CORRUPT;
        out->err_code = BTM_WM_ERR_WAL_HDR_CKSUM;
        return;
    }

    out->wal_checkpoint_seq = read_be32(whdr + 12);
    out->wal_salt1 = read_be32(whdr + 16);
    out->wal_salt2 = read_be32(whdr + 20);

    uint64_t stride = 24u + (uint64_t)page_size;
    uint64_t offset = 32u;
    int valid_chain = 1;
    while (offset + stride <= out->wal_file_size) {
        uint8_t fhdr[24];
        if (read_exact_fd(wfd, fhdr, sizeof(fhdr)) != 1) {
            close(wfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_WAL_FRAME_READ;
            return;
        }
        if (read_exact_fd(wfd, g_child_wal_page_buf, (size_t)page_size) != 1) {
            close(wfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_WAL_FRAME_READ;
            return;
        }
        btm_sha256_update(&wal_sha, fhdr, sizeof(fhdr));
        btm_sha256_update(&wal_sha, g_child_wal_page_buf, (size_t)page_size);

        if (valid_chain) {
            uint32_t f_salt1 = read_be32(fhdr + 8);
            uint32_t f_salt2 = read_be32(fhdr + 12);
            if (f_salt1 != out->wal_salt1 || f_salt2 != out->wal_salt2) {
                valid_chain = 0;
            } else {
                uint32_t next_c0 = c0;
                uint32_t next_c1 = c1;
                wal_checksum_bytes(big_endian_cksum, fhdr, 8u, &next_c0, &next_c1);
                wal_checksum_bytes(big_endian_cksum, g_child_wal_page_buf, (size_t)page_size, &next_c0, &next_c1);
                if (next_c0 != read_be32(fhdr + 16) || next_c1 != read_be32(fhdr + 20)) {
                    valid_chain = 0;
                } else {
                    c0 = next_c0;
                    c1 = next_c1;
                    out->wal_valid_frames++;
                    if (read_be32(fhdr + 4) != 0u) {
                        out->wal_commit_frames++;
                    }
                    out->wal_last_cksum1 = c0;
                    out->wal_last_cksum2 = c1;
                }
            }
        }
        offset += stride;
    }

    /* Stream any remaining trailing bytes into wal_sha and confirm exact EOF == wal_file_size. */
    while (offset < out->wal_file_size) {
        uint64_t rem = out->wal_file_size - offset;
        size_t want = rem < (uint64_t)sizeof(chunk) ? (size_t)rem : sizeof(chunk);
        if (read_exact_fd(wfd, chunk, want) != 1) {
            close(wfd);
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_WAL_TAIL_READ;
            return;
        }
        btm_sha256_update(&wal_sha, chunk, want);
        offset += (uint64_t)want;
    }
    /* Confirm no extra bytes were appended mid-read. */
    {
        uint8_t extra = 0;
        ssize_t er = read(wfd, &extra, 1u);
        while (er < 0 && errno == EINTR) {
            er = read(wfd, &extra, 1u);
        }
        close(wfd);
        if (er != 0) {
            out->rc = SQLITE_IOERR;
            out->err_code = BTM_WM_ERR_WAL_TAIL_READ;
            return;
        }
    }

    btm_sha256_final(&wal_sha, out->wal_sha256);
    out->rc = SQLITE_OK;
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
    if (path_len > SIZE_MAX - 9u) {
        free(cpath);
        res.rc = SQLITE_MISUSE;
        res.err_buf = buf_from_cstr("SQLite path too long for write watermark");
        return res;
    }

    /* Pre-fork lstat-only family check (zero open/close in parent -> zero POSIX lock impact). */
    {
        const char *fam_reason = NULL;
        int fam_rc = validate_sqlite_file_family(cpath, path_len, 1, 0, &fam_reason);
        if (fam_rc != 0) {
            free(cpath);
            res.rc = (fam_rc == -2) ? SQLITE_CANTOPEN : SQLITE_IOERR;
            res.err_buf = buf_from_cstr(
                fam_reason != NULL ? fam_reason : "SQLite file family preflight failed for write watermark"
            );
            return res;
        }
    }

    char *wal_path = (char *)malloc(path_len + 5u);
    char *shm_path = (char *)malloc(path_len + 5u);
    char *jrn_path = (char *)malloc(path_len + 9u);
    if (wal_path == NULL || shm_path == NULL || jrn_path == NULL) {
        free(wal_path);
        free(shm_path);
        free(jrn_path);
        free(cpath);
        res.rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory building SQLite companion paths");
        return res;
    }
    memcpy(wal_path, cpath, path_len);
    memcpy(wal_path + path_len, "-wal", 5u);
    memcpy(shm_path, cpath, path_len);
    memcpy(shm_path + path_len, "-shm", 5u);
    memcpy(jrn_path, cpath, path_len);
    memcpy(jrn_path + path_len, "-journal", 9u);

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        free(jrn_path);
        free(shm_path);
        free(wal_path);
        free(cpath);
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("failed creating pipe for fork-isolated SQLite watermark read");
        return res;
    }
    set_fd_cloexec(pipefd[0]);
    set_fd_cloexec(pipefd[1]);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        free(jrn_path);
        free(shm_path);
        free(wal_path);
        free(cpath);
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("fork failed for isolated SQLite watermark read");
        return res;
    }

    if (pid == 0) {
        /* Child process: async-signal-safe syscalls ONLY, zero heap alloc, exit via _exit(0). */
        close(pipefd[0]);
        BtmWatermarkWire wire;
        child_compute_watermark(cpath, path_len, wal_path, shm_path, jrn_path, &wire);
        (void)write_all_fd(pipefd[1], &wire, sizeof(wire));
        close(pipefd[1]);
        _exit(0);
    }

    /* Parent process: never opens or closes cpath or any companion! */
    close(pipefd[1]);
    BtmWatermarkWire wire;
    memset(&wire, 0, sizeof(wire));
    int rr = read_exact_fd(pipefd[0], &wire, sizeof(wire));
    close(pipefd[0]);

    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
    }
    free(jrn_path);
    free(shm_path);
    free(wal_path);
    free(cpath);

    if (rr != 1 || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        res.rc = SQLITE_IOERR;
        res.err_buf = buf_from_cstr("isolated SQLite watermark child exited abnormally or returned short payload");
        return res;
    }

    if (wire.rc != SQLITE_OK) {
        res.rc = wire.rc;
        res.err_buf = buf_from_cstr(wm_err_message(wire.err_code));
        return res;
    }

    uint64_t main_buf = buf_from_sha256_digest(wire.main_sha256);
    uint64_t wal_buf = wire.has_wal ? buf_from_sha256_digest(wire.wal_sha256) : buf_from_cstr("none");
    if (main_buf == 0 || wal_buf == 0) {
        btm_sqlite_buf_free(main_buf);
        btm_sqlite_buf_free(wal_buf);
        res.rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory formatting SQLite watermark SHA-256 buffers");
        return res;
    }

    res.rc = SQLITE_OK;
    res.has_wal = wire.has_wal;
    res.file_change_counter = wire.file_change_counter;
    res.db_page_count = wire.db_page_count;
    res.schema_cookie = wire.schema_cookie;
    res.version_valid_for = wire.version_valid_for;
    res.main_file_size = wire.main_file_size;
    res.wal_checkpoint_seq = wire.wal_checkpoint_seq;
    res.wal_salt1 = wire.wal_salt1;
    res.wal_salt2 = wire.wal_salt2;
    res.wal_file_size = wire.wal_file_size;
    res.wal_valid_frames = wire.wal_valid_frames;
    res.wal_commit_frames = wire.wal_commit_frames;
    res.wal_last_cksum1 = wire.wal_last_cksum1;
    res.wal_last_cksum2 = wire.wal_last_cksum2;
    res.main_sha256_buf = main_buf;
    res.wal_sha256_buf = wal_buf;
    return res;
}

/* ============================================================================
 * Fork-Isolated Artifact Read & In-Memory Backup Validation
 * (Zero parent-process open/close on artifact or source -> preserves parent POSIX fcntl locks!)
 * ============================================================================ */

enum BtmIsoErrCode {
    BTM_ISO_ERR_NONE = 0,
    BTM_ISO_ERR_SYMLINK = 1,
    BTM_ISO_ERR_NOT_FOUND = 2,
    BTM_ISO_ERR_NOT_REG = 3,
    BTM_ISO_ERR_OPEN = 4,
    BTM_ISO_ERR_SOURCE_ALIAS = 5,
    BTM_ISO_ERR_COMPANION_UNSAFE = 6,
    BTM_ISO_ERR_TOO_BIG = 7,
    BTM_ISO_ERR_IO = 8
};

typedef struct BtmIsoFileHeader {
    int32_t rc;
    int32_t err_code;
    uint64_t file_size;
} BtmIsoFileHeader;

static const char *iso_err_message(int32_t code) {
    switch (code) {
        case BTM_ISO_ERR_SYMLINK:          return "artifact path or ancestor directory is a symbolic link";
        case BTM_ISO_ERR_NOT_FOUND:        return "artifact file not found";
        case BTM_ISO_ERR_NOT_REG:          return "artifact path is not a readable regular file";
        case BTM_ISO_ERR_OPEN:             return "failed opening artifact file in isolated child";
        case BTM_ISO_ERR_SOURCE_ALIAS:     return "artifact file inode aliases live source SQLite database family";
        case BTM_ISO_ERR_COMPANION_UNSAFE: return "artifact companion (-wal/-shm/-journal) is unsafe or aliases source family";
        case BTM_ISO_ERR_TOO_BIG:          return "artifact file exceeds isolated validation size limit";
        case BTM_ISO_ERR_IO:               return "I/O error or concurrent size change reading artifact in isolated child";
        default:                           return "failed reading artifact file in isolated child";
    }
}

static void child_stream_isolated_file(
    int out_fd,
    const char *cpath,
    size_t cpath_len,
    const char *art_wal,
    const char *art_shm,
    const char *art_jrn,
    const char *src_paths[4],
    size_t src_count
) {
    const uint64_t MAX_ISOLATED_BYTES = 256u * 1024u * 1024u;
    BtmIsoFileHeader hdr;
    memset(&hdr, 0, sizeof(hdr));

    if (check_no_untrusted_symlinks_raw(cpath, cpath_len) != 0) {
        hdr.rc = SQLITE_IOERR;
        hdr.err_code = BTM_ISO_ERR_SYMLINK;
        (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
        return;
    }

    /* Collect (st_dev, st_ino) for every existing member of the forbidden source DB family. */
    struct stat src_stats[4];
    size_t src_stat_count = 0;
    for (size_t i = 0; i < src_count && i < 4u; i++) {
        if (src_paths[i] != NULL) {
            struct stat st;
            if (lstat(src_paths[i], &st) == 0) {
                src_stats[src_stat_count++] = st;
            }
        }
    }

    struct stat lst;
    errno = 0;
    if (lstat(cpath, &lst) != 0) {
        int err = errno;
        hdr.rc = (err == ENOENT) ? SQLITE_CANTOPEN : SQLITE_IOERR;
        hdr.err_code = (err == ENOENT) ? BTM_ISO_ERR_NOT_FOUND : BTM_ISO_ERR_OPEN;
        (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
        return;
    }
    if (!S_ISREG(lst.st_mode)) {
        hdr.rc = SQLITE_IOERR;
        hdr.err_code = BTM_ISO_ERR_NOT_REG;
        (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
        return;
    }
    for (size_t i = 0; i < src_stat_count; i++) {
        if (same_stat_inode(&lst, &src_stats[i])) {
            hdr.rc = SQLITE_PERM;
            hdr.err_code = BTM_ISO_ERR_SOURCE_ALIAS;
            (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
            return;
        }
    }

    /* Inspect any companions beside the artifact path so none alias source or main. */
    const char *art_comps[3] = { art_wal, art_shm, art_jrn };
    for (size_t c = 0; c < 3u; c++) {
        struct stat cst;
        errno = 0;
        if (lstat(art_comps[c], &cst) == 0) {
            if (!S_ISREG(cst.st_mode) || cst.st_nlink > 1 || same_stat_inode(&cst, &lst)) {
                hdr.rc = SQLITE_IOERR;
                hdr.err_code = BTM_ISO_ERR_COMPANION_UNSAFE;
                (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
                return;
            }
            for (size_t i = 0; i < src_stat_count; i++) {
                if (same_stat_inode(&cst, &src_stats[i])) {
                    hdr.rc = SQLITE_PERM;
                    hdr.err_code = BTM_ISO_ERR_SOURCE_ALIAS;
                    (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
                    return;
                }
            }
        } else if (errno != ENOENT) {
            hdr.rc = SQLITE_IOERR;
            hdr.err_code = BTM_ISO_ERR_COMPANION_UNSAFE;
            (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
            return;
        }
    }

    errno = 0;
    int fd = open(cpath, O_RDONLY | BTM_OPEN_NOFOLLOW);
    if (fd < 0) {
        int err = errno;
        hdr.rc = (err == ENOENT) ? SQLITE_CANTOPEN : SQLITE_IOERR;
        hdr.err_code = (err == ENOENT) ? BTM_ISO_ERR_NOT_FOUND : BTM_ISO_ERR_OPEN;
        (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
        return;
    }

    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_size < 0
        || !same_stat_inode(&fst, &lst))
    {
        close(fd);
        hdr.rc = SQLITE_IOERR;
        hdr.err_code = BTM_ISO_ERR_NOT_REG;
        (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
        return;
    }
    for (size_t i = 0; i < src_stat_count; i++) {
        if (same_stat_inode(&fst, &src_stats[i])) {
            close(fd);
            hdr.rc = SQLITE_PERM;
            hdr.err_code = BTM_ISO_ERR_SOURCE_ALIAS;
            (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
            return;
        }
    }

    uint64_t fsz = (uint64_t)fst.st_size;
    if (fsz > MAX_ISOLATED_BYTES) {
        close(fd);
        hdr.rc = SQLITE_TOOBIG;
        hdr.err_code = BTM_ISO_ERR_TOO_BIG;
        (void)write_all_fd(out_fd, &hdr, sizeof(hdr));
        return;
    }

    hdr.rc = SQLITE_OK;
    hdr.err_code = BTM_ISO_ERR_NONE;
    hdr.file_size = fsz;
    if (write_all_fd(out_fd, &hdr, sizeof(hdr)) != 0) {
        close(fd);
        return;
    }

    uint8_t chunk[8192];
    uint64_t remaining = fsz;
    int stream_ok = 1;
    while (remaining > 0) {
        size_t want = remaining < (uint64_t)sizeof(chunk) ? (size_t)remaining : sizeof(chunk);
        ssize_t r = read(fd, chunk, want);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            stream_ok = 0;
            break;
        }
        if (r == 0) {
            stream_ok = 0;
            break;
        }
        if (write_all_fd(out_fd, chunk, (size_t)r) != 0) {
            close(fd);
            return;
        }
        remaining -= (uint64_t)r;
    }

    /* Confirm exact EOF (no concurrent append during stream). */
    if (stream_ok) {
        uint8_t extra = 0;
        ssize_t er = read(fd, &extra, 1u);
        while (er < 0 && errno == EINTR) {
            er = read(fd, &extra, 1u);
        }
        if (er != 0) {
            stream_ok = 0;
        }
    }
    close(fd);

    uint8_t trailer = stream_ok ? 0xA5u : 0x00u;
    (void)write_all_fd(out_fd, &trailer, 1u);
}

/* Fork-isolated raw byte reader. Allocates buffer with `use_sqlite_alloc` (sqlite3_malloc64 when
 * non-zero so caller can pass directly to sqlite3_deserialize; malloc otherwise).
 * Parent NEVER opens or closes `path` or `forbidden_source_path`. */
static int read_file_isolated_internal(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *forbidden_source_path,
    size_t forbidden_source_path_len,
    int use_sqlite_alloc,
    uint8_t **bytes_out,
    uint64_t *size_out,
    int32_t *rc_out,
    uint64_t *err_buf_out
) {
    *bytes_out = NULL;
    *size_out = 0;
    *rc_out = SQLITE_OK;
    *err_buf_out = 0;

    char *cpath = copy_validated_cstr(path, path_len, 0);
    if (cpath == NULL || path_len > SIZE_MAX - 9u) {
        free(cpath);
        *rc_out = SQLITE_MISUSE;
        *err_buf_out = buf_from_cstr("invalid or empty artifact path");
        return -1;
    }

    char *art_wal = (char *)malloc(path_len + 5u);
    char *art_shm = (char *)malloc(path_len + 5u);
    char *art_jrn = (char *)malloc(path_len + 9u);
    if (art_wal == NULL || art_shm == NULL || art_jrn == NULL) {
        free(art_wal);
        free(art_shm);
        free(art_jrn);
        free(cpath);
        *rc_out = SQLITE_NOMEM;
        *err_buf_out = buf_from_cstr("out of memory building artifact companion paths");
        return -1;
    }
    memcpy(art_wal, cpath, path_len);
    memcpy(art_wal + path_len, "-wal", 5u);
    memcpy(art_shm, cpath, path_len);
    memcpy(art_shm + path_len, "-shm", 5u);
    memcpy(art_jrn, cpath, path_len);
    memcpy(art_jrn + path_len, "-journal", 9u);

    char *src_main = NULL;
    char *src_wal = NULL;
    char *src_shm = NULL;
    char *src_jrn = NULL;
    const char *src_paths[4] = { NULL, NULL, NULL, NULL };
    size_t src_count = 0;

    if (forbidden_source_path_len > 0) {
        src_main = copy_validated_cstr(forbidden_source_path, forbidden_source_path_len, 0);
        if (src_main == NULL || forbidden_source_path_len > SIZE_MAX - 9u) {
            free(src_main);
            free(art_jrn);
            free(art_shm);
            free(art_wal);
            free(cpath);
            *rc_out = SQLITE_MISUSE;
            *err_buf_out = buf_from_cstr("invalid forbidden source path");
            return -1;
        }
        src_wal = (char *)malloc(forbidden_source_path_len + 5u);
        src_shm = (char *)malloc(forbidden_source_path_len + 5u);
        src_jrn = (char *)malloc(forbidden_source_path_len + 9u);
        if (src_wal == NULL || src_shm == NULL || src_jrn == NULL) {
            free(src_jrn);
            free(src_shm);
            free(src_wal);
            free(src_main);
            free(art_jrn);
            free(art_shm);
            free(art_wal);
            free(cpath);
            *rc_out = SQLITE_NOMEM;
            *err_buf_out = buf_from_cstr("out of memory building forbidden source paths");
            return -1;
        }
        memcpy(src_wal, src_main, forbidden_source_path_len);
        memcpy(src_wal + forbidden_source_path_len, "-wal", 5u);
        memcpy(src_shm, src_main, forbidden_source_path_len);
        memcpy(src_shm + forbidden_source_path_len, "-shm", 5u);
        memcpy(src_jrn, src_main, forbidden_source_path_len);
        memcpy(src_jrn + forbidden_source_path_len, "-journal", 9u);
        src_paths[0] = src_main;
        src_paths[1] = src_wal;
        src_paths[2] = src_shm;
        src_paths[3] = src_jrn;
        src_count = 4u;
    }

    int pipefd[2];
    if (pipe(pipefd) != 0) {
        free(src_jrn);
        free(src_shm);
        free(src_wal);
        free(src_main);
        free(art_jrn);
        free(art_shm);
        free(art_wal);
        free(cpath);
        *rc_out = SQLITE_IOERR;
        *err_buf_out = buf_from_cstr("failed creating pipe for isolated artifact read");
        return -1;
    }
    set_fd_cloexec(pipefd[0]);
    set_fd_cloexec(pipefd[1]);

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        free(src_jrn);
        free(src_shm);
        free(src_wal);
        free(src_main);
        free(art_jrn);
        free(art_shm);
        free(art_wal);
        free(cpath);
        *rc_out = SQLITE_IOERR;
        *err_buf_out = buf_from_cstr("fork failed for isolated artifact read");
        return -1;
    }

    if (pid == 0) {
        close(pipefd[0]);
        child_stream_isolated_file(
            pipefd[1],
            cpath,
            path_len,
            art_wal,
            art_shm,
            art_jrn,
            src_paths,
            src_count
        );
        close(pipefd[1]);
        _exit(0);
    }

    close(pipefd[1]);
    BtmIsoFileHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    int hr = read_exact_fd(pipefd[0], &hdr, sizeof(hdr));

    uint8_t *buf = NULL;
    uint8_t trailer = 0;
    int read_ok = 0;
    if (hr == 1 && hdr.rc == SQLITE_OK) {
        size_t alloc_sz = hdr.file_size > 0 ? (size_t)hdr.file_size : 1u;
        buf = use_sqlite_alloc
            ? (uint8_t *)sqlite3_malloc64((sqlite3_uint64)alloc_sz)
            : (uint8_t *)malloc(alloc_sz);
        if (buf == NULL) {
            close(pipefd[0]);
            int wstatus = 0;
            while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
            }
            free(src_jrn);
            free(src_shm);
            free(src_wal);
            free(src_main);
            free(art_jrn);
            free(art_shm);
            free(art_wal);
            free(cpath);
            *rc_out = SQLITE_NOMEM;
            *err_buf_out = buf_from_cstr("out of memory buffering isolated artifact bytes");
            return -1;
        }
        int body_ok = (hdr.file_size == 0) ? 1 : read_exact_fd(pipefd[0], buf, (size_t)hdr.file_size);
        int tr_ok = (body_ok == 1) ? read_exact_fd(pipefd[0], &trailer, 1u) : 0;
        read_ok = (body_ok == 1 && tr_ok == 1 && trailer == 0xA5u);
    }

    close(pipefd[0]);
    int wstatus = 0;
    while (waitpid(pid, &wstatus, 0) < 0 && errno == EINTR) {
    }

    free(src_jrn);
    free(src_shm);
    free(src_wal);
    free(src_main);
    free(art_jrn);
    free(art_shm);
    free(art_wal);
    free(cpath);

    if (hr != 1 || !WIFEXITED(wstatus) || WEXITSTATUS(wstatus) != 0) {
        if (use_sqlite_alloc) {
            sqlite3_free(buf);
        } else {
            free(buf);
        }
        *rc_out = SQLITE_IOERR;
        *err_buf_out = buf_from_cstr("isolated artifact reader child exited abnormally");
        return -1;
    }

    if (hdr.rc != SQLITE_OK) {
        if (use_sqlite_alloc) {
            sqlite3_free(buf);
        } else {
            free(buf);
        }
        *rc_out = hdr.rc;
        *err_buf_out = buf_from_cstr(iso_err_message(hdr.err_code));
        return -1;
    }

    if (!read_ok) {
        if (use_sqlite_alloc) {
            sqlite3_free(buf);
        } else {
            free(buf);
        }
        *rc_out = SQLITE_IOERR;
        *err_buf_out = buf_from_cstr("isolated artifact stream truncated or file modified mid-read");
        return -1;
    }

    *bytes_out = buf;
    *size_out = hdr.file_size;
    *rc_out = SQLITE_OK;
    return 0;
}

BtmSqliteTextResult btm_sqlite_read_file_isolated(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *forbidden_source_path,
    size_t forbidden_source_path_len
) {
    BtmSqliteTextResult res;
    memset(&res, 0, sizeof(res));

    uint8_t *buf = NULL;
    uint64_t fsz = 0;
    int32_t rc = SQLITE_OK;
    uint64_t err_buf = 0;
    if (read_file_isolated_internal(
            path,
            path_len,
            forbidden_source_path,
            forbidden_source_path_len,
            0,
            &buf,
            &fsz,
            &rc,
            &err_buf) != 0)
    {
        res.rc = rc;
        res.extended_rc = rc;
        res.err_buf = err_buf;
        return res;
    }

    BtmOwnedBuf *ob = (BtmOwnedBuf *)malloc(sizeof(BtmOwnedBuf));
    if (ob == NULL) {
        free(buf);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory wrapping isolated artifact buffer");
        return res;
    }
    ob->data = buf;
    ob->len = (size_t)fsz;
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    res.out_buf = (uint64_t)(uintptr_t)ob;
    return res;
}

BtmSqliteValidateResult btm_sqlite_validate_backup_isolated(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *forbidden_source_path,
    size_t forbidden_source_path_len
) {
    BtmSqliteValidateResult res;
    memset(&res, 0, sizeof(res));

    uint8_t *buf = NULL;
    uint64_t fsz = 0;
    int32_t rc = SQLITE_OK;
    uint64_t err_buf = 0;
    if (read_file_isolated_internal(
            path,
            path_len,
            forbidden_source_path,
            forbidden_source_path_len,
            1,
            &buf,
            &fsz,
            &rc,
            &err_buf) != 0)
    {
        res.rc = rc;
        res.extended_rc = rc;
        res.err_buf = err_buf;
        return res;
    }

    /* Compute FIPS 180-4 SHA-256 over the exact streamed bytes in memory (zero parent fds!). */
    BtmSha256Ctx sha;
    btm_sha256_init(&sha);
    if (fsz > 0) {
        btm_sha256_update(&sha, buf, (size_t)fsz);
    }
    uint8_t digest[32];
    btm_sha256_final(&sha, digest);
    res.file_size = fsz;
    res.sha256_buf = buf_from_sha256_digest(digest);
    if (res.sha256_buf == 0) {
        sqlite3_free(buf);
        res.rc = SQLITE_NOMEM;
        res.extended_rc = SQLITE_NOMEM;
        res.err_buf = buf_from_cstr("out of memory formatting backup SHA-256 digest");
        return res;
    }

    if (fsz < 100u || memcmp(buf, "SQLite format 3\0", 16u) != 0) {
        sqlite3_free(buf);
        res.rc = SQLITE_NOTADB;
        res.extended_rc = SQLITE_NOTADB;
        res.err_buf = buf_from_cstr("SQLite backup file is truncated or missing SQLite 3 header magic");
        return res;
    }

    if (buf[18] == 2u || buf[19] == 2u) {
        sqlite3_free(buf);
        res.rc = SQLITE_CORRUPT;
        res.extended_rc = SQLITE_CORRUPT;
        res.err_buf = buf_from_cstr("SQLite backup artifact has WAL journal header bytes instead of self-contained DELETE mode");
        return res;
    }

    /* Deserialize strictly read-only into an in-memory SQLite connection (zero disk fds!),
     * then run PRAGMA integrity_check and canonical sqlite_master schema extraction. */
    sqlite3 *db = NULL;
    int open_rc = sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_MEMORY, NULL);
    if (open_rc != SQLITE_OK || db == NULL) {
        res.rc = open_rc != SQLITE_OK ? open_rc : SQLITE_NOMEM;
        res.extended_rc = db != NULL ? sqlite3_extended_errcode(db) : res.rc;
        res.err_buf = buf_from_cstr(db != NULL ? sqlite3_errmsg(db) : "failed opening :memory: SQLite connection");
        if (db != NULL) {
            sqlite3_close_v2(db);
        }
        sqlite3_free(buf);
        return res;
    }

    int deser_rc = sqlite3_deserialize(
        db,
        "main",
        buf,
        (sqlite3_int64)fsz,
        (sqlite3_int64)fsz,
        SQLITE_DESERIALIZE_READONLY
    );
    if (deser_rc != SQLITE_OK) {
        res.rc = deser_rc;
        res.extended_rc = sqlite3_extended_errcode(db);
        res.err_buf = buf_from_cstr(sqlite3_errmsg(db));
        close_db_safely(db);
        sqlite3_free(buf);
        return res;
    }

    uint64_t handle = (uint64_t)(uintptr_t)db;
    BtmSqliteTextResult ic = btm_sqlite_integrity_check(handle);
    if (ic.rc != SQLITE_OK) {
        btm_sqlite_buf_free(ic.out_buf);
        res.rc = ic.rc;
        res.extended_rc = ic.extended_rc;
        res.err_buf = ic.err_buf;
        close_db_safely(db);
        sqlite3_free(buf);
        return res;
    }
    btm_sqlite_buf_free(ic.err_buf);
    res.integrity_buf = ic.out_buf;

    /* Extract canonical schema only when integrity_check succeeded with exact "ok". */
    BtmOwnedBuf *ic_ob = (BtmOwnedBuf *)(uintptr_t)res.integrity_buf;
    int ic_is_ok = (ic_ob != NULL && ic_ob->len == 2u && memcmp(ic_ob->data, "ok", 2u) == 0);
    if (ic_is_ok) {
        BtmSqliteTextResult sc = btm_sqlite_extract_schema(handle);
        if (sc.rc != SQLITE_OK) {
            btm_sqlite_buf_free(sc.out_buf);
            res.rc = sc.rc;
            res.extended_rc = sc.extended_rc;
            res.err_buf = sc.err_buf;
            close_db_safely(db);
            sqlite3_free(buf);
            return res;
        }
        btm_sqlite_buf_free(sc.err_buf);
        res.schema_buf = sc.out_buf;
    } else {
        res.schema_buf = buf_from_cstr("[]");
    }

    close_db_safely(db);
    sqlite3_free(buf);
    res.rc = SQLITE_OK;
    res.extended_rc = SQLITE_OK;
    return res;
}
