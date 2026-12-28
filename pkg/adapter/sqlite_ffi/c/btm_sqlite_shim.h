#ifndef BTM_SQLITE_SHIM_H
#define BTM_SQLITE_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Open modes for btm_sqlite_open */
#define BTM_SQLITE_OPEN_READONLY          1
#define BTM_SQLITE_OPEN_READWRITE         2
#define BTM_SQLITE_OPEN_READWRITE_CREATE  3
#define BTM_SQLITE_OPEN_READONLY_WAL_SAFE 4

/* Active-writer probe statuses for btm_sqlite_probe_writer */
#define BTM_SQLITE_PROBE_IDLE          0
#define BTM_SQLITE_PROBE_ACTIVE_WRITER 1
#define BTM_SQLITE_PROBE_CORRUPT       2
#define BTM_SQLITE_PROBE_NOT_FOUND     3
#define BTM_SQLITE_PROBE_ERROR         4

typedef struct BtmSqliteOpenResult {
    int32_t rc;
    int32_t extended_rc;
    uint64_t conn_handle;
    uint64_t err_buf;
} BtmSqliteOpenResult;

typedef struct BtmSqliteProbeResult {
    int32_t status;
    int32_t rc;
    int32_t extended_rc;
    uint64_t err_buf;
} BtmSqliteProbeResult;

typedef struct BtmSqliteBackupResult {
    int32_t step_rc;
    int32_t finish_rc;
    int32_t extended_rc;
    int32_t init_ok;
    int32_t finish_calls;
    int32_t retries_used;
    int32_t pages_total;
    int32_t pages_remaining;
    int32_t normalize_rc;
    uint64_t err_buf;
} BtmSqliteBackupResult;

typedef struct BtmSqliteTextResult {
    int32_t rc;
    int32_t extended_rc;
    uint64_t out_buf;
    uint64_t err_buf;
} BtmSqliteTextResult;

typedef struct BtmSqliteSentinelReadResult {
    int32_t rc;
    int32_t extended_rc;
    int32_t found;
    int32_t _pad;
    uint64_t value_buf;
    uint64_t source_id_buf;
    uint64_t fork_id_buf;
    uint64_t err_buf;
} BtmSqliteSentinelReadResult;

typedef struct BtmSqliteWatermarkResult {
    int32_t rc;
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
    uint64_t main_sha256_buf;
    uint64_t wal_sha256_buf;
    uint64_t err_buf;
} BtmSqliteWatermarkResult;

typedef struct BtmSqliteValidateResult {
    int32_t rc;
    int32_t extended_rc;
    uint64_t file_size;
    uint64_t sha256_buf;
    uint64_t integrity_buf;
    uint64_t schema_buf;
    uint64_t err_buf;
} BtmSqliteValidateResult;

uint64_t btm_sqlite_buf_len(uint64_t handle);
int32_t btm_sqlite_buf_copy(uint64_t handle, uint8_t *dst, size_t dst_len);
void btm_sqlite_buf_free(uint64_t handle);

BtmSqliteOpenResult btm_sqlite_open(
    const uint8_t *path,
    size_t path_len,
    int32_t mode,
    int32_t busy_timeout_ms
);
int32_t btm_sqlite_close(uint64_t conn_handle);
int32_t btm_sqlite_write_target_matches(uint64_t conn_handle, uint64_t dev, uint64_t ino);

BtmSqliteProbeResult btm_sqlite_probe_writer(
    const uint8_t *path,
    size_t path_len,
    int32_t busy_timeout_ms
);

BtmSqliteProbeResult btm_sqlite_probe_exclusive(
    const uint8_t *path,
    size_t path_len,
    int32_t busy_timeout_ms
);

BtmSqliteBackupResult btm_sqlite_backup_conns(
    uint64_t src_handle,
    uint64_t dst_handle,
    int32_t pages_per_step,
    int32_t max_retries,
    int32_t retry_sleep_ms
);

BtmSqliteTextResult btm_sqlite_integrity_check(uint64_t conn_handle);
BtmSqliteTextResult btm_sqlite_extract_schema(uint64_t conn_handle);
BtmSqliteTextResult btm_sqlite_list_user_tables(uint64_t conn_handle);
BtmSqliteTextResult btm_sqlite_snapshot_table_rows(
    uint64_t conn_handle,
    const uint8_t *table_name,
    size_t table_name_len
);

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
);

BtmSqliteSentinelReadResult btm_sqlite_read_sentinel(
    uint64_t conn_handle,
    const uint8_t *key,
    size_t key_len
);

BtmSqliteTextResult btm_sqlite_exec(
    uint64_t conn_handle,
    const uint8_t *sql,
    size_t sql_len
);

BtmSqliteWatermarkResult btm_sqlite_read_write_watermark(
    const uint8_t *path,
    size_t path_len
);

BtmSqliteTextResult btm_sqlite_read_file_isolated(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *forbidden_source_path,
    size_t forbidden_source_path_len
);

BtmSqliteValidateResult btm_sqlite_validate_backup_isolated(
    const uint8_t *path,
    size_t path_len,
    const uint8_t *forbidden_source_path,
    size_t forbidden_source_path_len
);

#ifdef __cplusplus
}
#endif

#endif /* BTM_SQLITE_SHIM_H */
