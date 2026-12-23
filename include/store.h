#ifndef CDC_STORE_H
#define CDC_STORE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    size_t files_processed;
    size_t logical_bytes;
    size_t total_chunks;
    size_t new_chunks_written;
    size_t reused_chunks;
    size_t new_bytes_written;
} BackupStats;

typedef struct {
    size_t snapshot_count;
    size_t unique_chunk_files;
    size_t physical_bytes;
    size_t verified_chunks;
    size_t corrupted_chunks;
    size_t referenced_chunks;  /* chunk references across all snapshots */
    size_t missing_chunks;     /* references to absent, corrupt or wrong-size chunks */
    size_t invalid_snapshots;  /* snapshots that are malformed or incomplete */
} RepoStats;

int repo_init(const char *repo_dir);
int repo_backup(const char *repo_dir, const char *src_dir, const char *snap_name, BackupStats *stats);
int repo_restore(const char *repo_dir, const char *snap_name, const char *dest_dir, size_t *files_restored);
int repo_verify(const char *repo_dir, RepoStats *stats);

#endif
