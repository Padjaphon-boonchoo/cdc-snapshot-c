#include <stdio.h>
#include <string.h>

#include "store.h"

static void usage(void) {
    printf("Usage:\n"
           "  cdc-snap init <repo_dir>\n"
           "  cdc-snap backup <repo_dir> <src_dir> <snapshot_name>\n"
           "  cdc-snap restore <repo_dir> <snapshot_name> <dest_dir>\n"
           "  cdc-snap verify <repo_dir>\n");
}

int main(int argc, char **argv) {
    if (argc < 3) {
        usage();
        return 1;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "init") == 0) {
        if (repo_init(argv[2]) != 0) {
            fprintf(stderr, "Failed to initialize repo: %s\n", argv[2]);
            return 1;
        }
        printf("Initialized CDC snapshot repo at %s\n", argv[2]);
        return 0;
    }

    if (strcmp(cmd, "backup") == 0 && argc >= 5) {
        BackupStats stats;
        if (repo_backup(argv[2], argv[3], argv[4], &stats) != 0) {
            fprintf(stderr, "Backup failed\n");
            return 1;
        }
        printf("{\"snapshot\":\"%s\",\"files\":%zu,\"logical_bytes\":%zu,"
               "\"total_chunks\":%zu,\"new_chunks\":%zu,\"reused_chunks\":%zu,\"new_bytes\":%zu}\n",
               argv[4], stats.files_processed, stats.logical_bytes, stats.total_chunks,
               stats.new_chunks_written, stats.reused_chunks, stats.new_bytes_written);
        return 0;
    }

    if (strcmp(cmd, "restore") == 0 && argc >= 5) {
        size_t restored = 0;
        if (repo_restore(argv[2], argv[3], argv[4], &restored) != 0) {
            fprintf(stderr, "Restore failed\n");
            return 1;
        }
        printf("Restored %zu file(s) from snapshot %s -> %s\n", restored, argv[3], argv[4]);
        return 0;
    }

    if (strcmp(cmd, "verify") == 0) {
        RepoStats stats;
        int ok = repo_verify(argv[2], &stats);
        printf("{\"snapshots\":%zu,\"unique_chunks\":%zu,\"physical_bytes\":%zu,"
               "\"verified_chunks\":%zu,\"corrupted_chunks\":%zu,\"referenced_chunks\":%zu,"
               "\"missing_chunks\":%zu,\"invalid_snapshots\":%zu}\n",
               stats.snapshot_count, stats.unique_chunk_files, stats.physical_bytes,
               stats.verified_chunks, stats.corrupted_chunks, stats.referenced_chunks,
               stats.missing_chunks, stats.invalid_snapshots);
        return ok == 0 ? 0 : 1;
    }

    usage();
    return 1;
}
