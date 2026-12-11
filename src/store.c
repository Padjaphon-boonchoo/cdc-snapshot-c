#define _POSIX_C_SOURCE 200809L
#include "store.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "cdc.h"
#include "sha256.h"

#define PATH_BUF 1024

static int mkdir_p(const char *dir) {
    char tmp[PATH_BUF];
    if (snprintf(tmp, sizeof(tmp), "%s", dir) >= (int)sizeof(tmp)) return -1;
    size_t len = strlen(tmp);
    if (len == 0) return -1;
    if (tmp[len - 1] == '/') tmp[len - 1] = '\0';

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int read_entire_file(const char *path, uint8_t **out_buf, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return -1; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return -1; }
    rewind(fp);

    size_t len = (size_t)sz;
    uint8_t *buf = malloc(len > 0 ? len : 1);
    if (!buf) { fclose(fp); return -1; }

    size_t read_n = len > 0 ? fread(buf, 1, len, fp) : 0;
    fclose(fp);
    if (read_n != len) { free(buf); return -1; }

    *out_buf = buf;
    *out_len = len;
    return 0;
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

int repo_init(const char *repo_dir) {
    char chunks[PATH_BUF], snaps[PATH_BUF];
    snprintf(chunks, sizeof(chunks), "%s/chunks", repo_dir);
    snprintf(snaps, sizeof(snaps), "%s/snapshots", repo_dir);
    if (mkdir_p(chunks) != 0) return -1;
    if (mkdir_p(snaps) != 0) return -1;
    return 0;
}

static int backup_walk(const char *repo_dir, const char *base_dir, const char *rel_dir, FILE *manifest, BackupStats *stats) {
    char full_dir[PATH_BUF];
    if (rel_dir[0] == '\0') {
        snprintf(full_dir, sizeof(full_dir), "%s", base_dir);
    } else {
        snprintf(full_dir, sizeof(full_dir), "%s/%s", base_dir, rel_dir);
    }

    DIR *dp = opendir(full_dir);
    if (!dp) return -1;

    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;

        char child_full[PATH_BUF], child_rel[PATH_BUF];
        snprintf(child_full, sizeof(child_full), "%s/%s", full_dir, ent->d_name);
        if (rel_dir[0] == '\0') {
            snprintf(child_rel, sizeof(child_rel), "%s", ent->d_name);
        } else {
            snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, ent->d_name);
        }

        struct stat st;
        if (stat(child_full, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            if (backup_walk(repo_dir, base_dir, child_rel, manifest, stats) != 0) {
                closedir(dp);
                return -1;
            }
            continue;
        }
        if (!S_ISREG(st.st_mode)) continue;

        uint8_t *buf = NULL;
        size_t len = 0;
        if (read_entire_file(child_full, &buf, &len) != 0) {
            closedir(dp);
            return -1;
        }

        CdcChunkList chunks;
        if (cdc_split_buffer(buf, len, &chunks) != 0) {
            free(buf);
            closedir(dp);
            return -1;
        }

        char file_hash[SHA256_HEX_SIZE];
        sha256_bytes_hex(buf, len, file_hash);
        fprintf(manifest, "F\t%zu\t%s\t%zu\t%s\n", len, file_hash, chunks.count, child_rel);

        for (size_t i = 0; i < chunks.count; ++i) {
            const uint8_t *c_ptr = buf + chunks.items[i].offset;
            size_t c_len = chunks.items[i].length;
            char c_hash[SHA256_HEX_SIZE];
            sha256_bytes_hex(c_ptr, c_len, c_hash);

            char chunk_path[PATH_BUF];
            snprintf(chunk_path, sizeof(chunk_path), "%s/chunks/%s", repo_dir, c_hash);
            if (!file_exists(chunk_path)) {
                FILE *cfp = fopen(chunk_path, "wb");
                if (!cfp) {
                    cdc_chunk_list_free(&chunks);
                    free(buf);
                    closedir(dp);
                    return -1;
                }
                if (c_len > 0 && fwrite(c_ptr, 1, c_len, cfp) != c_len) {
                    fclose(cfp);
                    cdc_chunk_list_free(&chunks);
                    free(buf);
                    closedir(dp);
                    return -1;
                }
                fclose(cfp);
                stats->new_chunks_written++;
                stats->new_bytes_written += c_len;
            } else {
                stats->reused_chunks++;
            }
            stats->total_chunks++;
            fprintf(manifest, "C\t%s\t%zu\n", c_hash, c_len);
        }

        stats->files_processed++;
        stats->logical_bytes += len;
        cdc_chunk_list_free(&chunks);
        free(buf);
    }

    closedir(dp);
    return 0;
}

int repo_backup(const char *repo_dir, const char *src_dir, const char *snap_name, BackupStats *stats) {
    memset(stats, 0, sizeof(*stats));
    if (repo_init(repo_dir) != 0) return -1;

    char snap_path[PATH_BUF];
    snprintf(snap_path, sizeof(snap_path), "%s/snapshots/%s.snap", repo_dir, snap_name);
    FILE *manifest = fopen(snap_path, "w");
    if (!manifest) return -1;

    int rc = backup_walk(repo_dir, src_dir, "", manifest, stats);
    fclose(manifest);
    return rc;
}

int repo_restore(const char *repo_dir, const char *snap_name, const char *dest_dir, size_t *files_restored) {
    *files_restored = 0;
    if (mkdir_p(dest_dir) != 0) return -1;

    char snap_path[PATH_BUF];
    snprintf(snap_path, sizeof(snap_path), "%s/snapshots/%s.snap", repo_dir, snap_name);
    FILE *manifest = fopen(snap_path, "r");
    if (!manifest) return -1;

    char line[2048];
    FILE *out_fp = NULL;
    Sha256Ctx file_ctx;
    char expected_file_hash[SHA256_HEX_SIZE] = {0};

    while (fgets(line, sizeof(line), manifest) != NULL) {
        size_t l = strlen(line);
        if (l > 0 && line[l - 1] == '\n') line[l - 1] = '\0';

        if (line[0] == 'F' && line[1] == '\t') {
            if (out_fp) {
                uint8_t digest[SHA256_DIGEST_SIZE];
                char actual_hex[SHA256_HEX_SIZE];
                sha256_final(&file_ctx, digest);
                for (int i = 0; i < SHA256_DIGEST_SIZE; ++i) snprintf(actual_hex + i * 2, 3, "%02x", digest[i]);
                actual_hex[64] = '\0';
                fclose(out_fp);
                out_fp = NULL;
                if (strcmp(actual_hex, expected_file_hash) != 0) {
                    fclose(manifest);
                    return -1;
                }
                (*files_restored)++;
            }

            size_t flen = 0, ccount = 0;
            char rel_path[PATH_BUF];
            if (sscanf(line, "F\t%zu\t%64s\t%zu\t%1023[^\n]", &flen, expected_file_hash, &ccount, rel_path) != 4) {
                fclose(manifest);
                return -1;
            }
            if (strstr(rel_path, "..") != NULL || rel_path[0] == '/') {
                fclose(manifest);
                return -1;
            }

            char dest_file[PATH_BUF];
            snprintf(dest_file, sizeof(dest_file), "%s/%s", dest_dir, rel_path);
            char *slash = strrchr(dest_file, '/');
            if (slash) {
                *slash = '\0';
                if (mkdir_p(dest_file) != 0) { fclose(manifest); return -1; }
                *slash = '/';
            }
            out_fp = fopen(dest_file, "wb");
            if (!out_fp) { fclose(manifest); return -1; }
            sha256_init(&file_ctx);
        } else if (line[0] == 'C' && line[1] == '\t' && out_fp != NULL) {
            char c_hash[SHA256_HEX_SIZE];
            size_t c_len = 0;
            if (sscanf(line, "C\t%64s\t%zu", c_hash, &c_len) != 2) {
                fclose(out_fp);
                fclose(manifest);
                return -1;
            }
            char chunk_path[PATH_BUF];
            snprintf(chunk_path, sizeof(chunk_path), "%s/chunks/%s", repo_dir, c_hash);
            uint8_t *cbuf = NULL;
            size_t actual_len = 0;
            if (read_entire_file(chunk_path, &cbuf, &actual_len) != 0 || actual_len != c_len) {
                free(cbuf);
                fclose(out_fp);
                fclose(manifest);
                return -1;
            }
            if (actual_len > 0) {
                if (fwrite(cbuf, 1, actual_len, out_fp) != actual_len) {
                    free(cbuf);
                    fclose(out_fp);
                    fclose(manifest);
                    return -1;
                }
                sha256_update(&file_ctx, cbuf, actual_len);
            }
            free(cbuf);
        }
    }

    if (out_fp) {
        uint8_t digest[SHA256_DIGEST_SIZE];
        char actual_hex[SHA256_HEX_SIZE];
        sha256_final(&file_ctx, digest);
        for (int i = 0; i < SHA256_DIGEST_SIZE; ++i) snprintf(actual_hex + i * 2, 3, "%02x", digest[i]);
        actual_hex[64] = '\0';
        fclose(out_fp);
        if (strcmp(actual_hex, expected_file_hash) != 0) {
            fclose(manifest);
            return -1;
        }
        (*files_restored)++;
    }

    fclose(manifest);
    return 0;
}

int repo_verify(const char *repo_dir, RepoStats *stats) {
    memset(stats, 0, sizeof(*stats));

    char snaps_dir[PATH_BUF], chunks_dir[PATH_BUF];
    snprintf(snaps_dir, sizeof(snaps_dir), "%s/snapshots", repo_dir);
    snprintf(chunks_dir, sizeof(chunks_dir), "%s/chunks", repo_dir);

    DIR *sdp = opendir(snaps_dir);
    if (!sdp) return -1;
    struct dirent *ent;
    while ((ent = readdir(sdp)) != NULL) {
        if (strstr(ent->d_name, ".snap") != NULL) stats->snapshot_count++;
    }
    closedir(sdp);

    DIR *cdp = opendir(chunks_dir);
    if (!cdp) return -1;
    while ((ent = readdir(cdp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        char cpath[PATH_BUF];
        snprintf(cpath, sizeof(cpath), "%s/%s", chunks_dir, ent->d_name);
        uint8_t *buf = NULL;
        size_t len = 0;
        if (read_entire_file(cpath, &buf, &len) != 0) {
            stats->corrupted_chunks++;
            continue;
        }
        char actual_hex[SHA256_HEX_SIZE];
        sha256_bytes_hex(buf, len, actual_hex);
        free(buf);
        stats->unique_chunk_files++;
        stats->physical_bytes += len;
        if (strcmp(actual_hex, ent->d_name) == 0) {
            stats->verified_chunks++;
        } else {
            stats->corrupted_chunks++;
        }
    }
    closedir(cdp);
    return stats->corrupted_chunks == 0 ? 0 : -1;
}
