#define _POSIX_C_SOURCE 200809L
#include "store.h"

#include <dirent.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cdc.h"
#include "sha256.h"

#define PATH_BUF 1024
/* A manifest line is at most: tag + 2 sizes + 64-hex hash + a PATH_BUF path + separators. */
#define LINE_BUF (PATH_BUF + 256)

/*
 * Manifest format (one record per line, tab separated):
 *   F <file_len> <file_sha256> <chunk_count> <relative_path>
 *   C <chunk_sha256> <chunk_len>            (chunk_count of these follow each F)
 *   E <file_count> <total_chunk_count>      (end marker, must be the last line)
 * A snapshot without a matching end marker is treated as incomplete/corrupt.
 */

/* vsnprintf wrapper: returns 0 on success, -1 if the result would not fit. */
static int fmt_path(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= cap) {
        if (cap > 0) buf[0] = '\0';
        return -1;
    }
    return 0;
}

static void digest_to_hex(const uint8_t digest[SHA256_DIGEST_SIZE], char out[SHA256_HEX_SIZE]) {
    static const char hexd[] = "0123456789abcdef";
    for (int i = 0; i < SHA256_DIGEST_SIZE; ++i) {
        out[i * 2] = hexd[digest[i] >> 4];
        out[i * 2 + 1] = hexd[digest[i] & 0x0f];
    }
    out[SHA256_HEX_SIZE - 1] = '\0';
}

static int is_hex64(const char *s) {
    size_t n = 0;
    for (; s[n] != '\0'; ++n) {
        char c = s[n];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return 0;
    }
    return n == SHA256_HEX_SIZE - 1;
}

static int has_control_chars(const char *s) {
    for (; *s; ++s) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f) return 1;
    }
    return 0;
}

static int has_suffix(const char *s, const char *suffix) {
    size_t ls = strlen(s), lf = strlen(suffix);
    return ls >= lf && strcmp(s + ls - lf, suffix) == 0;
}

/* Relative path is safe if it is non-empty, not absolute, has no control
 * characters and no empty, "." or ".." components. Names such as "v1..2.txt"
 * are legal. */
static int is_safe_rel_path(const char *p) {
    if (p[0] == '\0' || p[0] == '/' || has_control_chars(p)) return 0;
    const char *seg = p;
    for (;;) {
        const char *end = strchr(seg, '/');
        size_t len = end ? (size_t)(end - seg) : strlen(seg);
        if (len == 0) return 0;
        if (len == 1 && seg[0] == '.') return 0;
        if (len == 2 && seg[0] == '.' && seg[1] == '.') return 0;
        if (!end) return 1;
        seg = end + 1;
    }
}

static int is_valid_snap_name(const char *name) {
    if (name[0] == '\0' || name[0] == '.') return 0;
    if (strchr(name, '/') != NULL || has_control_chars(name)) return 0;
    return 1;
}

static int mkdir_p(const char *dir) {
    char tmp[PATH_BUF];
    if (fmt_path(tmp, sizeof(tmp), "%s", dir) != 0) return -1;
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

/* Flush, fsync and close; returns 0 only if every step succeeded. */
static int close_durably(FILE *fp) {
    int rc = 0;
    if (fflush(fp) != 0) rc = -1;
    if (rc == 0 && fsync(fileno(fp)) != 0) rc = -1;
    if (fclose(fp) != 0) rc = -1;
    return rc;
}

/* Write data to a temp file next to final_path, then rename it into place,
 * so a crash never leaves a truncated file under the final name. */
static int write_file_atomic(const char *final_path, const uint8_t *data, size_t len) {
    char tmp_path[PATH_BUF];
    if (fmt_path(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", final_path, (long)getpid()) != 0) return -1;
    FILE *fp = fopen(tmp_path, "wb");
    if (!fp) return -1;
    int ok = (len == 0 || fwrite(data, 1, len, fp) == len);
    if (close_durably(fp) != 0) ok = 0;
    if (!ok || rename(tmp_path, final_path) != 0) {
        unlink(tmp_path);
        return -1;
    }
    return 0;
}

int repo_init(const char *repo_dir) {
    char chunks[PATH_BUF], snaps[PATH_BUF];
    if (fmt_path(chunks, sizeof(chunks), "%s/chunks", repo_dir) != 0) return -1;
    if (fmt_path(snaps, sizeof(snaps), "%s/snapshots", repo_dir) != 0) return -1;
    if (mkdir_p(chunks) != 0) return -1;
    if (mkdir_p(snaps) != 0) return -1;
    return 0;
}

/* ---------------------------------------------------------------- backup */

typedef struct {
    const char *repo_dir;
    const char *base_dir;
    FILE *manifest;
    BackupStats *stats;
} BackupCtx;

static int store_chunk(const char *repo_dir, const uint8_t *data, size_t len, const char *hash, int *was_new) {
    char chunk_path[PATH_BUF];
    if (fmt_path(chunk_path, sizeof(chunk_path), "%s/chunks/%s", repo_dir, hash) != 0) return -1;
    struct stat st;
    /* Reuse only a complete regular file; anything else is (re)written atomically. */
    if (lstat(chunk_path, &st) == 0 && S_ISREG(st.st_mode) && (size_t)st.st_size == len) {
        *was_new = 0;
        return 0;
    }
    *was_new = 1;
    return write_file_atomic(chunk_path, data, len);
}

static int backup_file(BackupCtx *ctx, const char *full_path, const char *rel_path) {
    uint8_t *buf = NULL;
    size_t len = 0;
    if (read_entire_file(full_path, &buf, &len) != 0) {
        fprintf(stderr, "cdc-snap: cannot read %s\n", full_path);
        return -1;
    }

    CdcChunkList chunks;
    if (cdc_split_buffer(buf, len, &chunks) != 0) {
        free(buf);
        return -1;
    }

    int rc = 0;
    char file_hash[SHA256_HEX_SIZE];
    sha256_bytes_hex(buf, len, file_hash);
    if (fprintf(ctx->manifest, "F\t%zu\t%s\t%zu\t%s\n", len, file_hash, chunks.count, rel_path) < 0) rc = -1;

    for (size_t i = 0; rc == 0 && i < chunks.count; ++i) {
        const uint8_t *c_ptr = buf + chunks.items[i].offset;
        size_t c_len = chunks.items[i].length;
        char c_hash[SHA256_HEX_SIZE];
        sha256_bytes_hex(c_ptr, c_len, c_hash);

        int was_new = 0;
        if (store_chunk(ctx->repo_dir, c_ptr, c_len, c_hash, &was_new) != 0) {
            fprintf(stderr, "cdc-snap: failed to store chunk %s\n", c_hash);
            rc = -1;
            break;
        }
        if (was_new) {
            ctx->stats->new_chunks_written++;
            ctx->stats->new_bytes_written += c_len;
        } else {
            ctx->stats->reused_chunks++;
        }
        ctx->stats->total_chunks++;
        if (fprintf(ctx->manifest, "C\t%s\t%zu\n", c_hash, c_len) < 0) rc = -1;
    }

    if (rc == 0) {
        ctx->stats->files_processed++;
        ctx->stats->logical_bytes += len;
    }
    cdc_chunk_list_free(&chunks);
    free(buf);
    return rc;
}

static int backup_walk(BackupCtx *ctx, const char *rel_dir) {
    char full_dir[PATH_BUF];
    int frc = rel_dir[0] == '\0' ? fmt_path(full_dir, sizeof(full_dir), "%s", ctx->base_dir)
                                 : fmt_path(full_dir, sizeof(full_dir), "%s/%s", ctx->base_dir, rel_dir);
    if (frc != 0) {
        fprintf(stderr, "cdc-snap: path too long under %s\n", ctx->base_dir);
        return -1;
    }

    DIR *dp = opendir(full_dir);
    if (!dp) {
        fprintf(stderr, "cdc-snap: cannot open directory %s\n", full_dir);
        return -1;
    }

    int rc = 0;
    struct dirent *ent;
    while (rc == 0 && (ent = readdir(dp)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;

        /* The manifest is line/tab based: a newline or tab in a name could forge records. */
        if (has_control_chars(ent->d_name)) {
            fprintf(stderr, "cdc-snap: warning: skipping entry with control characters in its name in %s\n",
                    full_dir);
            continue;
        }

        char child_full[PATH_BUF], child_rel[PATH_BUF];
        if (fmt_path(child_full, sizeof(child_full), "%s/%s", full_dir, ent->d_name) != 0 ||
            (rel_dir[0] == '\0' ? fmt_path(child_rel, sizeof(child_rel), "%s", ent->d_name)
                                : fmt_path(child_rel, sizeof(child_rel), "%s/%s", rel_dir, ent->d_name)) != 0) {
            fprintf(stderr, "cdc-snap: path too long (limit %d bytes) in %s\n", PATH_BUF - 1, full_dir);
            rc = -1;
            break;
        }

        /* lstat: never follow symlinks (avoids loops and escaping the source tree). */
        struct stat st;
        if (lstat(child_full, &st) != 0) {
            fprintf(stderr, "cdc-snap: cannot stat %s\n", child_full);
            rc = -1;
            break;
        }
        if (S_ISLNK(st.st_mode)) {
            fprintf(stderr, "cdc-snap: warning: skipping symlink %s\n", child_full);
            continue;
        }
        if (S_ISDIR(st.st_mode)) {
            rc = backup_walk(ctx, child_rel);
            continue;
        }
        if (!S_ISREG(st.st_mode)) {
            fprintf(stderr, "cdc-snap: warning: skipping special file %s\n", child_full);
            continue;
        }
        rc = backup_file(ctx, child_full, child_rel);
    }

    closedir(dp);
    return rc;
}

int repo_backup(const char *repo_dir, const char *src_dir, const char *snap_name, BackupStats *stats) {
    memset(stats, 0, sizeof(*stats));
    if (!is_valid_snap_name(snap_name)) return -1;
    if (repo_init(repo_dir) != 0) return -1;

    char snap_path[PATH_BUF], tmp_path[PATH_BUF];
    if (fmt_path(snap_path, sizeof(snap_path), "%s/snapshots/%s.snap", repo_dir, snap_name) != 0) return -1;
    if (fmt_path(tmp_path, sizeof(tmp_path), "%s.tmp.%ld", snap_path, (long)getpid()) != 0) return -1;

    FILE *manifest = fopen(tmp_path, "w");
    if (!manifest) return -1;

    BackupCtx ctx = {repo_dir, src_dir, manifest, stats};
    int rc = backup_walk(&ctx, "");
    if (rc == 0 && fprintf(manifest, "E\t%zu\t%zu\n", stats->files_processed, stats->total_chunks) < 0) rc = -1;
    if (rc == 0 && ferror(manifest)) rc = -1;
    if (close_durably(manifest) != 0) rc = -1;
    /* Publish the snapshot only once it is complete. */
    if (rc == 0 && rename(tmp_path, snap_path) != 0) rc = -1;
    if (rc != 0) unlink(tmp_path);
    return rc;
}

/* -------------------------------------------------------- manifest parse */

typedef struct {
    int (*on_file)(void *ctx, size_t flen, const char *hash, size_t ccount, const char *rel_path);
    int (*on_chunk)(void *ctx, const char *hash, size_t len);
    int (*on_file_end)(void *ctx);
} ManifestVisitor;

static int parse_size(const char *s, size_t *out) {
    if (*s < '0' || *s > '9') return -1;
    size_t v = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return -1;
        size_t d = (size_t)(*s - '0');
        if (v > (SIZE_MAX - d) / 10) return -1;
        v = v * 10 + d;
    }
    *out = v;
    return 0;
}

/* Split on tabs into at most max fields; the last field keeps the remainder. */
static int split_tabs(char *line, char **fields, int max) {
    int n = 0;
    char *p = line;
    while (n < max) {
        fields[n++] = p;
        if (n == max) break;
        char *tab = strchr(p, '\t');
        if (!tab) break;
        *tab = '\0';
        p = tab + 1;
    }
    return n;
}

/* Parse and structurally validate a snapshot manifest. The visitor may be
 * NULL (or have NULL callbacks) for a validation-only pass. Fails on any
 * malformed line, unsafe path, count/length mismatch, or missing end marker. */
static int parse_manifest(const char *snap_path, const ManifestVisitor *v, void *ctx) {
    FILE *fp = fopen(snap_path, "r");
    if (!fp) return -1;

    char line[LINE_BUF];
    int rc = 0, in_file = 0, seen_end = 0;
    size_t f_len = 0, f_ccount = 0, f_chunks = 0, f_bytes = 0;
    size_t total_files = 0, total_chunks = 0;

    while (rc == 0 && fgets(line, sizeof(line), fp) != NULL) {
        size_t l = strlen(line);
        if (l == 0 || line[l - 1] != '\n' || seen_end) { rc = -1; break; }
        line[l - 1] = '\0';

        char *f[5];
        if (line[0] == 'F' && line[1] == '\t') {
            if (in_file) {
                if (f_chunks != f_ccount || f_bytes != f_len) { rc = -1; break; }
                if (v && v->on_file_end && v->on_file_end(ctx) != 0) { rc = -1; break; }
            }
            if (split_tabs(line, f, 5) != 5 || parse_size(f[1], &f_len) != 0 || !is_hex64(f[2]) ||
                parse_size(f[3], &f_ccount) != 0 || !is_safe_rel_path(f[4]) || strlen(f[4]) >= PATH_BUF) {
                rc = -1;
                break;
            }
            in_file = 1;
            f_chunks = 0;
            f_bytes = 0;
            total_files++;
            if (v && v->on_file && v->on_file(ctx, f_len, f[2], f_ccount, f[4]) != 0) rc = -1;
        } else if (line[0] == 'C' && line[1] == '\t') {
            size_t c_len = 0;
            if (!in_file || split_tabs(line, f, 3) != 3 || !is_hex64(f[1]) || parse_size(f[2], &c_len) != 0 ||
                f_chunks >= f_ccount || c_len > f_len - f_bytes) {
                rc = -1;
                break;
            }
            f_chunks++;
            f_bytes += c_len;
            total_chunks++;
            if (v && v->on_chunk && v->on_chunk(ctx, f[1], c_len) != 0) rc = -1;
        } else if (line[0] == 'E' && line[1] == '\t') {
            size_t e_files = 0, e_chunks = 0;
            if (in_file) {
                if (f_chunks != f_ccount || f_bytes != f_len) { rc = -1; break; }
                if (v && v->on_file_end && v->on_file_end(ctx) != 0) { rc = -1; break; }
                in_file = 0;
            }
            if (split_tabs(line, f, 3) != 3 || parse_size(f[1], &e_files) != 0 ||
                parse_size(f[2], &e_chunks) != 0 || e_files != total_files || e_chunks != total_chunks) {
                rc = -1;
                break;
            }
            seen_end = 1;
        } else {
            rc = -1;
        }
    }

    if (ferror(fp) || !seen_end) rc = -1;
    fclose(fp);
    return rc;
}

/* --------------------------------------------------------------- restore */

typedef struct {
    const char *repo_dir;
    const char *dest_dir;
    FILE *out_fp;
    char tmp_path[PATH_BUF];
    char final_path[PATH_BUF];
    char expected_hash[SHA256_HEX_SIZE];
    Sha256Ctx sha;
    size_t files_restored;
} RestoreCtx;

static int restore_on_file(void *vctx, size_t flen, const char *hash, size_t ccount, const char *rel_path) {
    RestoreCtx *ctx = vctx;
    (void)flen;
    (void)ccount;
    if (fmt_path(ctx->final_path, sizeof(ctx->final_path), "%s/%s", ctx->dest_dir, rel_path) != 0 ||
        fmt_path(ctx->tmp_path, sizeof(ctx->tmp_path), "%s.cdc-partial", ctx->final_path) != 0) {
        fprintf(stderr, "cdc-snap: restore path too long for %s\n", rel_path);
        return -1;
    }
    char parent[PATH_BUF];
    memcpy(parent, ctx->final_path, sizeof(parent));
    char *slash = strrchr(parent, '/');
    if (slash) {
        *slash = '\0';
        if (mkdir_p(parent) != 0) return -1;
    }
    ctx->out_fp = fopen(ctx->tmp_path, "wb");
    if (!ctx->out_fp) return -1;
    memcpy(ctx->expected_hash, hash, SHA256_HEX_SIZE);
    sha256_init(&ctx->sha);
    return 0;
}

static int restore_on_chunk(void *vctx, const char *hash, size_t len) {
    RestoreCtx *ctx = vctx;
    char chunk_path[PATH_BUF];
    if (fmt_path(chunk_path, sizeof(chunk_path), "%s/chunks/%s", ctx->repo_dir, hash) != 0) return -1;
    uint8_t *cbuf = NULL;
    size_t actual_len = 0;
    if (read_entire_file(chunk_path, &cbuf, &actual_len) != 0) {
        fprintf(stderr, "cdc-snap: missing chunk %s\n", hash);
        return -1;
    }
    int rc = 0;
    if (actual_len != len) {
        rc = -1;
    } else if (len > 0) {
        if (fwrite(cbuf, 1, len, ctx->out_fp) != len) rc = -1;
        sha256_update(&ctx->sha, cbuf, len);
    }
    free(cbuf);
    return rc;
}

static int restore_on_file_end(void *vctx) {
    RestoreCtx *ctx = vctx;
    uint8_t digest[SHA256_DIGEST_SIZE];
    char actual_hex[SHA256_HEX_SIZE];
    sha256_final(&ctx->sha, digest);
    digest_to_hex(digest, actual_hex);

    int rc = fclose(ctx->out_fp) == 0 ? 0 : -1;
    ctx->out_fp = NULL;
    if (rc == 0 && strcmp(actual_hex, ctx->expected_hash) != 0) {
        fprintf(stderr, "cdc-snap: hash mismatch restoring %s\n", ctx->final_path);
        rc = -1;
    }
    if (rc == 0 && rename(ctx->tmp_path, ctx->final_path) != 0) rc = -1;
    if (rc != 0) {
        unlink(ctx->tmp_path);
        return -1;
    }
    ctx->files_restored++;
    return 0;
}

int repo_restore(const char *repo_dir, const char *snap_name, const char *dest_dir, size_t *files_restored) {
    *files_restored = 0;
    if (!is_valid_snap_name(snap_name)) return -1;

    char snap_path[PATH_BUF];
    if (fmt_path(snap_path, sizeof(snap_path), "%s/snapshots/%s.snap", repo_dir, snap_name) != 0) return -1;

    /* Validate the whole manifest (structure, counts, end marker) before writing anything. */
    if (parse_manifest(snap_path, NULL, NULL) != 0) {
        fprintf(stderr, "cdc-snap: snapshot %s is missing, incomplete or corrupt\n", snap_name);
        return -1;
    }
    if (mkdir_p(dest_dir) != 0) return -1;

    RestoreCtx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) return -1;
    ctx->repo_dir = repo_dir;
    ctx->dest_dir = dest_dir;
    ManifestVisitor v = {restore_on_file, restore_on_chunk, restore_on_file_end};
    int rc = parse_manifest(snap_path, &v, ctx);
    if (ctx->out_fp) {
        fclose(ctx->out_fp);
        unlink(ctx->tmp_path);
    }
    *files_restored = ctx->files_restored;
    free(ctx);
    return rc;
}

/* ---------------------------------------------------------------- verify */

typedef struct {
    char hash[SHA256_HEX_SIZE];
    size_t len;
} GoodChunk;

typedef struct {
    GoodChunk *items;
    size_t count;
    RepoStats *stats;
} VerifyCtx;

static int cmp_good_chunk(const void *a, const void *b) {
    return strcmp(((const GoodChunk *)a)->hash, ((const GoodChunk *)b)->hash);
}

static int verify_on_chunk(void *vctx, const char *hash, size_t len) {
    VerifyCtx *ctx = vctx;
    ctx->stats->referenced_chunks++;
    GoodChunk key;
    memcpy(key.hash, hash, SHA256_HEX_SIZE);
    const GoodChunk *found = ctx->count ? bsearch(&key, ctx->items, ctx->count, sizeof(GoodChunk), cmp_good_chunk)
                                        : NULL;
    if (!found || found->len != len) ctx->stats->missing_chunks++;
    return 0;
}

int repo_verify(const char *repo_dir, RepoStats *stats) {
    memset(stats, 0, sizeof(*stats));

    char snaps_dir[PATH_BUF], chunks_dir[PATH_BUF];
    if (fmt_path(snaps_dir, sizeof(snaps_dir), "%s/snapshots", repo_dir) != 0) return -1;
    if (fmt_path(chunks_dir, sizeof(chunks_dir), "%s/chunks", repo_dir) != 0) return -1;

    /* Pass 1: rehash every chunk file and remember the ones whose content matches their name. */
    VerifyCtx vctx = {NULL, 0, stats};
    size_t cap = 0;
    int rc = 0;
    DIR *cdp = opendir(chunks_dir);
    if (!cdp) return -1;
    struct dirent *ent;
    while ((ent = readdir(cdp)) != NULL) {
        /* Only 64-hex names are chunks; leftover *.tmp.* files from a crash are ignored. */
        if (!is_hex64(ent->d_name)) continue;
        char cpath[PATH_BUF];
        if (fmt_path(cpath, sizeof(cpath), "%s/%s", chunks_dir, ent->d_name) != 0) { rc = -1; break; }
        uint8_t *buf = NULL;
        size_t len = 0;
        struct stat st;
        if (lstat(cpath, &st) != 0 || !S_ISREG(st.st_mode) || read_entire_file(cpath, &buf, &len) != 0) {
            stats->corrupted_chunks++;
            continue;
        }
        char actual_hex[SHA256_HEX_SIZE];
        sha256_bytes_hex(buf, len, actual_hex);
        free(buf);
        stats->unique_chunk_files++;
        stats->physical_bytes += len;
        if (strcmp(actual_hex, ent->d_name) != 0) {
            stats->corrupted_chunks++;
            continue;
        }
        stats->verified_chunks++;
        if (vctx.count == cap) {
            size_t ncap = cap ? cap * 2 : 256;
            GoodChunk *grown = realloc(vctx.items, ncap * sizeof(GoodChunk));
            if (!grown) { rc = -1; break; }
            vctx.items = grown;
            cap = ncap;
        }
        memcpy(vctx.items[vctx.count].hash, actual_hex, SHA256_HEX_SIZE);
        vctx.items[vctx.count].len = len;
        vctx.count++;
    }
    closedir(cdp);
    if (rc != 0) { free(vctx.items); return -1; }
    if (vctx.count > 1) qsort(vctx.items, vctx.count, sizeof(GoodChunk), cmp_good_chunk);

    /* Pass 2: every snapshot must be complete and reference only present, verified chunks. */
    DIR *sdp = opendir(snaps_dir);
    if (!sdp) { free(vctx.items); return -1; }
    ManifestVisitor v = {NULL, verify_on_chunk, NULL};
    while ((ent = readdir(sdp)) != NULL) {
        if (ent->d_name[0] == '.' || !has_suffix(ent->d_name, ".snap")) continue;
        stats->snapshot_count++;
        char spath[PATH_BUF];
        if (fmt_path(spath, sizeof(spath), "%s/%s", snaps_dir, ent->d_name) != 0 ||
            parse_manifest(spath, &v, &vctx) != 0) {
            stats->invalid_snapshots++;
        }
    }
    closedir(sdp);
    free(vctx.items);

    return (stats->corrupted_chunks == 0 && stats->missing_chunks == 0 && stats->invalid_snapshots == 0) ? 0 : -1;
}
