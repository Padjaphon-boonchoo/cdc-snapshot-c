#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cdc.h"
#include "sha256.h"
#include "store.h"

/* Checked snprintf: aborts the test on truncation (and keeps gcc -Wformat-truncation quiet). */
#define FMT(buf, ...)                                              \
    do {                                                           \
        int fmt_n_ = snprintf((buf), sizeof(buf), __VA_ARGS__);    \
        assert(fmt_n_ >= 0 && (size_t)fmt_n_ < sizeof(buf));       \
        (void)fmt_n_;                                              \
    } while (0)

static void test_sha256_nist_vectors(void) {
    char hex[SHA256_HEX_SIZE];
    sha256_bytes_hex((const uint8_t *)"abc", 3, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    sha256_bytes_hex((const uint8_t *)"", 0, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);
}

static void test_cdc_shift_resistance_and_dedup(void) {
    /* Create deterministic 96 KiB pseudo-random buffer */
    size_t len = 96u * 1024u;
    uint8_t *buf_v1 = malloc(len);
    assert(buf_v1 != NULL);
    uint32_t state = 0x12345678u;
    for (size_t i = 0; i < len; ++i) {
        state = state * 1664525u + 1013904223u;
        buf_v1[i] = (uint8_t)(state >> 24);
    }

    /* Prepend 512 bytes in v2 -> fixed-size chunking would have 0% reuse; CDC must reuse > 70% */
    size_t insert_len = 512u;
    uint8_t *buf_v2 = malloc(len + insert_len);
    assert(buf_v2 != NULL);
    memset(buf_v2, 0xAB, insert_len);
    memcpy(buf_v2 + insert_len, buf_v1, len);

    CdcChunkList c1, c2;
    assert(cdc_split_buffer(buf_v1, len, &c1) == 0);
    assert(cdc_split_buffer(buf_v2, len + insert_len, &c2) == 0);
    assert(c1.count >= 3 && c2.count >= 3);

    size_t reused = 0;
    for (size_t j = 0; j < c2.count; ++j) {
        char h2[SHA256_HEX_SIZE];
        sha256_bytes_hex(buf_v2 + c2.items[j].offset, c2.items[j].length, h2);
        for (size_t i = 0; i < c1.count; ++i) {
            char h1[SHA256_HEX_SIZE];
            sha256_bytes_hex(buf_v1 + c1.items[i].offset, c1.items[i].length, h1);
            if (strcmp(h1, h2) == 0) {
                reused++;
                break;
            }
        }
    }
    /* Majority of chunks after the prepended header keep identical boundaries */
    assert(reused * 100 / c2.count >= 70);

    cdc_chunk_list_free(&c1);
    cdc_chunk_list_free(&c2);
    free(buf_v1);
    free(buf_v2);
}

static void test_backup_restore_and_verify_roundtrip(void) {
    char root[256];
    FMT(root, "/tmp/cdc_snap_test_%ld", (long)getpid());
    mkdir(root, 0755);

    char src[512], repo[512], restore1[512], restore2[512], fpath[512];
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(restore1, "%s/restore_v1", root);
    FMT(restore2, "%s/restore_v2", root);
    assert(mkdir(src, 0755) == 0);

    /* Write 80 KiB file for v1 */
    size_t len = 80u * 1024u;
    uint8_t *data = malloc(len);
    assert(data != NULL);
    uint32_t s = 0xCAFEBABEu;
    for (size_t i = 0; i < len; ++i) {
        s = s * 1664525u + 1013904223u;
        data[i] = (uint8_t)(s >> 24);
    }

    FMT(fpath, "%s/archive.bin", src);
    FILE *fp = fopen(fpath, "wb");
    assert(fp != NULL);
    assert(fwrite(data, 1, len, fp) == len);
    fclose(fp);

    BackupStats st1;
    assert(repo_backup(repo, src, "snap_v1", &st1) == 0);
    assert(st1.files_processed == 1);
    assert(st1.new_chunks_written == st1.total_chunks);

    /* Prepend 300 bytes in v2 -> verify incremental chunk reuse */
    fp = fopen(fpath, "wb");
    assert(fp != NULL);
    uint8_t prefix[300];
    memset(prefix, 0x55, sizeof(prefix));
    assert(fwrite(prefix, 1, sizeof(prefix), fp) == sizeof(prefix));
    assert(fwrite(data, 1, len, fp) == len);
    fclose(fp);

    BackupStats st2;
    assert(repo_backup(repo, src, "snap_v2", &st2) == 0);
    assert(st2.reused_chunks > 0);
    assert(st2.new_bytes_written < st2.logical_bytes);

    /* Restore snap_v1 and compare byte-for-byte */
    size_t restored = 0;
    assert(repo_restore(repo, "snap_v1", restore1, &restored) == 0);
    assert(restored == 1);

    char rest_file[512];
    FMT(rest_file, "%s/archive.bin", restore1);
    fp = fopen(rest_file, "rb");
    assert(fp != NULL);
    uint8_t *got = malloc(len);
    assert(got != NULL);
    assert(fread(got, 1, len, fp) == len);
    fclose(fp);
    assert(memcmp(got, data, len) == 0);

    RepoStats rstats;
    assert(repo_verify(repo, &rstats) == 0);
    assert(rstats.snapshot_count == 2);
    assert(rstats.corrupted_chunks == 0);

    free(got);
    free(data);
}

/* ------------------------------------------------------------ helpers */

static void write_file(const char *path, const void *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    assert(fp != NULL);
    if (len > 0) assert(fwrite(data, 1, len, fp) == len);
    assert(fclose(fp) == 0);
}

static int file_exists(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0;
}

static void rm_rf(const char *path) {
    char cmd[1200];
    FMT(cmd, "rm -rf '%s'", path);
    int rc = system(cmd);
    assert(rc == 0);
}

/* Fresh scratch dir with src/ inside; returns root in out. */
static void make_root(char *out, size_t cap, const char *tag) {
    int n = snprintf(out, cap, "/tmp/cdc_snap_%s_%ld", tag, (long)getpid());
    assert(n > 0 && (size_t)n < cap);
    rm_rf(out);
    assert(mkdir(out, 0755) == 0);
    char src[512];
    FMT(src, "%s/src", out);
    assert(mkdir(src, 0755) == 0);
}

/* Regression: symlinks must not be followed (loops, files outside the source tree). */
static void test_symlinks_are_skipped(void) {
    char root[256], src[512], repo[512], outside[512], p[512];
    make_root(root, sizeof(root), "symlink");
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(outside, "%s/outside_secret.txt", root);
    write_file(outside, "secret", 6);
    FMT(p, "%s/real.txt", src);
    write_file(p, "hello", 5);
    FMT(p, "%s/loop", src);
    assert(symlink(src, p) == 0);          /* directory loop */
    FMT(p, "%s/escape.txt", src);
    assert(symlink(outside, p) == 0);      /* points outside src */

    BackupStats st;
    assert(repo_backup(repo, src, "s", &st) == 0);
    assert(st.files_processed == 1);
    rm_rf(root);
}

/* Regression: names containing ".." that are not a ".." component are legal. */
static void test_dotdot_in_name_restores(void) {
    char root[256], src[512], repo[512], dest[512], p[512];
    make_root(root, sizeof(root), "dotdot");
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(dest, "%s/dest", root);
    FMT(p, "%s/v1..2.txt", src);
    write_file(p, "abc", 3);
    FMT(p, "%s/empty", src);
    write_file(p, "", 0);

    BackupStats st;
    assert(repo_backup(repo, src, "s", &st) == 0);
    size_t restored = 0;
    assert(repo_restore(repo, "s", dest, &restored) == 0);
    assert(restored == 2);
    FMT(p, "%s/v1..2.txt", dest);
    assert(file_exists(p));
    rm_rf(root);
}

/* Regression: a newline in a file name must not forge manifest records. */
static void test_control_char_names_skipped(void) {
    char root[256], src[512], repo[512], dest[512], p[512];
    make_root(root, sizeof(root), "ctrl");
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(dest, "%s/dest", root);
    FMT(p, "%s/ok.txt", src);
    write_file(p, "fine", 4);
    FMT(p, "%s/evil\nF\t0\tdeadbeef\t0\tpwned", src);
    write_file(p, "x", 1);

    BackupStats st;
    assert(repo_backup(repo, src, "s", &st) == 0);
    assert(st.files_processed == 1);
    size_t restored = 0;
    assert(repo_restore(repo, "s", dest, &restored) == 0);
    assert(restored == 1);
    RepoStats rs;
    assert(repo_verify(repo, &rs) == 0);
    rm_rf(root);
}

/* Regression: a truncated chunk left by a crash must be rewritten, not reused. */
static void test_truncated_chunk_rewritten(void) {
    char root[256], src[512], repo[512], p[512], chunks[512];
    make_root(root, sizeof(root), "trunc");
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(p, "%s/a.txt", src);
    write_file(p, "some chunk content", 18);

    BackupStats st;
    assert(repo_backup(repo, src, "s1", &st) == 0);
    assert(st.new_chunks_written == 1);

    /* Simulate the crash: truncate the chunk, and leave a stray temp file. */
    char hex[SHA256_HEX_SIZE];
    sha256_bytes_hex((const uint8_t *)"some chunk content", 18, hex);
    FMT(chunks, "%s/chunks/%s", repo, hex);
    assert(truncate(chunks, 4) == 0);
    FMT(p, "%s/chunks/%s.tmp.999", repo, hex);
    write_file(p, "junk", 4);

    RepoStats rs;
    assert(repo_verify(repo, &rs) != 0);
    assert(rs.corrupted_chunks == 1);

    assert(repo_backup(repo, src, "s2", &st) == 0);
    assert(st.new_chunks_written == 1 && st.reused_chunks == 0);
    assert(repo_verify(repo, &rs) == 0);
    assert(rs.snapshot_count == 2 && rs.verified_chunks == 1);
    rm_rf(root);
}

/* Regression: failed backups leave no snapshot; restore rejects incomplete snapshots. */
static void test_incomplete_snapshot_rejected(void) {
    char root[256], src[512], repo[512], dest[512], p[512], snap[512];
    make_root(root, sizeof(root), "incomplete");
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(dest, "%s/dest", root);

    BackupStats st;
    char missing[512];
    FMT(missing, "%s/does_not_exist", root);
    assert(repo_backup(repo, missing, "bad", &st) != 0);
    FMT(snap, "%s/snapshots/bad.snap", repo);
    assert(!file_exists(snap));

    /* Snapshot names may not escape the snapshots dir; overlong names fail cleanly. */
    assert(repo_backup(repo, src, "../x", &st) != 0);
    char longname[1100];
    memset(longname, 'n', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    assert(repo_backup(repo, src, longname, &st) != 0);

    FMT(p, "%s/a.txt", src);
    write_file(p, "hello world", 11);
    assert(repo_backup(repo, src, "good", &st) == 0);

    /* Drop the end marker -> restore and verify must fail. */
    FMT(snap, "%s/snapshots/good.snap", repo);
    char buf[4096];
    FILE *fp = fopen(snap, "rb");
    assert(fp != NULL);
    size_t n = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    assert(n > 0 && n < sizeof(buf));
    buf[n] = '\0';
    char *e = strstr(buf, "E\t");
    assert(e != NULL);
    FMT(p, "%s/snapshots/cut.snap", repo);
    write_file(p, buf, (size_t)(e - buf));

    /* A manifest with a ".." path component must be rejected. */
    char evil[4096];
    char *f_end = strchr(buf, '\n');
    assert(f_end != NULL);
    const char *rest = f_end + 1;
    char fline[512];
    memcpy(fline, buf, (size_t)(f_end - buf));
    fline[f_end - buf] = '\0';
    char *last_tab = strrchr(fline, '\t');
    assert(last_tab != NULL);
    *last_tab = '\0';
    FMT(evil, "%s\t../escape.txt\n%s", fline, rest);
    FMT(p, "%s/snapshots/evil.snap", repo);
    write_file(p, evil, strlen(evil));

    size_t restored = 0;
    assert(repo_restore(repo, "cut", dest, &restored) != 0);
    assert(restored == 0);
    assert(repo_restore(repo, "evil", dest, &restored) != 0);
    char esc[512];
    FMT(esc, "%s/escape.txt", root);
    assert(!file_exists(esc));
    assert(repo_restore(repo, "good", dest, &restored) == 0 && restored == 1);

    RepoStats rs;
    assert(repo_verify(repo, &rs) != 0);
    assert(rs.snapshot_count == 3 && rs.invalid_snapshots == 2);
    rm_rf(root);
}

/* Regression: verify must notice snapshots referencing missing chunks. */
static void test_verify_detects_missing_chunk(void) {
    char root[256], src[512], repo[512], p[512];
    make_root(root, sizeof(root), "missing");
    FMT(src, "%s/src", root);
    FMT(repo, "%s/repo", root);
    FMT(p, "%s/a.txt", src);
    write_file(p, "payload", 7);

    BackupStats st;
    assert(repo_backup(repo, src, "s", &st) == 0);
    RepoStats rs;
    assert(repo_verify(repo, &rs) == 0);
    assert(rs.referenced_chunks == 1 && rs.missing_chunks == 0);

    char hex[SHA256_HEX_SIZE];
    sha256_bytes_hex((const uint8_t *)"payload", 7, hex);
    FMT(p, "%s/chunks/%s", repo, hex);
    assert(unlink(p) == 0);
    assert(repo_verify(repo, &rs) != 0);
    assert(rs.missing_chunks == 1 && rs.corrupted_chunks == 0);
    rm_rf(root);
}

int main(void) {
    test_sha256_nist_vectors();
    test_cdc_shift_resistance_and_dedup();
    test_backup_restore_and_verify_roundtrip();
    test_symlinks_are_skipped();
    test_dotdot_in_name_restores();
    test_control_char_names_skipped();
    test_truncated_chunk_rewritten();
    test_incomplete_snapshot_rejected();
    test_verify_detects_missing_chunk();
    printf("All cdc-snapshot-c tests passed!\n");
    return 0;
}
