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
    snprintf(root, sizeof(root), "/tmp/cdc_snap_test_%ld", (long)getpid());
    mkdir(root, 0755);

    char src[512], repo[512], restore1[512], restore2[512], fpath[512];
    snprintf(src, sizeof(src), "%s/src", root);
    snprintf(repo, sizeof(repo), "%s/repo", root);
    snprintf(restore1, sizeof(restore1), "%s/restore_v1", root);
    snprintf(restore2, sizeof(restore2), "%s/restore_v2", root);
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

    snprintf(fpath, sizeof(fpath), "%s/archive.bin", src);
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
    snprintf(rest_file, sizeof(rest_file), "%s/archive.bin", restore1);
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

int main(void) {
    test_sha256_nist_vectors();
    test_cdc_shift_resistance_and_dedup();
    test_backup_restore_and_verify_roundtrip();
    printf("All cdc-snapshot-c tests passed!\n");
    return 0;
}
