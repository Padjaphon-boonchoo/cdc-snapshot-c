#ifndef CDC_SHA256_H
#define CDC_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_SIZE 32
#define SHA256_HEX_SIZE 65

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} Sha256Ctx;

void sha256_init(Sha256Ctx *ctx);
void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len);
void sha256_final(Sha256Ctx *ctx, uint8_t hash[SHA256_DIGEST_SIZE]);
void sha256_bytes_hex(const uint8_t *data, size_t len, char out_hex[SHA256_HEX_SIZE]);

#endif
