#ifndef CDC_CHUNKER_H
#define CDC_CHUNKER_H

#include <stddef.h>
#include <stdint.h>

#define CDC_MIN_CHUNK 2048u
#define CDC_AVG_CHUNK 8192u
#define CDC_MAX_CHUNK 32768u

typedef struct {
    size_t offset;
    size_t length;
} CdcChunkSlice;

typedef struct {
    CdcChunkSlice *items;
    size_t count;
    size_t capacity;
} CdcChunkList;

int cdc_split_buffer(const uint8_t *buf, size_t len, CdcChunkList *out);
void cdc_chunk_list_free(CdcChunkList *list);

#endif
