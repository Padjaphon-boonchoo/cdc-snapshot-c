#include "cdc.h"

#include <stdlib.h>

/* Deterministic 256-entry 32-bit Gear table (splitmix32 derived) */
static uint32_t GEAR_TABLE[256];
static int GEAR_INIT = 0;

static void init_gear_table(void) {
    if (GEAR_INIT) return;
    uint32_t x = 0x9e3779b9u;
    for (int i = 0; i < 256; ++i) {
        x += 0x9e3779b9u;
        uint32_t z = x;
        z = (z ^ (z >> 16)) * 0x85ebca6bu;
        z = (z ^ (z >> 13)) * 0xc2b2ae35u;
        GEAR_TABLE[i] = z ^ (z >> 16);
    }
    GEAR_INIT = 1;
}

static int append_slice(CdcChunkList *list, size_t offset, size_t length) {
    if (list->count == list->capacity) {
        size_t next_cap = list->capacity == 0 ? 16 : list->capacity * 2;
        CdcChunkSlice *grown = realloc(list->items, next_cap * sizeof(CdcChunkSlice));
        if (!grown) return -1;
        list->items = grown;
        list->capacity = next_cap;
    }
    list->items[list->count++] = (CdcChunkSlice){.offset = offset, .length = length};
    return 0;
}

/*
 * FastCDC-style Gear Rolling Hash chunker.
 * Uses 13-bit mask (~1/8192 average cut probability) bounded by [CDC_MIN_CHUNK, CDC_MAX_CHUNK].
 */
int cdc_split_buffer(const uint8_t *buf, size_t len, CdcChunkList *out) {
    out->items = NULL;
    out->count = 0;
    out->capacity = 0;
    if (len == 0) return 0;

    init_gear_table();
    const uint32_t mask = (uint32_t)(CDC_AVG_CHUNK - 1u);

    size_t start = 0;
    while (start < len) {
        size_t remaining = len - start;
        if (remaining <= CDC_MIN_CHUNK) {
            if (append_slice(out, start, remaining) != 0) {
                cdc_chunk_list_free(out);
                return -1;
            }
            break;
        }

        size_t max_end = start + (remaining < CDC_MAX_CHUNK ? remaining : CDC_MAX_CHUNK);
        size_t pos = start + CDC_MIN_CHUNK;
        uint32_t fp = 0;

        while (pos < max_end) {
            fp = (fp << 1) + GEAR_TABLE[buf[pos]];
            pos++;
            if ((fp & mask) == 0u) {
                break;
            }
        }

        if (append_slice(out, start, pos - start) != 0) {
            cdc_chunk_list_free(out);
            return -1;
        }
        start = pos;
    }
    return 0;
}

void cdc_chunk_list_free(CdcChunkList *list) {
    free(list->items);
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}
