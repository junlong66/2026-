/* common.h - shared types and utility functions */
#ifndef COMMON_H
#define COMMON_H

#include <stdint.h>
#include <string.h>

#define AES_BLOCK_SIZE  16
#define SM4_BLOCK_SIZE  16

typedef struct {
    uint8_t rk[176];
} aes_context;

typedef struct {
    uint32_t rk[32];
} sm4_context;

typedef void (*block_encrypt_fn)(const void *ctx, const uint8_t *in, uint8_t *out);

static inline void xor_block(uint8_t *dst, const uint8_t *a, const uint8_t *b) {
    for (int i = 0; i < 16; i++) dst[i] = a[i] ^ b[i];
}

static inline void ctr_inc(uint8_t ctr[16]) {
    for (int i = 15; i >= 0; i--) {
        if (++ctr[i]) break;
    }
}

#endif
