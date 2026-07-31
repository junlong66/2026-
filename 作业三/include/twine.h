#ifndef TWINE_H
#define TWINE_H

#include <stdint.h>

#define TWINE_BLOCK_SIZE 8
#define TWINE128_KEY_SIZE 16
#define TWINE_ROUNDS 36

typedef struct {
    uint8_t round_keys[TWINE_ROUNDS][8];
    /* Keyed F-function tables: S(x xor round_key). */
    uint8_t ftable[TWINE_ROUNDS][8][16];
} twine128_context;

void twine128_key_expand(twine128_context *ctx,
                         const uint8_t key[TWINE128_KEY_SIZE]);
void twine128_encrypt_block(const twine128_context *ctx,
                            const uint8_t in[TWINE_BLOCK_SIZE],
                            uint8_t out[TWINE_BLOCK_SIZE]);
void twine128_encrypt_block_ttable(const twine128_context *ctx,
                                   const uint8_t in[TWINE_BLOCK_SIZE],
                                   uint8_t out[TWINE_BLOCK_SIZE]);
void twine128_encrypt_block_ssse3(const twine128_context *ctx,
                                  const uint8_t in[TWINE_BLOCK_SIZE],
                                  uint8_t out[TWINE_BLOCK_SIZE]);
void twine128_decrypt_block(const twine128_context *ctx,
                            const uint8_t in[TWINE_BLOCK_SIZE],
                            uint8_t out[TWINE_BLOCK_SIZE]);

#endif
