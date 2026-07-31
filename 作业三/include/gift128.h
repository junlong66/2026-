#ifndef GIFT128_H
#define GIFT128_H

#include <stdint.h>

#define GIFT128_BLOCK_SIZE 16
#define GIFT128_KEY_SIZE 16
#define GIFT128_ROUNDS 40

typedef struct {
    /* Round keys are kept as 32 little-endian nibbles, matching the spec. */
    uint8_t round_keys[GIFT128_ROUNDS][32];
    /* T-table fuses one nibble's SubCells and bit permutation. */
    uint32_t sp_table[32][16][4];
    uint32_t round_masks[GIFT128_ROUNDS][4];
} gift128_context;

void gift128_key_expand(gift128_context *ctx,
                        const uint8_t key[GIFT128_KEY_SIZE]);
void gift128_encrypt_block(const gift128_context *ctx,
                           const uint8_t in[GIFT128_BLOCK_SIZE],
                           uint8_t out[GIFT128_BLOCK_SIZE]);
void gift128_encrypt_block_ttable(const gift128_context *ctx,
                                  const uint8_t in[GIFT128_BLOCK_SIZE],
                                  uint8_t out[GIFT128_BLOCK_SIZE]);
void gift128_decrypt_block(const gift128_context *ctx,
                           const uint8_t in[GIFT128_BLOCK_SIZE],
                           uint8_t out[GIFT128_BLOCK_SIZE]);

#endif
