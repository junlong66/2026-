#include "gift128.h"
#include <string.h>

static const uint8_t GIFT_SBOX[16] = {
    0x1,0xa,0x4,0xc,0x6,0xf,0x3,0x9,
    0x2,0xd,0xb,0x7,0x5,0x0,0x8,0xe
};

static const uint8_t GIFT_SBOX_INV[16] = {
    0xd,0x0,0x8,0x6,0x2,0xc,0x4,0xb,
    0xe,0x7,0x1,0xa,0x3,0x9,0xf,0x5
};

static const uint8_t GIFT_RC[GIFT128_ROUNDS] = {
    0x01,0x03,0x07,0x0f,0x1f,0x3e,0x3d,0x3b,
    0x37,0x2f,0x1e,0x3c,0x39,0x33,0x27,0x0e,
    0x1d,0x3a,0x35,0x2b,0x16,0x2c,0x18,0x30,
    0x21,0x02,0x05,0x0b,0x17,0x2e,0x1c,0x38,
    0x31,0x23,0x06,0x0d,0x1b,0x36,0x2d,0x1a
};

static const uint8_t GIFT_PERM[128] = {
      0, 33, 66, 99, 96,  1, 34, 67, 64, 97,  2, 35, 32, 65, 98,  3,
      4, 37, 70,103,100,  5, 38, 71, 68,101,  6, 39, 36, 69,102,  7,
      8, 41, 74,107,104,  9, 42, 75, 72,105, 10, 43, 40, 73,106, 11,
     12, 45, 78,111,108, 13, 46, 79, 76,109, 14, 47, 44, 77,110, 15,
     16, 49, 82,115,112, 17, 50, 83, 80,113, 18, 51, 48, 81,114, 19,
     20, 53, 86,119,116, 21, 54, 87, 84,117, 22, 55, 52, 85,118, 23,
     24, 57, 90,123,120, 25, 58, 91, 88,121, 26, 59, 56, 89,122, 27,
     28, 61, 94,127,124, 29, 62, 95, 92,125, 30, 63, 60, 93,126, 31
};

static void bytes_to_nibbles_le(const uint8_t in[16], uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        n[2 * (15 - i)] = in[i] & 0x0f;
        n[2 * (15 - i) + 1] = in[i] >> 4;
    }
}

static void nibbles_le_to_bytes(const uint8_t n[32], uint8_t out[16]) {
    for (int i = 0; i < 16; ++i)
        out[i] = (uint8_t)((n[2 * (15 - i) + 1] << 4) |
                           n[2 * (15 - i)]);
}

static void nibbles_to_words(const uint8_t n[32], uint32_t words[4]) {
    memset(words, 0, 4 * sizeof(*words));
    for (int i = 0; i < 32; ++i)
        words[i >> 3] |= (uint32_t)n[i] << (4 * (i & 7));
}

static void words_to_nibbles(const uint32_t words[4], uint8_t n[32]) {
    for (int i = 0; i < 32; ++i)
        n[i] = (uint8_t)((words[i >> 3] >> (4 * (i & 7))) & 0xf);
}

static void gift_permute(uint8_t state[32]) {
    uint8_t out[32] = {0};
    for (int bit = 0; bit < 128; ++bit) {
        uint8_t value = (state[bit >> 2] >> (bit & 3)) & 1;
        int dst = GIFT_PERM[bit];
        out[dst >> 2] |= (uint8_t)(value << (dst & 3));
    }
    memcpy(state, out, sizeof(out));
}

static void gift_permute_inv(uint8_t state[32]) {
    uint8_t out[32] = {0};
    for (int bit = 0; bit < 128; ++bit) {
        int src = GIFT_PERM[bit];
        uint8_t value = (state[src >> 2] >> (src & 3)) & 1;
        out[bit >> 2] |= (uint8_t)(value << (bit & 3));
    }
    memcpy(state, out, sizeof(out));
}

static void gift_add_round_key(uint8_t state[32],
                               const uint8_t key[32], uint8_t rc) {
    for (int i = 0; i < 32; ++i) {
        uint8_t u = (key[i >> 2] >> (i & 3)) & 1;
        uint8_t v = (key[16 + (i >> 2)] >> (i & 3)) & 1;
        state[i] ^= (uint8_t)((u << 1) | (v << 2));
    }
    for (int i = 0; i < 6; ++i)
        state[i] ^= (uint8_t)(((rc >> i) & 1) << 3);
    state[31] ^= 0x8;
}

static void gift_key_update(uint8_t key[32]) {
    uint8_t tmp[32];
    for (int i = 0; i < 32; ++i)
        tmp[i] = key[(i + 8) & 31];
    memcpy(key, tmp, 24);
    key[24] = tmp[27];
    key[25] = tmp[24];
    key[26] = tmp[25];
    key[27] = tmp[26];
    key[28] = (uint8_t)(((tmp[28] & 0xc) >> 2) |
                         ((tmp[29] & 0x3) << 2));
    key[29] = (uint8_t)(((tmp[29] & 0xc) >> 2) |
                         ((tmp[30] & 0x3) << 2));
    key[30] = (uint8_t)(((tmp[30] & 0xc) >> 2) |
                         ((tmp[31] & 0x3) << 2));
    key[31] = (uint8_t)(((tmp[31] & 0xc) >> 2) |
                         ((tmp[28] & 0x3) << 2));
}

void gift128_key_expand(gift128_context *ctx, const uint8_t key[16]) {
    uint8_t working[32];
    bytes_to_nibbles_le(key, working);
    for (int round = 0; round < GIFT128_ROUNDS; ++round) {
        memcpy(ctx->round_keys[round], working, sizeof(working));
        gift_key_update(working);
    }
    memset(ctx->sp_table, 0, sizeof(ctx->sp_table));
    for (int position = 0; position < 32; ++position) {
        for (int x = 0; x < 16; ++x) {
            uint8_t substituted = GIFT_SBOX[x];
            for (int bit = 0; bit < 4; ++bit) {
                if ((substituted >> bit) & 1) {
                    int dst = GIFT_PERM[4 * position + bit];
                    ctx->sp_table[position][x][dst >> 5] |=
                        (uint32_t)1 << (dst & 31);
                }
            }
        }
    }
    for (int round = 0; round < GIFT128_ROUNDS; ++round) {
        uint8_t mask_nibbles[32] = {0};
        gift_add_round_key(mask_nibbles, ctx->round_keys[round], GIFT_RC[round]);
        nibbles_to_words(mask_nibbles, ctx->round_masks[round]);
    }
}

void gift128_encrypt_block(const gift128_context *ctx,
                           const uint8_t in[16], uint8_t out[16]) {
    uint8_t state[32];
    bytes_to_nibbles_le(in, state);
    for (int round = 0; round < GIFT128_ROUNDS; ++round) {
        for (int i = 0; i < 32; ++i)
            state[i] = GIFT_SBOX[state[i]];
        gift_permute(state);
        gift_add_round_key(state, ctx->round_keys[round], GIFT_RC[round]);
    }
    nibbles_le_to_bytes(state, out);
}

void gift128_encrypt_block_ttable(const gift128_context *ctx,
                                  const uint8_t in[16], uint8_t out[16]) {
    uint8_t nibbles[32];
    uint32_t state[4], next[4];
    bytes_to_nibbles_le(in, nibbles);
    nibbles_to_words(nibbles, state);
    for (int round = 0; round < GIFT128_ROUNDS; ++round) {
        next[0] = 0;
        next[1] = 0;
        next[2] = 0;
        next[3] = 0;
        for (int position = 0; position < 32; ++position) {
            uint8_t x = (uint8_t)(
                (state[position >> 3] >> (4 * (position & 7))) & 0xf);
            next[0] |= ctx->sp_table[position][x][0];
            next[1] |= ctx->sp_table[position][x][1];
            next[2] |= ctx->sp_table[position][x][2];
            next[3] |= ctx->sp_table[position][x][3];
        }
        next[0] ^= ctx->round_masks[round][0];
        next[1] ^= ctx->round_masks[round][1];
        next[2] ^= ctx->round_masks[round][2];
        next[3] ^= ctx->round_masks[round][3];
        memcpy(state, next, sizeof(state));
    }
    words_to_nibbles(state, nibbles);
    nibbles_le_to_bytes(nibbles, out);
}

void gift128_decrypt_block(const gift128_context *ctx,
                           const uint8_t in[16], uint8_t out[16]) {
    uint8_t state[32];
    bytes_to_nibbles_le(in, state);
    for (int round = GIFT128_ROUNDS - 1; round >= 0; --round) {
        gift_add_round_key(state, ctx->round_keys[round], GIFT_RC[round]);
        gift_permute_inv(state);
        for (int i = 0; i < 32; ++i)
            state[i] = GIFT_SBOX_INV[state[i]];
    }
    nibbles_le_to_bytes(state, out);
}
