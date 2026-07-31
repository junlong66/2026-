#include "twine.h"
#include <string.h>
#include <intrin.h>

static const uint8_t TWINE_SBOX[16] = {
    0xc,0x0,0xf,0xa,0x2,0xb,0x9,0x5,
    0x8,0x3,0xd,0x7,0x1,0xe,0x6,0x4
};

static const uint8_t TWINE_PI[16] = {
    5,0,1,4,7,12,3,8,13,6,9,2,15,10,11,14
};

static const uint8_t TWINE_PI_INV[16] = {
    1,2,11,6,3,0,9,4,7,10,13,14,5,8,15,12
};

static const uint8_t TWINE_RC[TWINE_ROUNDS] = {
    0x01,0x02,0x04,0x08,0x10,0x20,0x03,0x06,0x0c,
    0x18,0x30,0x23,0x05,0x0a,0x14,0x28,0x13,0x26,
    0x0f,0x1e,0x3c,0x3b,0x35,0x29,0x11,0x22,0x07,
    0x0e,0x1c,0x38,0x33,0x25,0x09,0x12,0x24,0x0b
};

static const uint8_t TWINE_RK_INDEX[8] = {
    2,3,12,15,17,18,28,31
};

static void bytes_to_nibbles_be(const uint8_t in[8], uint8_t n[16]) {
    for (int i = 0; i < 8; ++i) {
        n[2 * i] = in[i] >> 4;
        n[2 * i + 1] = in[i] & 0xf;
    }
}

static void nibbles_be_to_bytes(const uint8_t n[16], uint8_t out[8]) {
    for (int i = 0; i < 8; ++i)
        out[i] = (uint8_t)((n[2 * i] << 4) | n[2 * i + 1]);
}

void twine128_key_expand(twine128_context *ctx, const uint8_t key[16]) {
    uint8_t wk[32];
    for (int i = 0; i < 16; ++i) {
        wk[2 * i] = key[i] >> 4;
        wk[2 * i + 1] = key[i] & 0xf;
    }
    for (int round = 0; round < TWINE_ROUNDS; ++round) {
        for (int j = 0; j < 8; ++j) {
            uint8_t rk = wk[TWINE_RK_INDEX[j]];
            ctx->round_keys[round][j] = rk;
            for (int x = 0; x < 16; ++x)
                ctx->ftable[round][j][x] = TWINE_SBOX[x ^ rk];
        }
        if (round + 1 == TWINE_ROUNDS)
            break;

        wk[1] ^= TWINE_SBOX[wk[0]];
        wk[4] ^= TWINE_SBOX[wk[16]];
        wk[23] ^= TWINE_SBOX[wk[30]];
        wk[7] ^= TWINE_RC[round] >> 3;
        wk[19] ^= TWINE_RC[round] & 0x7;

        {
            uint8_t old[32];
            memcpy(old, wk, sizeof(old));
            for (int group = 0; group < 7; ++group)
                memcpy(wk + 4 * group, old + 4 * (group + 1), 4);
            wk[28] = old[1];
            wk[29] = old[2];
            wk[30] = old[3];
            wk[31] = old[0];
        }
    }
}

static void twine_round(const uint8_t rk[8], uint8_t state[16]) {
    for (int j = 0; j < 8; ++j)
        state[2 * j + 1] ^= TWINE_SBOX[state[2 * j] ^ rk[j]];
}

static void twine_permute(uint8_t state[16]) {
    uint8_t out[16];
    for (int i = 0; i < 16; ++i)
        out[TWINE_PI[i]] = state[i];
    memcpy(state, out, sizeof(out));
}

static void twine_permute_inv(uint8_t state[16]) {
    uint8_t out[16];
    for (int i = 0; i < 16; ++i)
        out[TWINE_PI_INV[i]] = state[i];
    memcpy(state, out, sizeof(out));
}

void twine128_encrypt_block(const twine128_context *ctx,
                            const uint8_t in[8], uint8_t out[8]) {
    uint8_t state[16];
    bytes_to_nibbles_be(in, state);
    for (int round = 0; round < TWINE_ROUNDS - 1; ++round) {
        twine_round(ctx->round_keys[round], state);
        twine_permute(state);
    }
    twine_round(ctx->round_keys[TWINE_ROUNDS - 1], state);
    nibbles_be_to_bytes(state, out);
}

void twine128_encrypt_block_ttable(const twine128_context *ctx,
                                   const uint8_t in[8], uint8_t out[8]) {
    uint8_t state[16];
    bytes_to_nibbles_be(in, state);
    for (int round = 0; round < TWINE_ROUNDS; ++round) {
        for (int j = 0; j < 8; ++j)
            state[2 * j + 1] ^= ctx->ftable[round][j][state[2 * j]];
        if (round + 1 != TWINE_ROUNDS)
            twine_permute(state);
    }
    nibbles_be_to_bytes(state, out);
}

void twine128_encrypt_block_ssse3(const twine128_context *ctx,
                                  const uint8_t in[8], uint8_t out[8]) {
    static const uint8_t permutation_mask[16] = {
        1,2,11,6,3,0,9,4,7,10,13,14,5,8,15,12
    };
    uint8_t nibbles[16];
    bytes_to_nibbles_be(in, nibbles);
    __m128i state = _mm_loadu_si128((const __m128i *)nibbles);
    const __m128i sbox = _mm_setr_epi8(
        0xc,0x0,0xf,0xa,0x2,0xb,0x9,0x5,
        0x8,0x3,0xd,0x7,0x1,0xe,0x6,0x4);
    const __m128i perm = _mm_loadu_si128(
        (const __m128i *)permutation_mask);

    for (int round = 0; round < TWINE_ROUNDS; ++round) {
        __m128i rk = _mm_setr_epi8(
            (char)ctx->round_keys[round][0],0,
            (char)ctx->round_keys[round][1],0,
            (char)ctx->round_keys[round][2],0,
            (char)ctx->round_keys[round][3],0,
            (char)ctx->round_keys[round][4],0,
            (char)ctx->round_keys[round][5],0,
            (char)ctx->round_keys[round][6],0,
            (char)ctx->round_keys[round][7],0);
        __m128i sub = _mm_shuffle_epi8(sbox, _mm_xor_si128(state, rk));
        state = _mm_xor_si128(state, _mm_slli_epi16(sub, 8));
        if (round + 1 != TWINE_ROUNDS)
            state = _mm_shuffle_epi8(state, perm);
    }
    _mm_storeu_si128((__m128i *)nibbles, state);
    nibbles_be_to_bytes(nibbles, out);
}

void twine128_decrypt_block(const twine128_context *ctx,
                            const uint8_t in[8], uint8_t out[8]) {
    uint8_t state[16];
    bytes_to_nibbles_be(in, state);
    twine_round(ctx->round_keys[TWINE_ROUNDS - 1], state);
    for (int round = TWINE_ROUNDS - 2; round >= 0; --round) {
        twine_permute_inv(state);
        twine_round(ctx->round_keys[round], state);
    }
    nibbles_be_to_bytes(state, out);
}
