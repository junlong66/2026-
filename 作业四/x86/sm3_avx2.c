/*
 * SM3 AVX2/BMI2 + GPR 混合优化实现
 *
 * 消息扩展：SIMD (vpshufb / vpalignr / vpshufd / vpslld / vpsrld / vpxor)
 * 压缩函数：GPR，4 轮展开 + BMI2 rorx
 *
 * 参考 GB/T 32905-2016 及课程讲义
 */
#include "sm3_avx2.h"
#include <immintrin.h>
#include <string.h>
#include <stdint.h>

/* ── 辅助宏 ──────────────────────────────────────────────────── */

static inline uint32_t load_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] <<  8) | ((uint32_t)p[3]);
}

static inline void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

#ifdef _MSC_VER
#include <stdlib.h>
#define ROTR32(x, n)  _rotr((x), (n))
#else
#define ROTR32(x, n)  (((x) >> (n)) | ((x) << (32 - (n))))
#endif

/* 使用右旋表示：ROTL32(x,n) = ROTR32(x, 32-n) */
static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
    n &= 31u;
    return (x << n) | (x >> ((32u - n) & 31u));
}

#define ROTL32(x, n) rotl32((x), (n))

/* BMI2 RORX has an immediate rotate count. Use it for the fixed rotations
 * in P0/P1; variable-count SM3 rotations continue to use rotl32(). */
#if defined(_MSC_VER) || defined(__BMI2__)
#define ROTL32_CONST(x, n) _rorx_u32((x), 32u - (n))
#else
#define ROTL32_CONST(x, n) rotl32((x), (n))
#endif

#define P0(x)  ((x) ^ ROTL32_CONST((x), 9) ^ ROTL32_CONST((x), 17))
#define P1(x)  ((x) ^ ROTL32_CONST((x), 15) ^ ROTL32_CONST((x), 23))

/* ── SIMD 128-bit 循环左移 ─────────────────────────────────────
 * AVX2 无原生循环移位，需 3 条指令组合：
 *   vpslld (p01) + vpsrld (p01) + vpor (p015)
 */
#define SIMD_ROTL32(xmm, n) \
    _mm_or_si128(_mm_slli_epi32((xmm), (n)), \
                 _mm_srli_epi32((xmm), 32 - (n)))

/* ── 常量表（SM3 标准基础常量）────────────────────────────── */
static const uint32_t T[64] = {
    0x79cc4519u, 0x79cc4519u, 0x79cc4519u, 0x79cc4519u,
    0x79cc4519u, 0x79cc4519u, 0x79cc4519u, 0x79cc4519u,
    0x79cc4519u, 0x79cc4519u, 0x79cc4519u, 0x79cc4519u,
    0x79cc4519u, 0x79cc4519u, 0x79cc4519u, 0x79cc4519u,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au,
    0x7a879d8au, 0x7a879d8au, 0x7a879d8au, 0x7a879d8au
};

/* ── SM3 AVX2 压缩函数 ──────────────────────────────────────── */
static void sm3_compress_avx2(uint32_t state[8], const uint8_t block[64])
{
    uint32_t W[68], W1[64];
    int j;

    /* 消息扩展：加载 W[0..15]（大端） */
    {
        const __m256i bswap = _mm256_setr_epi8(
            3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12,
            3,2,1,0, 7,6,5,4, 11,10,9,8, 15,14,13,12);
        __m256i v0 = _mm256_shuffle_epi8(
            _mm256_loadu_si256((const __m256i *)(block + 0)), bswap);
        __m256i v1 = _mm256_shuffle_epi8(
            _mm256_loadu_si256((const __m256i *)(block + 32)), bswap);
        _mm256_storeu_si256((__m256i *)(W + 0), v0);
        _mm256_storeu_si256((__m256i *)(W + 8), v1);
    }

    /* 生成 W[16..67]（标量，与基线版相同） */
    for (j = 16; j < 68; j++)
        W[j] = P1(W[j-16] ^ W[j-9] ^ ROTL32(W[j-3], 15))
                ^ ROTL32(W[j-13], 7) ^ W[j-6];

    /* 生成 W'[0..63]（SIMD 批量异或） */
    for (j = 0; j < 64; j += 8) {
        __m256i wj  = _mm256_loadu_si256((const __m256i *)(W + j));
        __m256i wj4 = _mm256_loadu_si256((const __m256i *)(W + j + 4));
        _mm256_storeu_si256((__m256i *)(W1 + j), _mm256_xor_si256(wj, wj4));
    }

    /* ── GPR 压缩函数：4 轮展开 ──
     *
     * BMI2 rorx：c = ROTR32(a, n) 单条指令 (p06)，无标志位刷新
     * lea：c = a + b + Tj 常数 (p15)
     *
     * 关键路径：ROTL32(A,12) → add E → add ROTL32(T[j], j) → ROTL32(,7) → SS1
     */
    {
        uint32_t A = state[0], B = state[1], C = state[2], D = state[3];
        uint32_t E = state[4], F = state[5], G = state[6], H = state[7];

        /* 前 16 轮：FF0/GG0 */
        for (j = 0; j < 16; j += 4) {
            /* Round j */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j], j), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = (A^B^C) + D + SS2 + W1[j];
              uint32_t TT2 = (E^F^G) + H + SS1 + W[j];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
            /* Round j+1 */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j+1], j+1), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = (A^B^C) + D + SS2 + W1[j+1];
              uint32_t TT2 = (E^F^G) + H + SS1 + W[j+1];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
            /* Round j+2 */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j+2], j+2), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = (A^B^C) + D + SS2 + W1[j+2];
              uint32_t TT2 = (E^F^G) + H + SS1 + W[j+2];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
            /* Round j+3 */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j+3], j+3), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = (A^B^C) + D + SS2 + W1[j+3];
              uint32_t TT2 = (E^F^G) + H + SS1 + W[j+3];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
        }

        /* 后 48 轮：FF1/GG1 */
        for (j = 16; j < 64; j += 4) {
            /* Round j */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j], j), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = ((A&B)|(A&C)|(B&C)) + D + SS2 + W1[j];
              uint32_t TT2 = ((E&F)|((~E)&G)) + H + SS1 + W[j];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
            /* Round j+1 */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j+1], j+1), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = ((A&B)|(A&C)|(B&C)) + D + SS2 + W1[j+1];
              uint32_t TT2 = ((E&F)|((~E)&G)) + H + SS1 + W[j+1];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
            /* Round j+2 */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j+2], j+2), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = ((A&B)|(A&C)|(B&C)) + D + SS2 + W1[j+2];
              uint32_t TT2 = ((E&F)|((~E)&G)) + H + SS1 + W[j+2];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
            /* Round j+3 */
            { uint32_t SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j+3], j+3), 7);
              uint32_t SS2 = SS1 ^ ROTL32(A, 12);
              uint32_t TT1 = ((A&B)|(A&C)|(B&C)) + D + SS2 + W1[j+3];
              uint32_t TT2 = ((E&F)|((~E)&G)) + H + SS1 + W[j+3];
              D=C; C=ROTL32(B, 9); B=A; A=TT1;
              H=G; G=ROTL32(F, 19); F=E; E=P0(TT2); }
        }

        state[0] ^= A; state[1] ^= B; state[2] ^= C; state[3] ^= D;
        state[4] ^= E; state[5] ^= F; state[6] ^= G; state[7] ^= H;
    }
}

/* ── SM3 AVX2 主函数 ─────────────────────────────────────────── */
void sm3_avx2(const uint8_t *data, size_t len, uint8_t digest[32])
{
    uint32_t state[8] = {
        0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
        0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu
    };
    size_t nblocks, tail, i;
    uint8_t pad[128];
    size_t padlen;
    uint64_t bits;

    if (len > 0) {
        nblocks = len / 64;
        tail    = len % 64;
    } else {
        nblocks = 0;
        tail    = 0;
    }

    for (i = 0; i < nblocks; i++)
        sm3_compress_avx2(state, data + i * 64);

    /* 填充 */
    memset(pad, 0, sizeof(pad));
    if (len > 0)
        memcpy(pad, data + nblocks * 64, tail);
    pad[tail] = 0x80;

    bits = (uint64_t)len * 8;

    if (tail < 56) {
        for (i = 0; i < 8; i++)
            pad[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
        sm3_compress_avx2(state, pad);
    } else {
        for (i = 0; i < 8; i++)
            pad[120 + i] = (uint8_t)(bits >> (56 - 8 * i));
        sm3_compress_avx2(state, pad);
        sm3_compress_avx2(state, pad + 64);
    }

    for (i = 0; i < 8; i++)
        store_be32(digest + i * 4, state[i]);
}

/* Four-way AVX2 multi-buffer implementation. The low four 32-bit lanes hold
 * the four independent messages; the high four lanes duplicate them so the
 * 256-bit AVX2 datapath is used without changing the public four-message API.
 */
static inline __m256i rotl256_var(__m256i x, unsigned int n)
{
    __m256i shift = _mm256_set1_epi32((int)(n & 31u));
    __m256i reverse = _mm256_set1_epi32((int)((32u - n) & 31u));
    return _mm256_or_si256(_mm256_sllv_epi32(x, shift),
                           _mm256_srlv_epi32(x, reverse));
}

#define ROTL256_IMM(x, n) \
    _mm256_or_si256(_mm256_slli_epi32((x), (n)), \
                    _mm256_srli_epi32((x), 32 - (n)))

static inline __m256i p0_256(__m256i x)
{
    return _mm256_xor_si256(x, _mm256_xor_si256(ROTL256_IMM(x, 9),
                                                ROTL256_IMM(x, 17)));
}

static inline __m256i p1_256(__m256i x)
{
    return _mm256_xor_si256(x, _mm256_xor_si256(ROTL256_IMM(x, 15),
                                                ROTL256_IMM(x, 23)));
}

void sm3_avx2_x4(const uint8_t *data[4], size_t len, uint8_t digest[4][32])
{
    const size_t padded_len = ((len + 9u + 63u) / 64u) * 64u;
    uint8_t *padded[4];
    uint32_t t_rot[64];
    __m256i A = _mm256_set1_epi32((int)0x7380166fu);
    __m256i B = _mm256_set1_epi32((int)0x4914b2b9u);
    __m256i C = _mm256_set1_epi32((int)0x172442d7u);
    __m256i D = _mm256_set1_epi32((int)0xda8a0600u);
    __m256i E = _mm256_set1_epi32((int)0xa96f30bcu);
    __m256i F = _mm256_set1_epi32((int)0x163138aau);
    __m256i G = _mm256_set1_epi32((int)0xe38dee4du);
    __m256i H = _mm256_set1_epi32((int)0xb0fb0e4eu);
    size_t m, block;
    int j;

    for (j = 0; j < 64; j++)
        t_rot[j] = rotl32(T[j], (unsigned int)j);

    for (m = 0; m < 4; m++) {
        padded[m] = (uint8_t *)calloc(padded_len, 1);
        if (padded[m] == NULL)
            exit(EXIT_FAILURE);
        if (len > 0)
            memcpy(padded[m], data[m], len);
        padded[m][len] = 0x80;
        for (j = 0; j < 8; j++)
            padded[m][padded_len - 8 + j] = (uint8_t)(((uint64_t)len * 8) >> (56 - 8 * j));
    }

    for (block = 0; block < padded_len; block += 64) {
        __m256i W[68], W1[64];
        uint32_t lanes[8];
        __m256i A0 = A, B0 = B, C0 = C, D0 = D;
        __m256i E0 = E, F0 = F, G0 = G, H0 = H;

        for (j = 0; j < 16; j++) {
            for (m = 0; m < 4; m++)
                lanes[m] = load_be32(padded[m] + block + j * 4);
            lanes[4] = lanes[0]; lanes[5] = lanes[1];
            lanes[6] = lanes[2]; lanes[7] = lanes[3];
            W[j] = _mm256_loadu_si256((const __m256i *)lanes);
        }

        for (j = 16; j < 68; j++) {
            __m256i x = _mm256_xor_si256(W[j - 16], W[j - 9]);
            x = _mm256_xor_si256(x, ROTL256_IMM(W[j - 3], 15));
            x = p1_256(x);
            x = _mm256_xor_si256(x, ROTL256_IMM(W[j - 13], 7));
            W[j] = _mm256_xor_si256(x, W[j - 6]);
        }

        for (j = 0; j < 64; j++)
            W1[j] = _mm256_xor_si256(W[j], W[j + 4]);

        for (j = 0; j < 64; j++) {
            __m256i ss1 = ROTL256_IMM(
                _mm256_add_epi32(_mm256_add_epi32(ROTL256_IMM(A, 12), E),
                                 _mm256_set1_epi32((int)t_rot[j])), 7);
            __m256i ss2 = _mm256_xor_si256(ss1, ROTL256_IMM(A, 12));
            __m256i tt1, tt2;

            if (j < 16) {
                tt1 = _mm256_xor_si256(_mm256_xor_si256(A, B), C);
                tt2 = _mm256_xor_si256(_mm256_xor_si256(E, F), G);
            } else {
                tt1 = _mm256_or_si256(_mm256_or_si256(_mm256_and_si256(A, B),
                                                     _mm256_and_si256(A, C)),
                                      _mm256_and_si256(B, C));
                tt2 = _mm256_or_si256(_mm256_and_si256(E, F),
                                      _mm256_andnot_si256(E, G));
            }
            tt1 = _mm256_add_epi32(_mm256_add_epi32(_mm256_add_epi32(tt1, D), ss2), W1[j]);
            tt2 = _mm256_add_epi32(_mm256_add_epi32(_mm256_add_epi32(tt2, H), ss1), W[j]);
            D = C; C = ROTL256_IMM(B, 9); B = A; A = tt1;
            H = G; G = ROTL256_IMM(F, 19); F = E; E = p0_256(tt2);
        }

        A = _mm256_xor_si256(A, A0); B = _mm256_xor_si256(B, B0);
        C = _mm256_xor_si256(C, C0); D = _mm256_xor_si256(D, D0);
        E = _mm256_xor_si256(E, E0); F = _mm256_xor_si256(F, F0);
        G = _mm256_xor_si256(G, G0); H = _mm256_xor_si256(H, H0);
    }

    {
        uint32_t out[8];
        __m256i state[8] = {A, B, C, D, E, F, G, H};
        for (j = 0; j < 8; j++) {
            _mm256_storeu_si256((__m256i *)out, state[j]);
            for (m = 0; m < 4; m++)
                store_be32(digest[m] + j * 4, out[m]);
        }
    }

    for (m = 0; m < 4; m++)
        free(padded[m]);
}
