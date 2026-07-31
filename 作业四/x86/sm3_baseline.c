/*
 * SM3 基线实现 — 标准 C
 * 参考 GB/T 32905-2016
 */
#include "sm3_baseline.h"
#include <string.h>
#include <stdlib.h>

static inline uint32_t rotl32(uint32_t x, unsigned int n)
{
    n &= 31u;
    return (x << n) | (x >> ((32u - n) & 31u));
}

/* 布尔函数 */
#define FF0(x, y, z)  ((x) ^ (y) ^ (z))
#define FF1(x, y, z)  (((x) & (y)) | ((x) & (z)) | ((y) & (z)))
#define GG0(x, y, z)  ((x) ^ (y) ^ (z))
#define GG1(x, y, z)  (((x) & (y)) | ((~(x)) & (z)))

/* 置换函数 */
#define P0(x)  ((x) ^ rotl32((x), 9) ^ rotl32((x), 17))
#define P1(x)  ((x) ^ rotl32((x), 15) ^ rotl32((x), 23))

/*
 * 常量表 T[j] — SM3 标准基础常量
 * T_j = 0x79cc4519 (0<=j<=15), 0x7a879d8a (16<=j<=63)
 * 压缩公式中使用 ROTL32(T[j], j) 参与运算
 */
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

static void sm3_compress(uint32_t state[8], const uint8_t block[64])
{
    uint32_t W[68], W1[64];
    uint32_t A, B, C, D, E, F, G, H;
    uint32_t SS1, SS2, TT1, TT2;
    int j;

    /* 消息扩展：加载 W0~W15 */
    for (j = 0; j < 16; j++)
        W[j] = load_be32(block + j * 4);

    /* 生成 W16~W67 */
    for (j = 16; j < 68; j++)
        W[j] = P1(W[j-16] ^ W[j-9] ^ rotl32(W[j-3], 15))
                ^ rotl32(W[j-13], 7) ^ W[j-6];

    /* 生成 W'0~W'63 */
    for (j = 0; j < 64; j++)
        W1[j] = W[j] ^ W[j+4];

    /* 初始化工作变量 */
    A = state[0]; B = state[1]; C = state[2]; D = state[3];
    E = state[4]; F = state[5]; G = state[6]; H = state[7];

    /* 64 轮压缩 */
    for (j = 0; j < 64; j++) {
        /* SS1 = ROTL32(ROTL32(A, 12) + E + ROTL32(T[j], j), 7) */
        SS1 = rotl32(rotl32(A, 12) + E + rotl32(T[j], j), 7);
        SS2 = SS1 ^ rotl32(A, 12);
        if (j < 16) {
            TT1 = FF0(A, B, C) + D + SS2 + W1[j];
            TT2 = GG0(E, F, G) + H + SS1 + W[j];
        } else {
            TT1 = FF1(A, B, C) + D + SS2 + W1[j];
            TT2 = GG1(E, F, G) + H + SS1 + W[j];
        }
        D = C;
        C = rotl32(B, 9);
        B = A;
        A = TT1;
        H = G;
        G = rotl32(F, 19);
        F = E;
        E = P0(TT2);
    }

    state[0] ^= A; state[1] ^= B; state[2] ^= C; state[3] ^= D;
    state[4] ^= E; state[5] ^= F; state[6] ^= G; state[7] ^= H;
}

void sm3_baseline(const uint8_t *data, size_t len, uint8_t digest[32])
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

    /* 处理完整块 */
    for (i = 0; i < nblocks; i++)
        sm3_compress(state, data + i * 64);

    /* 填充 */
    memset(pad, 0, sizeof(pad));
    if (len > 0)
        memcpy(pad, data + nblocks * 64, tail);
    pad[tail] = 0x80;

    bits = (uint64_t)len * 8;

    if (tail < 56) {
        /* 附加 64 位大端比特长度 */
        for (i = 0; i < 8; i++)
            pad[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
        sm3_compress(state, pad);
    } else {
        for (i = 0; i < 8; i++)
            pad[120 + i] = (uint8_t)(bits >> (56 - 8 * i));
        sm3_compress(state, pad);
        sm3_compress(state, pad + 64);
    }

    /* 输出大端摘要 */
    for (i = 0; i < 8; i++)
        store_be32(digest + i * 4, state[i]);
}
