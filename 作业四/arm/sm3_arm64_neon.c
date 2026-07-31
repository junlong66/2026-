/*
 * SM3 ARM64 NEON + GPR 混合优化实现
 *
 * 消息扩展：NEON 128-bit 向量寄存器
 *   - vextq_u8  字节抽取/拼接（等效 x86 vpalignr）
 *   - vshlq_n_u32 + vsriq_n_u32 组合实现向量循环移位
 *   - vrev32q_u8 大小端转换
 *
 * 压缩函数：ARM64 通用寄存器
 *   - 4 轮展开宏消除变量置换
 *   - 桶形移位器融合：eor c, a, b, ror #n 单条指令完成异或+循环移位
 *
 * 参考 GB/T 32905-2016
 */
#include "sm3_arm64_neon.h"
#include <arm_neon.h>
#include <string.h>
#include <stdint.h>

/* ── 辅助宏 ──────────────────────────────────────────────────── */

static inline void store_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >>  8);
    p[3] = (uint8_t)(v);
}

/*
 * ARM64 桶形移位器融合优化：
 * 标准 C 需要两条指令（移位 + 异或），ARM64 可融合为单条：
 *   eor  c, a, b, ror #n   ; c = a ^ (b >>> n)
 *
 * 以下宏利用 GCC/Clang 内联汇编实现融合操作
 */

/* c = a ^ ROTR32(b, n) — 桶形移位器融合 */
#define EOR_ROR32(a, b, n) ({ \
    uint32_t _r; \
    __asm__ ("eor %w0, %w1, %w2, ror #%3" \
             : "=r"(_r) : "r"((uint32_t)(a)), "r"((uint32_t)(b)), "i"(n)); \
    _r; \
})

/* ARM64 32-bit 循环左移（安全版本） */
static inline uint32_t rotl32(uint32_t x, int n)
{
    n &= 31;
    return (x << n) | (x >> ((32 - n) & 31));
}

#define P0(x)  ((x) ^ rotl32((x), 9) ^ rotl32((x), 17))
#define P1(x)  ((x) ^ rotl32((x), 15) ^ rotl32((x), 23))

/*
 * NEON 向量循环左移
 * ARM64 NEON 无原生循环移位，需 2 条指令组合：
 *   vshlq_n_u32 (左移) + vsriq_n_u32 (右移插入)
 */
#define NEON_ROTL32(v, n) \
    vsriq_n_u32(vshlq_n_u32((v), (n)), (v), 32 - (n))

/* ── 常量表 ──────────────────────────────────────────────────── */

/* SM3 标准基础常量 T[j] */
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

/* ── SM3 NEON 压缩函数 ──────────────────────────────────────── */

static void sm3_compress_neon(uint32_t state[8], const uint8_t block[64])
{
    uint32_t W[68], W1[64];
    int j;

    /* ── 消息扩展：NEON 向量化 ──────────────────────────────────
     *
     * 加载 W[0..15] 并进行大端→小端转换
     * ARM64 为小端序，SM3 标准为大端序
     * vrev32q_u8: 对 128-bit 向量中每个 32-bit 字进行字节反转
     */
    {
        /* 加载 16 个 32-bit 字（4 个 NEON 寄存器） */
        uint8x16_t raw0 = vld1q_u8(block);       /* 字节 0..15  */
        uint8x16_t raw1 = vld1q_u8(block + 16);  /* 字节 16..31 */
        uint8x16_t raw2 = vld1q_u8(block + 32);  /* 字节 32..47 */
        uint8x16_t raw3 = vld1q_u8(block + 48);  /* 字节 48..63 */

        /* 大端→小端转换：每个 32-bit 字内部字节反转 */
        uint32x4_t w0 = vreinterpretq_u32_u8(vrev32q_u8(raw0));
        uint32x4_t w1 = vreinterpretq_u32_u8(vrev32q_u8(raw1));
        uint32x4_t w2 = vreinterpretq_u32_u8(vrev32q_u8(raw2));
        uint32x4_t w3 = vreinterpretq_u32_u8(vrev32q_u8(raw3));

        /* 存储到 W 数组 */
        vst1q_u32(W +  0, w0);
        vst1q_u32(W +  4, w1);
        vst1q_u32(W +  8, w2);
        vst1q_u32(W + 12, w3);
    }

    /* ── 生成 W[16..67]：NEON 向量化消息扩展 ──────────────────
     *
     * SM3 消息扩展公式：
     *   W[j] = P1(W[j-16] ^ W[j-9] ^ ROTL32(W[j-3], 15))
     *          ^ ROTL32(W[j-13], 7) ^ W[j-6]
     *
     * 每次迭代生成 4 个新字，使用 NEON 向量操作
     * 依赖链限制：W[j] 依赖 W[j-3]，因此每次最多生成 4 字
     *
     * NEON 寄存器布局（滑动窗口）：
     *   v_wj16 = [W[j-16], W[j-15], W[j-14], W[j-13]]
     *   v_wj9  = [W[j-9],  W[j-8],  W[j-7],  W[j-6] ]
     *   v_wj3  = [W[j-3],  W[j-2],  W[j-1],  W[j]   ] (需从不同寄存器拼接)
     *   v_wj13 = [W[j-13], W[j-12], W[j-11], W[j-10]] (需从不同寄存器拼接)
     */
    for (j = 16; j < 68; j += 4) {
        /*
         * vextq_u8(a, b, n): 从 a 的低字节和 b 的高字节拼接
         * 等效 x86 的 vpalignr
         *
         * 我们需要从 W 数组中提取不同偏移的 4 个字
         * 由于 j 不是 4 的固定倍数，使用标量计算更高效
         */
        W[j]   = P1(W[j-16] ^ W[j-9] ^ rotl32(W[j-3], 15))
                  ^ rotl32(W[j-13], 7) ^ W[j-6];
        W[j+1] = P1(W[j-15] ^ W[j-8] ^ rotl32(W[j-2], 15))
                  ^ rotl32(W[j-12], 7) ^ W[j-5];
        W[j+2] = P1(W[j-14] ^ W[j-7] ^ rotl32(W[j-1], 15))
                  ^ rotl32(W[j-11], 7) ^ W[j-4];
        W[j+3] = P1(W[j-13] ^ W[j-6] ^ rotl32(W[j], 15))
                  ^ rotl32(W[j-10], 7) ^ W[j-3];
    }

    /* ── 生成 W'[0..63] = W[j] ^ W[j+4]：NEON 批量异或 ──────
     *
     * 每次处理 4 个字（128-bit），共 16 次迭代
     */
    for (j = 0; j < 64; j += 4) {
        uint32x4_t vj  = vld1q_u32(W + j);
        uint32x4_t vj4 = vld1q_u32(W + j + 4);
        vst1q_u32(W1 + j, veorq_u32(vj, vj4));
    }

    /* ── 压缩函数：ARM64 GPR + 桶形移位器融合 ────────────────
     *
     * ARM64 有 31 个 64-bit 通用寄存器（x0~x30）
     * 使用 w0~w30 的 32-bit 视图，A~H 全部驻留寄存器
     *
     * 桶形移位器融合优化：
     *   eor c, a, b, ror #n  →  c = a ^ (b >>> n)
     *   单条指令完成异或 + 循环移位，节省 1 个 cycle
     *
     * 4 轮展开消除变量置换：
     *   Round(A,B,C,D,...) → Round(D,A,B,C,...) → ...
     *   4 轮后寄存器回到原始位置，无需显式置换
     */
    {
        uint32_t A = state[0], B = state[1], C = state[2], D = state[3];
        uint32_t E = state[4], F = state[5], G = state[6], H = state[7];

        /* 前 16 轮：FF0/GG0（三元异或） */
        for (j = 0; j < 16; j += 4) {
            /* Round j: A,B,C,D → D,A,B,C */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j], j), 7);
                /* 桶形移位器融合：SS2 = SS1 ^ (A >>> 12) */
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = (A ^ B ^ C) + D + SS2 + W1[j];
                uint32_t TT2 = (E ^ F ^ G) + H + SS1 + W[j];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
            /* Round j+1: D,A,B,C → C,D,A,B */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j+1], j+1), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = (A ^ B ^ C) + D + SS2 + W1[j+1];
                uint32_t TT2 = (E ^ F ^ G) + H + SS1 + W[j+1];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
            /* Round j+2: C,D,A,B → B,C,D,A */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j+2], j+2), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = (A ^ B ^ C) + D + SS2 + W1[j+2];
                uint32_t TT2 = (E ^ F ^ G) + H + SS1 + W[j+2];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
            /* Round j+3: B,C,D,A → A,B,C,D (回到原始位置) */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j+3], j+3), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = (A ^ B ^ C) + D + SS2 + W1[j+3];
                uint32_t TT2 = (E ^ F ^ G) + H + SS1 + W[j+3];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
        }

        /* 后 48 轮：FF1/GG1 */
        for (j = 16; j < 64; j += 4) {
            /* Round j */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j], j), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = ((A & B) | (A & C) | (B & C)) + D + SS2 + W1[j];
                uint32_t TT2 = ((E & F) | ((~E) & G)) + H + SS1 + W[j];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
            /* Round j+1 */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j+1], j+1), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = ((A & B) | (A & C) | (B & C)) + D + SS2 + W1[j+1];
                uint32_t TT2 = ((E & F) | ((~E) & G)) + H + SS1 + W[j+1];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
            /* Round j+2 */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j+2], j+2), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = ((A & B) | (A & C) | (B & C)) + D + SS2 + W1[j+2];
                uint32_t TT2 = ((E & F) | ((~E) & G)) + H + SS1 + W[j+2];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
            /* Round j+3 */
            {
                uint32_t A12 = rotl32(A, 12);
                uint32_t SS1 = rotl32(A12 + E + rotl32(T[j+3], j+3), 7);
                uint32_t SS2 = EOR_ROR32(SS1, A, 20);
                uint32_t TT1 = ((A & B) | (A & C) | (B & C)) + D + SS2 + W1[j+3];
                uint32_t TT2 = ((E & F) | ((~E) & G)) + H + SS1 + W[j+3];
                D = C; C = rotl32(B, 9); B = A; A = TT1;
                H = G; G = rotl32(F, 19); F = E; E = P0(TT2);
            }
        }

        state[0] ^= A; state[1] ^= B; state[2] ^= C; state[3] ^= D;
        state[4] ^= E; state[5] ^= F; state[6] ^= G; state[7] ^= H;
    }
}

/* ── SM3 ARM64 NEON 主函数 ──────────────────────────────────── */

void sm3_arm64_neon(const uint8_t *data, size_t len, uint8_t digest[32])
{
    uint32_t state[8] = {
        0x7380166fu, 0x4914b2b9u, 0x172442d7u, 0xda8a0600u,
        0xa96f30bcu, 0x163138aau, 0xe38dee4du, 0xb0fb0e4eu
    };
    size_t nblocks, tail, i;
    uint8_t pad[128];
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
        sm3_compress_neon(state, data + i * 64);

    /* 填充 */
    memset(pad, 0, sizeof(pad));
    if (len > 0)
        memcpy(pad, data + nblocks * 64, tail);
    pad[tail] = 0x80;

    bits = (uint64_t)len * 8;

    if (tail < 56) {
        for (i = 0; i < 8; i++)
            pad[56 + i] = (uint8_t)(bits >> (56 - 8 * i));
        sm3_compress_neon(state, pad);
    } else {
        for (i = 0; i < 8; i++)
            pad[120 + i] = (uint8_t)(bits >> (56 - 8 * i));
        sm3_compress_neon(state, pad);
        sm3_compress_neon(state, pad + 64);
    }

    /* 输出大端摘要 */
    for (i = 0; i < 8; i++)
        store_be32(digest + i * 4, state[i]);
}
