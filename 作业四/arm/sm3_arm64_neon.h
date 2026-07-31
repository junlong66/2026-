#ifndef SM3_ARM64_NEON_H
#define SM3_ARM64_NEON_H

#include <stdint.h>
#include <stddef.h>

/*
 * SM3 ARM64 NEON + GPR 混合优化实现
 *
 * 消息扩展：使用 ARM64 NEON 128-bit 向量寄存器（v0~v31）
 *   - vextq_u8  进行字节抽取/拼接（等效 x86 vpalignr）
 *   - vshlq_n_u32 + vsriq_n_u32 组合实现 NEON 向量循环移位
 *   - veorq_u32 进行向量异或
 *
 * 压缩函数：使用 ARM64 通用寄存器（w0~w30）
 *   - 4 轮展开宏消除变量置换
 *   - 桶形移位器（Barrel Shifter）融合：eor c, a, b, ror #n
 *   - rev32 / __builtin_bswap32 处理大端转换
 *
 * 输出 32 字节摘要到 digest
 */
void sm3_arm64_neon(const uint8_t *data, size_t len, uint8_t digest[32]);

#endif /* SM3_ARM64_NEON_H */
