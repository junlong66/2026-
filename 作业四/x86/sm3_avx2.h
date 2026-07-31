#ifndef SM3_AVX2_H
#define SM3_AVX2_H

#include <stdint.h>
#include <stddef.h>

/*
 * SM3 AVX2/BMI2 + GPR 混合优化实现
 * 消息扩展使用 SIMD（vpshufb/vpalignr/vpshufd/vpxor）
 * 压缩函数使用 GPR，4 轮展开宏 + rorx
 * 输出 32 字节摘要到 digest
 */
void sm3_avx2(const uint8_t *data, size_t len, uint8_t digest[32]);

/* Hash four independent messages of the same length in parallel. */
void sm3_avx2_x4(const uint8_t *data[4], size_t len, uint8_t digest[4][32]);

#endif /* SM3_AVX2_H */
