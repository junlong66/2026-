#ifndef SM3_BASELINE_H
#define SM3_BASELINE_H

#include <stdint.h>
#include <stddef.h>

/*
 * SM3 基线实现（标准 C）
 * 输出 32 字节摘要到 digest
 */
void sm3_baseline(const uint8_t *data, size_t len, uint8_t digest[32]);

#endif /* SM3_BASELINE_H */
