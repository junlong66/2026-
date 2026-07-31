/* sm4.h - SM4 encryption interface (baseline / T-table / SSSE3) */
#ifndef SM4_H
#define SM4_H

#include "common.h"

void sm4_key_expand(sm4_context *ctx, const uint8_t key[16]);
void sm4_encrypt_block(const sm4_context *ctx, const uint8_t in[16], uint8_t out[16]);
void sm4_encrypt_block_ttable(const sm4_context *ctx, const uint8_t in[16], uint8_t out[16]);
void sm4_encrypt_block_ssse3(const sm4_context *ctx, const uint8_t in[16], uint8_t out[16]);
/* 保留旧接口；当前安全回退到已验证的 T-table（见 sm4.c）。 */
void sm4_encrypt_block_gfni(const sm4_context *ctx, const uint8_t in[16], uint8_t out[16]);

#endif
