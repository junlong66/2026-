/* aes.h - AES-128 encryption interface (baseline / T-table / SSSE3 / AES-NI) */
#ifndef AES_H
#define AES_H

#include "common.h"

void aes_key_expand(aes_context *ctx, const uint8_t key[16]);
void aes_encrypt_block(const aes_context *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_decrypt_block(const aes_context *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_encrypt_block_ttable(const aes_context *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_encrypt_block_ssse3(const aes_context *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_encrypt_block_aesni(const aes_context *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_decrypt_block_aesni(const aes_context *ctx, const uint8_t in[16], uint8_t out[16]);
void aes_key_expand_aesni(aes_context *ctx, const uint8_t key[16]);

#endif
