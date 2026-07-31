/* xts.h - XTS mode interface */
#ifndef XTS_H
#define XTS_H

#include "common.h"

typedef struct {
    aes_context crypt_ctx;
    aes_context tweak_ctx;
} xts_context;

void xts_key_expand(xts_context *ctx, const uint8_t key[32]);
int xts_encrypt(const xts_context *ctx,
                const uint8_t data_unit[16],
                uint8_t *buf, size_t len);
int xts_decrypt(const xts_context *ctx,
                const uint8_t data_unit[16],
                uint8_t *buf, size_t len);
int xts_encrypt_aesni(const xts_context *ctx,
                      const uint8_t data_unit[16],
                      uint8_t *buf, size_t len);
int xts_decrypt_aesni(const xts_context *ctx,
                      const uint8_t data_unit[16],
                      uint8_t *buf, size_t len);

#endif
