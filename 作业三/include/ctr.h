/* ctr.h - CTR mode interface (baseline / 4-way / 8-way) */
#ifndef CTR_H
#define CTR_H

#include "common.h"

void ctr_encrypt(const void *ctx, block_encrypt_fn encrypt,
                 const uint8_t nonce[16], uint8_t *buf, size_t len);
void ctr_encrypt_4way(const void *ctx, block_encrypt_fn encrypt,
                      const uint8_t nonce[16], uint8_t *buf, size_t len);
void ctr_encrypt_8way(const void *ctx, block_encrypt_fn encrypt,
                      const uint8_t nonce[16], uint8_t *buf, size_t len);

#endif
