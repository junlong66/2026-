/* gcm.h - GCM authenticated encryption interface */
#ifndef GCM_H
#define GCM_H

#include "common.h"
#include "aes.h"

void gcm_encrypt(const aes_context *aes_ctx,
                 const uint8_t *aad, size_t aad_len,
                 const uint8_t *pt, size_t pt_len,
                 const uint8_t iv[12],
                 uint8_t *ct,
                 uint8_t tag[16]);

int gcm_decrypt(const aes_context *aes_ctx,
                const uint8_t *aad, size_t aad_len,
                const uint8_t *ct, size_t ct_len,
                const uint8_t iv[12],
                uint8_t *pt,
                const uint8_t tag[16]);

void gcm_encrypt_aesni_pclmul(const aes_context *aes_ctx,
                              const uint8_t *aad, size_t aad_len,
                              const uint8_t *pt, size_t pt_len,
                              const uint8_t iv[12],
                              uint8_t *ct, uint8_t tag[16]);

int gcm_decrypt_aesni_pclmul(const aes_context *aes_ctx,
                             const uint8_t *aad, size_t aad_len,
                             const uint8_t *ct, size_t ct_len,
                             const uint8_t iv[12],
                             uint8_t *pt, const uint8_t tag[16]);

#endif
