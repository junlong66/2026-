/* ctr.c - CTR mode: baseline / AES-NI 4-way / 8-way interleaving */
#include "ctr.h"
#include "aes.h"
#include <intrin.h>
#include <wmmintrin.h>

static uint32_t load_counter32(const uint8_t ctr[16]) {
    return ((uint32_t)ctr[12]<<24)|((uint32_t)ctr[13]<<16)|
           ((uint32_t)ctr[14]<<8)|ctr[15];
}

static void store_counter32(uint8_t ctr[16], uint32_t count) {
    ctr[12]=(uint8_t)(count>>24); ctr[13]=(uint8_t)(count>>16);
    ctr[14]=(uint8_t)(count>>8);  ctr[15]=(uint8_t)count;
}

static void ctr_add32(uint8_t ctr[16], uint32_t amount) {
    store_counter32(ctr, load_counter32(ctr) + amount);
}

static void make_counter(const uint8_t base[16], uint32_t delta, uint8_t out[16]) {
    memcpy(out, base, 16);
    ctr_add32(out, delta);
}

static void xor_one(const void *ctx, block_encrypt_fn encrypt,
                    const uint8_t counter[16], uint8_t *buf, size_t len) {
    uint8_t stream[16];
    encrypt(ctx, counter, stream);
    for (size_t i=0; i<len; i++) buf[i] ^= stream[i];
}

void ctr_encrypt(const void *ctx, block_encrypt_fn encrypt,
                 const uint8_t nonce[16], uint8_t *buf, size_t len) {
    uint8_t counter[16];
    memcpy(counter, nonce, 16);
    size_t off=0;
    while (off+16<=len) {
        xor_one(ctx, encrypt, counter, buf+off, 16);
        ctr_add32(counter, 1);
        off+=16;
    }
    if (off<len) xor_one(ctx, encrypt, counter, buf+off, len-off);
}

static void load_round_keys(const aes_context *aes, __m128i rk[11]) {
    for (int r=0; r<=10; r++)
        rk[r]=_mm_loadu_si128((const __m128i*)(aes->rk+r*16));
}

void ctr_encrypt_4way(const void *ctx, block_encrypt_fn encrypt,
                      const uint8_t nonce[16], uint8_t *buf, size_t len) {
    const aes_context *aes = (const aes_context*)ctx;
    __m128i rk[11];
    uint8_t counter[16], counters[4][16];
    load_round_keys(aes, rk);
    memcpy(counter, nonce, 16);
    size_t off=0;
    while (off+64<=len) {
        __m128i s[4];
        for (int j=0;j<4;j++) {
            make_counter(counter, (uint32_t)j, counters[j]);
            s[j]=_mm_xor_si128(_mm_loadu_si128((const __m128i*)counters[j]),rk[0]);
        }
        for (int r=1;r<10;r++)
            for (int j=0;j<4;j++) s[j]=_mm_aesenc_si128(s[j],rk[r]);
        for (int j=0;j<4;j++) {
            __m128i input=_mm_loadu_si128((const __m128i*)(buf+off+j*16));
            s[j]=_mm_aesenclast_si128(s[j],rk[10]);
            _mm_storeu_si128((__m128i*)(buf+off+j*16),_mm_xor_si128(input,s[j]));
        }
        ctr_add32(counter, 4);
        off+=64;
    }
    while (off+16<=len) {
        xor_one(ctx, encrypt, counter, buf+off, 16);
        ctr_add32(counter, 1);
        off+=16;
    }
    if (off<len) xor_one(ctx, encrypt, counter, buf+off, len-off);
}

void ctr_encrypt_8way(const void *ctx, block_encrypt_fn encrypt,
                      const uint8_t nonce[16], uint8_t *buf, size_t len) {
    const aes_context *aes = (const aes_context*)ctx;
    __m128i rk[11];
    uint8_t counter[16], counters[8][16];
    load_round_keys(aes, rk);
    memcpy(counter, nonce, 16);
    size_t off=0;
    while (off+128<=len) {
        __m128i s[8];
        for (int j=0;j<8;j++) {
            make_counter(counter, (uint32_t)j, counters[j]);
            s[j]=_mm_xor_si128(_mm_loadu_si128((const __m128i*)counters[j]),rk[0]);
        }
        for (int r=1;r<10;r++)
            for (int j=0;j<8;j++) s[j]=_mm_aesenc_si128(s[j],rk[r]);
        for (int j=0;j<8;j++) {
            __m128i input=_mm_loadu_si128((const __m128i*)(buf+off+j*16));
            s[j]=_mm_aesenclast_si128(s[j],rk[10]);
            _mm_storeu_si128((__m128i*)(buf+off+j*16),_mm_xor_si128(input,s[j]));
        }
        ctr_add32(counter, 8);
        off+=128;
    }
    while (off+16<=len) {
        xor_one(ctx, encrypt, counter, buf+off, 16);
        ctr_add32(counter, 1);
        off+=16;
    }
    if (off<len) xor_one(ctx, encrypt, counter, buf+off, len-off);
}
