/* xts.c - IEEE P1619 XTS-AES with ciphertext stealing */
#include "xts.h"
#include "aes.h"

typedef void (*aes_block_fn)(const aes_context *, const uint8_t *, uint8_t *);

void xts_key_expand(xts_context *ctx, const uint8_t key[32]) {
    aes_key_expand(&ctx->crypt_ctx, key);
    aes_key_expand(&ctx->tweak_ctx, key+16);
}

/* XTS 将 tweak 看成 little-endian GF(2^128) 元素。 */
static void xts_tweak_next(uint8_t tweak[16]) {
    uint8_t carry=(uint8_t)(tweak[15]>>7);
    for (int i=15;i>0;i--)
        tweak[i]=(uint8_t)((tweak[i]<<1)|(tweak[i-1]>>7));
    tweak[0]=(uint8_t)(tweak[0]<<1);
    if (carry) tweak[0]^=0x87;
}

static void xex(const aes_context *ctx, aes_block_fn crypt,
                const uint8_t tweak[16], const uint8_t in[16], uint8_t out[16]) {
    uint8_t tmp[16];
    for (int i=0;i<16;i++) tmp[i]=in[i]^tweak[i];
    crypt(ctx,tmp,tmp);
    for (int i=0;i<16;i++) out[i]=tmp[i]^tweak[i];
}

static int xts_crypt(const xts_context *ctx, const uint8_t data_unit[16],
                     uint8_t *buf, size_t len, int decrypt, int aesni) {
    if (len < 16) return 0; /* XTS 不定义短于一个 AES 块的数据单元。 */
    aes_block_fn encrypt = aesni ? aes_encrypt_block_aesni : aes_encrypt_block;
    aes_block_fn decrypt_fn = aesni ? aes_decrypt_block_aesni : aes_decrypt_block;
    aes_block_fn data_crypt = decrypt ? decrypt_fn : encrypt;
    uint8_t tweak[16];
    encrypt(&ctx->tweak_ctx,data_unit,tweak);

    size_t full_blocks=len/16;
    size_t tail=len%16;
    size_t normal_blocks=full_blocks-(tail?1:0);
    for (size_t block=0;block<normal_blocks;block++) {
        xex(&ctx->crypt_ctx,data_crypt,tweak,buf+block*16,buf+block*16);
        xts_tweak_next(tweak);
    }
    if (!tail) return 1;

    uint8_t next_tweak[16], first[16], second[16];
    memcpy(next_tweak,tweak,16);
    xts_tweak_next(next_tweak);
    uint8_t *last_full=buf+normal_blocks*16;
    uint8_t *partial=last_full+16;

    if (!decrypt) {
        /* CC = XEX(P_m, T_m); C_* = MSB_tail(CC). */
        xex(&ctx->crypt_ctx,encrypt,tweak,last_full,first);
        memcpy(second,partial,tail);
        memcpy(second+tail,first+tail,16-tail);
        memcpy(partial,first,tail);
        xex(&ctx->crypt_ctx,encrypt,next_tweak,second,last_full);
    } else {
        /* PP = XEX^-1(C_m, T_{m+1}); rebuild CC from C_* || PP[tail:]. */
        xex(&ctx->crypt_ctx,decrypt_fn,next_tweak,last_full,first);
        memcpy(second,partial,tail);
        memcpy(second+tail,first+tail,16-tail);
        memcpy(partial,first,tail);
        xex(&ctx->crypt_ctx,decrypt_fn,tweak,second,last_full);
    }
    return 1;
}

int xts_encrypt(const xts_context *ctx, const uint8_t data_unit[16],
                uint8_t *buf, size_t len) {
    return xts_crypt(ctx,data_unit,buf,len,0,0);
}

int xts_decrypt(const xts_context *ctx, const uint8_t data_unit[16],
                uint8_t *buf, size_t len) {
    return xts_crypt(ctx,data_unit,buf,len,1,0);
}

int xts_encrypt_aesni(const xts_context *ctx, const uint8_t data_unit[16],
                      uint8_t *buf, size_t len) {
    return xts_crypt(ctx,data_unit,buf,len,0,1);
}

int xts_decrypt_aesni(const xts_context *ctx, const uint8_t data_unit[16],
                      uint8_t *buf, size_t len) {
    return xts_crypt(ctx,data_unit,buf,len,1,1);
}
