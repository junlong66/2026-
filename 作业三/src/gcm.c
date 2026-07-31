/* gcm.c - GCM baseline and AES-NI/PCLMULQDQ optimized implementation */
#include "gcm.h"
#include "aes.h"
#include <intrin.h>
#include <tmmintrin.h>
#include <wmmintrin.h>

typedef void (*gf_mul_fn)(uint8_t r[16], const uint8_t x[16], const uint8_t y[16]);
typedef void (*aes_fn)(const aes_context *, const uint8_t *, uint8_t *);

static void gf128_mul_soft(uint8_t r[16], const uint8_t x[16], const uint8_t y[16]) {
    uint8_t z[16]={0}, v[16];
    memcpy(v,y,16);
    for (int i=0;i<128;i++) {
        uint8_t bit=(uint8_t)((x[i/8]>>(7-i%8))&1);
        uint8_t mask=(uint8_t)-(int)bit;
        for(int j=0;j<16;j++) z[j]^=v[j]&mask;
        uint8_t carry=(uint8_t)(v[15]&1);
        for (int j=15;j>0;j--) v[j]=(uint8_t)((v[j]>>1)|((v[j-1]&1)<<7));
        v[0]>>=1;
        v[0]^=(uint8_t)(0xe1 & (uint8_t)-(int)carry);
    }
    memcpy(r,z,16);
}

static __m128i shift_left_128(__m128i value, int bits) {
    __m128i low=_mm_slli_epi64(value,bits);
    __m128i carry=_mm_slli_si128(_mm_srli_epi64(value,64-bits),8);
    return _mm_or_si128(low,carry);
}

static __m128i reverse_bits_in_bytes(__m128i value) {
    const __m128i table=_mm_setr_epi8(
        0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15);
    const __m128i low_mask=_mm_set1_epi8(0x0f);
    __m128i low=_mm_and_si128(value,low_mask);
    __m128i high=_mm_and_si128(_mm_srli_epi16(value,4),low_mask);
    return _mm_or_si128(
        _mm_slli_epi16(_mm_shuffle_epi8(table,low),4),
        _mm_shuffle_epi8(table,high));
}

static void gf128_mul_pclmul(uint8_t r[16], const uint8_t x[16], const uint8_t y[16]) {
    /*
     * GCM 的第一个 bit 是最低次系数；PCLMUL 的 bit 0 是最低次系数。
     * 因此仅需反转每个字节内部的 bit，不能交换 16 个字节的顺序。
     */
    __m128i a=reverse_bits_in_bytes(_mm_loadu_si128((const __m128i*)x));
    __m128i b=reverse_bits_in_bytes(_mm_loadu_si128((const __m128i*)y));
    __m128i p00=_mm_clmulepi64_si128(a,b,0x00);
    __m128i p11=_mm_clmulepi64_si128(a,b,0x11);
    __m128i cross=_mm_xor_si128(
        _mm_clmulepi64_si128(a,b,0x01),
        _mm_clmulepi64_si128(a,b,0x10));
    __m128i product_low=_mm_xor_si128(p00,_mm_slli_si128(cross,8));
    __m128i product_high=_mm_xor_si128(p11,_mm_srli_si128(cross,8));

    /* x^128 = x^7+x^2+x+1. First fold high 128 bits, then its <=7 overflow bits. */
    __m128i folded=_mm_xor_si128(
        _mm_xor_si128(product_high,shift_left_128(product_high,1)),
        _mm_xor_si128(shift_left_128(product_high,2),shift_left_128(product_high,7)));
    uint64_t high_words[2];
    _mm_storeu_si128((__m128i*)high_words,product_high);
    uint64_t q=(high_words[1]>>63)^(high_words[1]>>62)^(high_words[1]>>57);
    uint64_t q_reduced=q^(q<<1)^(q<<2)^(q<<7);
    __m128i result=_mm_xor_si128(
        _mm_xor_si128(product_low,folded),_mm_set_epi64x(0,(long long)q_reduced));
    result=reverse_bits_in_bytes(result);
    _mm_storeu_si128((__m128i*)r,result);
}

static void ghash_update(uint8_t acc[16], const uint8_t h[16],
                         const uint8_t *data, size_t len, gf_mul_fn multiply) {
    size_t off=0;
    while (off+16<=len) {
        uint8_t x[16];
        for(int i=0;i<16;i++) x[i]=acc[i]^data[off+i];
        multiply(acc,x,h);
        off+=16;
    }
    if (off<len) {
        uint8_t pad[16]={0},x[16];
        memcpy(pad,data+off,len-off);
        for(int i=0;i<16;i++) x[i]=acc[i]^pad[i];
        multiply(acc,x,h);
    }
}

static void put_u64_be(uint8_t out[8], uint64_t value) {
    for (int i=7;i>=0;i--) {
        out[i]=(uint8_t)value;
        value>>=8;
    }
}

static void gcm_xor_stream(const aes_context *ctx, aes_fn encrypt,
                           const uint8_t iv[12], const uint8_t *in,
                           uint8_t *out, size_t len) {
    for(size_t off=0;off<len;off+=16) {
        uint8_t counter[16],stream[16];
        memcpy(counter,iv,12);
        uint32_t count=(uint32_t)(off/16+2);
        counter[12]=(uint8_t)(count>>24);counter[13]=(uint8_t)(count>>16);
        counter[14]=(uint8_t)(count>>8);counter[15]=(uint8_t)count;
        encrypt(ctx,counter,stream);
        size_t block=(off+16<=len)?16:len-off;
        for(size_t i=0;i<block;i++) out[off+i]=in[off+i]^stream[i];
    }
}

static void gcm_tag(const aes_context *ctx, aes_fn encrypt, gf_mul_fn multiply,
                    const uint8_t *aad,size_t aad_len,const uint8_t *ct,size_t ct_len,
                    const uint8_t iv[12],uint8_t tag[16]) {
    uint8_t zero[16]={0},h[16],acc[16]={0},lengths[16],j0[16],encrypted_j0[16];
    encrypt(ctx,zero,h);
    ghash_update(acc,h,aad,aad_len,multiply);
    ghash_update(acc,h,ct,ct_len,multiply);
    put_u64_be(lengths,(uint64_t)aad_len*8);
    put_u64_be(lengths+8,(uint64_t)ct_len*8);
    ghash_update(acc,h,lengths,16,multiply);
    memcpy(j0,iv,12);j0[12]=0;j0[13]=0;j0[14]=0;j0[15]=1;
    encrypt(ctx,j0,encrypted_j0);
    for(int i=0;i<16;i++) tag[i]=acc[i]^encrypted_j0[i];
}

static void gcm_encrypt_impl(const aes_context *ctx,aes_fn encrypt,gf_mul_fn multiply,
                             const uint8_t *aad,size_t aad_len,const uint8_t *pt,
                             size_t pt_len,const uint8_t iv[12],uint8_t *ct,uint8_t tag[16]) {
    gcm_xor_stream(ctx,encrypt,iv,pt,ct,pt_len);
    gcm_tag(ctx,encrypt,multiply,aad,aad_len,ct,pt_len,iv,tag);
}

static int gcm_decrypt_impl(const aes_context *ctx,aes_fn encrypt,gf_mul_fn multiply,
                            const uint8_t *aad,size_t aad_len,const uint8_t *ct,
                            size_t ct_len,const uint8_t iv[12],uint8_t *pt,
                            const uint8_t tag[16]) {
    uint8_t expected[16],diff=0;
    gcm_tag(ctx,encrypt,multiply,aad,aad_len,ct,ct_len,iv,expected);
    for(int i=0;i<16;i++) diff|=(uint8_t)(expected[i]^tag[i]);
    if (diff) {
        memset(pt,0,ct_len); /* 认证失败时不释放未经认证的明文。 */
        return 0;
    }
    gcm_xor_stream(ctx,encrypt,iv,ct,pt,ct_len);
    return 1;
}

void gcm_encrypt(const aes_context *ctx,const uint8_t *aad,size_t aad_len,
                 const uint8_t *pt,size_t pt_len,const uint8_t iv[12],
                 uint8_t *ct,uint8_t tag[16]) {
    gcm_encrypt_impl(ctx,aes_encrypt_block,gf128_mul_soft,aad,aad_len,pt,pt_len,iv,ct,tag);
}

int gcm_decrypt(const aes_context *ctx,const uint8_t *aad,size_t aad_len,
                const uint8_t *ct,size_t ct_len,const uint8_t iv[12],
                uint8_t *pt,const uint8_t tag[16]) {
    return gcm_decrypt_impl(ctx,aes_encrypt_block,gf128_mul_soft,
                            aad,aad_len,ct,ct_len,iv,pt,tag);
}

void gcm_encrypt_aesni_pclmul(const aes_context *ctx,const uint8_t *aad,size_t aad_len,
                              const uint8_t *pt,size_t pt_len,const uint8_t iv[12],
                              uint8_t *ct,uint8_t tag[16]) {
    gcm_encrypt_impl(ctx,aes_encrypt_block_aesni,gf128_mul_pclmul,
                     aad,aad_len,pt,pt_len,iv,ct,tag);
}

int gcm_decrypt_aesni_pclmul(const aes_context *ctx,const uint8_t *aad,size_t aad_len,
                             const uint8_t *ct,size_t ct_len,const uint8_t iv[12],
                             uint8_t *pt,const uint8_t tag[16]) {
    return gcm_decrypt_impl(ctx,aes_encrypt_block_aesni,gf128_mul_pclmul,
                            aad,aad_len,ct,ct_len,iv,pt,tag);
}
