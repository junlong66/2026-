/* Correctness tests: standards vectors plus boundary/differential coverage. */
#include <stdio.h>
#include <string.h>
#include <intrin.h>
#include "aes.h"
#include "sm4.h"
#include "gift128.h"
#include "twine.h"
#include "ctr.h"
#include "gcm.h"
#include "xts.h"

static int passed=0,failed=0;

static void hex_to_bytes(const char *hex,uint8_t *bytes,size_t len) {
    for(size_t i=0;i<len;i++) {
        unsigned int value=0;
        sscanf(hex+i*2,"%02x",&value);
        bytes[i]=(uint8_t)value;
    }
}

static void check_bytes(const char *name,const uint8_t *got,const uint8_t *expected,size_t len) {
    if(memcmp(got,expected,len)==0) {
        printf("[PASS] %s\n",name);passed++;
    } else {
        printf("[FAIL] %s\n  expected: ",name);
        for(size_t i=0;i<len;i++)printf("%02x",expected[i]);
        printf("\n  got:      ");
        for(size_t i=0;i<len;i++)printf("%02x",got[i]);
        printf("\n");failed++;
    }
}

static void check_true(const char *name,int condition) {
    if(condition){printf("[PASS] %s\n",name);passed++;}
    else{printf("[FAIL] %s\n",name);failed++;}
}

static int cpu_has_aes_pclmul(void) {
    int regs[4];__cpuid(regs,1);
    return (regs[2]&(1<<25))&&(regs[2]&(1<<1));
}

static void test_aes(void) {
    uint8_t key[16],pt[16],ct[16],got[16],back[16];
    aes_context ctx;
    printf("\n=== AES-128 ===\n");
    hex_to_bytes("000102030405060708090a0b0c0d0e0f",key,16);
    hex_to_bytes("00112233445566778899aabbccddeeff",pt,16);
    hex_to_bytes("69c4e0d86a7b0430d8cdb78070b4c55a",ct,16);
    aes_key_expand(&ctx,key);
    aes_encrypt_block(&ctx,pt,got);check_bytes("baseline encrypt",got,ct,16);
    aes_encrypt_block_ttable(&ctx,pt,got);check_bytes("T-table",got,ct,16);
    aes_encrypt_block_ssse3(&ctx,pt,got);check_bytes("SSSE3 shuffle",got,ct,16);
    aes_encrypt_block_aesni(&ctx,pt,got);check_bytes("AES-NI encrypt",got,ct,16);
    aes_decrypt_block(&ctx,ct,back);check_bytes("baseline decrypt",back,pt,16);
    aes_decrypt_block_aesni(&ctx,ct,back);check_bytes("AES-NI decrypt",back,pt,16);
}

static void test_sm4(void) {
    uint8_t key[16],pt[16],ct[16],got[16];sm4_context ctx;
    printf("\n=== SM4 ===\n");
    hex_to_bytes("0123456789abcdeffedcba9876543210",key,16);
    memcpy(pt,key,16);
    hex_to_bytes("681edf34d206965e86b3e94f536e4246",ct,16);
    sm4_key_expand(&ctx,key);
    sm4_encrypt_block(&ctx,pt,got);check_bytes("baseline",got,ct,16);
    sm4_encrypt_block_ttable(&ctx,pt,got);check_bytes("T-table",got,ct,16);
    sm4_encrypt_block_ssse3(&ctx,pt,got);check_bytes("SSSE3 shuffle",got,ct,16);
    sm4_encrypt_block_gfni(&ctx,pt,got);
    check_bytes("legacy GFNI API (safe T-table fallback)",got,ct,16);
}

static void test_gift128(void) {
    static const struct {
        const char *key;
        const char *plain;
        const char *cipher;
    } vectors[] = {
        {"00000000000000000000000000000000",
         "00000000000000000000000000000000",
         "cd0bd738388ad3f668b15a36ceb6ff92"},
        {"fedcba9876543210fedcba9876543210",
         "fedcba9876543210fedcba9876543210",
         "8422241a6dbf5a9346af468409ee0152"},
        {"d0f5c59a7700d3e799028fa9f90ad837",
         "e39c141fa57dba43f08a85b6a91f86c1",
         "13ede67cbdcc3dbf400a62d6977265ea"}
    };
    uint8_t key[16],pt[16],ct[16],got[16],back[16];
    gift128_context ctx;
    printf("\n=== GIFT-128 ===\n");
    for(size_t i=0;i<sizeof(vectors)/sizeof(vectors[0]);++i) {
        hex_to_bytes(vectors[i].key,key,16);
        hex_to_bytes(vectors[i].plain,pt,16);
        hex_to_bytes(vectors[i].cipher,ct,16);
        gift128_key_expand(&ctx,key);
        gift128_encrypt_block(&ctx,pt,got);
        if(memcmp(got,ct,16)!=0){check_bytes("official vectors",got,ct,16);return;}
    gift128_encrypt_block_ttable(&ctx,pt,got);
        if(memcmp(got,ct,16)!=0){check_bytes("SubCells/permutation T-table",got,ct,16);return;}
        gift128_decrypt_block(&ctx,ct,back);
        if(memcmp(back,pt,16)!=0){check_bytes("decrypt roundtrip",back,pt,16);return;}
    }
    check_true("official vectors",1);
    check_true("SubCells/permutation T-table",1);
    check_true("decrypt roundtrip",1);
}

static void test_twine128(void) {
    uint8_t key[16],pt[8],ct[8],got[8],back[8];
    twine128_context ctx;
    printf("\n=== TWINE-128 ===\n");
    hex_to_bytes("00112233445566778899aabbccddeeff",key,16);
    hex_to_bytes("0123456789abcdef",pt,8);
    hex_to_bytes("979ff9b379b5a9b8",ct,8);
    twine128_key_expand(&ctx,key);
    twine128_encrypt_block(&ctx,pt,got);
    check_bytes("official vector",got,ct,8);
    twine128_encrypt_block_ttable(&ctx,pt,got);
    check_bytes("keyed F-table",got,ct,8);
    twine128_encrypt_block_ssse3(&ctx,pt,got);
    check_bytes("SSSE3 shuffle",got,ct,8);
    twine128_decrypt_block(&ctx,ct,back);
    check_bytes("decrypt roundtrip",back,pt,8);
}

static void test_ctr(void) {
    const size_t lengths[]={1,15,16,17,63,64,65,127,128,129,255,256,257,1024};
    uint8_t key[16],nonce[16],plain[1024],reference[1024],got[1024],back[1024];
    aes_context ctx;
    printf("\n=== CTR boundary/differential ===\n");
    hex_to_bytes("2b7e151628aed2a6abf7158809cf4f3c",key,16);
    hex_to_bytes("f0f1f2f3f4f5f6f7f8f9fafbfffffffc",nonce,16);
    aes_key_expand(&ctx,key);
    for(size_t i=0;i<sizeof(plain);i++)plain[i]=(uint8_t)(i*29+7);
    for(size_t i=0;i<sizeof(lengths)/sizeof(lengths[0]);i++) {
        size_t len=lengths[i];
        memcpy(reference,plain,len);
        ctr_encrypt(&ctx,(block_encrypt_fn)aes_encrypt_block,nonce,reference,len);
        memcpy(got,plain,len);
        ctr_encrypt_4way(&ctx,(block_encrypt_fn)aes_encrypt_block,nonce,got,len);
        if(memcmp(got,reference,len)!=0){check_true("CTR 4-way all lengths",0);return;}
        memcpy(got,plain,len);
        ctr_encrypt_8way(&ctx,(block_encrypt_fn)aes_encrypt_block,nonce,got,len);
        if(memcmp(got,reference,len)!=0){check_true("CTR 8-way all lengths",0);return;}
        memcpy(back,got,len);
        ctr_encrypt_8way(&ctx,(block_encrypt_fn)aes_encrypt_block,nonce,back,len);
        if(memcmp(back,plain,len)!=0){check_true("CTR roundtrip all lengths",0);return;}
    }
    check_true("CTR 4-way all lengths",1);
    check_true("CTR 8-way all lengths",1);
    check_true("CTR roundtrip all lengths",1);
}

static void test_gcm(void) {
    uint8_t key[16],iv[12],pt[64],expected_ct[64],expected_tag[16];
    uint8_t ct[64],tag[16],back[64],bad_tag[16];aes_context ctx;
    printf("\n=== GCM ===\n");
    hex_to_bytes("feffe9928665731c6d6a8f9467308308",key,16);
    hex_to_bytes("cafebabefacedbaddecaf888",iv,12);
    hex_to_bytes("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",pt,64);
    hex_to_bytes("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",expected_ct,64);
    hex_to_bytes("4d5c2af327cd64a62cf35abd2ba6fab4",expected_tag,16);
    aes_key_expand(&ctx,key);
    gcm_encrypt(&ctx,NULL,0,pt,64,iv,ct,tag);
    check_bytes("baseline ciphertext",ct,expected_ct,64);
    check_bytes("baseline tag",tag,expected_tag,16);
    check_true("baseline authenticated decrypt",gcm_decrypt(&ctx,NULL,0,ct,64,iv,back,tag));
    check_bytes("baseline plaintext",back,pt,64);
    memcpy(bad_tag,tag,16);bad_tag[0]^=1;memset(back,0xaa,64);
    check_true("reject modified tag",!gcm_decrypt(&ctx,NULL,0,ct,64,iv,back,bad_tag));
    {uint8_t zero[64]={0};check_bytes("no plaintext on auth failure",back,zero,64);}
    if(cpu_has_aes_pclmul()) {
        gcm_encrypt_aesni_pclmul(&ctx,NULL,0,pt,64,iv,ct,tag);
        check_bytes("AES-NI/PCLMUL ciphertext",ct,expected_ct,64);
        check_bytes("AES-NI/PCLMUL tag",tag,expected_tag,16);
        check_true("AES-NI/PCLMUL decrypt",gcm_decrypt_aesni_pclmul(
            &ctx,NULL,0,ct,64,iv,back,tag));
        check_bytes("AES-NI/PCLMUL plaintext",back,pt,64);
    } else printf("[SKIP] AES-NI/PCLMUL (CPU unsupported)\n");
}

static void test_xts(void) {
    static const struct {size_t len;const char *ciphertext;} vectors[]={
        {16,"27a7479befa1d476489f308cd4cfa6e2"},
        {17,"98004e9a1f3033e1b1f95bea5cc625f627"},
        {31,"01606c56a2f76d4182a17d291f7641af27a7479befa1d476489f308cd4cfa6"},
        {32,"27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c"},
        {47,"27a7479befa1d476489f308cd4cfa6e2fd22e76dfc6256a713c2f7b280b4976fa96e4bbe3208ff25287dd3819616e8"}
    };
    uint8_t key[32],tweak[16]={0},plain[64],buf[64],expected[64];xts_context ctx;
    printf("\n=== XTS / ciphertext stealing ===\n");
    hex_to_bytes("2718281828459045235360287471352631415926535897932384626433832795",key,32);
    xts_key_expand(&ctx,key);
    for(size_t i=0;i<sizeof(plain);i++)plain[i]=(uint8_t)i;
    check_true("reject data unit shorter than one block",!xts_encrypt(&ctx,tweak,plain,15));
    for(size_t i=0;i<sizeof(vectors)/sizeof(vectors[0]);i++) {
        size_t len=vectors[i].len;hex_to_bytes(vectors[i].ciphertext,expected,len);
        memcpy(buf,plain,len);xts_encrypt(&ctx,tweak,buf,len);
        if(memcmp(buf,expected,len)!=0){check_bytes("XTS IEEE/OpenSSL vectors",buf,expected,len);return;}
        xts_decrypt(&ctx,tweak,buf,len);
        if(memcmp(buf,plain,len)!=0){check_bytes("XTS roundtrip",buf,plain,len);return;}
        memcpy(buf,plain,len);xts_encrypt_aesni(&ctx,tweak,buf,len);
        if(memcmp(buf,expected,len)!=0){check_bytes("XTS AES-NI vectors",buf,expected,len);return;}
        xts_decrypt_aesni(&ctx,tweak,buf,len);
        if(memcmp(buf,plain,len)!=0){check_bytes("XTS AES-NI roundtrip",buf,plain,len);return;}
    }
    check_true("XTS IEEE/OpenSSL vectors",1);
    check_true("XTS roundtrip including CTS",1);
    check_true("XTS AES-NI vectors and roundtrip",1);
}

int main(void) {
    printf("=== Symmetric Cipher Correctness Tests ===\n");
    test_aes();test_sm4();test_gift128();test_twine128();
    test_ctr();test_gcm();test_xts();
    printf("\nResults: %d passed, %d failed\n",passed,failed);
    return failed?1:0;
}
