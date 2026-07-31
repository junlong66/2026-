/* bench_main.c - automated benchmark: AES/SM4 ECB + CTR mode */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <direct.h>
#include "bench_harness.h"
#include "aes.h"
#include "sm4.h"
#include "gift128.h"
#include "twine.h"
#include "ctr.h"
#include "gcm.h"
#include "xts.h"

typedef void (*gcm_encrypt_fn)(const aes_context*,const uint8_t*,size_t,
                               const uint8_t*,size_t,const uint8_t[12],
                               uint8_t*,uint8_t[16]);
typedef int (*xts_encrypt_fn)(const xts_context*,const uint8_t[16],uint8_t*,size_t);

static void bench_gcm_variant(FILE *fp,const char *name,gcm_encrypt_fn fn,
                              const aes_context *ctx,const size_t *sizes,
                              const int *iters,int count) {
    uint8_t iv[12]={0},tag[16];
    fprintf(fp,"  \"%s\": {\n",name);
    for(int s=0;s<count;s++) {
        uint8_t *in=(uint8_t*)calloc(sizes[s],1),*out=(uint8_t*)malloc(sizes[s]);
        for(int w=0;w<3;w++)fn(ctx,NULL,0,in,sizes[s],iv,out,tag);
        _mm_lfence();uint64_t start=__rdtsc();_mm_lfence();
        for(int it=0;it<iters[s];it++)fn(ctx,NULL,0,in,sizes[s],iv,out,tag);
        _mm_lfence();uint64_t end=__rdtsc();_mm_lfence();
        double cpb=(double)(end-start)/((double)iters[s]*sizes[s]);
        printf("  %-18s [%6zu B]: %8.2f CPB\n",name,sizes[s],cpb);
        fprintf(fp,"%s    \"%zu\": {\"cpb\": %.4f}\n",s?",":"",sizes[s],cpb);
        free(in);free(out);
    }
    fprintf(fp,"  }");
}

static void bench_xts_variant(FILE *fp,const char *name,xts_encrypt_fn fn,
                              const xts_context *ctx,const size_t *sizes,
                              const int *iters,int count) {
    uint8_t tweak[16]={0};
    fprintf(fp,"  \"%s\": {\n",name);
    for(int s=0;s<count;s++) {
        uint8_t *buf=(uint8_t*)calloc(sizes[s],1);
        for(int w=0;w<3;w++)fn(ctx,tweak,buf,sizes[s]);
        _mm_lfence();uint64_t start=__rdtsc();_mm_lfence();
        for(int it=0;it<iters[s];it++)fn(ctx,tweak,buf,sizes[s]);
        _mm_lfence();uint64_t end=__rdtsc();_mm_lfence();
        double cpb=(double)(end-start)/((double)iters[s]*sizes[s]);
        printf("  %-18s [%6zu B]: %8.2f CPB\n",name,sizes[s],cpb);
        fprintf(fp,"%s    \"%zu\": {\"cpb\": %.4f}\n",s?",":"",sizes[s],cpb);
        free(buf);
    }
    fprintf(fp,"  }");
}

int main(void) {
    bench_init();
    printf("=== Cipher Optimization Benchmark ===\n\n");
    size_t sizes[] = {64, 256, 1024, 8192, 65536};
    int iters[] = {100000, 50000, 10000, 2000, 200};
    int lightweight_iters[] = {5000, 2500, 1000, 200, 20};
    int nsizes = 5;
    uint8_t aes_key[16] = {0x2b,0x7e,0x15,0x16,0x28,0xae,0xd2,0xa6,0xab,0xf7,0x15,0x88,0x09,0xcf,0x4f,0x3c};
    aes_context aes_ctx;
    aes_key_expand(&aes_ctx, aes_key);
    uint8_t sm4_key[16] = {0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,0x76,0x54,0x32,0x10};
    sm4_context sm4_ctx;
    sm4_key_expand(&sm4_ctx, sm4_key);
    gift128_context gift_ctx;
    gift128_key_expand(&gift_ctx, aes_key);
    twine128_context twine_ctx;
    twine128_key_expand(&twine_ctx, aes_key);
    _mkdir("docs");
    FILE *fp = fopen("docs/benchmark_results.json", "w");
    if (!fp) { fprintf(stderr, "Cannot open output file\n"); return 1; }
    fprintf(fp, "{\n");
    printf("--- AES-128 ECB ---\n");
    for (int v = 0; v < 4; v++) {
        const char *variant[] = {"baseline", "ttable", "ssse3", "aesni"};
        block_encrypt_fn fn;
        aes_context aes_ni_ctx;
        switch (v) {
            case 0: fn = (block_encrypt_fn)aes_encrypt_block; break;
            case 1: fn = (block_encrypt_fn)aes_encrypt_block_ttable; break;
            case 2: fn = (block_encrypt_fn)aes_encrypt_block_ssse3; break;
            case 3: aes_key_expand_aesni(&aes_ni_ctx, aes_key); fn = (block_encrypt_fn)aes_encrypt_block_aesni; break;
            default: fn = NULL;
        }
        const void *ctx_ptr = (v == 3) ? (void*)&aes_ni_ctx : (void*)&aes_ctx;
        fprintf(fp, "  \"aes_128_%s\": {\n", variant[v]);
        int first_size = 1;
        for (int s = 0; s < nsizes; s++) {
            bench_result_t r = bench_run_ecb(ctx_ptr, fn, sizes[s], iters[s]);
            printf("  %s [%6zu B]: %8.2f CPB, %8.2f MB/s\n", variant[v], sizes[s], r.cpb, r.mbps);
            fprintf(fp, "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f, \"cycles\": %llu, \"bytes\": %llu}\n",
                    first_size ? "" : ",", sizes[s], r.cpb, r.mbps, (unsigned long long)r.cycles, (unsigned long long)r.bytes);
            first_size = 0;
        }
        fprintf(fp, "  },\n");
    }
    printf("\n--- SM4 ECB ---\n");
    for (int v = 0; v < 4; v++) {
        const char *variant[] = {"baseline", "ttable", "ssse3", "gfni_safe_fallback"};
        block_encrypt_fn fn;
        switch (v) {
            case 0: fn = (block_encrypt_fn)sm4_encrypt_block; break;
            case 1: fn = (block_encrypt_fn)sm4_encrypt_block_ttable; break;
            case 2: fn = (block_encrypt_fn)sm4_encrypt_block_ssse3; break;
            case 3: fn = (block_encrypt_fn)sm4_encrypt_block_gfni; break;
            default: fn = NULL;
        }
        fprintf(fp, "  \"sm4_%s\": {\n", variant[v]);
        int first_size = 1;
        for (int s = 0; s < nsizes; s++) {
            bench_result_t r = bench_run_ecb(&sm4_ctx, fn, sizes[s], iters[s]);
            printf("  %s [%6zu B]: %8.2f CPB, %8.2f MB/s\n", variant[v], sizes[s], r.cpb, r.mbps);
            fprintf(fp, "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f, \"cycles\": %llu, \"bytes\": %llu}\n",
                    first_size ? "" : ",", sizes[s], r.cpb, r.mbps, (unsigned long long)r.cycles, (unsigned long long)r.bytes);
            first_size = 0;
        }
        fprintf(fp, "  },\n");
    }
    printf("\n--- GIFT-128 ECB ---\n");
    for (int v = 0; v < 2; v++) {
        const char *variant[] = {"baseline", "subperm_ttable"};
        block_encrypt_fn fn = v == 0
            ? (block_encrypt_fn)gift128_encrypt_block
            : (block_encrypt_fn)gift128_encrypt_block_ttable;
        fprintf(fp, "  \"gift128_%s\": {\n", variant[v]);
        for (int s = 0; s < nsizes; s++) {
            bench_result_t r = bench_run_ecb_sized(
                &gift_ctx, fn, GIFT128_BLOCK_SIZE, sizes[s],
                lightweight_iters[s]);
            printf("  %s [%6zu B]: %8.2f CPB, %8.2f MB/s\n",
                   variant[v], sizes[s], r.cpb, r.mbps);
            fprintf(fp,
                    "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f}\n",
                    s ? "," : "", sizes[s], r.cpb, r.mbps);
        }
        fprintf(fp, "  },\n");
    }
    printf("\n--- TWINE-128 ECB ---\n");
    for (int v = 0; v < 3; v++) {
        const char *variant[] = {"baseline", "keyed_f_table", "ssse3_shuffle"};
        block_encrypt_fn fn = v == 0
            ? (block_encrypt_fn)twine128_encrypt_block
            : (v == 1
                ? (block_encrypt_fn)twine128_encrypt_block_ttable
                : (block_encrypt_fn)twine128_encrypt_block_ssse3);
        fprintf(fp, "  \"twine128_%s\": {\n", variant[v]);
        for (int s = 0; s < nsizes; s++) {
            bench_result_t r = bench_run_ecb_sized(
                &twine_ctx, fn, TWINE_BLOCK_SIZE, sizes[s],
                lightweight_iters[s]);
            printf("  %s [%6zu B]: %8.2f CPB, %8.2f MB/s\n",
                   variant[v], sizes[s], r.cpb, r.mbps);
            fprintf(fp,
                    "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f}\n",
                    s ? "," : "", sizes[s], r.cpb, r.mbps);
        }
        fprintf(fp, "  },\n");
    }
    printf("\n--- AES-128 CTR Mode ---\n");
    uint8_t nonce[16] = {0};
    {   fprintf(fp, "  \"ctr_aes128_baseline\": {\n");
        int first_size = 1;
        for (int s = 0; s < nsizes; s++) {
            uint8_t *buf = (uint8_t*)malloc(sizes[s]); memset(buf, 0, sizes[s]);
            for (int w = 0; w < 3; w++) ctr_encrypt(&aes_ctx, (block_encrypt_fn)aes_encrypt_block, nonce, buf, sizes[s]);
            _mm_lfence(); uint64_t start = __rdtsc(); _mm_lfence();
            for (int it = 0; it < iters[s]; it++) ctr_encrypt(&aes_ctx, (block_encrypt_fn)aes_encrypt_block, nonce, buf, sizes[s]);
            _mm_lfence(); uint64_t end = __rdtsc(); _mm_lfence();
            double cpb = (double)(end - start) / ((double)iters[s] * sizes[s]);
            double mbps = (double)((size_t)iters[s] * sizes[s]) / ((double)(end - start) / 3.5e9) / (1024.0*1024.0);
            printf("  CTR baseline [%6zu B]: %8.2f CPB, %8.2f MB/s\n", sizes[s], cpb, mbps);
            fprintf(fp, "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f}\n", first_size ? "" : ",", sizes[s], cpb, mbps);
            first_size = 0; free(buf);
        }
        fprintf(fp, "  },\n");
    }
    {   fprintf(fp, "  \"ctr_aes128_4way\": {\n");
        int first_size = 1;
        for (int s = 0; s < nsizes; s++) {
            uint8_t *buf = (uint8_t*)malloc(sizes[s]); memset(buf, 0, sizes[s]);
            for (int w = 0; w < 3; w++) ctr_encrypt_4way(&aes_ctx, (block_encrypt_fn)aes_encrypt_block, nonce, buf, sizes[s]);
            _mm_lfence(); uint64_t start = __rdtsc(); _mm_lfence();
            for (int it = 0; it < iters[s]; it++) ctr_encrypt_4way(&aes_ctx, (block_encrypt_fn)aes_encrypt_block, nonce, buf, sizes[s]);
            _mm_lfence(); uint64_t end = __rdtsc(); _mm_lfence();
            double cpb = (double)(end - start) / ((double)iters[s] * sizes[s]);
            double mbps = (double)((size_t)iters[s] * sizes[s]) / ((double)(end - start) / 3.5e9) / (1024.0*1024.0);
            printf("  CTR 4-way   [%6zu B]: %8.2f CPB, %8.2f MB/s\n", sizes[s], cpb, mbps);
            fprintf(fp, "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f}\n", first_size ? "" : ",", sizes[s], cpb, mbps);
            first_size = 0; free(buf);
        }
        fprintf(fp, "  },\n");
    }
    {   fprintf(fp, "  \"ctr_aes128_8way\": {\n");
        int first_size = 1;
        for (int s = 0; s < nsizes; s++) {
            uint8_t *buf = (uint8_t*)malloc(sizes[s]); memset(buf, 0, sizes[s]);
            for (int w = 0; w < 3; w++) ctr_encrypt_8way(&aes_ctx, (block_encrypt_fn)aes_encrypt_block, nonce, buf, sizes[s]);
            _mm_lfence(); uint64_t start = __rdtsc(); _mm_lfence();
            for (int it = 0; it < iters[s]; it++) ctr_encrypt_8way(&aes_ctx, (block_encrypt_fn)aes_encrypt_block, nonce, buf, sizes[s]);
            _mm_lfence(); uint64_t end = __rdtsc(); _mm_lfence();
            double cpb = (double)(end - start) / ((double)iters[s] * sizes[s]);
            double mbps = (double)((size_t)iters[s] * sizes[s]) / ((double)(end - start) / 3.5e9) / (1024.0*1024.0);
            printf("  CTR 8-way   [%6zu B]: %8.2f CPB, %8.2f MB/s\n", sizes[s], cpb, mbps);
            fprintf(fp, "%s    \"%zu\": {\"cpb\": %.4f, \"mbps\": %.2f}\n", first_size ? "" : ",", sizes[s], cpb, mbps);
            first_size = 0; free(buf);
        }
        fprintf(fp, "  },\n");
    }

    printf("\n--- AES-128 GCM Mode ---\n");
    bench_gcm_variant(fp,"gcm_baseline",gcm_encrypt,&aes_ctx,sizes,iters,nsizes);
    fprintf(fp,",\n");
    bench_gcm_variant(fp,"gcm_aesni_pclmul",gcm_encrypt_aesni_pclmul,
                      &aes_ctx,sizes,iters,nsizes);
    fprintf(fp,",\n");

    printf("\n--- AES-128 XTS Mode ---\n");
    uint8_t xts_key[32];
    memcpy(xts_key,aes_key,16);memcpy(xts_key+16,sm4_key,16);
    xts_context xts_ctx;xts_key_expand(&xts_ctx,xts_key);
    bench_xts_variant(fp,"xts_baseline",xts_encrypt,&xts_ctx,sizes,iters,nsizes);
    fprintf(fp,",\n");
    bench_xts_variant(fp,"xts_aesni",xts_encrypt_aesni,&xts_ctx,sizes,iters,nsizes);
    fprintf(fp,"\n");

    fprintf(fp, "}\n"); fclose(fp);
    printf("\nResults written to docs/benchmark_results.json\n");
    return 0;
}
