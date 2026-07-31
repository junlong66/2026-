/* bench_harness.c - high-precision CPB measurement (__rdtsc + CPU pinning) */
#include "bench_harness.h"
#include "common.h"
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>
#include <intrin.h>

void bench_pin_cpu(int core_id) {
    SetThreadAffinityMask(GetCurrentThread(), (DWORD_PTR)(1ULL << core_id));
}

void bench_init(void) {
    bench_pin_cpu(0);
    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
}

static inline uint64_t rdtsc_fence(void) {
    _mm_lfence();
    uint64_t t = __rdtsc();
    _mm_lfence();
    return t;
}

bench_result_t bench_run_ecb(const void *ctx,
                             void (*encrypt_fn)(const void*, const uint8_t*, uint8_t*),
                             size_t data_size,
                             int iterations) {
    return bench_run_ecb_sized(ctx, encrypt_fn, 16, data_size, iterations);
}

bench_result_t bench_run_ecb_sized(
                             const void *ctx,
                             void (*encrypt_fn)(const void*, const uint8_t*, uint8_t*),
                             size_t block_size,
                             size_t data_size,
                             int iterations) {
    uint8_t *buf = (uint8_t*)malloc(data_size + 64);
    uint8_t *out = (uint8_t*)malloc(data_size + 64);
    if (!buf || !out || block_size == 0) {
        fprintf(stderr, "invalid benchmark allocation/block size\n");
        exit(1);
    }
    for (size_t i = 0; i < data_size; i++) buf[i] = (uint8_t)(i & 0xFF);
    for (int w = 0; w < 3; w++) {
        for (size_t off = 0; off + block_size <= data_size; off += block_size)
            encrypt_fn(ctx, buf + off, out + off);
    }
    uint64_t total_cycles = 0;
    for (int iter = 0; iter < iterations; iter++) {
        uint64_t start = rdtsc_fence();
        for (size_t off = 0; off + block_size <= data_size; off += block_size)
            encrypt_fn(ctx, buf + off, out + off);
        uint64_t end = rdtsc_fence();
        total_cycles += (end - start);
    }
    size_t measured_size = data_size - (data_size % block_size);
    size_t total_bytes = (size_t)iterations * measured_size;
    bench_result_t r;
    r.cycles = total_cycles;
    r.bytes = total_bytes;
    r.cpb = (double)total_cycles / (double)total_bytes;
    double cpu_freq = 3.5e9;
    r.mbps = (double)total_bytes / (total_cycles / cpu_freq) / (1024.0 * 1024.0);
    free(buf); free(out);
    return r;
}
