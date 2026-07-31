/* bench_harness.h - high-precision CPB benchmark harness */
#ifndef BENCH_HARNESS_H
#define BENCH_HARNESS_H

#include <stdint.h>
#include <stddef.h>

typedef struct {
    double cpb;
    double mbps;
    uint64_t cycles;
    uint64_t bytes;
} bench_result_t;

bench_result_t bench_run_ecb(const void *ctx,
                             void (*encrypt_fn)(const void*, const uint8_t*, uint8_t*),
                             size_t data_size,
                             int iterations);

bench_result_t bench_run_ecb_sized(
                             const void *ctx,
                             void (*encrypt_fn)(const void*, const uint8_t*, uint8_t*),
                             size_t block_size,
                             size_t data_size,
                             int iterations);

void bench_pin_cpu(int core_id);
void bench_init(void);

#endif
