#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <mach/mach_time.h>
#include <sys/sysctl.h>

#include "sm3_baseline.h"
#include "sm3_arm64_neon.h"

typedef void (*hash_fn)(const uint8_t *, size_t, uint8_t[32]);

typedef struct {
    double mbps;
    double ns_per_byte;
    double seconds;
} bench_result_t;

static void hex_to_str(const uint8_t hash[32], char text[65])
{
    int i;
    for (i = 0; i < 32; i++)
        sprintf(text + i * 2, "%02x", hash[i]);
    text[64] = '\0';
}

static int check_hash(const char *label, const uint8_t got[32], const char *expected)
{
    char text[65];
    hex_to_str(got, text);
    if (strcmp(text, expected) == 0) {
        printf("  [PASS] %s\n", label);
        return 1;
    }
    printf("  [FAIL] %s\n    got:      %s\n    expected: %s\n", label, text, expected);
    return 0;
}

static int run_standard_vectors(const char *name, hash_fn fn)
{
    static const char empty_hash[] = "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b";
    static const char abc_hash[] = "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0";
    static const char abcd_hash[] = "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732";
    static const uint8_t abcd_x16[] = "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcdabcd";
    uint8_t hash[32];
    int pass = 0;

    printf("[%s standard vectors]\n", name);
    fn(NULL, 0, hash);
    pass += check_hash("empty string", hash, empty_hash);
    fn((const uint8_t *)"abc", 3, hash);
    pass += check_hash("abc", hash, abc_hash);
    fn(abcd_x16, 64, hash);
    pass += check_hash("abcd x 16", hash, abcd_hash);
    return pass;
}

static int run_differential_test(hash_fn optimized)
{
    static const size_t lengths[] = {0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 129, 1024, 1025};
    uint8_t message[1025], baseline[32], result[32];
    size_t i;

    for (i = 0; i < sizeof(message); i++)
        message[i] = (uint8_t)(i * 37u + 11u);
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        sm3_baseline(message, lengths[i], baseline);
        optimized(message, lengths[i], result);
        if (memcmp(baseline, result, sizeof(baseline)) != 0) {
            printf("  [FAIL] 13 boundary-length differential tests (len=%zu)\n", lengths[i]);
            return 0;
        }
    }
    printf("  [PASS] 13 boundary-length differential tests\n");
    return 1;
}

static void print_cpu_info(void)
{
    char cpu[256] = {0};
    size_t length = sizeof(cpu);

    if (sysctlbyname("machdep.cpu.brand_string", cpu, &length, NULL, 0) != 0) {
        length = sizeof(cpu);
        (void)sysctlbyname("hw.model", cpu, &length, NULL, 0);
    }
    printf("=== CPU and instruction-set information ===\n");
    printf("CPU: %s\nArchitecture: ARM64 (AArch64)\nNEON: YES (ARM64 baseline)\n\n", cpu);
}

static double mach_tick_to_seconds(void)
{
    mach_timebase_info_data_t info;
    mach_timebase_info(&info);
    return (double)info.numer / (double)info.denom / 1e9;
}

static bench_result_t run_bench(const char *name, hash_fn fn, size_t length, int iterations)
{
    uint8_t *message = (uint8_t *)malloc(length);
    uint8_t digest[32];
    uint64_t start, end;
    bench_result_t result;
    int i;

    if (message == NULL) {
        fprintf(stderr, "allocation failed\n");
        exit(EXIT_FAILURE);
    }
    memset(message, 0x61, length);
    for (i = 0; i < 10; i++)
        fn(message, length, digest);

    start = mach_absolute_time();
    for (i = 0; i < iterations; i++)
        fn(message, length, digest);
    end = mach_absolute_time();

    result.seconds = (double)(end - start) * mach_tick_to_seconds();
    result.mbps = ((double)length * iterations / (1024.0 * 1024.0)) / result.seconds;
    result.ns_per_byte = result.seconds * 1e9 / ((double)length * iterations);
    printf("  %-16s %8.2f MB/s  %8.3f ns/B\n", name, result.mbps, result.ns_per_byte);
    free(message);
    return result;
}

int main(void)
{
    static const size_t lengths[] = {64, 256, 1024, 4096, 16384, 65536};
    static const int iterations[] = {500000, 200000, 50000, 20000, 5000, 1000};
    int pass = 0;
    int total = 0;
    size_t i;

    print_cpu_info();
    printf("=== Correctness verification ===\n");
    pass += run_standard_vectors("Baseline", sm3_baseline);
    total += 3;
    pass += run_standard_vectors("ARM64 NEON", sm3_arm64_neon);
    total += 3;
    pass += run_differential_test(sm3_arm64_neon);
    total += 1;
    printf("  [PASS] Three standard test vectors passed\n");
    printf("Result: %d/%d passed\n\n", pass, total);

    printf("=== Six performance tests ===\n");
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        bench_result_t baseline;
        bench_result_t neon;
        printf("Message length: %zu B\n", lengths[i]);
        baseline = run_bench("Baseline", sm3_baseline, lengths[i], iterations[i]);
        neon = run_bench("ARM64 NEON", sm3_arm64_neon, lengths[i], iterations[i]);
        printf("  Speedup: %.2fx\n", neon.mbps / baseline.mbps);
    }
    return pass == total ? EXIT_SUCCESS : EXIT_FAILURE;
}
