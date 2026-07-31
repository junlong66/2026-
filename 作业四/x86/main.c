#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <intrin.h>
#include <windows.h>

#include "sm3_baseline.h"
#include "sm3_avx2.h"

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

static int run_differential_test(const char *name, hash_fn optimized)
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

static int cpu_has_feature(int bit)
{
    int info[4];
    __cpuidex(info, 7, 0);
    return (info[1] & (1 << bit)) != 0;
}

static int cpu_has_avx2(void) { return cpu_has_feature(5); }
static int cpu_has_bmi2(void) { return cpu_has_feature(8); }

static void print_cpu_info(void)
{
    int info[4];
    char brand[49] = {0};

    __cpuid(info, 0x80000002); memcpy(brand, info, 16);
    __cpuid(info, 0x80000003); memcpy(brand + 16, info, 16);
    __cpuid(info, 0x80000004); memcpy(brand + 32, info, 16);
    printf("=== CPU and instruction-set information ===\n");
    printf("CPU: %s\n", brand);
    printf("AVX2: %s\nBMI2: %s\n\n",
           cpu_has_avx2() ? "YES" : "NO",
           cpu_has_bmi2() ? "YES" : "NO");
}

static bench_result_t run_bench(const char *name, hash_fn fn, size_t length, int iterations)
{
    uint8_t *message = (uint8_t *)malloc(length);
    uint8_t digest[32];
    LARGE_INTEGER frequency, start, end;
    bench_result_t result;
    int i;

    if (message == NULL) {
        fprintf(stderr, "allocation failed\n");
        exit(EXIT_FAILURE);
    }
    memset(message, 0x61, length);
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&start);
    for (i = 0; i < iterations; i++)
        fn(message, length, digest);
    QueryPerformanceCounter(&end);

    result.seconds = (double)(end.QuadPart - start.QuadPart) / (double)frequency.QuadPart;
    result.mbps = ((double)length * iterations / (1024.0 * 1024.0)) / result.seconds;
    result.ns_per_byte = result.seconds * 1e9 / ((double)length * iterations);
    printf("  %-16s %8.2f MB/s  %8.3f ns/B\n", name, result.mbps, result.ns_per_byte);
    free(message);
    return result;
}

static int run_x4_boundary_test(void)
{
    static const size_t lengths[] = {0, 1, 3, 55, 56, 63, 64, 65, 127, 128, 129, 1024, 1025};
    uint8_t message[1025], expected[32], digests[4][32];
    const uint8_t *inputs[4] = {message, message, message, message};
    size_t i, lane;

    for (i = 0; i < sizeof(message); i++)
        message[i] = (uint8_t)(i * 37u + 11u);
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        sm3_baseline(message, lengths[i], expected);
        sm3_avx2_x4(inputs, lengths[i], digests);
        for (lane = 0; lane < 4; lane++)
            if (memcmp(expected, digests[lane], sizeof(expected)) != 0) {
                printf("  [FAIL] AVX2 x4 boundary test (len=%zu, lane=%zu)\n", lengths[i], lane);
                return 0;
            }
    }
    printf("  [PASS] AVX2 x4 boundary test (13 lengths x 4 lanes)\n");
    return 1;
}

static bench_result_t run_bench_x4(const char *name, size_t length, int iterations)
{
    uint8_t *message = (uint8_t *)malloc(length);
    uint8_t digests[4][32];
    const uint8_t *inputs[4];
    LARGE_INTEGER frequency, start, end;
    int groups = iterations / 4;
    int i;
    bench_result_t result;

    if (message == NULL) {
        fprintf(stderr, "allocation failed\n");
        exit(EXIT_FAILURE);
    }
    memset(message, 0x61, length);
    for (i = 0; i < 4; i++)
        inputs[i] = message;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&start);
    for (i = 0; i < groups; i++)
        sm3_avx2_x4(inputs, length, digests);
    QueryPerformanceCounter(&end);

    result.seconds = (double)(end.QuadPart - start.QuadPart) / (double)frequency.QuadPart;
    result.mbps = ((double)length * groups * 4.0 / (1024.0 * 1024.0)) / result.seconds;
    result.ns_per_byte = result.seconds * 1e9 / ((double)length * groups * 4.0);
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

    SetConsoleOutputCP(CP_UTF8);
    print_cpu_info();
    printf("=== Correctness verification ===\n");
    pass += run_standard_vectors("Baseline", sm3_baseline);
    total += 3;

    if (cpu_has_avx2() && cpu_has_bmi2()) {
        pass += run_standard_vectors("AVX2/BMI2", sm3_avx2);
        total += 3;
        pass += run_differential_test("AVX2/BMI2", sm3_avx2);
        total += 1;
        run_x4_boundary_test();
        printf("  [PASS] Three standard test vectors passed\n");
    } else {
        printf("  [SKIP] AVX2/BMI2 is not supported by this CPU\n");
    }

    printf("Result: %d/%d passed\n\n", pass, total);
    printf("=== Six performance tests ===\n");
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        bench_result_t baseline;
        printf("Message length: %zu B\n", lengths[i]);
        baseline = run_bench("Baseline", sm3_baseline, lengths[i], iterations[i]);
        if (cpu_has_avx2() && cpu_has_bmi2()) {
            bench_result_t avx2_x4 = run_bench_x4("AVX2/BMI2 x4", lengths[i], iterations[i]);
            printf("  Speedup: %.2fx\n", avx2_x4.mbps / baseline.mbps);
        }
    }
    return pass == total ? EXIT_SUCCESS : EXIT_FAILURE;
}
