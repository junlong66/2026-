cmake_minimum_required(VERSION 3.20)
project(CipherOptimization C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

if(MSVC)
    add_compile_options(/O2 /W3 /wd4100 /wd4189 /wd4244 /wd4267)
    add_compile_options(/arch:AVX2)
else()
    message(FATAL_ERROR "This project requires MSVC on Windows x86-64")
endif()

include_directories(${CMAKE_SOURCE_DIR}/include)
enable_testing()

set(CIPHER_SOURCES
    src/aes.c
    src/sm4.c
    src/gift128.c
    src/twine.c
    src/ctr.c
    src/gcm.c
    src/xts.c
)

add_executable(run_tests tests/test_main.c ${CIPHER_SOURCES})
target_compile_definitions(run_tests PRIVATE TEST_BUILD)
add_test(NAME cipher_correctness COMMAND run_tests)

add_executable(run_benchmarks bench/bench_harness.c bench/bench_main.c ${CIPHER_SOURCES})
target_compile_definitions(run_benchmarks PRIVATE BENCH_BUILD)
