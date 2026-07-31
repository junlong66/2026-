cmake_minimum_required(VERSION 3.15)
project(sm3_x86 C)

set(CMAKE_C_STANDARD 11)

set(SM3_SOURCES
    sm3_baseline.c
    sm3_avx2.c
    main.c
)

add_executable(sm3_test ${SM3_SOURCES})

if(MSVC)
    target_compile_options(sm3_test PRIVATE /O2 /utf-8)

    # Keep SIMD instructions out of the dispatcher and baseline code.
    set_source_files_properties(sm3_avx2.c PROPERTIES COMPILE_OPTIONS "/arch:AVX2")
else()
    target_compile_options(sm3_test PRIVATE -O3 -mavx2 -mbmi2)
endif()

if(WIN32)
    target_compile_definitions(sm3_test PRIVATE _CRT_SECURE_NO_WARNINGS)
endif()
