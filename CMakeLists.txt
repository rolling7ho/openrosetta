cmake_minimum_required(VERSION 3.28)
project(openrosetta LANGUAGES CXX C ASM)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(OPENROSETTA_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer for non-JIT checks" OFF)

find_package(Python3 COMPONENTS Interpreter REQUIRED)

add_library(openrosetta_core STATIC
    core/src/x86_decoder.cpp
    core/src/tier0_interpreter.cpp
    core/src/ssa_ir.cpp
    core/src/arm64_emitter.cpp
    core/src/jit_arena.cpp
    core/src/tier1_compiler.cpp
    core/src/jit_trampoline_arm64.S
)

target_include_directories(openrosetta_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/core/include
)

target_compile_options(openrosetta_core PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Werror -Wno-unused-parameter>
)

if(OPENROSETTA_ASAN)
    target_compile_options(openrosetta_core PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-fsanitize=address,undefined -fno-omit-frame-pointer>
    )
    target_link_options(openrosetta_core PUBLIC -fsanitize=address,undefined)
endif()

enable_testing()

# 1. Clean-room provenance check (ADR-002)
add_test(
    NAME test_cleanroom_provenance
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_cleanroom.py
            ${CMAKE_CURRENT_SOURCE_DIR}/core
            ${CMAKE_CURRENT_SOURCE_DIR}/tests
)

# 2. x86_64 Decoder unit tests
add_executable(test_decoder tests/test_decoder.cpp)
target_link_libraries(test_decoder PRIVATE openrosetta_core)
target_compile_options(test_decoder PRIVATE -Wall -Wextra -Werror)
add_test(NAME test_decoder COMMAND test_decoder)

# 3. x86_64 Rosetta 2 hardware oracle binary (compiled for -arch x86_64)
set(ORACLE_X86_BIN "${CMAKE_CURRENT_BINARY_DIR}/oracle_x86_64_runner")
add_custom_command(
    OUTPUT ${ORACLE_X86_BIN}
    COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/oracle_x86_64_runner.c
            -o ${ORACLE_X86_BIN}
    COMMAND codesign -f -s - ${ORACLE_X86_BIN}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/oracle_x86_64_runner.c
    COMMENT "Building ad-hoc signed x86_64 oracle runner"
)
add_custom_target(oracle_x86_64_runner_target ALL DEPENDS ${ORACLE_X86_BIN})

# 4. Differential ISA Oracle (Tier-0 and Tier-1 vs Live x86_64 + Golden Snapshot)
add_executable(test_differential_oracle tests/test_differential_oracle.cpp)
target_link_libraries(test_differential_oracle PRIVATE openrosetta_core)
target_compile_options(test_differential_oracle PRIVATE -Wall -Wextra -Werror)
add_dependencies(test_differential_oracle oracle_x86_64_runner_target)

if(OPENROSETTA_ASAN)
    add_test(
        NAME test_differential_oracle_tier0
        COMMAND test_differential_oracle --tier0-only --runner ${ORACLE_X86_BIN}
                --golden ${CMAKE_CURRENT_SOURCE_DIR}/tests/goldens/x86_64_oracle_v1.bin
    )
else()
    add_test(
        NAME test_differential_oracle
        COMMAND test_differential_oracle --runner ${ORACLE_X86_BIN}
                --golden ${CMAKE_CURRENT_SOURCE_DIR}/tests/goldens/x86_64_oracle_v1.bin
    )
endif()

if(NOT OPENROSETTA_ASAN)
    # 5. Tier-1 MAP_JIT Baseline Compiler tests (signed ad-hoc)
    add_executable(test_tier1_jit tests/test_tier1_jit.cpp)
    target_link_libraries(test_tier1_jit PRIVATE openrosetta_core)
    target_compile_options(test_tier1_jit PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_tier1_jit POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_tier1_jit>
    )
    add_test(NAME test_tier1_jit COMMAND test_tier1_jit)

    # 6. Multi-threaded Native Apple Silicon x86-TSO Litmus Suite
    add_executable(test_tso_litmus tests/test_tso_litmus.cpp)
    target_link_libraries(test_tso_litmus PRIVATE openrosetta_core)
    target_compile_options(test_tso_litmus PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_tso_litmus POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_tso_litmus>
    )
    add_test(NAME test_tso_litmus COMMAND test_tso_litmus)
endif()
