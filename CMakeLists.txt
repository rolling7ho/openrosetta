cmake_minimum_required(VERSION 3.28)
project(openrosetta LANGUAGES CXX C ASM OBJCXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_OBJCXX_STANDARD 20)
set(CMAKE_OBJCXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(OPENROSETTA_ASAN "Enable AddressSanitizer and UndefinedBehaviorSanitizer for non-JIT checks" OFF)
set(LLVM_MINGW_ROOT "/Users/ivan/Documents/Projects/gmac-workspace/toolchains/llvm-mingw" CACHE PATH "Path to llvm-mingw installation")

find_package(Python3 COMPONENTS Interpreter REQUIRED)

add_library(openrosetta_core STATIC
    core/src/x86_decoder.cpp
    core/src/tier0_interpreter.cpp
    core/src/ssa_ir.cpp
    core/src/arm64_emitter.cpp
    core/src/jit_arena.cpp
    core/src/tier1_compiler.cpp
    core/src/tier2_compiler.cpp
    core/src/aot_cache.cpp
    core/src/smc_guard.cpp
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

add_library(openrosetta_macos STATIC
    personality-macos/src/macho_loader.cpp
    personality-macos/src/darwin_syscalls.cpp
    personality-macos/src/cpp_unwind_bridge.cpp
    personality-macos/src/abi_bridge.mm
    personality-macos/src/app_wrapper.mm
    personality-macos/src/abi_trampolines_arm64.S
    personality-macos/src/runtime.cpp
)

target_include_directories(openrosetta_macos PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/personality-macos/include
)

target_link_libraries(openrosetta_macos PUBLIC
    openrosetta_core
    "-framework CoreFoundation"
    "-framework CoreGraphics"
    "-framework Foundation"
    "-framework AppKit"
    "-framework Metal"
    "-framework QuartzCore"
    "-framework IOKit"
    "-framework Security"
    "-framework CoreAudio"
)

target_compile_options(openrosetta_macos PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Werror -Wno-unused-parameter>
    $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter>
)

if(OPENROSETTA_ASAN)
    target_compile_options(openrosetta_macos PRIVATE
        $<$<OR:$<COMPILE_LANGUAGE:CXX>,$<COMPILE_LANGUAGE:OBJCXX>>:-fsanitize=address,undefined -fno-omit-frame-pointer>
    )
    target_link_options(openrosetta_macos PUBLIC -fsanitize=address,undefined)
endif()

enable_testing()

# 1. Clean-room provenance check (ADR-002)
add_test(
    NAME test_cleanroom_provenance
    COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tools/check_cleanroom.py
            ${CMAKE_CURRENT_SOURCE_DIR}/core
            ${CMAKE_CURRENT_SOURCE_DIR}/personality-macos
            ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine
            ${CMAKE_CURRENT_SOURCE_DIR}/tests
            ${CMAKE_CURRENT_SOURCE_DIR}/tools
            ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks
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
    add_executable(test_avx2_fma_sse42 tests/test_avx2_fma_sse42.cpp)
    target_link_libraries(test_avx2_fma_sse42 PRIVATE openrosetta_core)
    target_compile_options(test_avx2_fma_sse42 PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_avx2_fma_sse42 POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_avx2_fma_sse42>
    )
    add_test(NAME test_avx2_fma_sse42 COMMAND test_avx2_fma_sse42)
endif()

# 4b. Phase 2B x86_64 Rosetta 2 hardware oracle binary (AES-NI, PCLMULQDQ, SHA-NI, x87, MMX, CMPXCHG8B/16B, REP strings)
set(ORACLE_P2B_X86_BIN "${CMAKE_CURRENT_BINARY_DIR}/oracle_p2b_x86_64_runner")
add_custom_command(
    OUTPUT ${ORACLE_P2B_X86_BIN}
    COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/oracle_p2b_x86_64_runner.c
            -o ${ORACLE_P2B_X86_BIN}
    COMMAND codesign -f -s - ${ORACLE_P2B_X86_BIN}
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/oracle_p2b_x86_64_runner.c
    COMMENT "Building ad-hoc signed Phase 2B x86_64 oracle runner"
)
add_custom_target(oracle_p2b_x86_64_runner_target ALL DEPENDS ${ORACLE_P2B_X86_BIN})

add_executable(test_differential_oracle_p2b tests/test_differential_oracle_p2b.cpp)
target_link_libraries(test_differential_oracle_p2b PRIVATE openrosetta_core)
target_compile_options(test_differential_oracle_p2b PRIVATE -Wall -Wextra -Werror)
add_dependencies(test_differential_oracle_p2b oracle_p2b_x86_64_runner_target)

if(OPENROSETTA_ASAN)
    add_test(
        NAME test_differential_oracle_p2b_tier0
        COMMAND test_differential_oracle_p2b --tier0-only --runner ${ORACLE_P2B_X86_BIN}
                --golden ${CMAKE_CURRENT_SOURCE_DIR}/tests/goldens/x86_64_oracle_p2b_v1.bin
    )
else()
    add_custom_command(TARGET test_differential_oracle_p2b POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_differential_oracle_p2b>
    )
    add_test(
        NAME test_differential_oracle_p2b
        COMMAND test_differential_oracle_p2b --runner ${ORACLE_P2B_X86_BIN}
                --golden ${CMAKE_CURRENT_SOURCE_DIR}/tests/goldens/x86_64_oracle_p2b_v1.bin
    )
endif()

if(NOT OPENROSETTA_ASAN)
    add_executable(test_isa_p2b tests/test_isa_p2b.cpp)
    target_link_libraries(test_isa_p2b PRIVATE openrosetta_core)
    target_compile_options(test_isa_p2b PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_isa_p2b POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_isa_p2b>
    )
    add_test(NAME test_isa_p2b COMMAND test_isa_p2b)
endif()

# 5. Thin native .app host bundle + Mach-O policy / C++ catch_bridge unwind tests
set(HOST_APP_DIR "${CMAKE_CURRENT_BINARY_DIR}/OpenRosettaHost.app")
file(MAKE_DIRECTORY "${HOST_APP_DIR}/Contents/MacOS")
file(WRITE "${HOST_APP_DIR}/Contents/Info.plist"
"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
"<plist version=\"1.0\"><dict>"
"<key>CFBundleExecutable</key><string>OpenRosettaHost</string>"
"<key>CFBundleIdentifier</key><string>com.openrosetta.host</string>"
"<key>CFBundleName</key><string>OpenRosettaHost</string>"
"<key>CFBundlePackageType</key><string>APPL</string>"
"<key>CFBundleVersion</key><string>1</string>"
"<key>NSPrincipalClass</key><string>NSApplication</string>"
"</dict></plist>\n")

add_executable(test_macho_and_unwind tests/test_macho_and_unwind.cpp)
target_link_libraries(test_macho_and_unwind PRIVATE openrosetta_macos)
target_compile_options(test_macho_and_unwind PRIVATE -Wall -Wextra -Werror)
add_test(NAME test_macho_and_unwind COMMAND test_macho_and_unwind ${HOST_APP_DIR})

if(NOT OPENROSETTA_ASAN)
    # 6. Tier-1 MAP_JIT Baseline Compiler tests (signed ad-hoc)
    add_executable(test_tier1_jit tests/test_tier1_jit.cpp)
    target_link_libraries(test_tier1_jit PRIVATE openrosetta_core)
    target_compile_options(test_tier1_jit PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_tier1_jit POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_tier1_jit>
    )
    add_test(NAME test_tier1_jit COMMAND test_tier1_jit)

    # 7. Multi-threaded Native Apple Silicon x86-TSO Litmus Suite
    add_executable(test_tso_litmus tests/test_tso_litmus.cpp)
    target_link_libraries(test_tso_litmus PRIVATE openrosetta_core)
    target_compile_options(test_tso_litmus PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_tso_litmus POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_tso_litmus>
    )
    add_test(NAME test_tso_litmus COMMAND test_tso_litmus)

    # 7.5 Tier-2 Optimizing Compiler + Relocatable .oroa AOT Cache tests
    add_executable(test_tier2_aot tests/test_tier2_aot.cpp)
    target_link_libraries(test_tier2_aot PRIVATE openrosetta_core)
    target_compile_options(test_tier2_aot PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_tier2_aot POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_tier2_aot>
    )
    add_test(NAME test_tier2_aot
             COMMAND test_tier2_aot --golden ${CMAKE_CURRENT_SOURCE_DIR}/tests/goldens/x86_64_oracle_v1.bin)

    # 7.6 16 KiB PROT_READ Self-Modifying Code (SMC) Coherency Guard tests
    add_executable(test_smc_guard tests/test_smc_guard.cpp)
    target_link_libraries(test_smc_guard PRIVATE openrosetta_core)
    target_compile_options(test_smc_guard PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_smc_guard POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_smc_guard>
    )
    add_test(NAME test_smc_guard COMMAND test_smc_guard)

    # 8. OpenRosetta native arm64 CLI runner & Thin AppKit Host bundle (Personality A)
    add_executable(openrosetta tools/openrosetta_cli.cpp)
    target_link_libraries(openrosetta PRIVATE openrosetta_macos)
    target_compile_options(openrosetta PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET openrosetta POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:openrosetta>
    )

    add_executable(OpenRosettaHost tools/openrosetta_cli.cpp)
    target_link_libraries(OpenRosettaHost PRIVATE openrosetta_macos)
    target_compile_options(OpenRosettaHost PRIVATE -Wall -Wextra -Werror)
    set_target_properties(OpenRosettaHost PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${HOST_APP_DIR}/Contents/MacOS"
    )
    add_custom_command(TARGET OpenRosettaHost POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:OpenRosettaHost>
    )

    # 9. Real compiled -arch x86_64 guest artifacts + Phase 1B / 1B-2 end-to-end suites
    set(GUEST_LIB_X86 "${CMAKE_CURRENT_BINARY_DIR}/libguest_math_x86_64.dylib")
    set(GUEST_CLI_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_cli_x86_64")
    set(GUEST_CLI_LEGACY_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_cli_legacy_x86_64")
    set(GUEST_OBJC_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_objc_x86_64")
    set(GUEST_APPKIT_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_appkit_x86_64")
    set(GUEST_SPAWN_PARENT_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_spawn_parent_x86_64")
    set(GUEST_SPAWN_CHILD_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_spawn_child_x86_64")
    set(NATIVE_GRANDCHILD_ARM64 "${CMAKE_CURRENT_BINARY_DIR}/native_grandchild_arm64")

    add_custom_command(
        OUTPUT ${GUEST_LIB_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -shared -install_name @loader_path/libguest_math_x86_64.dylib
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_math_lib.c
                -o ${GUEST_LIB_X86}
        COMMAND codesign -f -s - ${GUEST_LIB_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_math_lib.c
    )
    add_custom_command(
        OUTPUT ${GUEST_CLI_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_cli.c
                ${GUEST_LIB_X86}
                -o ${GUEST_CLI_X86}
        COMMAND codesign -f -s - ${GUEST_CLI_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_cli.c ${GUEST_LIB_X86}
    )
    add_custom_command(
        OUTPUT ${GUEST_CLI_LEGACY_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -mmacosx-version-min=11.0 -Wl,-no_fixup_chains
                -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_cli.c
                ${GUEST_LIB_X86}
                -o ${GUEST_CLI_LEGACY_X86}
        COMMAND codesign -f -s - ${GUEST_CLI_LEGACY_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_cli.c ${GUEST_LIB_X86}
    )
    add_custom_command(
        OUTPUT ${GUEST_OBJC_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -fobjc-arc -Wall -Wextra -Werror
                -framework Foundation -framework CoreGraphics
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_objc.m
                -o ${GUEST_OBJC_X86}
        COMMAND codesign -f -s - ${GUEST_OBJC_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_objc.m
    )
    add_custom_command(
        OUTPUT ${GUEST_APPKIT_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -fobjc-arc -Wall -Wextra -Werror
                -framework Foundation -framework AppKit
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_appkit.m
                -o ${GUEST_APPKIT_X86}
        COMMAND codesign -f -s - ${GUEST_APPKIT_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_appkit.m
    )
    add_custom_command(
        OUTPUT ${GUEST_SPAWN_PARENT_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_spawn_parent.c
                -o ${GUEST_SPAWN_PARENT_X86}
        COMMAND codesign -f -s - ${GUEST_SPAWN_PARENT_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_spawn_parent.c
    )
    add_custom_command(
        OUTPUT ${GUEST_SPAWN_CHILD_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_spawn_child.c
                -o ${GUEST_SPAWN_CHILD_X86}
        COMMAND codesign -f -s - ${GUEST_SPAWN_CHILD_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_spawn_child.c
    )
    add_custom_command(
        OUTPUT ${NATIVE_GRANDCHILD_ARM64}
        COMMAND /usr/bin/clang -arch arm64 -O2 -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/native_grandchild.c
                -o ${NATIVE_GRANDCHILD_ARM64}
        COMMAND codesign -f -s - ${NATIVE_GRANDCHILD_ARM64}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/native_grandchild.c
    )
    set(BENCH_KERNELS_X86 "${CMAKE_CURRENT_BINARY_DIR}/bench_kernels_x86_64")
    add_custom_command(
        OUTPUT ${BENCH_KERNELS_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/guests/bench_kernels_x86_64.c
                -o ${BENCH_KERNELS_X86}
        COMMAND codesign -f -s - ${BENCH_KERNELS_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/guests/bench_kernels_x86_64.c
    )
    set(BENCH_K3_X86 "${CMAKE_CURRENT_BINARY_DIR}/bench_k3_x86_64")
    add_custom_command(
        OUTPUT ${BENCH_K3_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror -lpthread
                ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/guests/bench_k3_x86_64.c
                -o ${BENCH_K3_X86}
        COMMAND codesign -f -s - ${BENCH_K3_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/guests/bench_k3_x86_64.c
    )
    set(BENCH_K3_ARM64 "${CMAKE_CURRENT_BINARY_DIR}/bench_k3_arm64")
    add_custom_command(
        OUTPUT ${BENCH_K3_ARM64}
        COMMAND /usr/bin/clang -arch arm64 -O2 -Wall -Wextra -Werror -lpthread
                ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/guests/bench_k3_x86_64.c
                -o ${BENCH_K3_ARM64}
        COMMAND codesign -f -s - ${BENCH_K3_ARM64}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/guests/bench_k3_x86_64.c
    )
    add_executable(bench_k3_spsc benchmarks/bench_k3_spsc.cpp)
    target_link_libraries(bench_k3_spsc PRIVATE openrosetta_core)
    target_compile_options(bench_k3_spsc PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET bench_k3_spsc POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:bench_k3_spsc>
    )
    add_executable(bench_avx2_fma benchmarks/bench_avx2_fma.cpp)
    target_link_libraries(bench_avx2_fma PRIVATE openrosetta_core)
    target_compile_options(bench_avx2_fma PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET bench_avx2_fma POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:bench_avx2_fma>
    )
    add_custom_target(phase1b_guests ALL DEPENDS
        ${GUEST_LIB_X86} ${GUEST_CLI_X86} ${GUEST_CLI_LEGACY_X86} ${GUEST_OBJC_X86} ${GUEST_APPKIT_X86}
        ${GUEST_SPAWN_PARENT_X86} ${GUEST_SPAWN_CHILD_X86} ${NATIVE_GRANDCHILD_ARM64}
        ${BENCH_KERNELS_X86} ${BENCH_K3_X86} ${BENCH_K3_ARM64}
    )

    add_executable(test_personality_macos_cli tests/test_personality_macos_cli.cpp)
    target_compile_options(test_personality_macos_cli PRIVATE -Wall -Wextra -Werror)
    add_dependencies(test_personality_macos_cli openrosetta phase1b_guests)
    add_test(NAME test_personality_macos_cli
             COMMAND test_personality_macos_cli $<TARGET_FILE:openrosetta> ${GUEST_CLI_X86} ${GUEST_CLI_LEGACY_X86})

    add_executable(test_personality_macos_objc tests/test_personality_macos_objc.mm)
    target_link_libraries(test_personality_macos_objc PRIVATE openrosetta_macos)
    target_compile_options(test_personality_macos_objc PRIVATE
        $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter>
    )
    add_dependencies(test_personality_macos_objc openrosetta phase1b_guests)
    add_test(NAME test_personality_macos_objc
             COMMAND test_personality_macos_objc $<TARGET_FILE:openrosetta> ${GUEST_OBJC_X86})

    add_executable(test_personality_macos_appkit tests/test_personality_macos_appkit.mm)
    target_link_libraries(test_personality_macos_appkit PRIVATE openrosetta_macos)
    target_compile_options(test_personality_macos_appkit PRIVATE
        $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter>
    )
    add_dependencies(test_personality_macos_appkit OpenRosettaHost phase1b_guests)
    add_test(NAME test_personality_macos_appkit
             COMMAND test_personality_macos_appkit $<TARGET_FILE:OpenRosettaHost> ${GUEST_APPKIT_X86})

    add_executable(test_personality_macos_spawn tests/test_personality_macos_spawn.cpp)
    target_compile_options(test_personality_macos_spawn PRIVATE -Wall -Wextra -Werror)
    add_dependencies(test_personality_macos_spawn openrosetta phase1b_guests)
    add_test(NAME test_personality_macos_spawn
             COMMAND test_personality_macos_spawn $<TARGET_FILE:openrosetta>
                     ${GUEST_SPAWN_PARENT_X86} ${GUEST_SPAWN_CHILD_X86} ${NATIVE_GRANDCHILD_ARM64})

    # 10. Personality B (Windows PE / Wine arm64ec & WoW64 G32_BASE) targets
    add_library(openrosetta_wine SHARED
        personality-wine/src/wine_bridge.cpp
        personality-wine/src/wine_trampoline_arm64.S
    )
    target_include_directories(openrosetta_wine PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/include
    )
    target_link_libraries(openrosetta_wine PUBLIC openrosetta_core)
    target_compile_options(openrosetta_wine PRIVATE
        $<$<COMPILE_LANGUAGE:CXX>:-Wall -Wextra -Werror -Wno-unused-parameter>
    )
    add_custom_command(TARGET openrosetta_wine POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:openrosetta_wine>
    )

    if(EXISTS "${LLVM_MINGW_ROOT}/bin/arm64ec-w64-mingw32-clang")
        set(XTAJIT64_DLL "${CMAKE_CURRENT_BINARY_DIR}/xtajit64.dll")
        set(XTAJIT_DLL "${CMAKE_CURRENT_BINARY_DIR}/xtajit.dll")
        set(GUEST_WIN64_OPS_DLL "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_ops.dll")
        set(GUEST_WIN64_CONSOLE_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_console.exe")
        set(GUEST_WIN64_D3D11_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_d3d11.exe")
        set(GUEST_WIN64_D3D11_BENCH_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_d3d11_bench.exe")
        set(GUEST_ARM64_D3D11_BENCH_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_arm64_d3d11_bench.exe")
        set(GUEST_WIN64_VULKAN_PROBE_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_vulkan_probe.exe")
        set(GUEST_WIN64_D3D12_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_d3d12.exe")
        set(GUEST_WIN64_D3D12_BENCH_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win64_d3d12_bench.exe")
        set(GUEST_ARM64_D3D12_BENCH_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_arm64_d3d12_bench.exe")
        set(GUEST_WIN32_CONSOLE_EXE "${CMAKE_CURRENT_BINARY_DIR}/guest_win32_console.exe")
        set(GUEST_WIN32_D3D11_OPS_DLL "${CMAKE_CURRENT_BINARY_DIR}/guest_win32_d3d11_ops.dll")

        add_custom_command(
            OUTPUT ${XTAJIT64_DLL}
            COMMAND ${LLVM_MINGW_ROOT}/bin/arm64ec-w64-mingw32-clang
                    -shared -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,DllMainCRTStartup
                    -Wl,-Xlink=-filealign:65536,-Xlink=-align:65536,-Xlink=-driver
                    ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit64_pe.c
                    ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit64.def
                    -lmingwex -lntdll
                    -o ${XTAJIT64_DLL}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit64_pe.c
                    ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit64.def
            COMMENT "Building arm64ec xtajit64.dll"
        )
        add_custom_command(
            OUTPUT ${XTAJIT_DLL}
            COMMAND ${LLVM_MINGW_ROOT}/bin/aarch64-w64-mingw32-clang
                    -shared -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,DllMainCRTStartup
                    -Wl,-Xlink=-filealign:65536,-Xlink=-align:65536,-Xlink=-driver
                    ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit_wow64_pe.c
                    ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit.def
                    -lntdll
                    -o ${XTAJIT_DLL}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit_wow64_pe.c
                    ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/src/xtajit.def
            COMMENT "Building aarch64 xtajit.dll"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_OPS_DLL}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -shared -O2 -Wall -Wextra -Werror
                    -nostdlib -Wl,-e,DllMainCRTStartup
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_ops.c
                    -o ${GUEST_WIN64_OPS_DLL}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_ops.c
            COMMENT "Building x86_64 PE guest_win64_ops.dll"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_CONSOLE_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror
                    -nostdlib -Wl,-e,win64_entry
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_console.c
                    -lkernel32
                    -o ${GUEST_WIN64_CONSOLE_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_console.c
            COMMENT "Building x86_64 PE guest_win64_console.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_D3D11_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d11.c
                    -ld3d11 -ldxgi -lkernel32
                    -o ${GUEST_WIN64_D3D11_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d11.c
            COMMENT "Building x86_64 PE guest_win64_d3d11.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_D3D11_BENCH_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d11_bench.c
                    -ld3d11 -ldxgi -lkernel32
                    -o ${GUEST_WIN64_D3D11_BENCH_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d11_bench.c
            COMMENT "Building x86_64 PE guest_win64_d3d11_bench.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_ARM64_D3D11_BENCH_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/aarch64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    -Wl,-Xlink=-filealign:65536,-Xlink=-align:65536,-Xlink=-driver
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d11_bench.c
                    -ld3d11 -ldxgi -lkernel32
                    -o ${GUEST_ARM64_D3D11_BENCH_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d11_bench.c
            COMMENT "Building aarch64 PE guest_arm64_d3d11_bench.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_VULKAN_PROBE_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_vulkan_probe.c
                    -lkernel32
                    -o ${GUEST_WIN64_VULKAN_PROBE_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_vulkan_probe.c
            COMMENT "Building x86_64 PE guest_win64_vulkan_probe.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_D3D12_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d12.c
                    -ld3d12 -ldxgi -lkernel32
                    -o ${GUEST_WIN64_D3D12_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d12.c
            COMMENT "Building x86_64 PE guest_win64_d3d12.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN64_D3D12_BENCH_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/x86_64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d12_bench.c
                    -ld3d12 -ldxgi -lkernel32
                    -o ${GUEST_WIN64_D3D12_BENCH_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d12_bench.c
            COMMENT "Building x86_64 PE guest_win64_d3d12_bench.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_ARM64_D3D12_BENCH_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/aarch64-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -mno-stack-arg-probe
                    -nostdlib -Wl,-e,win64_entry
                    -Wl,-Xlink=-filealign:65536,-Xlink=-align:65536,-Xlink=-driver
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d12_bench.c
                    -ld3d12 -ldxgi -lkernel32
                    -o ${GUEST_ARM64_D3D12_BENCH_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win64_d3d12_bench.c
            COMMENT "Building aarch64 PE guest_arm64_d3d12_bench.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN32_CONSOLE_EXE}
            COMMAND ${LLVM_MINGW_ROOT}/bin/i686-w64-mingw32-clang
                    -O2 -Wall -Wextra -Werror -nostdlib -Wl,-e,_win32_entry@0
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win32_console.c
                    -lkernel32
                    -o ${GUEST_WIN32_CONSOLE_EXE}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win32_console.c
            COMMENT "Building i386 PE32 guest_win32_console.exe"
        )
        add_custom_command(
            OUTPUT ${GUEST_WIN32_D3D11_OPS_DLL}
            COMMAND ${LLVM_MINGW_ROOT}/bin/i686-w64-mingw32-clang
                    -shared -O2 -Wall -Wextra -Werror -nostdlib -Wl,-e,_DllMainCRTStartup@12
                    ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win32_d3d11_ops.c
                    -o ${GUEST_WIN32_D3D11_OPS_DLL}
            DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_win32_d3d11_ops.c
            COMMENT "Building i386 PE32 guest_win32_d3d11_ops.dll"
        )
        add_custom_target(phase1c_wine_pe_artifacts ALL DEPENDS
            ${XTAJIT64_DLL} ${XTAJIT_DLL} ${GUEST_WIN64_OPS_DLL}
            ${GUEST_WIN64_CONSOLE_EXE} ${GUEST_WIN64_D3D11_EXE}
            ${GUEST_WIN64_D3D11_BENCH_EXE} ${GUEST_ARM64_D3D11_BENCH_EXE}
            ${GUEST_WIN64_VULKAN_PROBE_EXE} ${GUEST_WIN64_D3D12_EXE}
            ${GUEST_WIN64_D3D12_BENCH_EXE} ${GUEST_ARM64_D3D12_BENCH_EXE}
            ${GUEST_WIN32_CONSOLE_EXE} ${GUEST_WIN32_D3D11_OPS_DLL}
        )

        add_executable(test_personality_wine_bridge tests/test_personality_wine_bridge.cpp)
        target_link_libraries(test_personality_wine_bridge PRIVATE openrosetta_wine)
        target_compile_options(test_personality_wine_bridge PRIVATE -Wall -Wextra -Werror)
        add_dependencies(test_personality_wine_bridge phase1c_wine_pe_artifacts)
        add_custom_command(TARGET test_personality_wine_bridge POST_BUILD
            COMMAND codesign -f -s - $<TARGET_FILE:test_personality_wine_bridge>
        )
        add_test(
            NAME test_personality_wine_bridge
            COMMAND test_personality_wine_bridge
                    ${GUEST_WIN64_OPS_DLL} ${XTAJIT64_DLL} ${XTAJIT_DLL} "${LLVM_MINGW_ROOT}/bin"
        )

        add_executable(test_personality_wine_g32_wow64 tests/test_personality_wine_g32_wow64.cpp)
        target_link_libraries(test_personality_wine_g32_wow64 PRIVATE openrosetta_wine)
        target_compile_options(test_personality_wine_g32_wow64 PRIVATE -Wall -Wextra -Werror)
        add_custom_command(TARGET test_personality_wine_g32_wow64 POST_BUILD
            COMMAND codesign -f -s - $<TARGET_FILE:test_personality_wine_g32_wow64>
        )
        add_test(NAME test_personality_wine_g32_wow64 COMMAND test_personality_wine_g32_wow64)

        add_executable(test_personality_wine_metal_g32 tests/test_personality_wine_metal_g32.mm)
        target_link_libraries(test_personality_wine_metal_g32 PRIVATE
            openrosetta_wine "-framework Metal" "-framework Foundation"
        )
        target_compile_options(test_personality_wine_metal_g32 PRIVATE
            $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter>
        )
        add_custom_command(TARGET test_personality_wine_metal_g32 POST_BUILD
            COMMAND codesign -f -s - $<TARGET_FILE:test_personality_wine_metal_g32>
        )
        add_test(NAME test_personality_wine_metal_g32 COMMAND test_personality_wine_metal_g32)

        set(OPENROSETTA_WINE_BUILD "${CMAKE_CURRENT_SOURCE_DIR}/../worktrees/winecx-openrosetta-build")
        set(OPENROSETTA_KOSMICKRISP_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../worktrees/kosmickrisp-arm64-install")
        set(OPENROSETTA_DXMT_DX12_INSTALL "${CMAKE_CURRENT_SOURCE_DIR}/../worktrees/dxmt-openrosetta-dx12-install")
        if(EXISTS "${OPENROSETTA_WINE_BUILD}/loader/wine" AND EXISTS "${OPENROSETTA_KOSMICKRISP_DIR}/libvulkan.1.dylib")
            add_test(
                NAME test_personality_wine_vulkan_kosmickrisp
                COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_personality_wine_vulkan_kosmickrisp.py
                        --exe ${GUEST_WIN64_VULKAN_PROBE_EXE}
                        --wine-build ${OPENROSETTA_WINE_BUILD}
                        --kosmickrisp-dir ${OPENROSETTA_KOSMICKRISP_DIR}
            )
        endif()
        if(EXISTS "${OPENROSETTA_WINE_BUILD}/loader/wine" AND EXISTS "${OPENROSETTA_DXMT_DX12_INSTALL}/aarch64-windows/d3d12.dll")
            add_test(
                NAME test_personality_wine_d3d12
                COMMAND ${Python3_EXECUTABLE}
                        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_personality_wine_d3d12.py
                        --exe ${GUEST_WIN64_D3D12_EXE}
                        --wine-build ${OPENROSETTA_WINE_BUILD}
                        --dxmt-install ${OPENROSETTA_DXMT_DX12_INSTALL}
            )
        endif()

        add_executable(test_personality_wine_pe32_wow64 tests/test_personality_wine_pe32_wow64.mm)
        target_link_libraries(test_personality_wine_pe32_wow64 PRIVATE
            openrosetta_wine "-framework Metal" "-framework Foundation"
        )
        target_compile_options(test_personality_wine_pe32_wow64 PRIVATE
            $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter>
        )
        add_dependencies(test_personality_wine_pe32_wow64 phase1c_wine_pe_artifacts)
        add_custom_command(TARGET test_personality_wine_pe32_wow64 POST_BUILD
            COMMAND codesign -f -s - $<TARGET_FILE:test_personality_wine_pe32_wow64>
        )
        add_test(
            NAME test_personality_wine_pe32_wow64
            COMMAND test_personality_wine_pe32_wow64
                    ${GUEST_WIN32_CONSOLE_EXE}
                    ${GUEST_WIN32_D3D11_OPS_DLL}
                    ${XTAJIT_DLL}
                    "${OPENROSETTA_WINE_BUILD}/dlls/wow64/aarch64-windows/wow64.dll"
                    "${OPENROSETTA_WINE_BUILD}/dlls/wow64win/aarch64-windows/wow64win.dll"
        )
    endif()

    # 11. Phase 2C Multi-Threaded Hardening, Live SMC, Guest pthread/TLV, and Win64 SEH suites
    set(GUEST_PTHREAD_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_pthread_x86_64")
    add_custom_command(
        OUTPUT ${GUEST_PTHREAD_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -Wall -Wextra -Werror
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_pthread_x86_64.c
                -o ${GUEST_PTHREAD_X86}
        COMMAND codesign -f -s - ${GUEST_PTHREAD_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_pthread_x86_64.c
        COMMENT "Building x86_64 guest_pthread_x86_64"
    )
    add_custom_target(guest_pthread_x86_64_target ALL DEPENDS ${GUEST_PTHREAD_X86})

    add_executable(test_macos_pthread_tlv tests/test_macos_pthread_tlv.cpp)
    target_link_libraries(test_macos_pthread_tlv PRIVATE openrosetta_macos)
    target_compile_options(test_macos_pthread_tlv PRIVATE -Wall -Wextra -Werror)
    add_dependencies(test_macos_pthread_tlv guest_pthread_x86_64_target)
    add_custom_command(TARGET test_macos_pthread_tlv POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_macos_pthread_tlv>
    )
    add_test(NAME test_macos_pthread_tlv COMMAND test_macos_pthread_tlv ${GUEST_PTHREAD_X86})

    add_executable(test_mt_jit_epoch tests/test_mt_jit_epoch.cpp)
    target_link_libraries(test_mt_jit_epoch PRIVATE openrosetta_wine openrosetta_core)
    target_compile_options(test_mt_jit_epoch PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_mt_jit_epoch POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_mt_jit_epoch>
    )
    add_test(NAME test_mt_jit_epoch COMMAND test_mt_jit_epoch)

    add_executable(test_live_smc_runtime tests/test_live_smc_runtime.cpp)
    target_link_libraries(test_live_smc_runtime PRIVATE openrosetta_macos openrosetta_wine openrosetta_core)
    target_compile_options(test_live_smc_runtime PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_live_smc_runtime POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_live_smc_runtime>
    )
    add_test(NAME test_live_smc_runtime COMMAND test_live_smc_runtime)

    add_executable(test_wine_seh tests/test_wine_seh.cpp)
    target_link_libraries(test_wine_seh PRIVATE openrosetta_wine openrosetta_core)
    target_compile_options(test_wine_seh PRIVATE -Wall -Wextra -Werror)
    add_custom_command(TARGET test_wine_seh POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_wine_seh>
    )
    add_test(NAME test_wine_seh COMMAND test_wine_seh)

    # 12. Phase 2E Personality A Dynamic dlopen/dlsym, Expanded SDKs, App Wrapper, and Unmodified CLIs
    set(GUEST_PLUGIN_X86 "${CMAKE_CURRENT_BINARY_DIR}/libguest_plugin_x86_64.dylib")
    set(GUEST_DLOPEN_SDK_X86 "${CMAKE_CURRENT_BINARY_DIR}/guest_dlopen_sdk_x86_64")
    set(GUEST_METAL_APP_DIR "${CMAKE_CURRENT_BINARY_DIR}/GuestMetalApp.app")
    set(GUEST_METAL_APP_BIN "${GUEST_METAL_APP_DIR}/Contents/MacOS/GuestMetalApp")

    file(MAKE_DIRECTORY "${GUEST_METAL_APP_DIR}/Contents/MacOS")
    file(WRITE "${GUEST_METAL_APP_DIR}/Contents/Info.plist"
"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
"<plist version=\"1.0\"><dict>"
"<key>CFBundleExecutable</key><string>GuestMetalApp</string>"
"<key>CFBundleIdentifier</key><string>com.openrosetta.guest.metalapp</string>"
"<key>CFBundleName</key><string>GuestMetalApp</string>"
"<key>CFBundlePackageType</key><string>APPL</string>"
"<key>CFBundleVersion</key><string>1</string>"
"<key>NSPrincipalClass</key><string>NSApplication</string>"
"</dict></plist>\n")

    add_custom_command(
        OUTPUT ${GUEST_PLUGIN_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -shared -Wall -Wextra -Werror
                -install_name @loader_path/libguest_plugin_x86_64.dylib
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_plugin_x86_64.c
                -o ${GUEST_PLUGIN_X86}
        COMMAND codesign -f -s - ${GUEST_PLUGIN_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_plugin_x86_64.c
        COMMENT "Building x86_64 libguest_plugin_x86_64.dylib"
    )
    add_custom_command(
        OUTPUT ${GUEST_DLOPEN_SDK_X86}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -fobjc-arc -Wall -Wextra -Werror
                -framework CoreFoundation -framework CoreGraphics -framework Foundation
                -framework Metal -framework QuartzCore -framework IOKit
                -framework Security -framework CoreAudio
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_dlopen_sdk.m
                -o ${GUEST_DLOPEN_SDK_X86}
        COMMAND codesign -f -s - ${GUEST_DLOPEN_SDK_X86}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_dlopen_sdk.m
        COMMENT "Building x86_64 guest_dlopen_sdk_x86_64"
    )
    add_custom_command(
        OUTPUT ${GUEST_METAL_APP_BIN}
        COMMAND /usr/bin/clang -arch x86_64 -O2 -fobjc-arc -Wall -Wextra -Werror
                -framework AppKit -framework Foundation -framework Metal -framework QuartzCore
                ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_metal_appkit.m
                -o ${GUEST_METAL_APP_BIN}
        COMMAND codesign -f -s - ${GUEST_METAL_APP_DIR}
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/guests/guest_metal_appkit.m
        COMMENT "Building x86_64 GuestMetalApp.app"
    )
    add_custom_target(phase2e_guests ALL DEPENDS
        ${GUEST_PLUGIN_X86} ${GUEST_DLOPEN_SDK_X86} ${GUEST_METAL_APP_BIN}
    )

    add_executable(test_macos_dlopen_sdk tests/test_macos_dlopen_sdk.cpp)
    target_compile_options(test_macos_dlopen_sdk PRIVATE -Wall -Wextra -Werror)
    add_dependencies(test_macos_dlopen_sdk openrosetta phase2e_guests)
    add_custom_command(TARGET test_macos_dlopen_sdk POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_macos_dlopen_sdk>
    )
    add_test(NAME test_macos_dlopen_sdk
             COMMAND test_macos_dlopen_sdk $<TARGET_FILE:openrosetta> ${GUEST_DLOPEN_SDK_X86} ${GUEST_PLUGIN_X86})

    add_executable(test_personality_macos_metal_appkit_wrap tests/test_personality_macos_metal_appkit_wrap.mm)
    target_link_libraries(test_personality_macos_metal_appkit_wrap PRIVATE openrosetta_macos)
    target_compile_options(test_personality_macos_metal_appkit_wrap PRIVATE
        $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc -Wall -Wextra -Werror -Wno-unused-parameter>
    )
    add_dependencies(test_personality_macos_metal_appkit_wrap openrosetta phase2e_guests)
    add_custom_command(TARGET test_personality_macos_metal_appkit_wrap POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_personality_macos_metal_appkit_wrap>
    )
    add_test(NAME test_personality_macos_metal_appkit_wrap
             COMMAND test_personality_macos_metal_appkit_wrap $<TARGET_FILE:openrosetta> ${GUEST_METAL_APP_DIR})

    add_executable(test_personality_macos_real_cli tests/test_personality_macos_real_cli.cpp)
    target_compile_options(test_personality_macos_real_cli PRIVATE -Wall -Wextra -Werror)
    add_dependencies(test_personality_macos_real_cli openrosetta)
    add_custom_command(TARGET test_personality_macos_real_cli POST_BUILD
        COMMAND codesign -f -s - $<TARGET_FILE:test_personality_macos_real_cli>
    )
    add_test(NAME test_personality_macos_real_cli
             COMMAND test_personality_macos_real_cli $<TARGET_FILE:openrosetta>)
else()
    add_executable(test_mt_jit_epoch_asan tests/test_mt_jit_epoch.cpp)
    target_include_directories(test_mt_jit_epoch_asan PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/personality-wine/include
    )
    target_compile_definitions(test_mt_jit_epoch_asan PRIVATE OPENROSETTA_ASAN_ENABLED=1)
    target_link_libraries(test_mt_jit_epoch_asan PRIVATE openrosetta_macos openrosetta_core)
    target_compile_options(test_mt_jit_epoch_asan PRIVATE -Wall -Wextra -Werror)
    add_test(NAME test_mt_jit_epoch_asan COMMAND test_mt_jit_epoch_asan)
endif()
