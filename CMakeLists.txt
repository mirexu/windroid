cmake_minimum_required(VERSION 3.22)
project(windroid VERSION 0.0.1 LANGUAGES CXX)

# Host-testable core: PE image reading, ARM64 SVC decoding, name->SSN binding,
# address-space model, trap dispatch and the first NT handlers.
# No third-party dependencies; the only platform-specific file is the Android
# arm64 ucontext adapter, which is compiled only when targeting Android arm64.
add_library(windroid_core STATIC
    src/arm64.cpp
    src/pe_image.cpp
    src/syscall_table.cpp
    src/trap_frame.cpp
    src/address_space.cpp
    src/svc_trap.cpp
    src/nt_kernel.cpp
)
if(ANDROID AND CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
    target_sources(windroid_core PRIVATE src/trap_frame_android.cpp)
endif()
target_include_directories(windroid_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_compile_features(windroid_core PUBLIC cxx_std_20)
if (MSVC)
    target_compile_options(windroid_core PRIVATE /W4 /permissive-)
else()
    target_compile_options(windroid_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

option(WINDROID_BUILD_TESTS "Build WinDroid host tests" ON)
if (WINDROID_BUILD_TESTS)
    enable_testing()
    add_executable(windroid_core_tests
        tests/test_main.cpp
        tests/test_arm64.cpp
        tests/test_pe.cpp
        tests/test_syscall_table.cpp
        tests/test_trap_frame.cpp
        tests/test_address_space.cpp
        tests/test_svc_trap.cpp
        tests/test_nt_kernel.cpp
    )
    target_link_libraries(windroid_core_tests PRIVATE windroid_core)
    target_include_directories(windroid_core_tests PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/tests
    )
    if (MSVC)
        target_compile_options(windroid_core_tests PRIVATE /W4 /permissive-)
    else()
        target_compile_options(windroid_core_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME core COMMAND windroid_core_tests)
endif()
