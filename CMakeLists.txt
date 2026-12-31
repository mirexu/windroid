cmake_minimum_required(VERSION 3.22)
project(windroid VERSION 0.0.1 LANGUAGES CXX)

# Host-testable core: PE image reading, ARM64 SVC decoding, name->SSN binding.
# No third-party dependencies and no platform-specific headers, so it builds
# and is tested on Windows, Linux and macOS CI as well as with the NDK.
add_library(windroid_core STATIC
    src/arm64.cpp
    src/pe_image.cpp
    src/syscall_table.cpp
)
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
