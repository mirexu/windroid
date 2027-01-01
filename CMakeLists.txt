cmake_minimum_required(VERSION 3.22)
project(windroid VERSION 0.0.1 LANGUAGES CXX)

# Host-testable core: PE image reading, ARM64 SVC decoding, name->SSN binding,
# address-space model, trap dispatch, NT handlers and the M2 foundations
# (objects/handles, sections, files).
# No third-party dependencies; the only platform-specific file under src/ is
# the Android arm64 ucontext adapter, compiled only when targeting Android
# arm64. New core/*.cpp and tests/test_*.cpp files are picked up
# automatically (CONFIGURE_DEPENDS) so parallel contributors rarely collide.
file(GLOB WINDROID_CORE_SOURCES CONFIGURE_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")
list(REMOVE_ITEM WINDROID_CORE_SOURCES
    "${CMAKE_CURRENT_SOURCE_DIR}/src/trap_frame_android.cpp")
add_library(windroid_core STATIC ${WINDROID_CORE_SOURCES})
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
    file(GLOB WINDROID_TEST_SOURCES CONFIGURE_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/*.cpp")
    add_executable(windroid_core_tests ${WINDROID_TEST_SOURCES})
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

# Native host prototypes (Linux arm64 seccomp/SIGSYS probe, Android probe).
# Kept separate from windroid_core so the portable core stays dependency-free.
if (EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/host/CMakeLists.txt")
    add_subdirectory(host)
endif()
