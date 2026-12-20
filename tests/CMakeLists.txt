# CMakeLists.txt for Envy portable-slice unit tests
#
# Usage:
#   cmake -S . -B build -DENVY_PORTABLE_SLICE=ON -DBUILD_TESTS=ON
#   cmake --build build
#   ctest --test-dir build --output-on-failure
#
# This is HashLib (+ registered CMake tests) only — not the full MFC EnvyTests
# matrix under tests/EnvyTests.vcxproj.

cmake_minimum_required(VERSION 3.20)

set(TEST_SOURCES
	test_main.cpp
	test_hashlib.cpp
)

set(TEST_HEADERS
	test_framework.h
)

add_executable(EnvyTests ${TEST_SOURCES} ${TEST_HEADERS})

target_include_directories(EnvyTests PRIVATE
	${CMAKE_CURRENT_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/HashLib
)

target_link_libraries(EnvyTests PRIVATE HashLib)

target_compile_features(EnvyTests PRIVATE cxx_std_17)
target_compile_definitions(EnvyTests PRIVATE HASHLIB_STATIC)

if(MSVC)
	target_compile_options(EnvyTests PRIVATE /W3 /EHsc)
else()
	target_compile_options(EnvyTests PRIVATE -Wall -Wextra)
endif()

add_test(NAME EnvyTests COMMAND EnvyTests)
