# CMakeLists.txt for Envy P2P File Sharing Application
#
# Visual Studio/Envy.sln remains authoritative for the full Windows MFC app.
# This CMake tree is the portable-slice foundation (HashLib / tests / future
# EnvyCore / headless) per D-015. It does not claim Linux/macOS GUI support.

cmake_minimum_required(VERSION 3.20)
project(Envy VERSION 4.0.0 LANGUAGES CXX)

# Set C++ standard (targeting C++17 for modernization)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Set output directories
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# Options
option(BUILD_TESTS "Build test programs" OFF)
option(ENVY_USE_ASM "Enable ASM optimizations" ON)
option(ENVY_PORTABLE_SLICE
	"Build only the portable CMake slice (HashLib + optional tests); skip full-app deps"
	OFF)

# Windows-specific settings for non-slice full-app experiments
if(WIN32)
	set(CMAKE_SYSTEM_VERSION 10.0)

	if(MSVC AND NOT ENVY_PORTABLE_SLICE)
		set(CMAKE_GENERATOR_TOOLSET "v145" CACHE STRING "Platform Toolset" FORCE)
	endif()

	set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# Build configurations
if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
	set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
	set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()

# Include directories
include_directories(
	${CMAKE_SOURCE_DIR}
	${CMAKE_SOURCE_DIR}/Services
	${CMAKE_SOURCE_DIR}/Envy
	${CMAKE_SOURCE_DIR}/HashLib
)

# Full-app CMake experiments still expect zlib; the portable HashLib slice does not.
if(NOT ENVY_PORTABLE_SLICE)
	find_package(ZLIB REQUIRED)
endif()

# Preprocessor definitions
add_definitions(-D_ENVY)
add_definitions(-D_UNICODE)
add_definitions(-DUNICODE)

if(WIN32)
	add_definitions(-DWIN32 -D_WINDOWS)
	add_definitions(-D_CRT_SECURE_NO_WARNINGS)
	add_definitions(-D_SCL_SECURE_NO_WARNINGS)
	add_definitions(-D_WINSOCK_DEPRECATED_NO_WARNINGS)
endif()

if(ENVY_USE_ASM AND WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 4)
	add_definitions(-DENVY_USE_ASM)
endif()

# Source groups for better IDE organization
source_group("Header Files" FILES ${HEADER_FILES})
source_group("Source Files" FILES ${SOURCE_FILES})

# Portable slice: HashLib first, then optional CMake tests that link it.
add_subdirectory(HashLib)

if(BUILD_TESTS)
	enable_testing()
	add_subdirectory(tests)
endif()

# TODO: Add remaining portable components (parsers, EnvyCore, headless).
# Do not convert the full MFC Envy.sln to CMake here.

# Print configuration summary
message(STATUS "")
message(STATUS "=== Envy Build Configuration ===")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ Standard: ${CMAKE_CXX_STANDARD}")
message(STATUS "Compiler: ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}")
message(STATUS "Portable slice: ${ENVY_PORTABLE_SLICE}")
if(WIN32)
	message(STATUS "Windows SDK: ${CMAKE_SYSTEM_VERSION}")
	if(MSVC)
		message(STATUS "MSVC Toolset: ${CMAKE_GENERATOR_TOOLSET}")
	endif()
endif()
message(STATUS "Build tests: ${BUILD_TESTS}")
message(STATUS "ASM optimizations: ${ENVY_USE_ASM}")
message(STATUS "================================")
message(STATUS "")
