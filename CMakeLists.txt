# CMake for Envy — portable slice and HashLib only.
#
# Authority for the full Windows MFC application remains Visual Studio/Envy.sln
# (MSVC v145). Do not treat this file as a full-app migration path (D-015).
# Portable targets: EnvyCore, optional HashLib, and their ctest harnesses.

cmake_minimum_required(VERSION 3.20)
project(Envy VERSION 4.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

option(ENVY_PORTABLE_CORE "Configure the portable EnvyCore slice (no full MFC app)" OFF)
option(ENVY_BUILD_ENVYCORE "Build the EnvyCore static library" ON)
option(ENVY_BUILD_HASHLIB "Build HashLib via CMake (Windows-oriented)" ON)
option(ENVY_BUILD_ENVYCORE_TESTS "Build EnvyCore ctest targets" ON)
option(BUILD_TESTS "Build legacy HashLib EnvyTests via tests/" OFF)
option(ENVY_USE_ASM "Enable ASM optimizations in HashLib" ON)

if(NOT CMAKE_CONFIGURATION_TYPES AND NOT CMAKE_BUILD_TYPE)
	set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
	set_property(CACHE CMAKE_BUILD_TYPE PROPERTY STRINGS "Debug" "Release" "MinSizeRel" "RelWithDebInfo")
endif()

if(WIN32)
	set(CMAKE_SYSTEM_VERSION 10.0)
	if(MSVC)
		set(CMAKE_GENERATOR_TOOLSET "v145" CACHE STRING "Platform Toolset" FORCE)
		set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
	endif()
endif()

if(ENVY_PORTABLE_CORE)
	# Portable-core presets do not pull HashLib (still Windows/ASM-heavy).
	set(ENVY_BUILD_HASHLIB OFF)
	set(BUILD_TESTS OFF)
	set(ENVY_BUILD_ENVYCORE ON)
	set(ENVY_BUILD_ENVYCORE_TESTS ON)
endif()

# enable_testing must run at the top level so ctest presets discover tests.
if(ENVY_BUILD_ENVYCORE_TESTS OR BUILD_TESTS)
	enable_testing()
endif()

if(ENVY_BUILD_ENVYCORE)
	add_subdirectory(EnvyCore)
endif()

if(ENVY_BUILD_HASHLIB)
	if(WIN32)
		find_package(ZLIB REQUIRED)
	endif()
	add_subdirectory(HashLib)
endif()

if(BUILD_TESTS AND ENVY_BUILD_HASHLIB)
	enable_testing()
	add_subdirectory(tests)
endif()

message(STATUS "")
message(STATUS "=== Envy CMake Configuration ===")
message(STATUS "Full MFC app authority: Visual Studio/Envy.sln (not this CMake tree)")
message(STATUS "Build type: ${CMAKE_BUILD_TYPE}")
message(STATUS "C++ Standard (project default): ${CMAKE_CXX_STANDARD}")
message(STATUS "ENVY_PORTABLE_CORE: ${ENVY_PORTABLE_CORE}")
message(STATUS "ENVY_BUILD_ENVYCORE: ${ENVY_BUILD_ENVYCORE}")
message(STATUS "ENVY_BUILD_HASHLIB: ${ENVY_BUILD_HASHLIB}")
message(STATUS "ENVY_BUILD_ENVYCORE_TESTS: ${ENVY_BUILD_ENVYCORE_TESTS}")
message(STATUS "BUILD_TESTS (HashLib EnvyTests): ${BUILD_TESTS}")
message(STATUS "================================")
message(STATUS "")
