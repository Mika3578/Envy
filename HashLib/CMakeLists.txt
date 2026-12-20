# CMakeLists.txt for HashLib
# Hash algorithm library (MD4, MD5, SHA, ED2K, Tiger Tree)
#
# Windows product builds still prefer HashLib.vcxproj via Envy.sln.
# This CMake target is the portable-slice / multi-compiler path (D-015).

cmake_minimum_required(VERSION 3.20)

# ASM_MASM is Windows/MSVC-only; keep the language optional for portable hosts.
if(WIN32 AND CMAKE_SIZEOF_VOID_P EQUAL 4)
	project(HashLib VERSION 1.0.0 LANGUAGES CXX ASM_MASM)
else()
	project(HashLib VERSION 1.0.0 LANGUAGES CXX)
endif()

# HashLib source files
set(HASHLIB_SOURCES
	ED2K.cpp
	HashLib.cpp
	MD4.cpp
	MD5.cpp
	SHA.cpp
	SHA256.cpp
	TigerTree.cpp
	stdafx.cpp
)

# HashLib header files
set(HASHLIB_HEADERS
	ED2K.h
	HashLib.h
	MD4.h
	MD5.h
	Resource.h
	SHA.h
	SHA256.h
	stdafx.h
	portable_winshim.h
	TigerTree.h
	Utility.hpp
)

# ASM files (Win32 only)
set(HASHLIB_ASM_WIN32
	MD4.32.asm
	MD5.32.asm
	SHA.32.asm
	Tiger.32.asm
)

# Resource file (Windows DLL only)
set(HASHLIB_RESOURCES
	HashLib.rc
)

# Shared DLL on Windows by default; static archive on portable hosts so Linux
# / macOS CI does not need a Windows-style DLL export story.
if(WIN32 AND NOT ENVY_PORTABLE_SLICE)
	add_library(HashLib SHARED
		${HASHLIB_SOURCES}
		${HASHLIB_HEADERS}
		${HASHLIB_RESOURCES}
	)
else()
	add_library(HashLib STATIC
		${HASHLIB_SOURCES}
		${HASHLIB_HEADERS}
	)
	target_compile_definitions(HashLib PUBLIC HASHLIB_STATIC)
endif()

# ASM files conditionally (Win32 only)
if(WIN32 AND (CMAKE_SYSTEM_PROCESSOR MATCHES "x86" OR CMAKE_SIZEOF_VOID_P EQUAL 4))
	enable_language(ASM_MASM)
	target_sources(HashLib PRIVATE ${HASHLIB_ASM_WIN32})
	target_compile_definitions(HashLib PRIVATE HASHLIB_USE_ASM)
endif()

# Include directories
target_include_directories(HashLib
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
		$<BUILD_INTERFACE:${CMAKE_SOURCE_DIR}/Services>
	PRIVATE
		${CMAKE_CURRENT_SOURCE_DIR}
)

# Preprocessor definitions
target_compile_definitions(HashLib
	PRIVATE
		HASHLIB_EXPORTS
		_SCL_SECURE_NO_WARNINGS
	PUBLIC
		_HASHLIB
)

# Compiler options
if(MSVC)
	target_compile_options(HashLib PRIVATE
		/W4
		/WX-
		/MP
	)
	target_link_options(HashLib PRIVATE
		/LARGEADDRESSAWARE
		/BASE:0x29100000
	)
else()
	target_compile_options(HashLib PRIVATE
		-Wall
		-Wextra
		-Wno-unused-parameter
	)
	target_compile_features(HashLib PUBLIC cxx_std_17)
endif()

# Windows-specific settings
if(WIN32)
	target_compile_definitions(HashLib PRIVATE
		WIN32
		_WINDOWS
		_USRDLL
	)

	if(CMAKE_SIZEOF_VOID_P EQUAL 4 AND MSVC)
		target_link_options(HashLib PRIVATE /SAFESEH:NO)
	endif()
endif()

# Precompiled headers (MSVC-friendly path only)
if(MSVC)
	target_precompile_headers(HashLib
		PRIVATE
			stdafx.h
	)
endif()

# Threads for CRITICAL_SECTION stand-in on non-Windows
if(NOT WIN32)
	find_package(Threads REQUIRED)
	target_link_libraries(HashLib PUBLIC Threads::Threads)
endif()

# Output directory
set_target_properties(HashLib PROPERTIES
	RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin
	LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
	ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib
	POSITION_INDEPENDENT_CODE ON
)

# Install rules (optional)
install(TARGETS HashLib
	RUNTIME DESTINATION bin
	LIBRARY DESTINATION lib
	ARCHIVE DESTINATION lib
)

install(FILES ${HASHLIB_HEADERS}
	DESTINATION include/HashLib
)
