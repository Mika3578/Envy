# EnvyCore — portable C++20 slice (D-015). No Win32 / MFC public headers.
#
# Full Windows MFC application authority remains Visual Studio/Envy.sln.

cmake_minimum_required(VERSION 3.20)

add_library(EnvyCore STATIC
	src/Core.cpp
)

add_library(Envy::Core ALIAS EnvyCore)

target_include_directories(EnvyCore
	PUBLIC
		$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
		$<INSTALL_INTERFACE:include>
)

target_compile_features(EnvyCore PUBLIC cxx_std_20)

if(MSVC)
	target_compile_options(EnvyCore PRIVATE /W4 /EHsc /permissive-)
else()
	target_compile_options(EnvyCore PRIVATE -Wall -Wextra -Wpedantic)
endif()

# Refuse accidental Win32/MFC leakage in the portable public surface.
target_compile_definitions(EnvyCore
	PUBLIC
		ENVYCORE=1
)

if(BUILD_TESTS OR ENVY_BUILD_ENVYCORE_TESTS)
	add_executable(EnvyCoreTests
		${CMAKE_SOURCE_DIR}/tests/test_envycore.cpp
	)
	target_link_libraries(EnvyCoreTests PRIVATE EnvyCore)
	target_compile_features(EnvyCoreTests PRIVATE cxx_std_20)
	add_test(NAME EnvyCoreTests COMMAND EnvyCoreTests)

	add_executable(PacketFramingRobustnessTests
		${CMAKE_SOURCE_DIR}/tests/test_packet_framing_robustness.cpp
	)
	target_link_libraries(PacketFramingRobustnessTests PRIVATE EnvyCore)
	target_compile_features(PacketFramingRobustnessTests PRIVATE cxx_std_20)
	# Run from the source tree so tests/fixtures/corrupt_frames resolves.
	add_test(
		NAME PacketFramingRobustnessTests
		COMMAND PacketFramingRobustnessTests
		WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
	)
endif()
