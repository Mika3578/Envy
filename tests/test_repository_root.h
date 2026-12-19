//
// test_repository_root.h
//
// Shared repository-root lookup for EnvyTests that walk upward from the
// test executable (or the current working directory) until a marker path
// exists under the checkout root.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <filesystem>

#ifdef _WIN32
#include <windows.h>
#endif

/// Return the first matching marker directory, or an empty path when not found.
inline std::filesystem::path find_repository_subdirectory(
	const std::filesystem::path& relativeMarker)
{
	std::filesystem::path executable;
#ifdef _WIN32
	wchar_t buffer[MAX_PATH] = {};
	const DWORD length = GetModuleFileNameW(nullptr, buffer, _countof(buffer));
	if (length != 0 && length < _countof(buffer))
		executable = std::filesystem::path(buffer).parent_path();
#endif

	const std::filesystem::path roots[] = { executable, std::filesystem::current_path() };
	for (const std::filesystem::path& root : roots)
	{
		std::filesystem::path path = root;
		for (int nLevel = 0; nLevel < 8 && !path.empty(); ++nLevel)
		{
			const std::filesystem::path candidate = path / relativeMarker;
			if (std::filesystem::is_directory(candidate))
				return candidate;
			path = path.parent_path();
		}
	}

	return std::filesystem::path();
}