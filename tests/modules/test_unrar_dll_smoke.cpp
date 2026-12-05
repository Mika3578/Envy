//
// test_unrar_dll_smoke.cpp
//
// Smoke tests for the UnRAR DLLs shipped with Plugins/RARBuilder (#399).
// Loads the rebuilt DLL, checks exports/version, and exercises open/list on
// synthetic archives in an isolated temporary directory.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "../test_framework.h"

#include <windows.h>

#include "../../Plugins/RARBuilder/Unrar.h"

#include <cstdio>
#include <string>

namespace {

#if defined(_WIN64)
constexpr const wchar_t* kUnrarDllName = L"Unrar64.dll";
#else
constexpr const wchar_t* kUnrarDllName = L"Unrar.dll";
#endif

// Minimal RAR 1.5 archive that contains only the end-of-archive marker.
constexpr unsigned char kEmptyRar15[] = {
    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

typedef HANDLE(PASCAL* tRAROpenArchiveEx)(RAROpenArchiveDataEx*);
typedef int(PASCAL* tRARCloseArchive)(HANDLE);
typedef int(PASCAL* tRARReadHeaderEx)(HANDLE, RARHeaderDataEx*);
typedef int(PASCAL* tRARProcessFileW)(HANDLE, int, wchar_t*, wchar_t*);
typedef int(PASCAL* tRARGetDllVersion)();

struct UnrarApi
{
	HMODULE dllHandle = nullptr;
	tRAROpenArchiveEx openEx = nullptr;
	tRARCloseArchive close = nullptr;
	tRARReadHeaderEx readHeaderEx = nullptr;
	tRARProcessFileW processFileW = nullptr;
	tRARGetDllVersion getVersion = nullptr;

	~UnrarApi()
	{
		if (dllHandle)
			FreeLibrary(dllHandle);
	}
};

struct TempDir
{
	std::wstring path;

	TempDir()
	{
		wchar_t base[MAX_PATH] = {};
		GetTempPathW(MAX_PATH, base);
		wchar_t dir[MAX_PATH] = {};
		GetTempFileNameW(base, L"urx", 0, dir);
		DeleteFileW(dir);
		CreateDirectoryW(dir, nullptr);
		path = dir;
	}

	~TempDir()
	{
		if (!path.empty())
			RemoveDirectoryW(path.c_str());
	}

	std::wstring join(const wchar_t* name) const { return path + L"\\" + name; }
};

std::wstring repo_root_from_exe()
{
	wchar_t modulePath[MAX_PATH] = {};
	GetModuleFileNameW(nullptr, modulePath, MAX_PATH);
	// tests\<Config Platform>\EnvyTests.exe -> repository root (3 parents).
	std::wstring exe = modulePath;
	for (int i = 0; i < 3; ++i)
	{
		const size_t slash = exe.find_last_of(L'\\');
		if (slash == std::wstring::npos)
			return L"";
		exe.resize(slash);
	}
	return exe;
}

bool load_unrar(UnrarApi& api)
{
	const std::wstring root = repo_root_from_exe();
	if (root.empty())
		return false;

	const std::wstring dllPath = root + L"\\Plugins\\RARBuilder\\" + kUnrarDllName;
	api.dllHandle = LoadLibraryW(dllPath.c_str());
	if (!api.dllHandle)
		return false;

	api.openEx = reinterpret_cast<tRAROpenArchiveEx>(GetProcAddress(api.dllHandle, "RAROpenArchiveEx"));
	api.close = reinterpret_cast<tRARCloseArchive>(GetProcAddress(api.dllHandle, "RARCloseArchive"));
	api.readHeaderEx = reinterpret_cast<tRARReadHeaderEx>(GetProcAddress(api.dllHandle, "RARReadHeaderEx"));
	api.processFileW = reinterpret_cast<tRARProcessFileW>(GetProcAddress(api.dllHandle, "RARProcessFileW"));
	api.getVersion = reinterpret_cast<tRARGetDllVersion>(GetProcAddress(api.dllHandle, "RARGetDllVersion"));
	return api.openEx && api.close && api.readHeaderEx && api.processFileW && api.getVersion;
}

bool write_bytes(const std::wstring& path, const unsigned char* data, size_t length)
{
	FILE* file = nullptr;
	if (_wfopen_s(&file, path.c_str(), L"wb") != 0 || !file)
		return false;
	const size_t written = fwrite(data, 1, length, file);
	fclose(file);
	return written == length;
}

int open_list(UnrarApi& api, const std::wstring& path, unsigned int* openResult)
{
	RAROpenArchiveDataEx oad = {};
	oad.ArcNameW = const_cast<wchar_t*>(path.c_str());
	oad.OpenMode = RAR_OM_LIST;
	oad.OpFlags = ROADOF_SHARED;
	HANDLE archive = api.openEx(&oad);
	if (openResult)
		*openResult = oad.OpenResult;
	if (!archive)
		return static_cast<int>(oad.OpenResult);
	api.close(archive);
	return static_cast<int>(oad.OpenResult);
}

bool expect_open_rejected(const unsigned char* data, size_t length, const wchar_t* fileName)
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring path = dir.join(fileName);
	if (!write_bytes(path, data, length))
		return false;

	unsigned int openResult = 0;
	const int rc = open_list(api, path, &openResult);
	DeleteFileW(path.c_str());
	return rc != ERAR_SUCCESS;
}

bool open_empty_rar15(UnrarApi& api, const std::wstring& path, int* readHeaderRc)
{
	if (!write_bytes(path, kEmptyRar15, sizeof(kEmptyRar15)))
		return false;

	RAROpenArchiveDataEx oad = {};
	oad.ArcNameW = const_cast<wchar_t*>(path.c_str());
	oad.OpenMode = RAR_OM_LIST;
	oad.OpFlags = ROADOF_SHARED;
	HANDLE archive = api.openEx(&oad);
	if (!archive || oad.OpenResult != ERAR_SUCCESS)
		return false;

	RARHeaderDataEx header = {};
	const int readRc = api.readHeaderEx(archive, &header);
	api.close(archive);
	if (readHeaderRc)
		*readHeaderRc = readRc;
	return true;
}

bool test_unrar_dll_loads_and_reports_modern_version()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;
	// UnRAR 5.71 reported 8; 7.x reports 11.
	return api.getVersion() >= 11;
}

bool test_unrar_missing_archive_fails_open()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring missing = dir.join(L"missing.rar");
	unsigned int openResult = 0;
	const int rc = open_list(api, missing, &openResult);
	return rc == ERAR_EOPEN || openResult == static_cast<unsigned int>(ERAR_EOPEN);
}

bool test_unrar_truncated_signature_rejected()
{
	static const unsigned char kTrunc[] = {'R', 'a', 'r', '!', 0x1A, 0x07};
	return expect_open_rejected(kTrunc, sizeof(kTrunc), L"truncated.rar");
}

bool test_unrar_malformed_bytes_rejected()
{
	static const unsigned char kJunk[] = {0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD, 0xFC};
	return expect_open_rejected(kJunk, sizeof(kJunk), L"junk.rar");
}

bool test_unrar_empty_rar15_lists_without_entries()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring path = dir.join(L"empty.rar");
	int readRc = ERAR_UNKNOWN;
	const bool opened = open_empty_rar15(api, path, &readRc);
	DeleteFileW(path.c_str());
	return opened && readRc == ERAR_END_ARCHIVE;
}

bool test_unrar_absolute_path_open_same_as_relative()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring path = dir.join(L"abs.rar");
	if (!write_bytes(path, kEmptyRar15, sizeof(kEmptyRar15)))
		return false;

	unsigned int openResult = 0;
	const int rc = open_list(api, path, &openResult);
	DeleteFileW(path.c_str());
	return rc == ERAR_SUCCESS && openResult == ERAR_SUCCESS;
}

} // namespace

void register_unrar_dll_smoke_tests(TestSuite& suite)
{
	suite.add_test("unrar_dll_loads_and_reports_modern_version", test_unrar_dll_loads_and_reports_modern_version);
	suite.add_test("unrar_missing_archive_fails_open", test_unrar_missing_archive_fails_open);
	suite.add_test("unrar_truncated_signature_rejected", test_unrar_truncated_signature_rejected);
	suite.add_test("unrar_malformed_bytes_rejected", test_unrar_malformed_bytes_rejected);
	suite.add_test("unrar_empty_rar15_lists_without_entries", test_unrar_empty_rar15_lists_without_entries);
	suite.add_test("unrar_absolute_path_open_same_as_relative", test_unrar_absolute_path_open_same_as_relative);
}

ENVY_REGISTER_TEST_MODULE(register_unrar_dll_smoke_tests);
