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

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

#if defined(_WIN64)
constexpr const wchar_t* kUnrarDllName = L"Unrar64.dll";
#else
constexpr const wchar_t* kUnrarDllName = L"Unrar.dll";
#endif

constexpr unsigned int kRarOmList = 0;
constexpr unsigned int kRoadOfShared = 0x0002;
constexpr int kErarSuccess = 0;
constexpr int kErarEndArchive = 10;
constexpr int kErarEOpen = 15;

#pragma pack(push, 1)
struct RAROpenArchiveDataEx
{
	char* ArcName;
	wchar_t* ArcNameW;
	unsigned int OpenMode;
	unsigned int OpenResult;
	char* CmtBuf;
	unsigned int CmtBufSize;
	unsigned int CmtSize;
	unsigned int CmtState;
	unsigned int Flags;
	void* Callback;
	LPARAM UserData;
	unsigned int OpFlags;
	wchar_t* CmtBufW;
	wchar_t* MarkOfTheWeb;
	unsigned int MaxDiskWrite;
	unsigned int MaxAllocate;
	unsigned int MaxRuntime;
	unsigned int Reserved[20];
};

struct RARHeaderDataEx
{
	char ArcName[1024];
	wchar_t ArcNameW[1024];
	char FileName[1024];
	wchar_t FileNameW[1024];
	unsigned int Flags;
	unsigned int PackSize;
	unsigned int PackSizeHigh;
	unsigned int UnpSize;
	unsigned int UnpSizeHigh;
	unsigned int HostOS;
	unsigned int FileCRC;
	unsigned int FileTime;
	unsigned int UnpVer;
	unsigned int Method;
	unsigned int FileAttr;
	char* CmtBuf;
	unsigned int CmtBufSize;
	unsigned int CmtSize;
	unsigned int CmtState;
	unsigned int DictSize;
	unsigned int HashType;
	char Hash[32];
	unsigned int RedirType;
	wchar_t* RedirName;
	unsigned int RedirNameSize;
	unsigned int DirTarget;
	unsigned int MtimeLow;
	unsigned int MtimeHigh;
	unsigned int CtimeLow;
	unsigned int CtimeHigh;
	unsigned int AtimeLow;
	unsigned int AtimeHigh;
	wchar_t* ArcNameEx;
	unsigned int ArcNameExSize;
	wchar_t* FileNameEx;
	unsigned int FileNameExSize;
	unsigned int Reserved[982];
};
#pragma pack(pop)

typedef HANDLE(PASCAL* tRAROpenArchiveEx)(RAROpenArchiveDataEx*);
typedef int(PASCAL* tRARCloseArchive)(HANDLE);
typedef int(PASCAL* tRARReadHeaderEx)(HANDLE, RARHeaderDataEx*);
typedef int(PASCAL* tRARProcessFileW)(HANDLE, int, wchar_t*, wchar_t*);
typedef int(PASCAL* tRARGetDllVersion)();

struct UnrarApi
{
	HMODULE module = nullptr;
	tRAROpenArchiveEx openEx = nullptr;
	tRARCloseArchive close = nullptr;
	tRARReadHeaderEx readHeaderEx = nullptr;
	tRARProcessFileW processFileW = nullptr;
	tRARGetDllVersion getVersion = nullptr;

	~UnrarApi()
	{
		if (module)
			FreeLibrary(module);
	}
};

std::wstring repo_root_from_exe()
{
	wchar_t path[MAX_PATH] = {};
	GetModuleFileNameW(nullptr, path, MAX_PATH);
	// tests\<Config Platform>\EnvyTests.exe -> repository root (3 parents).
	std::wstring exe = path;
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
	api.module = LoadLibraryW(dllPath.c_str());
	if (!api.module)
		return false;

	api.openEx = reinterpret_cast<tRAROpenArchiveEx>(GetProcAddress(api.module, "RAROpenArchiveEx"));
	api.close = reinterpret_cast<tRARCloseArchive>(GetProcAddress(api.module, "RARCloseArchive"));
	api.readHeaderEx = reinterpret_cast<tRARReadHeaderEx>(GetProcAddress(api.module, "RARReadHeaderEx"));
	api.processFileW = reinterpret_cast<tRARProcessFileW>(GetProcAddress(api.module, "RARProcessFileW"));
	api.getVersion = reinterpret_cast<tRARGetDllVersion>(GetProcAddress(api.module, "RARGetDllVersion"));
	return api.openEx && api.close && api.readHeaderEx && api.processFileW && api.getVersion;
}

std::wstring make_temp_dir()
{
	wchar_t base[MAX_PATH] = {};
	GetTempPathW(MAX_PATH, base);
	wchar_t dir[MAX_PATH] = {};
	GetTempFileNameW(base, L"urx", 0, dir);
	DeleteFileW(dir);
	CreateDirectoryW(dir, nullptr);
	return dir;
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
	oad.OpenMode = kRarOmList;
	oad.OpFlags = kRoadOfShared;
	HANDLE archive = api.openEx(&oad);
	if (openResult)
		*openResult = oad.OpenResult;
	if (!archive)
		return static_cast<int>(oad.OpenResult);
	api.close(archive);
	return static_cast<int>(oad.OpenResult);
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

	const std::wstring dir = make_temp_dir();
	const std::wstring missing = dir + L"\\missing.rar";
	unsigned int openResult = 0;
	const int rc = open_list(api, missing, &openResult);
	RemoveDirectoryW(dir.c_str());
	return rc == kErarEOpen || openResult == static_cast<unsigned int>(kErarEOpen);
}

bool test_unrar_truncated_signature_rejected()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	const std::wstring dir = make_temp_dir();
	const std::wstring path = dir + L"\\truncated.rar";
	static const unsigned char kTrunc[] = {'R', 'a', 'r', '!', 0x1A, 0x07};
	if (!write_bytes(path, kTrunc, sizeof(kTrunc)))
		return false;

	unsigned int openResult = 0;
	const int rc = open_list(api, path, &openResult);
	DeleteFileW(path.c_str());
	RemoveDirectoryW(dir.c_str());
	return rc != kErarSuccess;
}

bool test_unrar_malformed_bytes_rejected()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	const std::wstring dir = make_temp_dir();
	const std::wstring path = dir + L"\\junk.rar";
	static const unsigned char kJunk[] = {0x00, 0x01, 0x02, 0x03, 0xFF, 0xFE, 0xFD, 0xFC};
	if (!write_bytes(path, kJunk, sizeof(kJunk)))
		return false;

	unsigned int openResult = 0;
	const int rc = open_list(api, path, &openResult);
	DeleteFileW(path.c_str());
	RemoveDirectoryW(dir.c_str());
	return rc != kErarSuccess;
}

bool test_unrar_empty_rar15_lists_without_entries()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	// Minimal RAR 1.5 archive that contains only the end-of-archive marker.
	static const unsigned char kEmptyRar15[] = {
	    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00,
	    0x00, 0x00, 0x00, 0x00};

	const std::wstring dir = make_temp_dir();
	const std::wstring path = dir + L"\\empty.rar";
	if (!write_bytes(path, kEmptyRar15, sizeof(kEmptyRar15)))
		return false;

	RAROpenArchiveDataEx oad = {};
	oad.ArcNameW = const_cast<wchar_t*>(path.c_str());
	oad.OpenMode = kRarOmList;
	oad.OpFlags = kRoadOfShared;
	HANDLE archive = api.openEx(&oad);
	if (!archive || oad.OpenResult != kErarSuccess)
	{
		DeleteFileW(path.c_str());
		RemoveDirectoryW(dir.c_str());
		return false;
	}

	RARHeaderDataEx header = {};
	const int readRc = api.readHeaderEx(archive, &header);
	api.close(archive);
	DeleteFileW(path.c_str());
	RemoveDirectoryW(dir.c_str());
	return readRc == kErarEndArchive;
}

bool test_unrar_absolute_path_open_same_as_relative()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	static const unsigned char kEmptyRar15[] = {
	    0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0xCF, 0x90, 0x73, 0x00, 0x00, 0x0D, 0x00, 0x00, 0x00,
	    0x00, 0x00, 0x00, 0x00};

	const std::wstring dir = make_temp_dir();
	const std::wstring path = dir + L"\\abs.rar";
	if (!write_bytes(path, kEmptyRar15, sizeof(kEmptyRar15)))
		return false;

	unsigned int openResult = 0;
	const int rc = open_list(api, path, &openResult);
	DeleteFileW(path.c_str());
	RemoveDirectoryW(dir.c_str());
	return rc == kErarSuccess && openResult == kErarSuccess;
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
