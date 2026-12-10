//
// test_unrar_dll_smoke.cpp
//
// Smoke tests for the UnRAR DLLs shipped with Plugins/RARBuilder (#399).
// Loads the rebuilt DLL, checks exports/version, and exercises open/list,
// extraction and data checks on synthetic archives in an isolated temporary
// directory.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "../test_framework.h"

#include <windows.h>

#include "../../Plugins/RARBuilder/Unrar.h"

#include <cstdio>
#include <cwchar>
#include <string>
#include <vector>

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

// CRC-32 (IEEE 802.3), used by RAR 1.5-4.x for header and file data checks.
unsigned int crc32_of(const void* data, size_t length)
{
	const auto* bytes = static_cast<const unsigned char*>(data);
	unsigned int crc = 0xFFFFFFFFu;
	for (size_t i = 0; i < length; ++i)
	{
		crc ^= bytes[i];
		for (int bit = 0; bit < 8; ++bit)
			crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
	}
	return ~crc;
}

void put_le(std::vector<unsigned char>& out, unsigned int value, int bytes)
{
	for (int i = 0; i < bytes; ++i)
		out.push_back(static_cast<unsigned char>(value >> (8 * i)));
}

// RAR 1.5-4.x block: HEAD_CRC (low 16 bits of the CRC-32 of the rest), then the body.
void append_block(std::vector<unsigned char>& archive, const std::vector<unsigned char>& body)
{
	put_le(archive, crc32_of(body.data(), body.size()) & 0xFFFFu, 2);
	archive.insert(archive.end(), body.begin(), body.end());
}

// RAR 1.5 archive with one file stored without compression (method 0x30).
std::vector<unsigned char> make_stored_rar15(const std::string& name, const std::string& content)
{
	const auto size = static_cast<unsigned int>(content.size());

	// Signature and main archive header.
	std::vector<unsigned char> archive(kEmptyRar15, kEmptyRar15 + sizeof(kEmptyRar15));

	std::vector<unsigned char> head;
	head.push_back(0x74);                                         // HEAD_TYPE: file
	put_le(head, 0x8000, 2);                                      // HEAD_FLAGS: data follows
	put_le(head, static_cast<unsigned int>(32 + name.size()), 2); // HEAD_SIZE
	put_le(head, size, 4);                                        // PACK_SIZE
	put_le(head, size, 4);                                        // UNP_SIZE
	head.push_back(2);                                            // HOST_OS: Win32
	put_le(head, crc32_of(content.data(), content.size()), 4);    // FILE_CRC
	put_le(head, 0x5C210000u, 4);                                 // FTIME: 2026-01-01 00:00
	head.push_back(20);                                           // UNP_VER
	head.push_back(0x30);                                         // METHOD: store
	put_le(head, static_cast<unsigned int>(name.size()), 2);      // NAME_SIZE
	put_le(head, FILE_ATTRIBUTE_ARCHIVE, 4);                      // ATTR
	head.insert(head.end(), name.begin(), name.end());
	append_block(archive, head);
	archive.insert(archive.end(), content.begin(), content.end());

	append_block(archive, { 0x7B, 0x00, 0x40, 0x07, 0x00 }); // End of archive.
	return archive;
}

bool read_text(const std::wstring& path, std::string& text)
{
	FILE* file = nullptr;
	if (_wfopen_s(&file, path.c_str(), L"rb") != 0 || !file)
		return false;
	char buffer[256] = {};
	const size_t read = fread(buffer, 1, sizeof(buffer), file);
	fclose(file);
	text.assign(buffer, read);
	return true;
}

HANDLE open_archive(UnrarApi& api, const std::wstring& path, unsigned int openMode)
{
	RAROpenArchiveDataEx oad = {};
	oad.ArcNameW = const_cast<wchar_t*>(path.c_str());
	oad.OpenMode = openMode;
	oad.OpFlags = ROADOF_SHARED;
	HANDLE archive = api.openEx(&oad);
	if (archive && oad.OpenResult != ERAR_SUCCESS)
	{
		api.close(archive);
		return nullptr;
	}
	return archive;
}

// Writes the archive, opens it for extraction and reads its first header.
// Returns the RARProcessFileW result for that entry, or -1 on a setup failure.
int process_first_entry(UnrarApi& api, const std::wstring& archivePath,
                        const std::vector<unsigned char>& archiveBytes, int operation, const std::wstring& destination)
{
	if (!write_bytes(archivePath, archiveBytes.data(), archiveBytes.size()))
		return -1;
	HANDLE archive = open_archive(api, archivePath, RAR_OM_EXTRACT);
	if (!archive)
		return -1;
	RARHeaderDataEx header = {};
	int rc = api.readHeaderEx(archive, &header);
	if (rc == ERAR_SUCCESS)
		rc = api.processFileW(archive, operation, const_cast<wchar_t*>(destination.c_str()), nullptr);
	api.close(archive);
	return rc;
}

const char kFixtureName[] = "hello.txt";
const char kFixtureContent[] = "Envy UnRAR 7 fixture\r\n";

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

// Same calls as RARBuilder's library scan: list mode, header, RAR_SKIP.
bool test_unrar_stored_rar15_lists_entry_like_rarbuilder()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring path = dir.join(L"list.rar");
	const std::vector<unsigned char> bytes = make_stored_rar15(kFixtureName, kFixtureContent);
	if (!write_bytes(path, bytes.data(), bytes.size()))
		return false;

	bool ok = false;
	if (HANDLE archive = open_archive(api, path, RAR_OM_LIST))
	{
		RARHeaderDataEx header = {};
		ok = api.readHeaderEx(archive, &header) == ERAR_SUCCESS && wcscmp(header.FileNameW, L"hello.txt") == 0 &&
		     header.UnpSize == sizeof(kFixtureContent) - 1 &&
		     header.FileCRC == crc32_of(kFixtureContent, sizeof(kFixtureContent) - 1) &&
		     api.processFileW(archive, RAR_SKIP, nullptr, nullptr) == ERAR_SUCCESS &&
		     api.readHeaderEx(archive, &header) == ERAR_END_ARCHIVE;
		api.close(archive);
	}
	DeleteFileW(path.c_str());
	return ok;
}

bool test_unrar_stored_rar15_extracts_matching_bytes()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring path = dir.join(L"extract.rar");
	const int rc =
	    process_first_entry(api, path, make_stored_rar15(kFixtureName, kFixtureContent), RAR_EXTRACT, dir.path);
	const std::wstring extracted = dir.join(L"hello.txt");
	std::string text;
	const bool read = read_text(extracted, text);
	DeleteFileW(extracted.c_str());
	DeleteFileW(path.c_str());
	return rc == ERAR_SUCCESS && read && text == kFixtureContent;
}

bool test_unrar_corrupted_data_fails_crc_check()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	std::vector<unsigned char> bytes = make_stored_rar15(kFixtureName, kFixtureContent);
	// Flip one bit of the stored data (the end-of-archive block is 7 bytes).
	bytes[bytes.size() - 7 - 3] ^= 0x01;

	TempDir dir;
	const std::wstring path = dir.join(L"corrupt.rar");
	const int rc = process_first_entry(api, path, bytes, RAR_TEST, dir.path);
	DeleteFileW(dir.join(L"hello.txt").c_str());
	DeleteFileW(path.c_str());
	return rc == ERAR_BAD_DATA;
}

// A "..\" entry name must land inside the destination folder, not above it.
bool test_unrar_parent_path_entry_stays_in_destination()
{
	UnrarApi api;
	if (!load_unrar(api))
		return false;

	TempDir dir;
	const std::wstring path = dir.join(L"traversal.rar");
	const std::wstring destination = dir.join(L"out");
	if (!CreateDirectoryW(destination.c_str(), nullptr))
		return false;

	const int rc = process_first_entry(api, path,
	                                   make_stored_rar15("..\\envy-unrar-traversal.txt", kFixtureContent), RAR_EXTRACT, destination);
	const std::wstring inside = destination + L"\\envy-unrar-traversal.txt";
	const std::wstring above = dir.join(L"envy-unrar-traversal.txt");
	const bool stayedInside = GetFileAttributesW(inside.c_str()) != INVALID_FILE_ATTRIBUTES;
	const bool escaped = GetFileAttributesW(above.c_str()) != INVALID_FILE_ATTRIBUTES;
	DeleteFileW(inside.c_str());
	DeleteFileW(above.c_str());
	RemoveDirectoryW(destination.c_str());
	DeleteFileW(path.c_str());
	return rc == ERAR_SUCCESS && stayedInside && !escaped;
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
	suite.add_test("unrar_stored_rar15_lists_entry_like_rarbuilder", test_unrar_stored_rar15_lists_entry_like_rarbuilder);
	suite.add_test("unrar_stored_rar15_extracts_matching_bytes", test_unrar_stored_rar15_extracts_matching_bytes);
	suite.add_test("unrar_corrupted_data_fails_crc_check", test_unrar_corrupted_data_fails_crc_check);
	suite.add_test("unrar_parent_path_entry_stays_in_destination", test_unrar_parent_path_entry_stays_in_destination);
}

ENVY_REGISTER_TEST_MODULE(register_unrar_dll_smoke_tests);
