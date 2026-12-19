// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Smoke tests for the Bzlib.dll shipped from Services/Bzlib (#400).
// Loads the adjacent Release DLL, checks BZ_VERSION, and exercises the
// buffer APIs Envy uses for DC lists and compressed collections.

#include "../test_framework.h"

#include <windows.h>

#include <cstring>
#include <string>
#include <vector>

namespace {

typedef int(__stdcall* tBZ2_bzBuffToBuffCompress)(char*, unsigned int*, char*, unsigned int, int, int, int);
typedef int(__stdcall* tBZ2_bzBuffToBuffDecompress)(char*, unsigned int*, char*, unsigned int, int, int);
typedef const char*(__stdcall* tBZ2_bzlibVersion)(void);

constexpr int kBzOk = 0;
constexpr int kBzOutbuffFull = -8;
constexpr int kBzUnexpectedEof = -7;

struct BzlibExports
{
	HMODULE dllHandle = nullptr;
	tBZ2_bzBuffToBuffCompress compress = nullptr;
	tBZ2_bzBuffToBuffDecompress decompress = nullptr;
	tBZ2_bzlibVersion version = nullptr;

	~BzlibExports()
	{
		if (dllHandle)
			FreeLibrary(dllHandle);
	}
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

bool load_bzlib(BzlibExports& exports)
{
	const std::wstring root = repo_root_from_exe();
	if (root.empty())
		return false;

#if defined(_DEBUG)
	const wchar_t* configuration = L"Debug";
#else
	const wchar_t* configuration = L"Release";
#endif
#if defined(_WIN64)
	const wchar_t* platform = L"x64";
#else
	const wchar_t* platform = L"Win32";
#endif
	// Match Services/Bzlib OutDir: "$(Configuration) $(Platform)\BZlib.dll".
	const std::wstring dllPath =
		root + L"\\Services\\Bzlib\\" + configuration + L" " + platform + L"\\BZlib.dll";
	exports.dllHandle = LoadLibraryW(dllPath.c_str());
	if (!exports.dllHandle)
		return false;

	static const char kCompressName[] = "BZ2_bzBuffToBuffCompress";
	static const char kDecompressName[] = "BZ2_bzBuffToBuffDecompress";
	static const char kVersionName[] = "BZ2_bzlibVersion";
	exports.compress = reinterpret_cast<tBZ2_bzBuffToBuffCompress>(
		GetProcAddress(exports.dllHandle, kCompressName));
	exports.decompress = reinterpret_cast<tBZ2_bzBuffToBuffDecompress>(
		GetProcAddress(exports.dllHandle, kDecompressName));
	exports.version = reinterpret_cast<tBZ2_bzlibVersion>(
		GetProcAddress(exports.dllHandle, kVersionName));
	return exports.compress && exports.decompress && exports.version;
}

bool test_bzlib_version_pin()
{
	BzlibExports exports;
	if (!load_bzlib(exports))
		return false;
	const char* version = exports.version();
	return version != nullptr && std::strncmp(version, "1.0.8,", 6) == 0;
}

bool test_bzlib_round_trip_and_caps()
{
	BzlibExports exports;
	if (!load_bzlib(exports))
		return false;

	char input[] = "Envy bzip2 stream compatibility\n";
	char packed[1024] = {};
	char unpacked[128] = {};
	unsigned int packedSize = sizeof(packed);
	unsigned int unpackedSize = sizeof(unpacked);

	if (exports.compress(packed, &packedSize, input, sizeof(input), 9, 0, 0) != kBzOk)
		return false;
	if (exports.decompress(unpacked, &unpackedSize, packed, packedSize, 0, 0) != kBzOk ||
	    unpackedSize != sizeof(input) ||
	    std::memcmp(unpacked, input, sizeof(input)) != 0)
		return false;

	unpackedSize = sizeof(unpacked);
	if (exports.decompress(unpacked, &unpackedSize, packed, packedSize - 1, 0, 0) != kBzUnexpectedEof)
		return false;

	unpackedSize = sizeof(input) - 1;
	if (exports.decompress(unpacked, &unpackedSize, packed, packedSize, 0, 0) != kBzOutbuffFull)
		return false;

	return true;
}

} // namespace

void register_bzlib_dll_smoke_tests(TestSuite& suite)
{
	suite.add_test("bzlib_version_pin", test_bzlib_version_pin);
	suite.add_test("bzlib_round_trip_and_caps", test_bzlib_round_trip_and_caps);
}

ENVY_REGISTER_TEST_MODULE(register_bzlib_dll_smoke_tests);
