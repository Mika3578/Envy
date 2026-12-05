//
// test_kad_bootstrap_cold_start_smoke.cpp
//
// Policy tests for Kad cold-start nodes.dat validation helpers.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"

#include <windows.h>

#define KAD_BOOTSTRAP_TEST_HEADER_ONLY
#include "../Envy/KadBootstrapColdStart.h"
#include "../Envy/KadNodesDat.h"

#include <array>
#include <cstring>
#include <string>
#include <vector>

namespace
{

const uint8_t kId1[16] = {
	0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
	0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10
};

void PushU32LE(std::vector<uint8_t>& o, uint32_t v)
{
	o.push_back(static_cast<uint8_t>(v & 0xFF));
	o.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
	o.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
	o.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

void PushU16LE(std::vector<uint8_t>& o, uint16_t v)
{
	o.push_back(static_cast<uint8_t>(v & 0xFF));
	o.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void PushIp(std::vector<uint8_t>& o, uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
	// The file carries the host-order uint32 little-endian: octets reversed.
	o.push_back(d);
	o.push_back(c);
	o.push_back(b);
	o.push_back(a);
}

std::vector<uint8_t> MakeGoldenV1OneContact()
{
	std::vector<uint8_t> o;
	PushU32LE(o, 0);
	PushU32LE(o, 1);
	PushU32LE(o, 1);
	o.insert(o.end(), kId1, kId1 + 16);
	PushIp(o, 203, 0, 113, 5);
	PushU16LE(o, 4672);
	PushU16LE(o, 4662);
	o.push_back(8);
	return o;
}

bool WriteBinaryFile(const std::wstring& path, const std::vector<uint8_t>& data)
{
	HANDLE h = CreateFileW(
	    path.c_str(), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (h == INVALID_HANDLE_VALUE)
		return false;
	DWORD written = 0;
	const BOOL ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, NULL);
	CloseHandle(h);
	return ok && written == data.size();
}

bool ReadBinaryFile(const std::wstring& path, std::vector<uint8_t>& out)
{
	out.clear();
	HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
	                       FILE_ATTRIBUTE_NORMAL, NULL);
	if (h == INVALID_HANDLE_VALUE)
		return false;
	const DWORD nSize = GetFileSize(h, NULL);
	if (nSize == INVALID_FILE_SIZE)
	{
		CloseHandle(h);
		return false;
	}
	out.resize(nSize);
	DWORD read = 0;
	const BOOL ok = ReadFile(h, out.data(), nSize, &read, NULL);
	CloseHandle(h);
	return ok && read == nSize;
}

bool PrepareDirectoryPrefix(wchar_t* path, size_t capacity, DWORD length)
{
	const size_t nLength = static_cast<size_t>(length);
	if (path == nullptr || nLength == 0 || nLength >= capacity)
		return false;
	if (path[nLength - 1] == L'\\')
	{
		path[nLength] = L'\0';
		return true;
	}
	if (nLength + 1 >= capacity)
		return false;
	path[nLength] = L'\\';
	path[nLength + 1] = L'\0';
	return true;
}

bool FormatBootstrapDir(wchar_t* dir, size_t capacity, const wchar_t* prefix, unsigned int attempt)
{
	const int length = _snwprintf_s(dir, capacity, _TRUNCATE, L"%sekb-%lu-%u", prefix,
	                                static_cast<unsigned long>(GetCurrentProcessId()), attempt);
	// Reserve room for the longest child path, including its terminating NUL.
	return length >= 0 && static_cast<size_t>(length) + _countof(L"\\nodes.dat.tmp") <= MAX_PATH;
}

std::wstring MakeTempBootstrapDir()
{
	wchar_t tempPath[MAX_PATH] = {};
	const DWORD nBaseLength = GetTempPathW(_countof(tempPath), tempPath);
	if (!PrepareDirectoryPrefix(tempPath, _countof(tempPath), nBaseLength))
		return L"";
	wchar_t dir[MAX_PATH] = {};
	for (unsigned int nAttempt = 0; nAttempt != 16; ++nAttempt)
	{
		if (!FormatBootstrapDir(dir, _countof(dir), tempPath, nAttempt))
			return L"";
		if (CreateDirectoryW(dir, NULL))
			return dir;
		if (GetLastError() != ERROR_ALREADY_EXISTS)
			return L"";
	}
	return L"";
}

bool CommitCandidateLikeProduction(
    bool bHadPrior,
    const std::wstring& strFile,
    const std::wstring& strTemp,
    const std::wstring& strLkg,
    const std::vector<uint8_t>& candidate)
{
	if (!WriteBinaryFile(strTemp, candidate))
		return false;
	if (bHadPrior && !CopyFileW(strFile.c_str(), strLkg.c_str(), FALSE))
	{
		DeleteFileW(strTemp.c_str());
		return false;
	}
	if (!MoveFileExW(strTemp.c_str(), strFile.c_str(), MOVEFILE_REPLACE_EXISTING))
	{
		DeleteFileW(strTemp.c_str());
		return false;
	}
	return true;
}

bool DeleteBootstrapFile(const std::wstring& file)
{
	return DeleteFileW(file.c_str()) || GetLastError() == ERROR_FILE_NOT_FOUND ||
	       GetLastError() == ERROR_PATH_NOT_FOUND;
}

class ScopedBootstrapDir
{
public:
	const std::wstring path = MakeTempBootstrapDir();
	~ScopedBootstrapDir() { Cleanup(); }
	bool Cleanup() const
	{
		if (path.empty())
			return true;
		const bool file = DeleteBootstrapFile(path + L"\\nodes.dat");
		const bool temp = DeleteBootstrapFile(path + L"\\nodes.dat.tmp");
		const bool lkg = DeleteBootstrapFile(path + L"\\nodes.dat.lkg");
		const bool dir = RemoveDirectoryW(path.c_str()) || GetLastError() == ERROR_PATH_NOT_FOUND ||
		                 GetLastError() == ERROR_FILE_NOT_FOUND;
		return file && temp && lkg && dir;
	}
};

} // namespace

static bool test_temp_fixture_cleanup_on_early_return()
{
	std::wstring path;
	const auto fail = [&path]()
	{
		const ScopedBootstrapDir fixture;
		path = fixture.path;
		if (path.empty())
			return false;
		WriteBinaryFile(path + L"\\nodes.dat", { 1 });
		return false;
	};
	if (fail() || path.empty())
		return false;
	return GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES;
}

static bool test_temp_fixture_rejects_long_path()
{
	wchar_t dir[MAX_PATH] = {};
	const std::wstring prefix(MAX_PATH - 2, L'x');
	return !FormatBootstrapDir(dir, _countof(dir), prefix.c_str(), 0) &&
	       !FormatBootstrapDir(dir, 4, L"C:\\", 0);
}

static bool test_backoff_monotonic()
{
	const uint32_t a0 = KadBootstrapBackoffMs(0, 1000, 60000);
	const uint32_t a1 = KadBootstrapBackoffMs(1, 1000, 60000);
	const uint32_t a2 = KadBootstrapBackoffMs(2, 1000, 60000);
	const uint32_t a3 = KadBootstrapBackoffMs(3, 1000, 60000);
	return a0 == 0 && a1 == 1000 && a2 == 2000 && a3 == 4000;
}

static bool test_directory_prefix_uses_bounded_length()
{
	wchar_t path[8] = { L'C', L':', L'\\', L't', L'm', L'p', L'\0', L'x' };
	if (!PrepareDirectoryPrefix(path, _countof(path), 6))
		return false;
	if (path[6] != L'\\' || path[7] != L'\0')
		return false;

	wchar_t root[4] = { L'C', L':', L'\\', L'x' };
	return PrepareDirectoryPrefix(root, _countof(root), 3) && root[3] == L'\0';
}

static bool test_directory_prefix_rejects_invalid_lengths()
{
	wchar_t full[4] = { L'a', L'b', L'c', L'\0' };
	return !PrepareDirectoryPrefix(nullptr, _countof(full), 3) &&
	       !PrepareDirectoryPrefix(full, 0, 3) &&
	       !PrepareDirectoryPrefix(full, _countof(full), 0) &&
	       !PrepareDirectoryPrefix(full, _countof(full), _countof(full)) &&
	       !PrepareDirectoryPrefix(full, _countof(full), 3);
}

static bool test_backoff_cap()
{
	return KadBootstrapBackoffMs(10, 1000, 5000) == 5000;
}

static bool test_tick_wrap_elapsed()
{
	const uint32_t dwDeadline = 0xFFFFFFF0u;
	const uint32_t dwNowBefore = 0xFFFFFF00u;
	const uint32_t dwNowAfter = 0x00000020u;
	return !KadBootstrapTickElapsed(dwNowBefore, dwDeadline)
		&& KadBootstrapTickElapsed(dwNowAfter, dwDeadline);
}

static bool test_validate_rejects_empty()
{
	KadNodesDatResult r = {};
	return KadBootstrapValidateDownloadedBody(nullptr, 0, &r) == KadBootstrapAcquireEmptyBody;
}

static bool test_validate_rejects_oversized()
{
	std::array<uint8_t, 8> tiny = {};
	KadNodesDatResult r = {};
	const uint32_t fakeLen = KadBootstrapHttpMaxBytes() + 1u;
	return KadBootstrapValidateDownloadedBody(tiny.data(), fakeLen, &r) == KadBootstrapAcquireOversized;
}

static bool test_validate_accepts_golden_v1()
{
	const std::vector<uint8_t> body = MakeGoldenV1OneContact();
	KadNodesDatResult r = {};
	return KadBootstrapValidateDownloadedBody(body.data(), static_cast<uint32_t>(body.size()), &r)
		== KadBootstrapAcquireOk && r.acceptedCount >= 1;
}

static bool test_validate_rejects_truncated()
{
	std::vector<uint8_t> body = MakeGoldenV1OneContact();
	body.resize(body.size() - 4);
	KadNodesDatResult r = {};
	return KadBootstrapValidateDownloadedBody(body.data(), static_cast<uint32_t>(body.size()), &r)
		== KadBootstrapAcquireParseFailed;
}

static bool test_validate_max_plus_one_rejected()
{
	std::vector<uint8_t> body = MakeGoldenV1OneContact();
	KadNodesDatResult r = {};
	const uint32_t nLen = KadBootstrapHttpMaxBytes() + 1u;
	return KadBootstrapValidateDownloadedBody(body.data(), nLen, &r) == KadBootstrapAcquireOversized;
}

static bool test_phase_no_contacts_maps_to_contacts_rejected()
{
	return KadBootstrapPhaseFromAcquireResult(KadBootstrapAcquireNoAcceptedContacts)
		== KadBootstrapPhaseContactsRejected;
}

static bool test_restore_prior_nodes_dat_byte_for_byte()
{
	const ScopedBootstrapDir fixture;
	const std::wstring& dir = fixture.path;
	if (dir.empty())
		return false;
	const std::wstring file = dir + L"\\nodes.dat";
	const std::wstring temp = file + L".tmp";
	const std::wstring lkg = file + L".lkg";
	const std::vector<uint8_t> prior = { 'o', 'l', 'd', '-', 'b', 'o', 'o', 't' };
	const std::vector<uint8_t> candidate = MakeGoldenV1OneContact();
	if (!WriteBinaryFile(file, prior))
		return false;
	if (!CommitCandidateLikeProduction(true, file, temp, lkg, candidate))
		return false;
	if (!KadBootstrapRestoreNodesDatAfterRejectedImport(true, file.c_str(), lkg.c_str()))
		return false;
	std::vector<uint8_t> restored;
	if (!ReadBinaryFile(file, restored) || restored != prior)
		return false;
	return fixture.Cleanup();
}

static bool test_restore_without_prior_deletes_rejected_candidate()
{
	const ScopedBootstrapDir fixture;
	const std::wstring& dir = fixture.path;
	if (dir.empty())
		return false;
	const std::wstring file = dir + L"\\nodes.dat";
	const std::wstring temp = file + L".tmp";
	const std::wstring lkg = file + L".lkg";
	const std::vector<uint8_t> candidate = MakeGoldenV1OneContact();
	if (!CommitCandidateLikeProduction(false, file, temp, lkg, candidate))
		return false;
	if (!KadBootstrapRestoreNodesDatAfterRejectedImport(false, file.c_str(), lkg.c_str()))
		return false;
	if (GetFileAttributesW(file.c_str()) != INVALID_FILE_ATTRIBUTES)
		return false;
	return fixture.Cleanup();
}

static bool test_restore_failure_when_lkg_missing()
{
	const ScopedBootstrapDir fixture;
	const std::wstring& dir = fixture.path;
	if (dir.empty())
		return false;
	const std::wstring file = dir + L"\\nodes.dat";
	const std::wstring temp = file + L".tmp";
	const std::wstring lkg = file + L".lkg";
	const std::vector<uint8_t> prior = { 1, 2, 3 };
	const std::vector<uint8_t> candidate = MakeGoldenV1OneContact();
	if (!WriteBinaryFile(file, prior))
		return false;
	if (!CommitCandidateLikeProduction(true, file, temp, lkg, candidate))
		return false;
	DeleteFileW(lkg.c_str());
	if (KadBootstrapRestoreNodesDatAfterRejectedImport(true, file.c_str(), lkg.c_str()))
		return false;
	return fixture.Cleanup();
}

static bool test_successful_commit_keeps_candidate_without_restore()
{
	const ScopedBootstrapDir fixture;
	const std::wstring& dir = fixture.path;
	if (dir.empty())
		return false;
	const std::wstring file = dir + L"\\nodes.dat";
	const std::wstring temp = file + L".tmp";
	const std::wstring lkg = file + L".lkg";
	const std::vector<uint8_t> prior = { 'o', 'l', 'd' };
	const std::vector<uint8_t> candidate = MakeGoldenV1OneContact();
	if (!WriteBinaryFile(file, prior))
		return false;
	if (!CommitCandidateLikeProduction(true, file, temp, lkg, candidate))
		return false;
	std::vector<uint8_t> active;
	if (!ReadBinaryFile(file, active) || active != candidate)
		return false;
	return fixture.Cleanup();
}

void register_kad_bootstrap_cold_start_smoke_tests(TestSuite& suite)
{
	suite.add_test("kad_bootstrap_temp_cleanup_failure_path", test_temp_fixture_cleanup_on_early_return);
	suite.add_test("kad_bootstrap_temp_path_lengths", test_temp_fixture_rejects_long_path);
	suite.add_test("kad_bootstrap_directory_prefix_bounded", test_directory_prefix_uses_bounded_length);
	suite.add_test("kad_bootstrap_directory_prefix_invalid", test_directory_prefix_rejects_invalid_lengths);
	suite.add_test("kad_bootstrap_backoff_monotonic", test_backoff_monotonic);
	suite.add_test("kad_bootstrap_backoff_cap", test_backoff_cap);
	suite.add_test("kad_bootstrap_tick_wrap", test_tick_wrap_elapsed);
	suite.add_test("kad_bootstrap_validate_empty", test_validate_rejects_empty);
	suite.add_test("kad_bootstrap_validate_oversized", test_validate_rejects_oversized);
	suite.add_test("kad_bootstrap_validate_golden_v1", test_validate_accepts_golden_v1);
	suite.add_test("kad_bootstrap_validate_truncated", test_validate_rejects_truncated);
	suite.add_test("kad_bootstrap_validate_max_plus_one", test_validate_max_plus_one_rejected);
	suite.add_test("kad_bootstrap_phase_no_contacts", test_phase_no_contacts_maps_to_contacts_rejected);
	suite.add_test("kad_bootstrap_restore_prior_nodes_dat", test_restore_prior_nodes_dat_byte_for_byte);
	suite.add_test("kad_bootstrap_restore_no_prior_deletes_candidate", test_restore_without_prior_deletes_rejected_candidate);
	suite.add_test("kad_bootstrap_restore_fails_without_lkg", test_restore_failure_when_lkg_missing);
	suite.add_test("kad_bootstrap_commit_keeps_candidate_on_success", test_successful_commit_keeps_candidate_without_restore);
}

ENVY_REGISTER_TEST_MODULE(register_kad_bootstrap_cold_start_smoke_tests);
