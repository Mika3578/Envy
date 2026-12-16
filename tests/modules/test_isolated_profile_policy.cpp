//
// test_isolated_profile_policy.cpp
//
// EnvyTests coverage for `/profile` path resolution (MFC-free policy helper).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/IsolatedProfilePolicy.h"

#include <string>

namespace {

constexpr size_t kRegistryPrefixCch =
    sizeof(ISOLATED_PROFILE_REGISTRY_PREFIX) / sizeof(wchar_t) - 1;
constexpr size_t kMutexPrefixCch =
    sizeof(ISOLATED_PROFILE_MUTEX_PREFIX) / sizeof(wchar_t) - 1;

bool g_createCalled = false;
bool g_createResult = true;
std::wstring g_lastCreatePath;

bool FakeCreateOk(const wchar_t* pszPath)
{
	g_createCalled = true;
	g_lastCreatePath = pszPath ? pszPath : L"";
	return g_createResult;
}

bool FakeCreateFail(const wchar_t* pszPath)
{
	g_createCalled = true;
	g_lastCreatePath = pszPath ? pszPath : L"";
	return false;
}

void ResetCreateProbe()
{
	g_createCalled = false;
	g_createResult = true;
	g_lastCreatePath.clear();
}

} // namespace

static bool test_profile_absent_is_inactive()
{
	IsolatedProfileDecision decision;
	ResetCreateProbe();
	const bool ok = IsolatedProfileResolve( false, nullptr, &decision, FakeCreateOk );
	return ok &&
		decision.status == IsolatedProfileStatus::Inactive &&
		! g_createCalled &&
		wcscmp( decision.registryRoot, ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT ) == 0;
}

static bool test_profile_present_absolute_ready()
{
	IsolatedProfileDecision decision;
	ResetCreateProbe();
	const bool ok = IsolatedProfileResolve( true, L"C:\\Temp\\EnvyIsolatedAbs", &decision, FakeCreateOk );
	if ( ! ok || decision.status != IsolatedProfileStatus::Ready )
		return false;
	if ( ! g_createCalled )
		return false;
	if ( _wcsicmp( decision.absolutePath, L"C:\\Temp\\EnvyIsolatedAbs" ) != 0 )
		return false;
	if (wcsncmp(decision.registryRoot, ISOLATED_PROFILE_REGISTRY_PREFIX, kRegistryPrefixCch) != 0)
		return false;
	if (wcsncmp(decision.mutexName, ISOLATED_PROFILE_MUTEX_PREFIX, kMutexPrefixCch) != 0)
		return false;
	if ( wcscmp( decision.registryRoot, ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT ) == 0 )
		return false;
	return true;
}

static bool test_profile_present_relative_resolves()
{
	IsolatedProfileDecision decision;
	ResetCreateProbe();
	const bool ok = IsolatedProfileResolve( true, L"rel-isolated-profile", &decision, FakeCreateOk );
	if ( ! ok || decision.status != IsolatedProfileStatus::Ready )
		return false;
	if ( decision.absolutePath[0] == 0 )
		return false;
	// Relative inputs must become rooted (drive or UNC).
	const bool hasDrive = decision.absolutePath[0] != 0 &&
		decision.absolutePath[1] == L':';
	const bool hasUnc = decision.absolutePath[0] == L'\\' &&
		decision.absolutePath[1] == L'\\';
	if ( ! hasDrive && ! hasUnc )
		return false;
	if ( wcsstr( decision.absolutePath, L"rel-isolated-profile" ) == nullptr )
		return false;
	return g_createCalled;
}

static bool test_profile_present_create_failure()
{
	IsolatedProfileDecision decision;
	ResetCreateProbe();
	const bool ok = IsolatedProfileResolve( true, L"C:\\Temp\\EnvyIsolatedFail", &decision, FakeCreateFail );
	return ! ok &&
		decision.status == IsolatedProfileStatus::Error &&
		g_createCalled &&
		decision.errorMessage[0] != 0;
}

static bool test_profile_flag_missing_path_errors()
{
	IsolatedProfileDecision decision;
	ResetCreateProbe();
	const bool ok = IsolatedProfileResolve( true, L"", &decision, FakeCreateOk );
	return ! ok &&
		decision.status == IsolatedProfileStatus::Error &&
		! g_createCalled;
}

static bool test_profile_equals_flag_parser()
{
	const auto path = IsolatedProfilePathAfterEquals( L"PROFILE=C:\\Temp\\P" );
	const auto emptyPath = IsolatedProfilePathAfterEquals( L"profile=" );
	return path && *path == L"C:\\Temp\\P" &&
		emptyPath && emptyPath->empty() &&
		! IsolatedProfilePathAfterEquals( L"tray" ) &&
		! IsolatedProfilePathAfterEquals( L"profile" ) &&
		IsolatedProfileIsProfileFlag( L"profile" ) &&
		IsolatedProfileIsProfileFlag( L"PROFILE" ) &&
		! IsolatedProfileIsProfileFlag( L"profiles" );
}

static bool test_isolated_skips_plugin_dll_registration()
{
	if (!IsolatedProfileSkipsPluginDllRegistration(true))
		return false;
	if (IsolatedProfileSkipsPluginDllRegistration(false))
		return false;
	return true;
}

static bool test_isolated_live_test_guardrails_on_ready_profile()
{
	IsolatedProfileDecision decision;
	ResetCreateProbe();
	if (!IsolatedProfileResolve(true, L"C:\\Temp\\EnvyGuardrail", &decision, FakeCreateOk))
		return false;
	if (decision.status != IsolatedProfileStatus::Ready)
		return false;
	if (!IsolatedProfileRegistryRootIsIsolated(decision.registryRoot))
		return false;
	if (IsolatedProfileRegistryRootIsIsolated(ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT))
		return false;
	return IsolatedProfileMeetsLiveTestGuardrails(true, decision.registryRoot);
}

static bool test_non_isolated_guardrails_always_pass()
{
	return IsolatedProfileMeetsLiveTestGuardrails(false, ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT);
}

static bool test_guardrails_fail_live_registry_root()
{
	return !IsolatedProfileMeetsLiveTestGuardrails(true, ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT) &&
	       !IsolatedProfileRegistryRootIsIsolated(ISOLATED_PROFILE_DEFAULT_REGISTRY_ROOT);
}

static bool test_guardrails_fail_null_registry_root()
{
	return !IsolatedProfileMeetsLiveTestGuardrails(true, nullptr) &&
	       !IsolatedProfileRegistryRootIsIsolated(nullptr);
}

static bool test_guardrails_fail_isolated_prefix_without_id()
{
	constexpr wchar_t kPrefixOnly[] = L"Software\\Envy\\Isolated\\";
	return !IsolatedProfileMeetsLiveTestGuardrails(true, kPrefixOnly) &&
	       !IsolatedProfileRegistryRootIsIsolated(kPrefixOnly);
}

static bool test_profile_overlong_equals_path_errors()
{
	const std::wstring arg = L"profile=" + std::wstring( ISOLATED_PROFILE_PATH_MAX, L'x' );
	const auto path = IsolatedProfilePathAfterEquals( arg );
	if ( ! path )
		return false;

	IsolatedProfileDecision decision;
	ResetCreateProbe();
	const bool ok = IsolatedProfileResolve( true, path->data(), &decision, FakeCreateOk );
	return ! ok &&
		decision.status == IsolatedProfileStatus::Error &&
		! g_createCalled;
}

// Short-name aliases of the same directory must share profile id / mutex / hive.
// When the volume has short names disabled, GetShortPathNameW fails and this passes.
static bool test_profile_quote_path_for_command_line()
{
	wchar_t szQuoted[ISOLATED_PROFILE_PATH_MAX + 8];

	if (!IsolatedProfileQuotePathForCommandLine(L"C:\\Temp\\Smoke", szQuoted,
	                                          std::size(szQuoted)))
		return false;
	if (wcscmp(szQuoted, L"\"C:\\Temp\\Smoke\"") != 0)
		return false;

	if (!IsolatedProfileQuotePathForCommandLine(L"C:\\", szQuoted, std::size(szQuoted)))
		return false;
	if (wcscmp(szQuoted, L"\"C:\\\\\"") != 0)
		return false;

	if (!IsolatedProfileQuotePathForCommandLine(L"C:\\foo\\", szQuoted, std::size(szQuoted)))
		return false;
	if (wcscmp(szQuoted, L"\"C:\\foo\\\\\"") != 0)
		return false;

	return true;
}

static bool test_profile_short_and_long_path_same_identity()
{
	wchar_t szTemp[MAX_PATH];
	const DWORD nTemp = GetTempPathW(MAX_PATH, szTemp);
	if (nTemp == 0 || nTemp >= MAX_PATH)
		return false;

	wchar_t szDir[MAX_PATH];
	if (swprintf_s(szDir, MAX_PATH, L"%sEnvyIsolatedAliasTest", szTemp) <= 0)
		return false;
	CreateDirectoryW(szDir, NULL);

	wchar_t szShort[MAX_PATH];
	const DWORD nShort = GetShortPathNameW(szDir, szShort, MAX_PATH);
	if (nShort == 0 || nShort >= MAX_PATH || _wcsicmp(szShort, szDir) == 0)
	{
		RemoveDirectoryW(szDir);
		return true; // short names unavailable — nothing to assert
	}

	IsolatedProfileDecision longDecision;
	IsolatedProfileDecision shortDecision;
	const bool okLong = IsolatedProfileResolve(true, szDir, &longDecision);
	const bool okShort = IsolatedProfileResolve(true, szShort, &shortDecision);
	const bool same =
	    okLong && okShort &&
	    longDecision.status == IsolatedProfileStatus::Ready &&
	    shortDecision.status == IsolatedProfileStatus::Ready &&
	    wcscmp(longDecision.profileId, shortDecision.profileId) == 0 &&
	    wcscmp(longDecision.registryRoot, shortDecision.registryRoot) == 0 &&
	    wcscmp(longDecision.mutexName, shortDecision.mutexName) == 0 &&
	    _wcsicmp(longDecision.absolutePath, shortDecision.absolutePath) == 0;

	RemoveDirectoryW(szDir);
	return same;
}

void register_isolated_profile_policy_tests(TestSuite& suite)
{
	suite.add_test( "isolated_profile_absent", test_profile_absent_is_inactive );
	suite.add_test( "isolated_profile_absolute", test_profile_present_absolute_ready );
	suite.add_test( "isolated_profile_relative", test_profile_present_relative_resolves );
	suite.add_test( "isolated_profile_create_fail", test_profile_present_create_failure );
	suite.add_test( "isolated_profile_missing_path", test_profile_flag_missing_path_errors );
	suite.add_test( "isolated_profile_flag_parse", test_profile_equals_flag_parser );
	suite.add_test("isolated_profile_skip_plugin_register", test_isolated_skips_plugin_dll_registration);
	suite.add_test("isolated_profile_live_test_guardrails", test_isolated_live_test_guardrails_on_ready_profile);
	suite.add_test("isolated_profile_guardrails_inactive", test_non_isolated_guardrails_always_pass);
	suite.add_test("isolated_profile_guardrails_fail_live_root", test_guardrails_fail_live_registry_root);
	suite.add_test("isolated_profile_guardrails_fail_null_root", test_guardrails_fail_null_registry_root);
	suite.add_test("isolated_profile_guardrails_fail_prefix_only", test_guardrails_fail_isolated_prefix_without_id);
	suite.add_test( "isolated_profile_overlong_equals_path", test_profile_overlong_equals_path_errors );
	suite.add_test("isolated_profile_quote_argv", test_profile_quote_path_for_command_line);
	suite.add_test( "isolated_profile_short_long_same_id", test_profile_short_and_long_path_same_identity );
}

ENVY_REGISTER_TEST_MODULE( register_isolated_profile_policy_tests );
