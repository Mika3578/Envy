//
// test_download_failure_delay_smoke.cpp
//
// Deterministic tests for download-source failure delay policy (Lot E /
// connect-timeout vs RetryDelay). Uses a simulated clock — no live network.
//
// Locks current Shareaza-lineage behaviour:
// - TimeoutConnect (15 s) is one attempt budget, not the retry interval.
// - Destructive connect-fail schedules exponential RetryDelay (default 10 min).
// - First destructive failure uses factor 1 (2 * RetryDelay).
// - StartNewTransfer must not redial before the due tick.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/DownloadFailureDelayPolicy.h"

static bool test_retry_delay_default_is_ten_minutes()
{
	return DownloadFailureRetryDelayDefaultMs() == 10u * 60u * 1000u && DownloadFailureRetryDelayMinMs() == 120u * 1000u && DownloadFailureRetryDelayMaxMs() == 60u * 60u * 1000u;
}

static bool test_nondestructive_factor_zero_is_base_retry_delay()
{
	const DWORD nDelay = DownloadFailureDelayMs(
	    DownloadFailureRetryDelayDefaultMs(), 0u, 0u);
	return nDelay == DownloadFailureRetryDelayDefaultMs();
}

static bool test_first_destructive_connect_fail_is_double_retry_delay()
{
	DWORD nFailuresAfter = 0;
	DWORD tAttempt = 0;
	const DWORD tNow = 1000000u;

	DownloadDestructiveConnectFailSchedule(
	    tNow,
	    DownloadFailureRetryDelayDefaultMs(),
	    0u,
	    0u,
	    &nFailuresAfter,
	    &tAttempt);

	const DWORD nExpectedDelay = 2u * DownloadFailureRetryDelayDefaultMs();
	return nFailuresAfter == 1u && tAttempt == tNow + nExpectedDelay && !DownloadSourceAttemptMayStart(tNow, tAttempt) && !DownloadSourceAttemptMayStart(tNow + nExpectedDelay - 1u, tAttempt) && DownloadSourceAttemptMayStart(tNow + nExpectedDelay, tAttempt);
}

static bool test_connect_timeout_budget_is_not_retry_interval()
{
	// Settings.Connection.TimeoutConnect default is 15 s — one dial budget.
	const DWORD nTimeoutConnectMs = 15u * 1000u;
	DWORD nFailuresAfter = 0;
	DWORD tAttempt = 0;
	const DWORD tNow = 5000000u;

	DownloadDestructiveConnectFailSchedule(
	    tNow,
	    DownloadFailureRetryDelayDefaultMs(),
	    0u,
	    0u,
	    &nFailuresAfter,
	    &tAttempt);

	// Fifteen seconds after a connect timeout must not allow a redial under
	// default RetryDelay scheduling.
	return nTimeoutConnectMs < DownloadFailureRetryDelayDefaultMs() && !DownloadSourceAttemptMayStart(tNow + nTimeoutConnectMs, tAttempt) && (tAttempt - tNow) >= 2u * DownloadFailureRetryDelayDefaultMs();
}

static bool test_exponential_growth_and_one_hour_cap()
{
	const DWORD nBase = DownloadFailureRetryDelayDefaultMs();
	const DWORD nFactor1 = DownloadFailureDelayMs(nBase, 0u, 1u); // 2x = 20 min
	const DWORD nFactor2 = DownloadFailureDelayMs(nBase, 0u, 2u); // 4x = 40 min
	// 8x of 10 min would be 80 min → clamped to 60 min for factor < 20
	const DWORD nCapped = DownloadFailureDelayMs(nBase, 0u, 3u);

	return nFactor1 == nBase * 2u && nFactor2 == nBase * 4u && nCapped == 3600000u;
}

static bool test_retry_after_seconds_override()
{
	const DWORD tNow = 42u;
	const DWORD tDue = DownloadFailureDelayDueTick(
	    tNow, 90u, false, 250u, DownloadFailureRetryDelayDefaultMs(), 0u, 5u);
	return tDue == tNow + 90u * 1000u;
}

static bool test_paused_returns_connect_throttle_absolute_tick()
{
	// Legacy quirk locked here: paused path returns ConnectThrottle as an
	// absolute tick, not tNow + ConnectThrottle.
	const DWORD tDue = DownloadFailureDelayDueTick(
	    9000000u,
	    0u,
	    true,
	    DownloadFailureConnectThrottleDefaultMs(),
	    DownloadFailureRetryDelayDefaultMs(),
	    0u,
	    1u);
	return tDue == DownloadFailureConnectThrottleDefaultMs();
}

static bool test_fresh_source_may_start_immediately()
{
	return DownloadSourceAttemptMayStart(12345u, 0u) == true;
}

static bool test_busy_count_can_raise_factor()
{
	// busy=3 → factor max(2, failures=0) = 2 → 4 * RetryDelay
	const DWORD nDelay = DownloadFailureDelayMs(
	    DownloadFailureRetryDelayDefaultMs(), 3u, 0u);
	return nDelay == 4u * DownloadFailureRetryDelayDefaultMs();
}

static bool test_second_destructive_fail_quadruples_base()
{
	DWORD nFailuresAfter = 0;
	DWORD tAttempt = 0;
	const DWORD tNow = 8000000u;

	DownloadDestructiveConnectFailSchedule(
	    tNow,
	    DownloadFailureRetryDelayDefaultMs(),
	    0u,
	    1u, // already failed once
	    &nFailuresAfter,
	    &tAttempt);

	return nFailuresAfter == 2u && (tAttempt - tNow) == 4u * DownloadFailureRetryDelayDefaultMs();
}

void register_download_failure_delay_smoke_tests(TestSuite& suite)
{
	suite.add_test("download_failure_retry_delay_default_ten_minutes",
	               test_retry_delay_default_is_ten_minutes);
	suite.add_test("download_failure_nondestructive_factor_zero",
	               test_nondestructive_factor_zero_is_base_retry_delay);
	suite.add_test("download_failure_first_destructive_double_retry",
	               test_first_destructive_connect_fail_is_double_retry_delay);
	suite.add_test("download_failure_connect_timeout_not_retry_interval",
	               test_connect_timeout_budget_is_not_retry_interval);
	suite.add_test("download_failure_exponential_and_one_hour_cap",
	               test_exponential_growth_and_one_hour_cap);
	suite.add_test("download_failure_retry_after_seconds_override",
	               test_retry_after_seconds_override);
	suite.add_test("download_failure_paused_connect_throttle_absolute",
	               test_paused_returns_connect_throttle_absolute_tick);
	suite.add_test("download_failure_fresh_source_may_start",
	               test_fresh_source_may_start_immediately);
	suite.add_test("download_failure_busy_count_raises_factor",
	               test_busy_count_can_raise_factor);
	suite.add_test("download_failure_second_destructive_quadruples",
	               test_second_destructive_fail_quadruples_base);
}

ENVY_REGISTER_TEST_MODULE(register_download_failure_delay_smoke_tests);
