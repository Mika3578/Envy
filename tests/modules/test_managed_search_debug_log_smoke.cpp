//
// test_managed_search_debug_log_smoke.cpp
//
// Deterministic smoke tests for managed-search DEBUG aggregation and the
// documented G1 multicast send upper bound (#691). Pure helpers only.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "../test_framework.h"
#include "../../Envy/ManagedSearchDebugLog.h"

static bool test_n_notes_one_tick_one_emit()
{
	ManagedSearchDebugLogState state;
	ManagedSearchDebugLogSnapshot snap;
	unsigned nEmits = 0;
	unsigned nReportedG1 = 0;

	// Simulate N managed searches noting a G1 multicast in one tick.
	const unsigned nSearches = 300;
	const std::uint32_t tNow = 1000;
	for ( unsigned i = 0; i < nSearches; ++i )
	{
		ManagedSearchDebugLogNoteG1( state );
		if ( ManagedSearchDebugLogTryEmit( state, tNow, 60000u, snap ) )
		{
			++nEmits;
			nReportedG1 += snap.nG1Multicast;
		}
	}

	// First note emits immediately; the rest stay pending inside the window.
	return nEmits == 1u
		&& nReportedG1 == 1u
		&& state.nG1Multicast == nSearches - 1u;
}

static bool test_pending_flushes_after_window()
{
	ManagedSearchDebugLogState state;
	ManagedSearchDebugLogSnapshot snap;

	ManagedSearchDebugLogNoteG1( state );
	ManagedSearchDebugLogNoteG1( state );
	ManagedSearchDebugLogNoteEd2k( state );

	if ( ! ManagedSearchDebugLogTryEmit( state, 0u, 60000u, snap ) )
		return false;
	if ( snap.nG1Multicast != 2u || snap.nEd2kUdp != 1u )
		return false;

	ManagedSearchDebugLogNoteG1( state );
	for ( unsigned i = 0; i < 50; ++i )
		ManagedSearchDebugLogNoteEd2k( state );

	// Still inside the window: no second line.
	if ( ManagedSearchDebugLogTryEmit( state, 30000u, 60000u, snap ) )
		return false;

	if ( ! ManagedSearchDebugLogTryEmit( state, 60000u, 60000u, snap ) )
		return false;

	return snap.nG1Multicast == 1u
		&& snap.nEd2kUdp == 50u
		&& state.nG1Multicast == 0u
		&& state.nEd2kUdp == 0u;
}

static bool test_quiet_try_emit_is_noop()
{
	ManagedSearchDebugLogState state;
	ManagedSearchDebugLogSnapshot snap = { 7u, 9u };
	return ! ManagedSearchDebugLogTryEmit( state, 5000u, 60000u, snap )
		&& snap.nG1Multicast == 7u
		&& snap.nEd2kUdp == 9u;
}

static bool test_g1_send_bound_matches_onrun_catchup()
{
	// Defaults: OnRun ~125 ms, G1 QueryGlobalThrottle 60 s.
	// 300 due searches over ~35 s cannot exceed OnRun slots.
	const std::uint32_t nBound = ManagedSearchMaxG1MulticastSends(
		300u, 125u, 60000u, 35000u );
	const std::uint32_t nOnRunSlots = ( 35000u / 125u ) + 1u;
	return nBound == nOnRunSlots && nBound <= 300u && nBound >= 280u;
}

static bool test_g1_send_bound_respects_per_search_throttle()
{
	// One search over two minutes inclusive: sends at t=0, 60s and 120s.
	const std::uint32_t nBound = ManagedSearchMaxG1MulticastSends(
		1u, 125u, 60000u, 120000u );
	return nBound == 3u;
}

void register_managed_search_debug_log_smoke_tests(TestSuite& suite)
{
	suite.add_test(
		"managed_search_debug_n_notes_one_tick_one_emit",
		test_n_notes_one_tick_one_emit );
	suite.add_test(
		"managed_search_debug_pending_flushes_after_window",
		test_pending_flushes_after_window );
	suite.add_test(
		"managed_search_debug_quiet_try_emit_noop",
		test_quiet_try_emit_is_noop );
	suite.add_test(
		"managed_search_g1_send_bound_onrun_catchup",
		test_g1_send_bound_matches_onrun_catchup );
	suite.add_test(
		"managed_search_g1_send_bound_per_search_throttle",
		test_g1_send_bound_respects_per_search_throttle );
}

ENVY_REGISTER_TEST_MODULE(register_managed_search_debug_log_smoke_tests);
