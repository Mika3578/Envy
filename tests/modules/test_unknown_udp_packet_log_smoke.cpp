//
// test_unknown_udp_packet_log_smoke.cpp
//
// Deterministic smoke tests for unknown-UDP DEBUG aggregation: the
// formatted helper never contains an endpoint or payload, and the
// rate limit uses a simulated clock.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "../test_framework.h"
#include "../../Envy/UnknownUdpPacketLog.h"

#include <cwchar>

namespace
{

bool ContainsAscii(const wchar_t* pszHay, const wchar_t* pszNeedle)
{
	return pszHay != nullptr && pszNeedle != nullptr && std::wcsstr(pszHay, pszNeedle) != nullptr;
}

bool FormatLooksSafe(const wchar_t* pszLine)
{
	if (pszLine == nullptr || pszLine[0] == 0)
		return false;

	// Structural: no "from ", no IPv4 dotted form, no payload scrub markers.
	if (ContainsAscii(pszLine, L"from "))
		return false;
	if (ContainsAscii(pszLine, L"203.0.113."))
		return false;
	if (ContainsAscii(pszLine, L"192.0.2."))
		return false;
	if (ContainsAscii(pszLine, L":  "))
		return false;

	// Must be the aggregate template.
	return ContainsAscii(pszLine, L"UDP: Unknown datagrams: count=") &&
	       ContainsAscii(pszLine, L"size_class=") && ContainsAscii(pszLine, L"hint=");
}

} // namespace

static bool test_format_omits_endpoint_and_payload()
{
	wchar_t sz[192] = {};
	// Deliberately pass values that would previously have been paired with
	// a remote IP and an ASCII scrub; the formatter has no such parameters.
	if (!UnknownUdpPacketLogFormat(
	        sz, 192, 9u, UnknownUdpSizeClass::Bytes17To32, UnknownUdpHint::Unclassified))
		return false;

	if (!FormatLooksSafe(sz))
		return false;

	// Exact size class / hint labels only — never raw payload octets.
	return ContainsAscii(sz, L"count=9") && ContainsAscii(sz, L"size_class=17-32") &&
	       ContainsAscii(sz, L"hint=unclassified") && !ContainsAscii(sz, L"\xFFpayload");
}

static bool test_size_class_and_hint_mapping()
{
	return UnknownUdpPacketSizeClass(0) == UnknownUdpSizeClass::Bytes1To16 &&
	       UnknownUdpPacketSizeClass(19) == UnknownUdpSizeClass::Bytes17To32 &&
	       UnknownUdpPacketSizeClass(64) == UnknownUdpSizeClass::Bytes33To64 &&
	       UnknownUdpPacketSizeClass(65) == UnknownUdpSizeClass::Bytes65To256 &&
	       UnknownUdpPacketSizeClass(1000) == UnknownUdpSizeClass::Bytes257Plus &&
	       UnknownUdpPacketHint(0, 0xE3) == UnknownUdpHint::Empty &&
	       UnknownUdpPacketHint(19, 0xE3) == UnknownUdpHint::Ed2kKadMarker &&
	       UnknownUdpPacketHint(19, static_cast<std::uint8_t>('d')) ==
	           UnknownUdpHint::BtBencodeLike &&
	       UnknownUdpPacketHint(19, 0xFF) == UnknownUdpHint::Unclassified;
}

static bool test_rate_limit_with_simulated_clock()
{
	UnknownUdpPacketLogState state;
	UnknownUdpPacketLogSnapshot snap;
	unsigned nEmits = 0;
	std::uint32_t nReported = 0;

	const std::uint32_t nWindowMs = 60000u;
	const std::uint32_t t0 = 1000u;

	// Burst of 19-byte unclassified datagrams in one tick.
	for (unsigned i = 0; i < 26; ++i)
	{
		UnknownUdpPacketLogNote(state, 19u, 0xFFu);
		if (UnknownUdpPacketLogTryEmit(state, t0, nWindowMs, snap))
		{
			++nEmits;
			nReported += snap.nCount;
		}
	}

	// First note emits immediately; the rest stay pending inside the window.
	if (nEmits != 1u || nReported != 1u || state.nCount != 25u)
		return false;

	wchar_t sz[192] = {};
	if (!UnknownUdpPacketLogFormat(sz, 192, snap.nCount, snap.nSizeClass, snap.nHint))
		return false;
	if (!FormatLooksSafe(sz))
		return false;

	// Still inside the window: no second line.
	UnknownUdpPacketLogNote(state, 19u, 0xFFu);
	if (UnknownUdpPacketLogTryEmit(state, t0 + 30000u, nWindowMs, snap))
		return false;

	// After the window: one aggregate for the pending burst.
	if (!UnknownUdpPacketLogTryEmit(state, t0 + nWindowMs, nWindowMs, snap))
		return false;

	return snap.nCount == 26u && snap.nSizeClass == UnknownUdpSizeClass::Bytes17To32 &&
	       snap.nHint == UnknownUdpHint::Unclassified && state.nCount == 0u;
}

static bool test_quiet_try_emit_is_noop()
{
	UnknownUdpPacketLogState state;
	UnknownUdpPacketLogSnapshot snap;
	snap.nCount = 7u;
	snap.nSizeClass = UnknownUdpSizeClass::Bytes65To256;
	snap.nHint = UnknownUdpHint::Ed2kKadMarker;
	return !UnknownUdpPacketLogTryEmit(state, 5000u, 60000u, snap) && snap.nCount == 7u &&
	       snap.nSizeClass == UnknownUdpSizeClass::Bytes65To256 &&
	       snap.nHint == UnknownUdpHint::Ed2kKadMarker;
}

// Bugbot: after the first immediate emit, a short burst must still flush
// when the window expires even if no further Note arrives (OnRun path).
static bool test_flush_pending_after_window_without_new_note()
{
	UnknownUdpPacketLogState state;
	UnknownUdpPacketLogSnapshot snap;
	const std::uint32_t nWindowMs = 60000u;
	const std::uint32_t t0 = 2000u;

	UnknownUdpPacketLogNote(state, 19u, 0xFFu);
	if (!UnknownUdpPacketLogTryEmit(state, t0, nWindowMs, snap) || snap.nCount != 1u)
		return false;

	for (unsigned i = 0; i < 35u; ++i)
		UnknownUdpPacketLogNote(state, 19u, 0xFFu);

	if (state.nCount != 35u)
		return false;

	// Inside the window and without a new note: still blocked.
	if (UnknownUdpPacketLogTryEmit(state, t0 + 1000u, nWindowMs, snap))
		return false;
	if (state.nCount != 35u)
		return false;

	// Window expired, still no new note: pending burst must flush.
	if (!UnknownUdpPacketLogTryEmit(state, t0 + nWindowMs, nWindowMs, snap))
		return false;

	return snap.nCount == 35u && snap.nSizeClass == UnknownUdpSizeClass::Bytes17To32 &&
	       state.nCount == 0u &&
	       !UnknownUdpPacketLogTryEmit(state, t0 + nWindowMs + 1u, nWindowMs, snap);
}

static bool test_dominant_size_class_and_hint()
{
	UnknownUdpPacketLogState state;
	UnknownUdpPacketLogSnapshot snap;

	UnknownUdpPacketLogNote(state, 19u, 0xFFu);
	UnknownUdpPacketLogNote(state, 19u, 0xFFu);
	UnknownUdpPacketLogNote(state, 40u, 0xE4);
	if (!UnknownUdpPacketLogTryEmit(state, 0u, 60000u, snap))
		return false;

	return snap.nCount == 3u && snap.nSizeClass == UnknownUdpSizeClass::Bytes17To32 &&
	       snap.nHint == UnknownUdpHint::Unclassified;
}

void register_unknown_udp_packet_log_smoke_tests(TestSuite& suite)
{
	suite.add_test(
	    "unknown_udp_log_format_omits_endpoint_and_payload",
	    test_format_omits_endpoint_and_payload);
	suite.add_test("unknown_udp_log_size_class_and_hint_mapping", test_size_class_and_hint_mapping);
	suite.add_test(
	    "unknown_udp_log_rate_limit_simulated_clock", test_rate_limit_with_simulated_clock);
	suite.add_test("unknown_udp_log_quiet_try_emit_noop", test_quiet_try_emit_is_noop);
	suite.add_test(
	    "unknown_udp_log_flush_pending_after_window_without_new_note",
	    test_flush_pending_after_window_without_new_note);
	suite.add_test("unknown_udp_log_dominant_size_class_and_hint", test_dominant_size_class_and_hint);
}

ENVY_REGISTER_TEST_MODULE(register_unknown_udp_packet_log_smoke_tests);
