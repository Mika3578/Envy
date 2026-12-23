//
// test_unknown_udp_packet_log_smoke.cpp
//
// Deterministic smoke tests for unknown-UDP DEBUG aggregation: the
// formatted helper never contains an endpoint or payload, the rate
// limit uses a simulated clock, and a synthetic mixed trace reports
// classified, unknown and logged counts separately on the #583
// classification base. Line count is not a TryRead-duration claim.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "../test_framework.h"
#include "../../Envy/UnknownUdpPacketLog.h"
#include "../../Envy/KadUdpObfuscation.h"

#include <cstdint>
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

namespace
{

// Synthetic NodeID used by the #583 golden Kad2 HELLO_RES vectors.
const std::uint8_t kTraceKadId[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };

// Golden obfuscated HELLO_RES, 38-byte NodeID-key path. Same classification
// base as #583: KadUdpTryDeobfuscateForDispatch, no live payloads.
const std::uint8_t kGoldenHelloRes38[] = {
	0x40, 0x34, 0x12, 0xF1, 0xFC, 0xEE, 0x5E, 0xD4, 0x1D, 0xC0, 0x05, 0xC4, 0xF7, 0x5D, 0x66, 0xE0,
	0x8A, 0x9E, 0x38, 0xDB, 0x59, 0x8F, 0x66, 0xEE, 0xF6, 0xFC, 0x4D, 0x05, 0xED, 0x65, 0x75, 0xAD,
	0xCA, 0x83, 0xC5, 0xD4, 0x0B, 0xD8
};

struct SyntheticDatagram
{
	const std::uint8_t* pBytes;
	std::uint32_t nLength;
};

struct TraceCounts
{
	std::uint32_t nClassified = 0;
	std::uint32_t nUnknown = 0;
	std::uint32_t nLoggedDatagrams = 0;
	std::uint32_t nLoggedLines = 0;
};

bool IsClearEd2kKadMarker(std::uint8_t nFirst)
{
	return nFirst == 0xE3 || nFirst == 0xE4 || nFirst == 0xE5 || nFirst == 0xD4 || nFirst == 0xC5;
}

// Classification used on #583 after other families fall through: a clear
// ED2K/Kad marker, or a Kad deobfuscation that yields E4/E5. Anything else
// is unknown. This PR must not change these two counts.
bool ClassifyOnKadDeobfuscationBase(const std::uint8_t* pBytes, std::uint32_t nLength)
{
	if (pBytes == nullptr || nLength == 0u)
		return false;
	if (IsClearEd2kKadMarker(pBytes[0]))
		return true;

	std::uint8_t plain[96] = {};
	std::size_t nPlain = 0;
	return KadUdpTryDeobfuscateForDispatch(
	    pBytes, nLength, kTraceKadId, 0, plain, sizeof(plain), nPlain);
}

void ReplaySyntheticTrace(
    const SyntheticDatagram* pTrace, unsigned nFrames, std::uint32_t tNow,
    std::uint32_t nWindowMs, TraceCounts& counts)
{
	UnknownUdpPacketLogState state;
	UnknownUdpPacketLogSnapshot snap;

	for (unsigned i = 0; i < nFrames; ++i)
	{
		const SyntheticDatagram& frame = pTrace[i];
		if (ClassifyOnKadDeobfuscationBase(frame.pBytes, frame.nLength))
		{
			++counts.nClassified;
			continue;
		}

		++counts.nUnknown;
		const std::uint8_t nFirst = (frame.nLength > 0u) ? frame.pBytes[0] : 0;
		UnknownUdpPacketLogNote(state, frame.nLength, nFirst);
		if (UnknownUdpPacketLogTryEmit(state, tNow, nWindowMs, snap))
		{
			++counts.nLoggedLines;
			counts.nLoggedDatagrams += snap.nCount;
		}
	}

	if (UnknownUdpPacketLogTryEmit(state, tNow + nWindowMs, nWindowMs, snap))
	{
		++counts.nLoggedLines;
		counts.nLoggedDatagrams += snap.nCount;
	}
}

} // namespace

// Identical synthetic trace on the #583 classification base. Classified and
// unknown counts stay independent of logging. Logged datagrams must equal
// unknown; emitted lines are a separate diagnostic counter. Line count is
// not a TryRead-duration measurement (#747 owns receive-scheduling work).
static bool test_synthetic_trace_classified_unknown_logged_counts()
{
	const std::uint8_t clearKad[] = { 0xE4, 0x19, 0x01, 0x02 };
	const std::uint8_t unknown19[19] = {
		0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
		0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11, 0x12
	};
	std::uint8_t unknown44[44];
	for (unsigned i = 0; i < 44; ++i)
		unknown44[i] = static_cast<std::uint8_t>(0xF0u + (i & 0x0Fu));
	unknown44[0] = 0xFF;

	const SyntheticDatagram trace[] = {
		{ clearKad, sizeof(clearKad) },
		{ kGoldenHelloRes38, sizeof(kGoldenHelloRes38) },
		{ unknown19, sizeof(unknown19) },
		{ unknown19, sizeof(unknown19) },
		{ unknown44, sizeof(unknown44) },
		{ clearKad, sizeof(clearKad) },
		{ unknown19, sizeof(unknown19) },
	};

	TraceCounts counts;
	ReplaySyntheticTrace(trace, 7u, 1000u, 60000u, counts);

	if (counts.nClassified != 3u || counts.nUnknown != 4u)
		return false;
	if (counts.nLoggedDatagrams != counts.nUnknown)
		return false;
	// First unknown emits immediately; the rest flush after the window.
	if (counts.nLoggedLines != 2u)
		return false;

	wchar_t sz[192] = {};
	if (!UnknownUdpPacketLogFormat(
	        sz, 192, counts.nLoggedDatagrams, UnknownUdpSizeClass::Bytes17To32,
	        UnknownUdpHint::Unclassified))
		return false;
	return FormatLooksSafe(sz) && ContainsAscii(sz, L"count=4");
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
	suite.add_test(
	    "unknown_udp_log_synthetic_trace_classified_unknown_logged_counts",
	    test_synthetic_trace_classified_unknown_logged_counts);
}

ENVY_REGISTER_TEST_MODULE(register_unknown_udp_packet_log_smoke_tests);
