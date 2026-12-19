//
// test_kad_search_source_request_smoke.cpp
//
// Deterministic smoke tests for Kad2 SEARCH_SOURCE_REQ framing and the
// app-trigger policy (#86/#372). Pure helpers only — no live network.
// Includes a simulated-clock multi-download harness for contacts-available
// fairness (1 / 10 / 100 / 500 downloads).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/KadSearchSourceRequest.h"
#include "../Envy/KadBootstrapRotation.h"
#include "../Envy/KadSearchResDelivery.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <vector>

static bool test_encode_kad2_golden_vector()
{
	std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_BODY_SIZE> buf{};
	std::array<uint8_t, KAD_ID_SIZE> hash{};
	for (size_t i = 0; i < hash.size(); ++i)
		hash[i] = static_cast<uint8_t>(i + 1);

	const size_t n = KadEncodeSearchSourceRequest(
		buf.data(), buf.size(), hash.data(), 0x1234u, 0x1122334455667788ull);
	if (n != KAD_SEARCH_SOURCE_REQ_BODY_SIZE)
		return false;
	if (std::memcmp(buf.data(), hash.data(), KAD_ID_SIZE) != 0)
		return false;

	const std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_TAIL_SIZE> expectedTail = {
		0x34, 0x12,
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11
	};
	if (std::memcmp(
			buf.data() + KAD_ID_SIZE, expectedTail.data(), expectedTail.size()) != 0)
		return false;

	uint16_t startPosition = 0;
	uint64_t fileSize = 0;
	if (!KadDecodeSearchSourceRequestTail(
			buf.data() + KAD_ID_SIZE,
			KAD_SEARCH_SOURCE_REQ_TAIL_SIZE,
			startPosition,
			fileSize))
		return false;
	return startPosition == 0x1234u && fileSize == 0x1122334455667788ull;
}

static bool test_encode_masks_start_position_high_bit()
{
	std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_BODY_SIZE> buf{};
	std::array<uint8_t, KAD_ID_SIZE> hash{};
	if (KadEncodeSearchSourceRequest(
			buf.data(), buf.size(), hash.data(), 0x9234u, 1) != buf.size())
		return false;
	return buf[KAD_ID_SIZE] == 0x34 && buf[KAD_ID_SIZE + 1] == 0x12;
}

static bool test_encode_rejects_short_buffer()
{
	std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_BODY_SIZE - 1> tiny{};
	std::array<uint8_t, KAD_ID_SIZE> hash{};
	return KadEncodeSearchSourceRequest(
		tiny.data(), tiny.size(), hash.data(), 0, 1) == 0;
}

static bool test_decode_legacy_hash_only()
{
	uint16_t startPosition = 99;
	uint64_t fileSize = 99;
	return KadDecodeSearchSourceRequestTail(
		nullptr, 0, startPosition, fileSize) &&
		startPosition == 0 && fileSize == 0;
}

static bool test_decode_legacy_size_only()
{
	const std::array<uint8_t, sizeof(uint64_t)> tail = {
		0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11
	};
	uint16_t startPosition = 99;
	uint64_t fileSize = 0;
	if (!KadDecodeSearchSourceRequestTail(
			tail.data(), tail.size(), startPosition, fileSize))
		return false;
	return startPosition == 0 && fileSize == 0x1122334455667788ull;
}

static bool test_decode_rejects_malformed_tail_lengths()
{
	std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_TAIL_SIZE + 1> tail{};
	uint16_t startPosition = 0;
	uint64_t fileSize = 0;

	const size_t invalidLengths[] = { 1, 7, 9, 11 };
	for (const size_t length : invalidLengths)
	{
		if (KadDecodeSearchSourceRequestTail(
				tail.data(), length, startPosition, fileSize))
			return false;
	}
	return true;
}

static bool test_decode_boundary_start_and_size()
{
	std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_BODY_SIZE> buf{};
	std::array<uint8_t, KAD_ID_SIZE> hash{};

	if (KadEncodeSearchSourceRequest(
			buf.data(), buf.size(), hash.data(), 0, 0) != buf.size())
		return false;

	uint16_t startPosition = 99;
	uint64_t fileSize = 99;
	if (!KadDecodeSearchSourceRequestTail(
			buf.data() + KAD_ID_SIZE,
			KAD_SEARCH_SOURCE_REQ_TAIL_SIZE,
			startPosition,
			fileSize) ||
		startPosition != 0 || fileSize != 0)
		return false;

	if (KadEncodeSearchSourceRequest(
			buf.data(),
			buf.size(),
			hash.data(),
			KAD_SEARCH_SOURCE_START_POSITION_MASK,
			UINT64_MAX) != buf.size())
		return false;
	if (!KadDecodeSearchSourceRequestTail(
			buf.data() + KAD_ID_SIZE,
			KAD_SEARCH_SOURCE_REQ_TAIL_SIZE,
			startPosition,
			fileSize) ||
		startPosition != KAD_SEARCH_SOURCE_START_POSITION_MASK ||
		fileSize != UINT64_MAX)
		return false;

	const std::array<uint8_t, KAD_SEARCH_SOURCE_REQ_TAIL_SIZE> highBitTail = {
		0xff, 0xff,
		0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
	};
	return KadDecodeSearchSourceRequestTail(
			highBitTail.data(),
			highBitTail.size(),
			startPosition,
			fileSize) &&
		startPosition == KAD_SEARCH_SOURCE_START_POSITION_MASK &&
		fileSize == 1;
}

static bool test_policy_requires_kad_and_hash_and_size()
{
	if (KadMayTriggerSourceSearch(false, true, true, true, 1000, 0, 100, 1))
		return false;
	if (KadMayTriggerSourceSearch(true, false, true, true, 1000, 0, 100, 1))
		return false;
	if (KadMayTriggerSourceSearch(true, true, false, true, 1000, 0, 100, 1))
		return false;
	if (KadMayTriggerSourceSearch(true, true, true, false, 1000, 0, 100, 1))
		return false;
	return KadMayTriggerSourceSearch(true, true, true, true, 1000, 0, 100, 1);
}

static bool test_policy_period_throttle()
{
	if (!KadMayTriggerSourceSearch(true, true, true, true, 5000, 0, 1000, 1))
		return false;
	if (KadMayTriggerSourceSearch(true, true, true, true, 5500, 5000, 1000, 1))
		return false;
	return KadMayTriggerSourceSearch(true, true, true, true, 6000, 5000, 1000, 1);
}

// Simulated multi-download empty-table period: schedule is due, but contacts==0
// must not allow SearchSource; defer path advances the per-download period.
static bool test_policy_empty_table_defers_without_trigger()
{
	const uint32_t period = 1000;
	uint32_t tLastA = 0;
	uint32_t tLastB = 0;
	const uint32_t t0 = 5000;

	if (KadMayTriggerSourceSearch(true, true, true, true, t0, tLastA, period, 0))
		return false;
	if (!KadShouldDeferEmptySourceSearch(true, true, true, true, t0, tLastA, period, 0))
		return false;
	tLastA = t0;
	tLastB = t0;

	// Same downloads inside the period: neither trigger nor defer again.
	if (KadMayTriggerSourceSearch(true, true, true, true, t0 + 500, tLastA, period, 0))
		return false;
	if (KadShouldDeferEmptySourceSearch(true, true, true, true, t0 + 500, tLastB, period, 0))
		return false;

	// Next period while still empty: defer only (no SearchSource).
	const uint32_t t1 = t0 + period;
	if (KadMayTriggerSourceSearch(true, true, true, true, t1, tLastA, period, 0))
		return false;
	if (!KadShouldDeferEmptySourceSearch(true, true, true, true, t1, tLastA, period, 0))
		return false;
	tLastA = t1;
	tLastB = t1;

	// Contacts appear: normal trigger on the next due slot (no starvation).
	const uint32_t t2 = t1 + period;
	if (KadShouldDeferEmptySourceSearch(true, true, true, true, t2, tLastA, period, 3))
		return false;
	if (!KadMayTriggerSourceSearch(true, true, true, true, t2, tLastA, period, 3))
		return false;
	return true;
}

static bool test_empty_skip_aggregate_rate_limit()
{
	std::optional<uint32_t> tLastRecord;
	uint32_t nCount = 0;
	const uint32_t aggPeriod = 60000;

	// Many downloads at the same tick: one aggregate bump only.
	for (int i = 0; i < 200; ++i)
	{
		if (KadMayRecordEmptySourceSearchSkip(1000, tLastRecord, aggPeriod))
		{
			tLastRecord = 1000;
			++nCount;
		}
	}
	if (nCount != 1)
		return false;

	if (KadMayRecordEmptySourceSearchSkip(1000 + aggPeriod - 1, tLastRecord, aggPeriod))
		return false;
	if (!KadMayRecordEmptySourceSearchSkip(1000 + aggPeriod, tLastRecord, aggPeriod))
		return false;
	return true;
}

static bool test_admit_already_active_and_budget()
{
	if (KadAdmitSourceSearch(
	        true, true, true, true, 5000, 0, 1000, 10, true, 0, 30, std::nullopt, 1000) !=
	    KadSourceSearchAdmit::SkipAlreadyActive)
		return false;
	if (KadAdmitSourceSearch(
	        true, true, true, true, 5000, 0, 1000, 10, false, 30, 30, std::nullopt, 1000) !=
	    KadSourceSearchAdmit::DeferGlobalBudget)
		return false;
	if (KadAdmitSourceSearch(
	        true, true, true, true, 5000, 0, 1000, 10, false, 0, 30, 4500, 1000) !=
	    KadSourceSearchAdmit::DeferAskInterval)
		return false;
	return KadAdmitSourceSearch(
	           true, true, true, true, 5000, 0, 1000, 10, false, 0, 30, 4000, 1000) ==
	       KadSourceSearchAdmit::Emit;
}

struct SimDownload
{
	std::array<BYTE, KAD_ID_SIZE> hash{};
	KadSourceSearchSchedule schedule;
	uint32_t emissions = 0;
	uint32_t deferBudget = 0;
	uint32_t skipActive = 0;
};

struct SimKadTransport
{
	KadOutstandingSearchMap map;
	std::optional<uint32_t> tLastAsk;
	uint32_t schedulerCalls = 0;
	uint32_t searchStarts = 0;
	uint32_t udpEmissions = 0;
	uint32_t peakActive = 0;
	uint32_t contactsPerSearch = 10;
};

static void SimKadTickDownloads(
    SimKadTransport& kad,
    std::vector<SimDownload>& downloads,
    uint32_t tNow,
    uint32_t nPeriodMs,
    uint32_t nContacts)
{
	kad.map.Expire(tNow);
	for (SimDownload& dl : downloads)
	{
		if (!dl.schedule.Due(tNow, nPeriodMs))
			continue;
		++kad.schedulerCalls;
		const bool bActive = kad.map.IsActive(KadSearchKind::Source, dl.hash.data(), tNow);
		const uint32_t nActive = static_cast<uint32_t>(
		    kad.map.CountActive(KadSearchKind::Source, tNow));
		const KadSourceSearchAdmit admit = KadAdmitSourceSearch(
		    true,
		    true,
		    true,
		    true,
		    tNow,
		    0,
		    nPeriodMs,
		    nContacts,
		    bActive,
		    nActive,
		    KAD_MAX_CONCURRENT_SOURCE_SEARCHES,
		    kad.tLastAsk,
		    KAD_SOURCE_SEARCH_ASK_INTERVAL_MS);

		if (admit == KadSourceSearchAdmit::SkipNotDue)
			continue;

		if (admit == KadSourceSearchAdmit::Emit)
		{
			if (!kad.map.Register(KadSearchKind::Source, dl.hash.data(), tNow))
			{
				++dl.deferBudget;
				continue;
			}
			kad.tLastAsk = tNow;
			++kad.searchStarts;
			kad.udpEmissions += kad.contactsPerSearch;
			++dl.emissions;
			const uint32_t after = static_cast<uint32_t>(
			    kad.map.CountActive(KadSearchKind::Source, tNow));
			if (after > kad.peakActive)
				kad.peakActive = after;
			dl.schedule.Record(tNow, admit);
			continue;
		}

		dl.schedule.Record(tNow, admit);
		if (admit == KadSourceSearchAdmit::SkipAlreadyActive)
		{
			++dl.skipActive;
			continue;
		}

		if (admit == KadSourceSearchAdmit::DeferGlobalBudget ||
		    admit == KadSourceSearchAdmit::DeferAskInterval)
		{
			++dl.deferBudget;
			// Stay due: do not advance tLast (fairness).
			continue;
		}
	}
}

static bool run_contacts_available_scale(size_t nDownloads, uint32_t nContacts)
{
	const uint32_t periodQuarter = 30000; // SearchPeriod/4 default
	const uint32_t period = periodQuarter;
	std::vector<SimDownload> downloads(nDownloads);
	for (size_t i = 0; i < nDownloads; ++i)
	{
		downloads[i].hash[0] = static_cast<BYTE>(i & 0xFF);
		downloads[i].hash[1] = static_cast<BYTE>((i >> 8) & 0xFF);
		downloads[i].hash[2] = static_cast<BYTE>((i >> 16) & 0xFF);
		downloads[i].hash[3] = 0xA5;
	}

	SimKadTransport kad;
	// Without fairness, schedule-ready + contacts would admit all N on one tick.
	// With fairness: <=1 start per ask interval, peak active <= 30, no starve.

	uint32_t t = 1000;
	SimKadTickDownloads(kad, downloads, t, period, nContacts);
	if (nContacts == 0)
		return kad.searchStarts == 0 && kad.udpEmissions == 0;

	if (kad.searchStarts != 1 || kad.udpEmissions != kad.contactsPerSearch)
		return false;

	// Run long enough for every download to obtain at least one start:
	// 1 Hz ask spacing + 45 s lifetime slots recycling under a 30-search cap.
	const uint32_t maxSteps = static_cast<uint32_t>(nDownloads) * 3u + 120u;
	for (uint32_t step = 0; step < maxSteps; ++step)
	{
		t += KAD_SOURCE_SEARCH_ASK_INTERVAL_MS;
		SimKadTickDownloads(kad, downloads, t, period, nContacts);
		if (kad.peakActive > KAD_MAX_CONCURRENT_SOURCE_SEARCHES)
			return false;

		bool allStarted = true;
		for (const SimDownload& dl : downloads)
		{
			if (dl.emissions == 0)
			{
				allStarted = false;
				break;
			}
		}
		if (allStarted)
			break;
	}

	if (kad.peakActive > KAD_MAX_CONCURRENT_SOURCE_SEARCHES)
		return false;
	if (kad.schedulerCalls == 0)
		return false;
	for (const SimDownload& dl : downloads)
	{
		if (dl.emissions == 0)
			return false;
	}

	// Same-hash re-entry while active must not add UDP emissions.
	const uint32_t udpBefore = kad.udpEmissions;
	const uint32_t startsBefore = kad.searchStarts;
	// Force download 0 due while keeping its outstanding entry alive if present.
	downloads[0].schedule = KadSourceSearchSchedule{};
	SimKadTickDownloads(kad, downloads, t, period, nContacts);
	if (kad.map.IsActive(KadSearchKind::Source, downloads[0].hash.data(), t))
	{
		if (kad.searchStarts != startsBefore || kad.udpEmissions != udpBefore)
			return false;
	}
	return true;
}

static bool test_post_bootstrap_source_search()
{
	SimKadTransport kad;
	std::vector<SimDownload> downloads(2);
	downloads[1].hash[0] = 1;
	SimKadTickDownloads(kad, downloads, 1000, 30000, 0);
	SimKadTickDownloads(kad, downloads, 31000, 30000, 0);
	SimKadTickDownloads(kad, downloads, 60999, 30000, 10);
	if (kad.searchStarts || kad.udpEmissions)
		return false;
	SimKadTickDownloads(kad, downloads, 61000, 30000, 10);
	if (kad.searchStarts != 1 || downloads[0].emissions != 1)
		return false;
	SimKadTickDownloads(kad, downloads, 62000, 30000, 10);
	if (kad.searchStarts != 2 || downloads[1].emissions != 1)
		return false;

	// Losing contacts after a real start does not shorten or reset its wait.
	SimKadTickDownloads(kad, downloads, 91000, 30000, 0);
	SimKadTickDownloads(kad, downloads, 61000 + KAD_SOURCE_SEARCH_REASK_MS - 1, 30000, 10);
	if (kad.searchStarts != 2)
		return false;
	SimKadTickDownloads(kad, downloads, 61000 + KAD_SOURCE_SEARCH_REASK_MS, 30000, 10);
	return kad.searchStarts == 3 && downloads[0].emissions == 2;
}

static bool test_source_silent_peers()
{
	// Nine silent transactions fill the usable slots for 30 s. A fixed
	// queue order would otherwise give the first 60 files every turn.
	std::vector<KadSourceSearchSchedule> files(100);
	KadSourceSearchPriority priority;
	uint32_t nextFree = 0;
	size_t started = 0;
	for (uint32_t t = 1000; t <= 3001000; t += 1000)
	{
		for (auto& file : files)
		{
			if (!file.Due(t, 30000) || !priority.Allow(t, file.IsReask()))
				continue;
			const size_t outstanding = t < nextFree ? 9 : 0;
			if (!KadBootstrapBatchLimit(10, outstanding, 10))
				continue;
			if (file.IsReask() && started < files.size())
				return false;
			file.Record(t, KadSourceSearchAdmit::Emit);
			++started;
			nextFree = t + 30000;
		}
	}
	return started == files.size() + 1 && priority.Allow(3010000, true);
}

static bool test_source_transport_failure()
{
	KadSourceSearchSchedule schedule;
	KadSourceSearchStats stats;
	const auto failed = KadDispatchSourceSearch(3, [](size_t)
	                                            { return false; }, stats);
	schedule.Record(0xfffffff0u, failed);
	if (failed != KadSourceSearchAdmit::DeferTransport || stats.started || stats.datagrams ||
	    schedule.Due(29983, 30000) || !schedule.Due(29984, 30000))
		return false;
	const auto partial = KadDispatchSourceSearch(3, [](size_t i)
	                                             { return i == 1; }, stats);
	schedule.Record(29984, partial);
	return partial == KadSourceSearchAdmit::Emit && stats.planned == 2 && stats.started == 1 &&
	       stats.datagrams == 1 && stats.sendFailed == 5 && !schedule.Due(59984, 30000);
}

static bool test_source_zero_tick_spacing()
{
	SimKadTransport kad;
	std::vector<SimDownload> downloads(2);
	downloads[0].hash[0] = 1;
	downloads[1].hash[0] = 2;
	SimKadTickDownloads(kad, downloads, 0, 30000, 10);
	if (kad.searchStarts != 1)
		return false;
	SimKadTickDownloads(kad, downloads, 999, 30000, 10);
	if (kad.searchStarts != 1)
		return false;
	SimKadTickDownloads(kad, downloads, 1000, 30000, 10);
	return kad.searchStarts == 2 && !KadMayRecordEmptySourceSearchSkip(0, 0, 60000) &&
	       !KadMayRecordEmptySourceSearchSkip(59999, 0, 60000) &&
	       KadMayRecordEmptySourceSearchSkip(60000, 0, 60000);
}

static bool test_source_context_wrap()
{
	KadOutstandingSearchMap map;
	const DWORD start = 0xfffffff0u;
	const DWORD deadline = KAD_SEARCH_CONTEXT_LIFETIME_MS - 16u;
	BYTE answered[KAD_ID_SIZE] = { 1 };
	BYTE silent[KAD_ID_SIZE] = { 2 };
	if (!map.Register(KadSearchKind::Source, answered, start) ||
	    !map.Register(KadSearchKind::Source, silent, start))
		return false;
	KadOutstandingSearch ctx;
	bool expired = true;
	for (DWORD tick : { start, DWORD(0), DWORD(deadline - 1) })
	{
		if (!map.IsActive(KadSearchKind::Source, answered, tick) ||
		    map.CountActive(KadSearchKind::Source, tick) != 2 ||
		    !map.Lookup(silent, tick, ctx, expired) || expired ||
		    map.Expire(tick) != 0 || map.Size() != 2)
			return false;
	}
	return map.MarkSourceAnswered(answered) &&
	       !map.IsActive(KadSearchKind::Source, silent, deadline) &&
	       map.CountActive(KadSearchKind::Source, deadline) == 0 &&
	       map.Lookup(silent, deadline, ctx, expired) && expired &&
	       map.Expire(deadline) == 1 && map.Size() == 0;
}

static bool test_source_eviction_across_wrap()
{
	KadOutstandingSearchMap map;
	BYTE oldest[KAD_ID_SIZE] = { 1 };
	const DWORD start = MAXDWORD - KAD_SEARCH_CONTEXT_LIFETIME_MS;
	if (!map.Register(KadSearchKind::Source, oldest, start))
		return false;
	for (size_t i = 1; i <= KAD_OUTSTANDING_SEARCH_MAX; ++i)
	{
		BYTE newer[KAD_ID_SIZE] = { 2, static_cast<BYTE>(i) };
		if (!map.Register(KadSearchKind::Source, newer, start + static_cast<DWORD>(i)))
			return false;
	}
	return map.Size() == KAD_OUTSTANDING_SEARCH_MAX &&
	       !map.IsActive(KadSearchKind::Source, oldest, start + static_cast<DWORD>(KAD_OUTSTANDING_SEARCH_MAX));
}

static bool test_source_response_lifecycle()
{
	KadOutstandingSearchMap map;
	std::array<BYTE, KAD_ID_SIZE> answered{}, silent{}, keyword{};
	silent[0] = 1;
	keyword[0] = 2;
	if (!map.Register(KadSearchKind::Source, answered.data(), 1000) ||
	    !map.Register(KadSearchKind::Source, silent.data(), 1000) ||
	    !map.Register(KadSearchKind::Keyword, keyword.data(), 1000))
		return false;
	if (!map.MarkSourceAnswered(answered.data()) || map.MarkSourceAnswered(answered.data()) ||
	    map.MarkSourceAnswered(keyword.data()))
		return false;
	if (map.Expire(1000 + KAD_SEARCH_CONTEXT_LIFETIME_MS) != 1 || map.Size() != 0)
		return false;
	map.Register(KadSearchKind::Source, answered.data(), 50000);
	map.Register(KadSearchKind::Source, silent.data(), 50000);
	map.Register(KadSearchKind::Keyword, keyword.data(), 50000);
	return map.MarkSourceAnswered(answered.data()) && map.CancelSources() == 1 &&
	       map.CancelSources() == 0 && map.Size() == 1 &&
	       !map.IsActive(KadSearchKind::Source, silent.data(), 50001) &&
	       map.IsActive(KadSearchKind::Keyword, keyword.data(), 50001);
}

static bool test_contacts_available_scale_1()
{
	return run_contacts_available_scale(1, 10);
}

static bool test_contacts_available_scale_10()
{
	return run_contacts_available_scale(10, 10);
}

static bool test_contacts_available_scale_100()
{
	return run_contacts_available_scale(100, 10);
}

static bool test_contacts_available_scale_500()
{
	return run_contacts_available_scale(500, 10);
}

static bool test_legacy_unbounded_would_fan_out()
{
	// Document the pre-fix defect: schedule-ready + contacts with no
	// active/budget gates admits every download on the same tick.
	const size_t n = 100;
	uint32_t admits = 0;
	for (size_t i = 0; i < n; ++i)
	{
		if (KadMayTriggerSourceSearch(true, true, true, true, 5000, 0, 1000, 10))
			++admits;
	}
	return admits == n;
}

void register_kad_search_source_request_smoke_tests(TestSuite& suite)
{
	suite.add_test("Kad SEARCH_SOURCE_REQ Kad2 golden vector", test_encode_kad2_golden_vector);
	suite.add_test("Kad SEARCH_SOURCE_REQ masks start position", test_encode_masks_start_position_high_bit);
	suite.add_test("Kad SEARCH_SOURCE_REQ rejects short buffer", test_encode_rejects_short_buffer);
	suite.add_test("Kad SEARCH_SOURCE_REQ legacy hash-only decode", test_decode_legacy_hash_only);
	suite.add_test("Kad SEARCH_SOURCE_REQ legacy size-only decode", test_decode_legacy_size_only);
	suite.add_test("Kad SEARCH_SOURCE_REQ malformed tail lengths", test_decode_rejects_malformed_tail_lengths);
	suite.add_test("Kad SEARCH_SOURCE_REQ start/size boundaries", test_decode_boundary_start_and_size);
	suite.add_test("Kad SearchSource app-trigger policy gates", test_policy_requires_kad_and_hash_and_size);
	suite.add_test("Kad SearchSource app-trigger period throttle", test_policy_period_throttle);
	suite.add_test("Kad SearchSource empty-table defers without trigger", test_policy_empty_table_defers_without_trigger);
	suite.add_test("Kad SearchSource empty-skip aggregate rate limit", test_empty_skip_aggregate_rate_limit);
	suite.add_test("Kad SearchSource admit already-active and budget", test_admit_already_active_and_budget);
	suite.add_test("Kad SearchSource silent peer budget and first attempts", test_source_silent_peers);
	suite.add_test("Kad SearchSource post-bootstrap first due tick", test_post_bootstrap_source_search);
	suite.add_test("Kad SearchSource transport failure and partial send", test_source_transport_failure);
	suite.add_test("Kad SearchSource reply expiry and cancellation", test_source_response_lifecycle);
	suite.add_test("Kad SearchSource zero tick pacing", test_source_zero_tick_spacing);
	suite.add_test("Kad SearchSource context lifetime across tick wrap", test_source_context_wrap);
	suite.add_test("Kad SearchSource oldest context across tick wrap", test_source_eviction_across_wrap);
	suite.add_test("Kad SearchSource contacts-available scale 1", test_contacts_available_scale_1);
	suite.add_test("Kad SearchSource contacts-available scale 10", test_contacts_available_scale_10);
	suite.add_test("Kad SearchSource contacts-available scale 100", test_contacts_available_scale_100);
	suite.add_test("Kad SearchSource contacts-available scale 500", test_contacts_available_scale_500);
	suite.add_test("Kad SearchSource legacy unbounded fan-out contrast", test_legacy_unbounded_would_fan_out);
}

ENVY_REGISTER_TEST_MODULE(register_kad_search_source_request_smoke_tests);
