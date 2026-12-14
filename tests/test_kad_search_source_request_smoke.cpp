//
// test_kad_search_source_request_smoke.cpp
//
// Deterministic smoke tests for Kad2 SEARCH_SOURCE_REQ framing and the
// app-trigger policy (#86/#372). Pure helpers only — no live network.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#include "test_framework.h"
#include "../Envy/KadSearchSourceRequest.h"

#include <array>
#include <cstdint>
#include <cstring>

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
	uint32_t tLastRecord = 0;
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
}

ENVY_REGISTER_TEST_MODULE(register_kad_search_source_request_smoke_tests);
