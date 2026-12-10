//
// test_kad_transfers_lock_order_smoke.cpp
//
// Regression coverage for Kad/Transfers lock order and outstanding-request
// mutation. Independent of the UI and of CKademlia, which EnvyTests does
// not instantiate.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/KadLockOrder.h"

#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <thread>

static bool test_kad_lock_order_transfers_before_kad()
{
	return KadLockOrderTransfersBeforeKad() && KAD_LOCK_ORDER_TRANSFERS == 1 && KAD_LOCK_ORDER_KAD == 2;
}

static bool test_source_delivery_refused_while_kad_held()
{
	return !KadSourceDeliveryAllowed(true) && KadMustDeferSourceDelivery(true) && KadSourceDeliveryAllowed(false) && !KadMustDeferSourceDelivery(false);
}

static bool test_outstanding_mutation_requires_kad_lock()
{
	return KadMayMutateOutstandingRequests(true) && !KadMayMutateOutstandingRequests(false);
}

static bool test_kad_file_hash_input_validation()
{
	unsigned char hash[16] = {};
	return !KadFileHashAcceptable(nullptr, 16u) && !KadFileHashAcceptable(hash, 0u) && !KadFileHashAcceptable(hash, 15u) && !KadFileHashAcceptable(hash, 17u) && KadFileHashAcceptable(hash, 16u);
}

static bool test_kad_section_hold_tracks_nested_ownership()
{
	if (KadSectionHeldByThisThread())
		return false;

	{
		KadSectionHoldScope outer;
		if (!KadSectionHeldByThisThread() || KadSourceDeliveryAllowed(KadSectionHeldByThisThread()))
			return false;
		{
			KadSectionHoldScope inner;
			if (!KadSectionHeldByThisThread())
				return false;
		}
		if (!KadSectionHeldByThisThread())
			return false;
		outer.Release();
		if (KadSectionHeldByThisThread())
			return false;
		if (!KadSourceDeliveryAllowed(KadSectionHeldByThisThread()))
			return false;
	}

	return !KadSectionHeldByThisThread();
}

// Transfers thread: Transfers, then Kad. Kad thread: copy while Kad is held,
// release Kad, then take Transfers. Both must finish.
static bool test_corrected_kad_transfers_order_completes()
{
	std::mutex transfers;
	std::mutex kad;
	std::atomic<int> finished{ 0 };
	std::atomic<bool> deliveredWhileHeld{ false };

	std::thread transfersWork([&]
	                          {
		std::lock_guard<std::mutex> transfersLock(transfers);
		std::this_thread::sleep_for(std::chrono::milliseconds(40));
		std::lock_guard<std::mutex> kadLock(kad);
		finished.fetch_add(1); });

	std::thread kadWork([&]
	                    {
		const bool defer = [&] {
			std::lock_guard<std::mutex> kadLock(kad);
			KadSectionHoldScope hold;
			const bool mustDefer = KadMustDeferSourceDelivery(KadSectionHeldByThisThread());
			if (!mustDefer || KadSourceDeliveryAllowed(KadSectionHeldByThisThread()))
				deliveredWhileHeld = true;
			return mustDefer;
		}();
		if (defer && KadSourceDeliveryAllowed(KadSectionHeldByThisThread()))
		{
			std::lock_guard<std::mutex> transfersLock(transfers);
			finished.fetch_add(1);
		} });

	transfersWork.join();
	kadWork.join();
	return finished.load() == 2 && !deliveredWhileHeld.load() && !KadSectionHeldByThisThread();
}

// HELLO registration and SEARCH_RES matching both mutate the outstanding
// table. Under the Kad lock the map stays usable across concurrent writers.
static bool test_outstanding_hello_and_search_res_serialized()
{
	std::mutex tableLock;
	std::map<unsigned, int> table;
	std::atomic<unsigned> nextId{ 1 };
	std::atomic<bool> mutatedUnlocked{ false };
	std::atomic<int> failures{ 0 };

	std::thread hello([&]
	                  {
		KadSectionHoldScope hold;
		for (int i = 0; i < 300; ++i)
		{
			if (!KadMayMutateOutstandingRequests(KadSectionHeldByThisThread()))
			{
				mutatedUnlocked = true;
				failures.fetch_add(1);
			}
			std::lock_guard<std::mutex> lock(tableLock);
			const unsigned id = nextId.fetch_add(1);
			table[id] = 7;
			if (table.size() > 64)
				table.erase(table.begin());
		} });

	std::thread searchRes([&]
	                      {
		KadSectionHoldScope hold;
		for (int i = 0; i < 300; ++i)
		{
			if (!KadMayMutateOutstandingRequests(KadSectionHeldByThisThread()))
			{
				mutatedUnlocked = true;
				failures.fetch_add(1);
			}
			std::lock_guard<std::mutex> lock(tableLock);
			for (auto it = table.begin(); it != table.end();)
			{
				if (it->second == 3)
					it = table.erase(it);
				else
					++it;
			}
			const unsigned id = nextId.fetch_add(1);
			table[id] = 3;
			if (table.find(id) == table.end())
				failures.fetch_add(1);
		} });

	hello.join();
	searchRes.join();
	return !mutatedUnlocked.load() && failures.load() == 0 && !KadSectionHeldByThisThread();
}

void register_kad_transfers_lock_order_smoke_tests(TestSuite& suite)
{
	suite.add_test("kad_lock_order_transfers_before_kad", test_kad_lock_order_transfers_before_kad);
	suite.add_test("kad_source_delivery_refused_while_kad_held", test_source_delivery_refused_while_kad_held);
	suite.add_test("kad_outstanding_mutation_requires_kad_lock", test_outstanding_mutation_requires_kad_lock);
	suite.add_test("kad_file_hash_input_validation", test_kad_file_hash_input_validation);
	suite.add_test("kad_section_hold_tracks_nested_ownership", test_kad_section_hold_tracks_nested_ownership);
	suite.add_test("kad_corrected_transfers_order_completes", test_corrected_kad_transfers_order_completes);
	suite.add_test("kad_outstanding_hello_and_search_res_serialized", test_outstanding_hello_and_search_res_serialized);
}

ENVY_REGISTER_TEST_MODULE(register_kad_transfers_lock_order_smoke_tests);
