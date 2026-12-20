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
#include "../test_source_scan.h"
#include "../../Envy/KadLockOrder.h"
#include "../../Envy/KadSearchResDelivery.h"

#include <atomic>
#include <cctype>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <thread>

#ifdef _WIN32
#include <windows.h>
#endif

static bool read_repo_file(const char* relative, std::string& out)
{
	std::filesystem::path executable;
#ifdef _WIN32
	wchar_t buffer[MAX_PATH] = {};
	const DWORD length = GetModuleFileNameW(nullptr, buffer, MAX_PATH);
	if (length != 0 && length < MAX_PATH)
		executable = std::filesystem::path(buffer).parent_path();
#endif
	const std::filesystem::path roots[] = { executable, std::filesystem::current_path() };
	for (const std::filesystem::path& root : roots)
	{
		std::filesystem::path path = root;
		for (int level = 0; level < 8 && !path.empty(); ++level)
		{
			std::ifstream in(path / relative, std::ios::binary);
			if (in)
			{
				out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
				return !out.empty();
			}
			path = path.parent_path();
		}
	}
	return false;
}

static std::string region_between(const std::string& text, const char* startMark, const char* endMark)
{
	const size_t start = text.find(startMark);
	if (start == std::string::npos)
		return std::string();
	const size_t end = text.find(endMark, start + 1);
	if (end == std::string::npos || end <= start)
		return std::string();
	return text.substr(start, end - start);
}

static bool appears_before(const std::string& text, const char* first, const char* second)
{
	const size_t a = text.find(first);
	const size_t b = text.find(second);
	return a != std::string::npos && b != std::string::npos && a < b;
}

// End of the method that contains `signature`: the next line that looks like
// a CKademlia method definition (`\n<type> CKademlia::`), including BOOL/int/etc.
static size_t kademlia_method_limit(const std::string& source, size_t start)
{
	size_t limit = source.size();
	for (size_t nl = source.find('\n', start + 1); nl != std::string::npos && nl < limit;
	     nl = source.find('\n', nl + 1))
	{
		size_t i = nl + 1;
		while (i < source.size() && (source[i] == ' ' || source[i] == '\t'))
			++i;
		const size_t typeStart = i;
		while (i < source.size())
		{
			const unsigned char c = static_cast<unsigned char>(source[i]);
			if (!(std::isalnum(c) || c == '_' || c == ':'))
				break;
			++i;
		}
		if (i == typeStart || i + 12 > source.size())
			continue;
		if (source.compare(i, 12, " CKademlia::") != 0)
			continue;
		const size_t lineEnd = source.find('\n', nl + 1);
		if (lineEnd != std::string::npos && lineEnd < i + 12)
			continue;
		limit = nl;
		break;
	}
	return limit;
}

static bool function_locks_kad(const std::string& source, const char* signature)
{
	const size_t start = source.find(signature);
	if (start == std::string::npos)
		return false;
	const size_t limit = kademlia_method_limit(source, start);
	const size_t lock = source.find("CSingleLock oLock(&m_pKadSection, TRUE);", start);
	if (lock == std::string::npos || lock >= limit)
		return false;
	const size_t table = source.find("m_outstandingRequests", start);
	// Lock must precede the first outstanding-table use in this method body.
	if (table == std::string::npos || table >= limit || !(lock < table))
		return false;
	return true;
}

static bool test_kad_lock_order_transfers_before_kad()
{
	return KadLockOrderTransfersBeforeKad() && KAD_LOCK_ORDER_TRANSFERS == 1 && KAD_LOCK_ORDER_KAD == 2;
}

static bool test_source_delivery_refused_while_kad_held()
{
	return !KadSourceDeliveryAllowed(true) && KadMustDeferSourceDelivery(true) && KadSourceDeliveryAllowed(false) && !KadMustDeferSourceDelivery(false);
}

static bool test_source_delivery_drop_log_rate_limit()
{
	unsigned last = 0;
	if (KadShouldLogSourceDeliveryDrop(false, 1000u, last) || last != 0)
		return false;
	if (!KadShouldLogSourceDeliveryDrop(true, 1000u, last) || last != 1000u)
		return false;
	if (KadShouldLogSourceDeliveryDrop(true, 1000u + KAD_SOURCE_DELIVERY_DROP_LOG_MS - 1u, last))
		return false;
	if (!KadShouldLogSourceDeliveryDrop(true, 1000u + KAD_SOURCE_DELIVERY_DROP_LOG_MS, last))
		return false;
	if (last != 1000u + KAD_SOURCE_DELIVERY_DROP_LOG_MS)
		return false;

	{
		KadSectionHoldScope hold;
		if (!KadMustDeferSourceDelivery(KadSectionHeldByThisThread()))
			return false;
		if (KadSourceDeliveryAllowed(KadSectionHeldByThisThread()))
			return false;
	}
	return !KadSectionHeldByThisThread();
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

// Stand-in mutexes model the corrected dual-hold protocol and
// KadSectionHoldScope deferral. EnvyTests does not instantiate CKademlia;
// production Transfers/Kad section order is asserted by the source-path scan
// in test_production_kad_transfers_lock_path.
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

static bool test_kad_source_candidate_failure_paths()
{
	KadSourceCandidate cand;
	KadEd2kSourceParams params;
	if (KadMapSourceCandidateToEd2k(cand, params) || params.deliverable)
		return false;

	cand.sawSourceType = true;
	cand.sourceType = KAD_SOURCE_TYPE_HIGHID;
	cand.sawTcpPort = true;
	cand.tcpPort = 4662;
	cand.sawSourceIp = true;
	cand.sourceIp = 0x01020304;
	cand.contactId[0] = 1;
	if (!KadMapSourceCandidateToEd2k(cand, params) || !params.deliverable)
		return false;

	KadSourceCandidate missingPort = cand;
	missingPort.sawTcpPort = false;
	if (KadMapSourceCandidateToEd2k(missingPort, params))
		return false;

	KadSourceCandidate zeroPort = cand;
	zeroPort.tcpPort = 0;
	if (KadMapSourceCandidateToEd2k(zeroPort, params))
		return false;

	KadSourceCandidate missingIp = cand;
	missingIp.sawSourceIp = false;
	if (KadMapSourceCandidateToEd2k(missingIp, params))
		return false;

	KadSourceCandidate zeroIp = cand;
	zeroIp.sourceIp = 0;
	if (KadMapSourceCandidateToEd2k(zeroIp, params))
		return false;

	KadSourceCandidate zeroNet = cand;
	zeroNet.sourceIp = 0x01020300;
	if (KadMapSourceCandidateToEd2k(zeroNet, params))
		return false;

	KadSourceCandidate notHighId = cand;
	notHighId.sourceType = 0;
	if (KadMapSourceCandidateToEd2k(notHighId, params))
		return false;

	return true;
}

// Production lock path: transfers thread holds Transfers, then SearchSource
// takes m_pKadSection. SEARCH_RES copies candidates, releases Kad, then delivers.
static bool test_production_kad_transfers_lock_path()
{
	std::string kad;
	std::string downloads;
	std::string download;
	std::string search;
	if (!read_repo_file("Envy/Kademlia.cpp", kad) || !read_repo_file("Envy/Downloads.cpp", downloads) || !read_repo_file("Envy/Download.cpp", download) || !read_repo_file("Envy/DownloadWithSearch.cpp", search))
		return false;

	if (downloads.find("CSingleLock oLock( &Transfers.m_pSection )") == std::string::npos)
		return false;
	if (download.find("RunSearch( tNow )") == std::string::npos)
		return false;
	if (search.find("Kademlia.SearchSource") == std::string::npos)
		return false;
	if (search.find("MaybeSearchKadSources") == std::string::npos)
		return false;

	const std::string searchRes = region_between(kad, "case KADEMLIA2_SEARCH_RES:", "case KADEMLIA2_FIREWALLED_REQ:");
	if (searchRes.empty())
		return false;
	if (!appears_before(searchRes, "ProcessSearchResponseDelivery", "oHold.Release()"))
		return false;
	if (!appears_before(searchRes, "oHold.Release()", "oLock.Unlock()"))
		return false;
	if (!appears_before(searchRes, "oLock.Unlock()", "OnSearchResponse(pending)"))
		return false;
	if (searchRes.find("DeliverSourceCandidate") != std::string::npos)
		return false;

	const std::string process = region_between(kad, "void CKademlia::ProcessSearchResponseDelivery", "void CKademlia::OnTcpFirewallCheckAck");
	if (process.empty() || process.find("DeliverSourceCandidate") != std::string::npos)
		return false;
	if (process.find("KadParseSearchResBody") == std::string::npos)
		return false;
	if (process.find("IgnoreKeywordResults") == std::string::npos)
		return false;
	if (process.find("pending.push_back") == std::string::npos)
		return false;

	const std::string deliver = region_between(kad, "void CKademlia::DeliverSourceCandidate", "void CKademlia::ProcessSearchResponseDelivery");
	if (deliver.empty())
		return false;
	if (!appears_before(deliver, "KadFileHashAcceptable", "KadSourceDeliveryAllowed"))
		return false;
	if (!appears_before(deliver, "KadSourceDeliveryAllowed", "KadMapSourceCandidateToEd2k"))
		return false;
	if (!appears_before(deliver, "KadMapSourceCandidateToEd2k", "Transfers.m_pSection"))
		return false;
	if (deliver.find("EDClients") != std::string::npos)
		return false;
	if (deliver.find("&m_pKadSection") != std::string::npos)
		return false;
	if (deliver.find("KadShouldLogSourceDeliveryDrop") == std::string::npos)
		return false;
	if (deliver.find("ASSERT(!KadSectionHeldByThisThread())") == std::string::npos)
		return false;
	if (deliver.find("Dropped SEARCH_RES source delivery while m_pKadSection held") == std::string::npos)
		return false;

	const std::string onSearch = region_between(kad, "void CKademlia::OnSearchResponse", "void CKademlia::SearchKeyword");
	if (onSearch.empty())
		return false;
	if (onSearch.find("DeliverSourceCandidate") == std::string::npos)
		return false;
	if (onSearch.find("ProcessSearchResponseDelivery") != std::string::npos)
		return false;
	if (onSearch.find("m_pKadSection") != std::string::npos)
		return false;

	const std::string onTimer = region_between(kad, "void CKademlia::OnTimer", "BOOL CKademlia::OnPacket");
	if (onTimer.empty() || !appears_before(onTimer, "oHold.Release()", "SendHelloRequest"))
		return false;
	if (!appears_before(onTimer, "oLock.Unlock()", "SendHelloRequest"))
		return false;

	const std::string init = region_between(kad, "bool CKademlia::Init", "void CKademlia::Stop");
	if (init.empty() || !appears_before(init, "oHold.Release()", "Bootstrap()"))
		return false;

	if (!function_locks_kad(kad, "DWORD CKademlia::AddOutstandingRequest(KadRequestType type, const SOCKADDR_IN& targetAddr)"))
		return false;
	if (!function_locks_kad(kad, "DWORD CKademlia::AddOutstandingRequest(KadRequestType type, const SOCKADDR_IN& targetAddr, const KadId& kadTarget)"))
		return false;
	if (!function_locks_kad(kad, "bool CKademlia::MatchOutstandingRequest"))
		return false;
	if (!function_locks_kad(kad, "void CKademlia::RemoveOutstandingRequest"))
		return false;
	if (!function_locks_kad(kad, "void CKademlia::CleanupExpiredRequests"))
		return false;

	if (kad.find("KAD2_MAX_OUTSTANDING_REQUESTS") == std::string::npos)
		return false;

	return true;
}

// Kad delivery takes Transfers only. It must not acquire EDClients, so it
// stays compatible with both the current EDClients-then-Transfers order and
// the Transfers-then-EDClients order restored by the HostBrowser fix.
static bool test_kad_delivery_does_not_take_edclients()
{
	std::string kad;
	std::string order;
	if (!read_repo_file("Envy/Kademlia.cpp", kad) || !read_repo_file("Envy/Ed2kLockOrder.h", order))
		return false;
	const std::string deliver = region_between(kad, "void CKademlia::DeliverSourceCandidate", "void CKademlia::ProcessSearchResponseDelivery");
	if (deliver.empty() || deliver.find("EDClients") != std::string::npos)
		return false;
	if (deliver.find("Transfers.m_pSection") == std::string::npos)
		return false;
	return order.find("ED2K_LOCK_ORDER_") != std::string::npos;
}

static bool test_missing_production_source_is_rejected()
{
	std::string unused;
	return !read_repo_file("Envy/ThisKadLockSourceDoesNotExist.cpp", unused);
}

// Firewall probes are correlated by KadFirewallCheck. Recording them in
// the shared outstanding map cannot be undone by FIREWALLED_RES/ACK.
static bool test_firewall_probe_skips_shared_outstanding_map()
{
	std::string kad;
	if (!read_repo_file("Envy/Kademlia.cpp", kad))
		return false;
	const std::string send = region_between(kad, "void CKademlia::SendFirewalledRequest", "void CKademlia::CollectFirewallCheckCandidates");
	if (send.empty())
		return false;
	// Scan code only: the explanatory comment names m_outstandingRequests.
	const std::string code = test_source_scan::StripCommentsAndStrings(send);
	static const char* const kForbidden[] = {
		"m_outstandingRequests",
		"AddOutstandingRequest",
		"IsRequestOutstanding",
		"MatchOutstandingRequest",
		"RemoveOutstandingRequest",
		"KAD_REQUEST_FIREWALL_CHECK",
	};
	for (const char* token : kForbidden)
	{
		if (code.find(token) != std::string::npos)
			return false;
	}
	return code.find("KadFwTryBeginOutboundAfterPacketAlloc") != std::string::npos;
}

// TCP 0xA8 arrives on the ED2K transfers path and must take the Kad
// section before touching m_firewall.
static bool test_tcp_firewall_ack_takes_kad_lock()
{
	std::string kad;
	if (!read_repo_file("Envy/Kademlia.cpp", kad))
		return false;
	const std::string ack = region_between(kad, "void CKademlia::OnTcpFirewallCheckAck", "void CKademlia::OnFirewalledRequest");
	if (ack.empty())
		return false;
	const std::string code = test_source_scan::StripCommentsAndStrings(ack);
	const size_t lock = code.find("CSingleLock oLock(&m_pKadSection, TRUE);");
	if (lock == std::string::npos)
		return false;
	// The lock must stay held for the whole handler: no early release.
	if (code.find("Unlock(", lock) != std::string::npos)
		return false;
	if (code.find("m_firewall.OnTcpFirewallCheckAck") == std::string::npos)
		return false;
	// Every m_firewall access, not just the first, must follow the lock.
	for (size_t pos = code.find("m_firewall"); pos != std::string::npos; pos = code.find("m_firewall", pos + 1))
	{
		if (pos < lock)
			return false;
	}
	return true;
}

void register_kad_transfers_lock_order_smoke_tests(TestSuite& suite)
{
	suite.add_test("kad_lock_order_transfers_before_kad", test_kad_lock_order_transfers_before_kad);
	suite.add_test("kad_source_delivery_refused_while_kad_held", test_source_delivery_refused_while_kad_held);
	suite.add_test("kad_source_delivery_drop_log_rate_limit", test_source_delivery_drop_log_rate_limit);
	suite.add_test("kad_outstanding_mutation_requires_kad_lock", test_outstanding_mutation_requires_kad_lock);
	suite.add_test("kad_file_hash_input_validation", test_kad_file_hash_input_validation);
	suite.add_test("kad_section_hold_tracks_nested_ownership", test_kad_section_hold_tracks_nested_ownership);
	suite.add_test("kad_corrected_transfers_order_completes", test_corrected_kad_transfers_order_completes);
	suite.add_test("kad_outstanding_hello_and_search_res_serialized", test_outstanding_hello_and_search_res_serialized);
	suite.add_test("kad_source_candidate_failure_paths", test_kad_source_candidate_failure_paths);
	suite.add_test("kad_production_transfers_lock_path", test_production_kad_transfers_lock_path);
	suite.add_test("kad_delivery_does_not_take_edclients", test_kad_delivery_does_not_take_edclients);
	suite.add_test("kad_missing_production_source_is_rejected", test_missing_production_source_is_rejected);
	suite.add_test("kad_firewall_probe_skips_shared_outstanding_map", test_firewall_probe_skips_shared_outstanding_map);
	suite.add_test("kad_tcp_firewall_ack_takes_kad_lock", test_tcp_firewall_ack_takes_kad_lock);
}

ENVY_REGISTER_TEST_MODULE(register_kad_transfers_lock_order_smoke_tests);
