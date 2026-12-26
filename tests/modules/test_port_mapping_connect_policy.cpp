//
// test_port_mapping_connect_policy.cpp
//
// ED2K server login deferral while UPnP maps the listen port
// (PortMappingConnectPolicy.h).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/PortMappingConnectPolicy.h"

/// Live run: the login started at bind time and got a LowID at +4 s; the
/// mapping succeeded at +13 s. The login now waits while mapping is pending.
static bool test_pending_mapping_defers_login()
{
	const std::uint32_t tStart = 1000u;
	if (!PortMappingDefersServerLogin(true, tStart, tStart, PortMappingProgress::Pending))
		return false;
	return PortMappingDefersServerLogin(true, tStart, tStart + 13000u, PortMappingProgress::Pending);
}

/// A mapping result releases the login at once, success or final failure.
static bool test_result_releases_login()
{
	if (PortMappingDefersServerLogin(true, 1000u, 2000u, PortMappingProgress::Mapped))
		return false;
	return !PortMappingDefersServerLogin(true, 1000u, 2000u, PortMappingProgress::GaveUp);
}

/// The wait is bounded, so a mapping that never answers cannot block ED2K.
static bool test_wait_is_bounded()
{
	const std::uint32_t tStart = 5000u;
	if (!PortMappingDefersServerLogin(true, tStart, tStart + PORT_MAPPING_LOGIN_WAIT_MS - 1u, PortMappingProgress::Pending))
		return false;
	return !PortMappingDefersServerLogin(true, tStart, tStart + PORT_MAPPING_LOGIN_WAIT_MS, PortMappingProgress::Pending);
}

/// UPnP disabled, or no mapping attempt for this listen port: no wait.
static bool test_no_mapping_no_wait()
{
	if (PortMappingDefersServerLogin(false, 1000u, 1000u, PortMappingProgress::Pending))
		return false;
	return !PortMappingDefersServerLogin(true, 0u, 1000u, PortMappingProgress::Pending);
}

/// A failed UPnP method with a remaining fallback tier stays Pending so the
/// login keeps waiting; only the last-tier failure releases it.
static bool test_fallback_tier_keeps_pending()
{
	if (PortMappingProgressFromUPnP(false, false) != PortMappingProgress::Pending)
		return false;
	if (PortMappingProgressFromUPnP(true, false) != PortMappingProgress::Mapped)
		return false;
	if (PortMappingProgressFromUPnP(false, true) != PortMappingProgress::GaveUp)
		return false;
	return PortMappingDefersServerLogin(true, 1000u, 5000u, PortMappingProgressFromUPnP(false, false));
}

/// GetTickCount wraps after about 49.7 days; the elapsed time still counts.
static bool test_tick_wrap()
{
	const std::uint64_t tStart = 0xFFFFF000u;
	if (!PortMappingDefersServerLogin(true, tStart, tStart + 0x2000u, PortMappingProgress::Pending))
		return false;
	return !PortMappingDefersServerLogin(true, tStart, tStart + PORT_MAPPING_LOGIN_WAIT_MS + 1u, PortMappingProgress::Pending);
}

// A later refresh must not reopen the startup wait when the low 32 bits
// of uptime return to the value recorded at bind time.
static bool test_refresh_after_tick_wrap_does_not_defer_login()
{
	const std::uint64_t now = (std::uint64_t{ 1 } << 32) + 1500u;
	return !PortMappingDefersServerLogin(true, 1000u, now, PortMappingProgress::Pending);
}

static bool test_mapping_result_matches_the_bound_port()
{
	return PortMappingMatchesListener(4662u, 4662u)
	    && !PortMappingMatchesListener(4662u, 4663u)
	    && !PortMappingMatchesListener(4662u, 0u)
	    && !PortMappingMatchesListener(0u, 4662u)
	    && !PortMappingMatchesListener(0u, 0u);
}

static bool test_queued_mapping_ignores_previous_discovery_result()
{
	return PortMappingProgressFromUPnP(true, false, true) == PortMappingProgress::Pending
	    && PortMappingProgressFromUPnP(false, true, true) == PortMappingProgress::Pending;
}

namespace
{
struct TestMapping
{
	bool create = true;
	bool owned = true;
	bool sameClient = true;
	long port = 4662;
	bool readable = true;
};

struct TestPortPair
{
	TestMapping tcp, udp;
	std::uint16_t activePort = 4662;
	int calls = 0;
	int changePortAfter = 0;
	bool accept = true;
	bool replaced = false;
	bool cancelOnVerify = false;
	bool published = false;
	int checks = 0;
	bool tcpRemoved = false;
	bool udpRemoved = false;
	bool udpRemoveAttempted = false;

	bool Run(PortMappingProtocol first = PortMappingProtocol::Tcp)
	{
		return TryPortMappingPair(first,
		    [&](PortMappingProtocol protocol) {
			    const auto& entry = protocol == PortMappingProtocol::Tcp ? tcp : udp;
			    if (++calls == changePortAfter)
				    activePort = 4663;
			    return PortMappingStep{entry.readable && PortMappingEndpointMatches(4662, entry.port, entry.sameClient, true),
			                           entry.create};
		    },
		    [&](PortMappingProtocol protocol) {
			    const auto& entry = protocol == PortMappingProtocol::Tcp ? tcp : udp;
			    if (protocol == PortMappingProtocol::Udp)
				    udpRemoveAttempted = true;
			    if (PortMappingIsOwned<char>("Envy attempt GUID", entry.owned ? "Envy attempt GUID" : "another app"))
				    (protocol == PortMappingProtocol::Tcp ? tcpRemoved : udpRemoved) = true;
		    },
		    [&] { return PortMappingMatchesListener(activePort, 4662); },
		    [&](PortMappingProtocol protocol) {
			    ++checks;
			    if (cancelOnVerify)
				    activePort = 0;
			    return protocol == first && !replaced;
		    },
		    [&] { published = true; return accept; });
	}
};
}

static bool test_cleanup_preserves_active_port_across_control_urls()
{
	struct Mapping
	{
		std::uint16_t port;
		int endpoint;
	};
	std::vector<Mapping> mappings{{4662, 1}, {4662, 2}, {4663, 1}};
	std::vector<int> removed;
	const auto remove = [&](const Mapping& entry) {
		removed.push_back(entry.endpoint);
		return true;
	};

	CleanOwnedPortMappings(mappings, 4662, remove);
	if (removed != std::vector<int>{1} || mappings.size() != 2 ||
	    mappings[0].port != 4662 || mappings[1].port != 4662)
		return false;

	CleanOwnedPortMappings(mappings, 0, remove);
	return mappings.empty() && removed == std::vector<int>{1, 1, 2};
}

static bool test_failed_tcp_readback_rolls_back_tcp_only()
{
	TestPortPair pair;
	pair.tcp.readable = false;
	return !pair.Run() && pair.calls == 1 && pair.tcpRemoved && !pair.udpRemoved;
}

static bool test_udp_add_failure_rolls_back_tcp()
{
	TestPortPair pair;
	pair.udp.create = false;
	pair.udp.readable = false;
	return !pair.Run() && pair.calls == 2 && pair.tcpRemoved && !pair.udpRemoved;
}

static bool test_udp_verification_failure_does_not_remove_foreign_rule()
{
	TestPortPair pair;
	pair.udp.create = false;
	pair.udp.sameClient = false;
	pair.udp.owned = false;
	return !pair.Run() && pair.tcpRemoved && !pair.udpRemoveAttempted &&
	       !PortMappingIsOwned<char>("", "") &&
	       !PortMappingIsOwned<char>("Envy attempt GUID", "Envy attempt GUID other");
}

static bool test_wrong_internal_port_rolls_back_both_owned_rules()
{
	TestPortPair pair;
	pair.udp.port = 4663;
	return !pair.Run() && pair.tcpRemoved && pair.udpRemoved;
}

static bool test_wrong_internal_client_rolls_back_owned_rule()
{
	TestPortPair pair;
	pair.tcp.sameClient = false;
	return !pair.Run() && pair.calls == 1 && pair.tcpRemoved && !pair.udpRemoved;
}

static bool test_port_changes_while_second_mapping_is_created()
{
	TestPortPair pair;
	pair.changePortAfter = 2;
	return !pair.Run() && pair.tcpRemoved && pair.udpRemoved;
}

static bool test_publish_rejection_preserves_borrowed_mapping()
{
	TestPortPair pair;
	pair.tcp.create = false;
	pair.tcp.owned = false;
	pair.accept = false;
	return !pair.Run() && !pair.tcpRemoved && pair.udpRemoved;
}

static bool test_recheck_first_rule_before_publish()
{
	for (auto first : { PortMappingProtocol::Tcp, PortMappingProtocol::Udp })
	{
		TestPortPair valid;
		if (!valid.Run(first) || valid.calls != 2 || valid.checks != 1 || !valid.published)
			return false;

		TestPortPair overwritten;
		overwritten.replaced = true;
		if (overwritten.Run(first) || overwritten.published || overwritten.checks != 1 ||
		    !overwritten.tcpRemoved || !overwritten.udpRemoved)
			return false;
	}
	return true;
}

static bool test_recheck_cancellation_keeps_borrowed_rule()
{
	TestPortPair pair;
	pair.tcp.create = false;
	pair.cancelOnVerify = true;
	return !pair.Run() && !pair.published && !pair.tcpRemoved && pair.udpRemoved;
}

static bool test_existing_mapping_is_not_adopted_on_cleanup()
{
	constexpr auto owner = "Envy {current}";
	return PortMappingIsOwned<char>(owner, owner) &&
	       !PortMappingIsOwned<char>(owner, "Envy {previous}") &&
	       !PortMappingIsOwned<char>(owner, "Envy") &&
	       !PortMappingIsOwned<char>(owner, "manual") &&
	       !PortMappingIsOwned<wchar_t>(L"Envy {current}", L"Envy {other}");
}

static bool test_legacy_udp_first_rolls_back_on_tcp_failure()
{
	TestPortPair pair;
	pair.tcp.readable = false;
	pair.tcp.create = false;
	return !pair.Run(PortMappingProtocol::Udp) && !pair.tcpRemoved && pair.udpRemoved;
}

static bool test_mapping_activation_on_bound_listener()
{
	const auto start = PortMappingWaitStart(true, 4662, 90000);
	const auto queued = PortMappingProgressFromUPnP(true, false, true);
	return start == 90000 && PortMappingWaitStart(false, 4662, 90000) == 0 &&
	       PortMappingWaitStart(true, 0, 90000) == 0 && PortMappingWaitStart(true, 4662, 0) != 0 &&
	       PortMappingDefersServerLogin(true, start, start + 1, queued) &&
	       !PortMappingDefersServerLogin(true, start, start + PORT_MAPPING_LOGIN_WAIT_MS, queued);
}

static bool test_mini_mapping_requires_explicit_enable()
{
	return MiniMappingEnabled("1") && !MiniMappingEnabled("") && !MiniMappingEnabled("0") &&
	       !MiniMappingEnabled("tru") && !MiniMappingEnabled("fal") && !MiniMappingEnabled("1x") &&
	       !MiniMappingEnabled(" 1") && !MiniMappingEnabled("2");
}

static bool test_manual_server_selection_during_mapping()
{
	PendingEd2kServer pending{ 1, 4661 };
	if (pending.Take(true, true).address)
		return false;
	pending = { 2, 4242 };
	const auto selected = pending.Take(true, false);
	if (selected.address != 2 || selected.port != 4242 || pending.Take(true, false).address)
		return false;
	pending = { 3, 4661 };
	return !pending.Take(false, true).address && !pending.Take(true, false).address;
}

static bool test_mapping_expires_between_scheduler_passes()
{
	PendingEd2kServer pending{ 1, 4661 };
	if (pending.Take(true, true).address || !pending.BlocksAutomatic(false))
		return false;
	return pending.Take(true, false).address == 1 && !pending.BlocksAutomatic(false) &&
	       pending.BlocksAutomatic(true);
}

static bool test_discovery_cancellation_rejects_reused_handle()
{
	PortMappingDiscovery state;
	const auto first = state.Begin(4662, false);
	if (!state.Activate(first, 17) || !state.Close(first) || state.Matches(first, 17, 4662))
		return false;
	std::int32_t handle = 0;
	if (!state.TakeClosedHandle(handle) || handle != 17 || state.TakeClosedHandle(handle))
		return false;
	const auto second = state.Begin(4662, false);
	return state.Activate(second, 17) && !state.Matches(first, 17, 4662) && !state.Close(first) &&
	       !state.Matches(second, 18, 4662) && !state.Matches(second, 17, 4663) &&
	       state.Matches(second, 17, 4662);
}

static bool test_discovery_timeout_during_pair()
{
	PortMappingDiscovery state;
	const auto id = state.Begin(4662, false);
	if (!state.Activate(id, 17))
		return false;
	std::int32_t handle = 0;
	if (state.TakeClosedHandle(handle))
		return false;
	int removed = 0;
	int published = 0;
	const bool accepted = TryPortMappingPair(PortMappingProtocol::Udp,
	    [](PortMappingProtocol) { return PortMappingStep{ true, true }; },
	    [&](PortMappingProtocol) { ++removed; }, [&] { return state.Matches(id, 17, 4662); },
	    [&](PortMappingProtocol) { return state.Close(id); }, [&] { ++published; return true; });
	return !accepted && !published && removed == 2 && !state.Close(id) &&
	       state.TakeClosedHandle(handle) && handle == 17 && !state.TakeClosedHandle(handle);
}

static bool test_discovery_cancel_during_create()
{
	PortMappingDiscovery state;
	const auto id = state.Begin(4662, false);
	return state.Close(id) && !state.Activate(id, 17) && !state.active;
}

static bool test_reentrant_shutdown_defers_cleanup_until_join()
{
	PortMappingWorkerShutdown worker;
	int joins = 0;
	int removed = 0;
	bool joined = false;
	bool premature = false;
	auto clean = [&]
	{
		premature = !joined;
		++removed;
	};
	worker.Run(false, [&]
	{
		++joins;
		worker.Run(true, [&] { ++joins; }, clean);
		joined = true;
	}, clean);
	return joins == 1 && removed == 1 && !premature && !worker.stopping && !worker.cleanup;
}

void register_port_mapping_connect_policy_tests(TestSuite& suite)
{
	suite.add_test("UPnP nested cleanup waits for worker exit", test_reentrant_shutdown_defers_cleanup_until_join);
	suite.add_test("UPnP reused handle rejects old discovery", test_discovery_cancellation_rejects_reused_handle);
	suite.add_test("UPnP timeout during final read rolls back both rules", test_discovery_timeout_during_pair);
	suite.add_test("UPnP cancellation during creation", test_discovery_cancel_during_create);
	suite.add_test("ED2K manual selection wins at mapping deadline", test_mapping_expires_between_scheduler_passes);
	suite.add_test("ED2K manual server selection survives mapping once", test_manual_server_selection_during_mapping);
	suite.add_test("UPnP activation on a bound listener", test_mapping_activation_on_bound_listener);
	suite.add_test("UPnP cleanup preserves previous and foreign owners", test_existing_mapping_is_not_adopted_on_cleanup);
	suite.add_test("MiniUPnP requires explicit enable", test_mini_mapping_requires_explicit_enable);
	suite.add_test("UPnP recheck: gateway replaced first protocol", test_recheck_first_rule_before_publish);
	suite.add_test("UPnP recheck: cancelled with borrowed TCP rule", test_recheck_cancellation_keeps_borrowed_rule);
	suite.add_test("UPnP cleanup: preserve the active port across control URLs", test_cleanup_preserves_active_port_across_control_urls);
	suite.add_test("UPnP rollback: failed TCP read-back", test_failed_tcp_readback_rolls_back_tcp_only);
	suite.add_test("UPnP rollback: UDP add failure", test_udp_add_failure_rolls_back_tcp);
	suite.add_test("UPnP rollback: foreign rule survives verification failure", test_udp_verification_failure_does_not_remove_foreign_rule);
	suite.add_test("UPnP rollback: wrong internal port", test_wrong_internal_port_rolls_back_both_owned_rules);
	suite.add_test("UPnP rollback: wrong internal client", test_wrong_internal_client_rolls_back_owned_rule);
	suite.add_test("UPnP rollback: active port changed mid-attempt", test_port_changes_while_second_mapping_is_created);
	suite.add_test("UPnP rollback: publication rejected", test_publish_rejection_preserves_borrowed_mapping);
	suite.add_test("UPnP rollback: legacy UDP-first order", test_legacy_udp_first_rolls_back_on_tcp_failure);
	suite.add_test("PortMappingConnectPolicy: queued mapping waits for its own discovery", test_queued_mapping_ignores_previous_discovery_result);
	suite.add_test("PortMappingConnectPolicy: result belongs to active listener", test_mapping_result_matches_the_bound_port);
	suite.add_test("PortMappingConnectPolicy: no second wait after wrap", test_refresh_after_tick_wrap_does_not_defer_login);
	suite.add_test("PortMappingConnectPolicy: pending mapping defers login", test_pending_mapping_defers_login);
	suite.add_test("PortMappingConnectPolicy: result releases login", test_result_releases_login);
	suite.add_test("PortMappingConnectPolicy: wait is bounded", test_wait_is_bounded);
	suite.add_test("PortMappingConnectPolicy: no mapping no wait", test_no_mapping_no_wait);
	suite.add_test("PortMappingConnectPolicy: fallback tier keeps pending", test_fallback_tier_keeps_pending);
	suite.add_test("PortMappingConnectPolicy: tick wrap", test_tick_wrap);
}

ENVY_REGISTER_TEST_MODULE(register_port_mapping_connect_policy_tests);
