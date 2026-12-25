//
// test_kad_bootstrap_hostcache_lock.cpp
//
// CKademlia::Bootstrap runs on the main window timer while the network thread
// prunes and updates HostCache.Kademlia. Walking that multiset without its
// lock let the network thread erase the node under the iterator; a Debug
// build then stops on "cannot dereference value-initialized map/set
// iterator". These checks pin the production contract: Bootstrap takes
// HostCache.Kademlia.m_pSection before the walk and releases it before it
// sends any request.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../test_source_scan.h"

#include <cstddef>
#include <string>

namespace
{

using test_source_scan::EnvyDir;
using test_source_scan::ExtractFunctionBody;
using test_source_scan::MatchBrace;
using test_source_scan::ReadFile;
using test_source_scan::StripCommentsAndStrings;

std::string BootstrapBody()
{
	const std::string source = StripCommentsAndStrings(ReadFile(EnvyDir(__FILE__) / "Kademlia.cpp"));
	return ExtractFunctionBody(source, "void CKademlia::Bootstrap()");
}

const char kLock[] = "CQuickLock cacheLock(HostCache.Kademlia.m_pSection);";
const char kCache[] = "HostCache.Kademlia.";
const char kWalk[] = "for (CHostCacheIterator it = HostCache.Kademlia.Begin();";

struct LockScope
{
	std::size_t lock = std::string::npos;
	std::size_t open = std::string::npos;  // '{' of the innermost block holding the lock
	std::size_t close = std::string::npos; // its matching '}'
};

LockScope FindLockScope(const std::string& body)
{
	LockScope scope;
	scope.lock = body.find(kLock);
	if (scope.lock == std::string::npos)
		return scope;
	int depth = 0;
	for (std::size_t i = scope.lock; i-- > 0;)
	{
		if (body[i] == '}')
			++depth;
		else if (body[i] == '{')
		{
			if (depth == 0)
			{
				scope.open = i;
				break;
			}
			--depth;
		}
	}
	// The lock must sit in a nested block, not span the whole function.
	if (scope.open != std::string::npos && scope.open != 0)
		scope.close = MatchBrace(body, scope.open);
	return scope;
}

bool TestBootstrapLocksCacheForWholeWalk()
{
	const std::string body = BootstrapBody();
	const LockScope scope = FindLockScope(body);
	if (scope.close == std::string::npos)
		return false;

	// The walk loop, header and body, sits between the lock and the end of
	// its block: End(), ++it and *it all run under the lock.
	const std::size_t walk = body.find(kWalk);
	if (walk == std::string::npos || walk < scope.lock)
		return false;
	const std::size_t loopOpen = body.find('{', walk);
	if (loopOpen == std::string::npos)
		return false;
	const std::size_t loopClose = MatchBrace(body, loopOpen);
	if (loopClose == std::string::npos || loopClose > scope.close)
		return false;
	const std::string header = body.substr(walk, loopOpen - walk);
	if (header.find("HostCache.Kademlia.End()") == std::string::npos || header.find("++it") == std::string::npos)
		return false;

	// No other use of the cache outside the locked block.
	for (std::size_t pos = body.find(kCache); pos != std::string::npos; pos = body.find(kCache, pos + 1))
	{
		if (pos < scope.lock || pos > scope.close)
			return false;
	}
	return true;
}

bool TestBootstrapChecksBudgetBeforeSnapshot()
{
	const std::string body = BootstrapBody();
	const auto cleanup = body.find("CleanupExpiredRequests();");
	const auto budget = body.find("KadBootstrapBatchLimit(");
	const auto blocked = body.find("if (nLimit == 0)");
	const auto stop = body.find("return;", blocked);
	const auto lock = body.find(kLock);
	return cleanup < budget && budget < blocked && blocked < stop && stop < lock && lock != std::string::npos;
}

bool TestBootstrapReleasesCacheBeforeSending()
{
	const std::string body = BootstrapBody();
	const LockScope scope = FindLockScope(body);
	if (scope.close == std::string::npos)
		return false;
	const char* const sends[] = { "SendBootstrapRequest(", "SendFindNodeRequest(", "SendHelloRequest(" };
	for (const char* send : sends)
	{
		const std::size_t pos = body.find(send);
		if (pos != std::string::npos && pos < scope.close)
			return false;
	}
	return true;
}

} // namespace

void register_kad_bootstrap_hostcache_lock_tests(TestSuite& suite)
{
	suite.add_test("Kad bootstrap: host cache lock covers the whole walk", TestBootstrapLocksCacheForWholeWalk);
	suite.add_test("Kad bootstrap: full budget skips the cache snapshot", TestBootstrapChecksBudgetBeforeSnapshot);
	suite.add_test("Kad bootstrap: host cache lock released before sending", TestBootstrapReleasesCacheBeforeSending);
}

ENVY_REGISTER_TEST_MODULE(register_kad_bootstrap_hostcache_lock_tests);
