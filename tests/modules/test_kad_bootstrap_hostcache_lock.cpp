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
const char kWalk[] = "HostCache.Kademlia.Begin()";

bool TestBootstrapLocksCacheBeforeWalk()
{
	const std::string body = BootstrapBody();
	if (body.empty())
		return false;
	const std::size_t lock = body.find(kLock);
	const std::size_t walk = body.find(kWalk);
	return lock != std::string::npos && walk != std::string::npos && lock < walk;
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
	if (body.empty())
		return false;
	const std::size_t lock = body.find(kLock);
	if (lock == std::string::npos)
		return false;
	// The lock lives in the innermost block that encloses it.
	std::size_t open = std::string::npos;
	int depth = 0;
	for (std::size_t i = lock; i-- > 0;)
	{
		if (body[i] == '}')
			++depth;
		else if (body[i] == '{')
		{
			if (depth == 0)
			{
				open = i;
				break;
			}
			--depth;
		}
	}
	if (open == std::string::npos || open == 0)
		return false; // The lock must not span the whole function.
	const std::size_t close = MatchBrace(body, open);
	if (close == std::string::npos)
		return false;
	const std::string scope = body.substr(open, close - open + 1);
	if (scope.find(kWalk) == std::string::npos)
		return false;
	const char* const sends[] = { "SendBootstrapRequest(", "SendFindNodeRequest(", "SendHelloRequest(" };
	for (const char* send : sends)
	{
		if (scope.find(send) != std::string::npos)
			return false;
		if (body.find(send) != std::string::npos && body.find(send) < close)
			return false;
	}
	return true;
}

} // namespace

void register_kad_bootstrap_hostcache_lock_tests(TestSuite& suite)
{
	suite.add_test("Kad bootstrap: host cache lock taken before the walk", TestBootstrapLocksCacheBeforeWalk);
	suite.add_test("Kad bootstrap: full budget skips the cache snapshot", TestBootstrapChecksBudgetBeforeSnapshot);
	suite.add_test("Kad bootstrap: host cache lock released before sending", TestBootstrapReleasesCacheBeforeSending);
}

ENVY_REGISTER_TEST_MODULE(register_kad_bootstrap_hostcache_lock_tests);
