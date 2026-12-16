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

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>

namespace
{

std::string StripCommentsAndStrings(const std::string& source)
{
	std::string out;
	out.reserve(source.size());
	enum State
	{
		Code,
		LineComment,
		BlockComment,
		StringLit,
		StringEscape,
		CharLit,
		CharEscape
	};
	State state = Code;
	for (std::size_t i = 0; i < source.size(); ++i)
	{
		const char c = source[i];
		const char next = (i + 1 < source.size()) ? source[i + 1] : '\0';
		switch (state)
		{
		case Code:
			if (c == '/' && next == '/')
			{
				state = LineComment;
				++i;
			}
			else if (c == '/' && next == '*')
			{
				state = BlockComment;
				++i;
			}
			else if (c == '"')
				state = StringLit;
			else if (c == '\'')
				state = CharLit;
			else
				out.push_back(c);
			break;
		case LineComment:
			if (c == '\n')
			{
				out.push_back(c);
				state = Code;
			}
			break;
		case BlockComment:
			if (c == '*' && next == '/')
			{
				state = Code;
				++i;
			}
			break;
		case StringLit:
			if (c == '\\')
				state = StringEscape;
			else if (c == '"')
				state = Code;
			break;
		case StringEscape:
			state = StringLit;
			break;
		case CharLit:
			if (c == '\\')
				state = CharEscape;
			else if (c == '\'')
				state = Code;
			break;
		case CharEscape:
			state = CharLit;
			break;
		}
	}
	return out;
}

std::string ReadFile(const std::filesystem::path& path)
{
	std::ifstream in(path, std::ios::binary);
	if (!in)
		return {};
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// Returns the brace-matched body that starts at the first '{' after pos.
std::size_t MatchBrace(const std::string& source, std::size_t open)
{
	int depth = 0;
	for (std::size_t i = open; i < source.size(); ++i)
	{
		if (source[i] == '{')
			++depth;
		else if (source[i] == '}' && --depth == 0)
			return i;
	}
	return std::string::npos;
}

std::string BootstrapBody()
{
	const std::filesystem::path path =
		std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() / "Envy" / "Kademlia.cpp";
	const std::string source = StripCommentsAndStrings(ReadFile(path));
	const std::size_t sig = source.find("void CKademlia::Bootstrap()");
	if (sig == std::string::npos)
		return {};
	const std::size_t open = source.find('{', sig);
	if (open == std::string::npos)
		return {};
	const std::size_t close = MatchBrace(source, open);
	if (close == std::string::npos)
		return {};
	return source.substr(open, close - open + 1);
}

const char kLock[] = "CQuickLock oCacheLock(HostCache.Kademlia.m_pSection);";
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
	suite.add_test("Kad bootstrap: host cache lock released before sending", TestBootstrapReleasesCacheBeforeSending);
}

ENVY_REGISTER_TEST_MODULE(register_kad_bootstrap_hostcache_lock_tests);
