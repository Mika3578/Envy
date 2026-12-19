//
// test_packet_pool_dtor_smoke.cpp
//
// CPacketPool destructor contract (CERT OOP50-CPP / CodeQL cpp/unsafe-use-of-this):
// derived pools call Clear() while their vtable is still derived; ~CPacketPool
// must not virtual-dispatch FreePoolImpl.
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

struct PoolBase
{
	int nPools = 0;

	virtual ~PoolBase()
	{
		// Production ~CPacketPool must not call Clear() / FreePoolImpl here.
	}

	virtual void FreePoolImpl() = 0;

	void Clear()
	{
		while (nPools > 0)
		{
			FreePoolImpl();
			--nPools;
		}
	}

	void NewPool()
	{
		++nPools;
	}
};

static std::string strip_comments_and_strings(const std::string& source)
{
	std::string out;
	out.reserve(source.size());
	enum State
	{
		Code,
		LineComment,
		BlockComment,
		BlockCommentStar,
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
			{
				state = StringLit;
			}
			else if (c == '\'')
			{
				state = CharLit;
			}
			else
			{
				out.push_back(c);
			}
			break;
		case LineComment:
			if (c == '\n')
			{
				out.push_back(c);
				state = Code;
			}
			break;
		case BlockComment:
			if (c == '*')
				state = BlockCommentStar;
			else if (c == '\n')
				out.push_back(c);
			break;
		case BlockCommentStar:
			if (c == '/')
				state = Code;
			else if (c != '*')
			{
				if (c == '\n')
					out.push_back(c);
				state = BlockComment;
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

static std::string read_file(const std::filesystem::path& path)
{
	std::ifstream in(path, std::ios::binary);
	if (!in)
		return {};
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

static std::filesystem::path envy_dir()
{
	return std::filesystem::path(__FILE__).parent_path().parent_path().parent_path() / "Envy";
}

static std::string extract_function_body(const std::string& source, const std::string& signature)
{
	const std::size_t sig = source.find(signature);
	if (sig == std::string::npos)
		return {};
	const std::size_t open = source.find('{', sig);
	if (open == std::string::npos)
		return {};
	int depth = 0;
	for (std::size_t i = open; i < source.size(); ++i)
	{
		if (source[i] == '{')
			++depth;
		else if (source[i] == '}')
		{
			--depth;
			if (depth == 0)
				return source.substr(open, i - open + 1);
		}
	}
	return {};
}

static bool contains_call(const std::string& body, const char* name)
{
	return body.find(std::string(name) + "(") != std::string::npos;
}

} // namespace

static bool test_derived_dtor_runs_freepoolimpl()
{
	struct CountingPool : PoolBase
	{
		int* pFreed;
		explicit CountingPool(int* p)
		    : pFreed(p)
		{
		}
		~CountingPool() { Clear(); }
		void FreePoolImpl() override
		{
			if (pFreed)
				++(*pFreed);
		}
	};

	int nFreed = 0;
	{
		CountingPool pool(&nFreed);
		pool.NewPool();
		pool.NewPool();
	}
	return nFreed == 2;
}

static bool test_empty_derived_dtor_does_not_free()
{
	int nFreed = 0;
	{
		struct EmptyPool : PoolBase
		{
			int* pFreed;
			explicit EmptyPool(int* p)
			    : pFreed(p)
			{
			}
			~EmptyPool() { Clear(); }
			void FreePoolImpl() override
			{
				if (pFreed)
					++(*pFreed);
			}
		} pool(&nFreed);
	}
	return nFreed == 0;
}

static bool test_production_base_dtor_does_not_call_clear()
{
	const std::filesystem::path path = envy_dir() / "Packet.cpp";
	const std::string raw = read_file(path);
	if (raw.empty())
		return false;
	const std::string source = strip_comments_and_strings(raw);
	const std::string body = extract_function_body(source, "CPacketPool::~CPacketPool()");
	if (body.empty())
		return false;
	return !contains_call(body, "Clear") && !contains_call(body, "FreePoolImpl");
}

static bool test_production_derived_dtors_call_clear()
{
	const std::filesystem::path dir = envy_dir();
	const char* files[] = {
		"G1Packet.h",
		"G2Packet.h",
		"EDPacket.h",
		"DCPacket.h",
		"BTPacket.h",
		"BTTrackerRequest.h"
	};
	const char* signatures[] = {
		"~CG1PacketPool()",
		"~CG2PacketPool()",
		"~CEDPacketPool()",
		"~CDCPacketPool()",
		"~CBTPacketPool()",
		"~CBTTrackerPacketPool()"
	};
	for (std::size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
	{
		const std::string raw = read_file(dir / files[i]);
		if (raw.empty())
			return false;
		const std::string source = strip_comments_and_strings(raw);
		const std::string body = extract_function_body(source, signatures[i]);
		if (body.empty() || !contains_call(body, "Clear"))
			return false;
	}
	return true;
}

void register_packet_pool_dtor_smoke_tests(TestSuite& suite)
{
	suite.add_test("packet pool: derived destructor frees allocated arrays", test_derived_dtor_runs_freepoolimpl);
	suite.add_test("packet pool: empty derived destructor does not free", test_empty_derived_dtor_does_not_free);
	suite.add_test("packet pool: ~CPacketPool does not call Clear or FreePoolImpl", test_production_base_dtor_does_not_call_clear);
	suite.add_test("packet pool: six derived pool destructors call Clear", test_production_derived_dtors_call_clear);
}

ENVY_REGISTER_TEST_MODULE(register_packet_pool_dtor_smoke_tests);
