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
#include "../test_source_scan.h"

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
	const std::filesystem::path path = test_source_scan::EnvyDir(__FILE__) / "Packet.cpp";
	const std::string raw = test_source_scan::ReadFile(path);
	if (raw.empty())
		return false;
	const std::string source = test_source_scan::StripCommentsAndStrings(raw);
	const std::string body = test_source_scan::ExtractFunctionBody(source, "CPacketPool::~CPacketPool()");
	if (body.empty())
		return false;
	return !contains_call(body, "Clear") && !contains_call(body, "FreePoolImpl");
}

static bool test_production_derived_dtors_call_clear()
{
	const std::filesystem::path dir = test_source_scan::EnvyDir(__FILE__);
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
		const std::string raw = test_source_scan::ReadFile(dir / files[i]);
		if (raw.empty())
			return false;
		const std::string source = test_source_scan::StripCommentsAndStrings(raw);
		const std::string body = test_source_scan::ExtractFunctionBody(source, signatures[i]);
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
