//
// test_query_hash_table_production.cpp
//
// Production-path regression for CQueryHashTable::ApplyReset (Case A).
// Instantiates the real class type and compiles the production ApplyReset
// body (QueryHashTableApplyReset.inl). Full MFC QueryHashMaster / neighbour
// graph is not linked; a lightweight master stub records Add/Remove and
// toggles m_pGroup so membership invariants are asserted.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"

#include <cstring>
#include <string>
#include <vector>
#include <windows.h>

// Minimal stand-ins for symbols referenced by QueryHashTable.h declarations
// that this TU never calls. Avoid pulling StdAfx / MFC into EnvyTests.
class CString
{
};
class CStringList
{
};

class CBuffer
{
public:
	BYTE* m_pBuffer = nullptr;
	DWORD m_nLength = 0;
	DWORD m_nBuffer = 0;
	CBuffer* m_pNext = nullptr;

	void Clear() noexcept { m_nLength = 0; }
};

class CQueryHashGroup
{
public:
	DWORD m_nHash = 0;
};

#include "../../Envy/QueryHashTable.h"
#include "../../Envy/QueryHashTableMutate.h"

// Lightweight QueryHashMaster: same Add/Remove call sites as production
// ApplyReset, without CList / Settings / group Operate bitmaps.
class CQueryHashMaster
{
public:
	int nAddCalls = 0;
	int nRemoveCalls = 0;
	CQueryHashGroup group;
	DWORD nRemoveHash = 0;
	DWORD nRemoveBits = 0;
	bool bRemoveSawPopulated = false;
	DWORD nAddHash = 0;
	DWORD nAddBits = 0;
	bool bAddAllOnes = false;

	static bool BitmapAllOnes(const CQueryHashTable* pTable)
	{
		if (!pTable || !pTable->m_pHash || pTable->m_nHash == 0)
			return false;
		const size_t nBytes = (pTable->m_nHash + 31u) / 8u;
		for (size_t i = 0; i < nBytes; ++i)
		{
			if (pTable->m_pHash[i] != 0xFF)
				return false;
		}
		return true;
	}

	void Add(CQueryHashTable* pTable)
	{
		nAddHash = pTable->m_nHash;
		nAddBits = pTable->m_nBits;
		bAddAllOnes = BitmapAllOnes(pTable);
		group.m_nHash = pTable->m_nHash;
		pTable->m_pGroup = &group;
		++nAddCalls;
	}

	void Remove(CQueryHashTable* pTable)
	{
		if (pTable->m_pGroup == nullptr)
			return;
		nRemoveHash = pTable->m_nHash;
		nRemoveBits = pTable->m_nBits;
		bRemoveSawPopulated = !BitmapAllOnes(pTable);
		pTable->m_pGroup = nullptr;
		++nRemoveCalls;
	}

	void Invalidate() {}
};

CQueryHashMaster QueryHashMaster;

CQueryHashTable::CQueryHashTable()
	: m_bLive(false)
	, m_nCookie(0)
	, m_pHash(nullptr)
	, m_nHash(0)
	, m_nBits(0)
	, m_nInfinity(1)
	, m_nCount(0)
	, m_pBuffer(new CBuffer())
	, m_pGroup(nullptr)
{
}

CQueryHashTable::~CQueryHashTable()
{
	if (m_pGroup)
		QueryHashMaster.Remove(this);
	delete[] m_pHash;
	delete m_pBuffer;
}

#include "../../Envy/QueryHashTableApplyReset.inl"

namespace {

static bool BitmapAllOnes(const CQueryHashTable& t)
{
	if (!t.m_pHash || t.m_nHash == 0)
		return false;
	const size_t nBytes = (t.m_nHash + 31u) / 8u;
	for (size_t i = 0; i < nBytes; ++i)
	{
		if (t.m_pHash[i] != 0xFF)
			return false;
	}
	return true;
}

static bool test_production_applyreset_rejects_without_mutation()
{
	CQueryHashTable table;
	QueryHashMaster.nAddCalls = 0;
	QueryHashMaster.nRemoveCalls = 0;

	if (!table.ApplyReset(64, 1))
		return false;
	if (!table.m_pHash || table.m_nHash != 64 || table.m_nBits != 6 || table.m_nInfinity != 1)
		return false;
	if (!BitmapAllOnes(table))
		return false;

	// Model an active leaf with a populated bitmap and a partial patch.
	table.m_pHash[0] = 0xFE;
	table.m_nCount = 1;
	table.m_bLive = true;
	table.m_nCookie = 42;
	table.m_pBuffer->m_nLength = 7;

	// Attach as a grouped leaf (simulates QueryHashMaster.Add membership).
	QueryHashMaster.Add(&table);
	if (table.m_pGroup == nullptr || QueryHashMaster.nAddCalls != 1)
		return false;

	BYTE* const pHash = table.m_pHash;
	const DWORD nHash = table.m_nHash;
	const DWORD nBits = table.m_nBits;
	const DWORD nInfinity = table.m_nInfinity;
	const DWORD nCount = table.m_nCount;
	const bool bLive = table.m_bLive;
	const DWORD nCookie = table.m_nCookie;
	CQueryHashGroup* const pGroup = table.m_pGroup;
	const int nRemoveBefore = QueryHashMaster.nRemoveCalls;
	const int nAddBefore = QueryHashMaster.nAddCalls;
	std::vector<BYTE> snap((nHash + 31u) / 8u);
	std::memcpy(snap.data(), pHash, snap.size());

	if (table.ApplyReset(65, 9)) // not a power of two
		return false;
	if (table.ApplyReset(0, 9) || table.ApplyReset(1u << 25, 9))
		return false;

	return table.m_pHash == pHash && table.m_nHash == nHash && table.m_nBits == nBits
		&& table.m_nInfinity == nInfinity && table.m_nCount == nCount && table.m_bLive == bLive
		&& table.m_nCookie == nCookie
		&& table.m_pGroup == pGroup && table.m_pBuffer->m_nLength == 7
		&& QueryHashMaster.nRemoveCalls == nRemoveBefore
		&& QueryHashMaster.nAddCalls == nAddBefore
		&& std::memcmp(table.m_pHash, snap.data(), snap.size()) == 0;
}

static bool test_production_applyreset_valid_updates_membership()
{
	CQueryHashTable table;
	QueryHashMaster.nAddCalls = 0;
	QueryHashMaster.nRemoveCalls = 0;

	if (!table.ApplyReset(64, 1))
		return false;
	table.m_pHash[0] = 0xFE; // populated old bitmap for Leave to observe
	QueryHashMaster.Add(&table);
	const int nRemoveBefore = QueryHashMaster.nRemoveCalls;
	const int nAddBefore = QueryHashMaster.nAddCalls;

	if (!table.ApplyReset(128, 2))
		return false;

	// Successful resize while grouped: Remove then Add around the mutation.
	// Leave must see old dims + populated bitmap; Enter sees new cleared table.
	return table.m_pHash != nullptr && table.m_nHash == 128 && table.m_nBits == 7
		&& table.m_nInfinity == 2 && table.m_pGroup != nullptr
		&& QueryHashMaster.nRemoveCalls == nRemoveBefore + 1
		&& QueryHashMaster.nAddCalls == nAddBefore + 1
		&& QueryHashMaster.nRemoveHash == 64 && QueryHashMaster.nRemoveBits == 6
		&& QueryHashMaster.bRemoveSawPopulated
		&& QueryHashMaster.nAddHash == 128 && QueryHashMaster.nAddBits == 7
		&& QueryHashMaster.bAddAllOnes
		&& BitmapAllOnes(table) && table.m_bLive == false && table.m_nCount == 0
		&& table.m_pBuffer->m_nLength == 0;
}

static bool test_production_applyreset_ungrouped_valid_unchanged_contract()
{
	CQueryHashTable table;
	QueryHashMaster.nAddCalls = 0;
	QueryHashMaster.nRemoveCalls = 0;

	if (!table.ApplyReset(256, 3))
		return false;
	BYTE* const p256 = table.m_pHash;
	if (!table.ApplyReset(256, 4)) // same size
		return false;

	return table.m_pHash == p256 && table.m_nHash == 256 && table.m_nBits == 8
		&& table.m_nInfinity == 4 && table.m_pGroup == nullptr
		&& QueryHashMaster.nRemoveCalls == 0 && QueryHashMaster.nAddCalls == 0
		&& BitmapAllOnes(table);
}

} // namespace

void register_query_hash_table_production_tests(TestSuite& suite)
{
	suite.add_test("qht_production_applyreset_rejects_without_mutation",
		test_production_applyreset_rejects_without_mutation);
	suite.add_test("qht_production_applyreset_valid_updates_membership",
		test_production_applyreset_valid_updates_membership);
	suite.add_test("qht_production_applyreset_ungrouped_valid_unchanged_contract",
		test_production_applyreset_ungrouped_valid_unchanged_contract);
}
ENVY_REGISTER_TEST_MODULE(register_query_hash_table_production_tests);
