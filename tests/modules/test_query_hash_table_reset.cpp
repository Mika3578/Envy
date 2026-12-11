//
// test_query_hash_table_reset.cpp
//
// Object-level QRP RESET invariants for the production helper used by
// CQueryHashTable::ApplyReset / OnReset (QueryHashTableMutate.h).
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/QueryHashTableMutate.h"

#include <cstring>
#include <vector>

namespace {

struct QhtFixture
{
	BYTE* pHash = nullptr;
	DWORD nHash = 0;
	DWORD nBits = 0;
	DWORD nInfinity = 1;
	DWORD nCount = 0;
	bool bLive = false;
	DWORD nCookie = 0;
	DWORD nPatchBufferLength = 0;
	bool bGrouped = false;
	int nGroupMembership = 0;
	int nLeaveCalls = 0;
	int nEnterCalls = 0;
	DWORD nLeaveHash = 0;
	DWORD nLeaveBits = 0;
	bool bLeaveSawPopulated = false;
	DWORD nEnterHash = 0;
	DWORD nEnterBits = 0;
	bool bEnterAllOnes = false;

	~QhtFixture()
	{
		delete[] pHash;
	}

	QhtMutableTable Bind()
	{
		return QhtMutableTable{
			pHash,
			nHash,
			nBits,
			nInfinity,
			nCount,
			bLive,
			nCookie,
			nPatchBufferLength,
			bGrouped,
			nGroupMembership
		};
	}

	static bool BitmapAllOnes(const BYTE* p, DWORD nSlots)
	{
		if (!p || nSlots == 0)
			return false;
		const size_t nBytes = (nSlots + 31u) / 8u;
		for (size_t i = 0; i < nBytes; ++i)
		{
			if (p[i] != 0xFF)
				return false;
		}
		return true;
	}

	static void Leave(void* pCtx)
	{
		auto* self = static_cast<QhtFixture*>(pCtx);
		++self->nLeaveCalls;
		self->nLeaveHash = self->nHash;
		self->nLeaveBits = self->nBits;
		self->bLeaveSawPopulated = self->pHash && !BitmapAllOnes(self->pHash, self->nHash);
	}

	static void Enter(void* pCtx)
	{
		auto* self = static_cast<QhtFixture*>(pCtx);
		++self->nEnterCalls;
		self->nEnterHash = self->nHash;
		self->nEnterBits = self->nBits;
		self->bEnterAllOnes = BitmapAllOnes(self->pHash, self->nHash);
	}

	bool ApplyReset(DWORD nHashSize, BYTE nInfinityIn, QhtAllocFn pfnAlloc = nullptr)
	{
		QhtMutableTable table = Bind();
		return QhtApplyReset(table, nHashSize, nInfinityIn, pfnAlloc, &Leave, &Enter, this);
	}

	bool ApplyPatch1Bit(const BYTE* pPatch, DWORD nLength)
	{
		QhtMutableTable table = Bind();
		return QhtApplyUncompressedPatch1Bit(table, pPatch, nLength);
	}

	bool InvariantsHold() const
	{
		if (pHash == nullptr)
			return nHash == 0 && nBits == 0;
		if (nHash == 0 || (nHash & (nHash - 1u)) != 0)
			return false;
		if (nBits == 0 || (1u << nBits) != nHash)
			return false;
		if (bGrouped)
			return nGroupMembership == 0 || nGroupMembership == 1;
		return nGroupMembership == 0;
	}

	bool SnapshotMatches(BYTE* pHashSnap, DWORD nHashSnap, DWORD nBitsSnap, DWORD nInfinitySnap,
		DWORD nCountSnap, bool bLiveSnap, DWORD nCookieSnap, DWORD nBufSnap, int nMembershipSnap) const
	{
		if (pHash != pHashSnap || nHash != nHashSnap || nBits != nBitsSnap
			|| nInfinity != nInfinitySnap || nCount != nCountSnap || bLive != bLiveSnap
			|| nCookie != nCookieSnap || nPatchBufferLength != nBufSnap
			|| nGroupMembership != nMembershipSnap)
			return false;
		if (!pHash)
			return true;
		return std::memcmp(pHash, pHashSnap, (nHash + 31u) / 8u) == 0;
	}
};

// Pre-fix free-before-validate path (audit Case A). Kept local so the
// regression proves the old ordering breaks invariants while QhtApplyReset does not.
static bool BrokenApplyResetFreeFirst(QhtFixture& fx, DWORD nHashSize, BYTE nInfinityIn)
{
	DWORD nBits = 0;
	if (fx.bGrouped && fx.nGroupMembership != 0)
	{
		++fx.nLeaveCalls;
		fx.nGroupMembership = 0;
	}

	if (!fx.pHash || nHashSize != fx.nHash)
	{
		delete[] fx.pHash;
		fx.pHash = nullptr;
		if (!QhtResetTableSizeBits(nHashSize, nBits))
			return false;
		fx.pHash = new BYTE[(nHashSize + 31u) / 8u];
		if (!fx.pHash)
			return false;
		fx.nHash = nHashSize;
		fx.nBits = nBits;
	}
	else if (!QhtResetTableSizeBits(nHashSize, nBits))
		return false;

	fx.nInfinity = nInfinityIn;
	std::memset(fx.pHash, 0xFF, (fx.nHash + 31u) / 8u);
	if (fx.bGrouped)
	{
		++fx.nEnterCalls;
		fx.nGroupMembership = 1;
	}
	fx.bLive = false;
	fx.nCookie = 1;
	fx.nCount = 0;
	fx.nPatchBufferLength = 0;
	return true;
}

static BYTE* AllocFail(size_t)
{
	return nullptr;
}

static std::vector<BYTE> FullPatchOnes(DWORD nHash)
{
	const DWORD nBytes = QhtPatchExpectedBytes(nHash, 1);
	return std::vector<BYTE>(nBytes, 0xFF);
}

static bool test_broken_free_first_leaves_null_on_invalid()
{
	QhtFixture fx;
	if (!fx.ApplyReset(64, 1))
		return false;
	BYTE* const pBefore = fx.pHash;
	const DWORD nHashBefore = fx.nHash;
	(void)pBefore;
	(void)nHashBefore;

	const bool ok = BrokenApplyResetFreeFirst(fx, 65, 2); // not power of two
	// Pre-fix: reject after free => null hash, stale dimensions.
	return ok == false && fx.pHash == nullptr && fx.nHash == 64 && fx.nBits == 6;
}

static bool test_invalid_reset_preserves_state()
{
	QhtFixture fx;
	fx.bGrouped = true;
	fx.nGroupMembership = 1;
	if (!fx.ApplyReset(64, 1))
		return false;
	if (!fx.InvariantsHold() || fx.nGroupMembership != 1 || fx.nLeaveCalls != 1 || fx.nEnterCalls != 1)
		return false;

	BYTE* const pHashSnap = fx.pHash;
	const DWORD nHashSnap = fx.nHash;
	const DWORD nBitsSnap = fx.nBits;
	const DWORD nInfinitySnap = fx.nInfinity;
	const DWORD nCountSnap = fx.nCount;
	const bool bLiveSnap = fx.bLive;
	const DWORD nCookieSnap = fx.nCookie;
	const DWORD nBufSnap = fx.nPatchBufferLength;
	const int nMembershipSnap = fx.nGroupMembership;
	const int nLeaveSnap = fx.nLeaveCalls;
	const int nEnterSnap = fx.nEnterCalls;
	std::vector<BYTE> bitmap((fx.nHash + 31u) / 8u);
	std::memcpy(bitmap.data(), fx.pHash, bitmap.size());

	if (fx.ApplyReset(65, 9)) // invalid
		return false;
	if (fx.ApplyReset(0, 9) || fx.ApplyReset(96, 9) || fx.ApplyReset(1u << 25, 9))
		return false;

	return fx.SnapshotMatches(pHashSnap, nHashSnap, nBitsSnap, nInfinitySnap, nCountSnap, bLiveSnap,
			   nCookieSnap, nBufSnap, nMembershipSnap)
		&& std::memcmp(fx.pHash, bitmap.data(), bitmap.size()) == 0
		&& fx.nLeaveCalls == nLeaveSnap && fx.nEnterCalls == nEnterSnap
		&& fx.InvariantsHold();
}

static bool test_valid_then_invalid_then_patch()
{
	QhtFixture fx;
	if (!fx.ApplyReset(64, 1))
		return false;

	auto patch = FullPatchOnes(64);
	if (!fx.ApplyPatch1Bit(patch.data(), static_cast<DWORD>(patch.size())))
		return false;
	if (!fx.bLive || fx.nCount == 0 || !fx.InvariantsHold())
		return false;

	BYTE* const pHashSnap = fx.pHash;
	const DWORD nCountSnap = fx.nCount;
	if (fx.ApplyReset(100, 3)) // invalid
		return false;
	if (fx.pHash != pHashSnap || fx.nHash != 64 || fx.nBits != 6 || fx.nCount != nCountSnap)
		return false;

	// PATCH must still be admissible after a rejected RESET.
	std::vector<BYTE> zeros(patch.size(), 0);
	if (!fx.ApplyPatch1Bit(zeros.data(), static_cast<DWORD>(zeros.size())))
		return false;
	return fx.InvariantsHold() && fx.bLive;
}

static bool test_reset_patch_invalid_reset_patch()
{
	QhtFixture fx;
	if (!fx.ApplyReset(128, 1))
		return false;
	auto patch = FullPatchOnes(128);
	if (!fx.ApplyPatch1Bit(patch.data(), static_cast<DWORD>(patch.size())))
		return false;

	if (fx.ApplyReset(127, 1))
		return false;
	if (fx.pHash == nullptr || fx.nHash != 128 || fx.nBits != 7)
		return false;

	std::vector<BYTE> zeros(patch.size(), 0);
	if (!fx.ApplyPatch1Bit(zeros.data(), static_cast<DWORD>(zeros.size())))
		return false;
	return fx.InvariantsHold();
}

static bool test_invalid_then_valid_reset()
{
	QhtFixture fx;
	if (fx.ApplyReset(3, 1))
		return false;
	if (fx.pHash != nullptr || fx.nHash != 0)
		return false;
	if (!fx.ApplyReset(256, 2))
		return false;
	return fx.pHash != nullptr && fx.nHash == 256 && fx.nBits == 8 && fx.nInfinity == 2
		&& fx.InvariantsHold();
}

static bool test_valid_resize_and_same_size()
{
	QhtFixture fx;
	if (!fx.ApplyReset(64, 1))
		return false;
	BYTE* const p64 = fx.pHash;
	if (!fx.ApplyReset(64, 4)) // same size: no realloc required
		return false;
	if (fx.pHash != p64 || fx.nInfinity != 4 || fx.nHash != 64)
		return false;
	if (!fx.ApplyReset(256, 1))
		return false;
	return fx.pHash != nullptr && fx.pHash != p64 && fx.nHash == 256 && fx.nBits == 8
		&& fx.InvariantsHold();
}

static bool test_allocation_failure_preserves_state()
{
	QhtFixture fx;
	fx.bGrouped = true;
	fx.nGroupMembership = 1;
	if (!fx.ApplyReset(64, 1))
		return false;

	BYTE* const pHashSnap = fx.pHash;
	const DWORD nHashSnap = fx.nHash;
	const DWORD nBitsSnap = fx.nBits;
	const DWORD nInfinitySnap = fx.nInfinity;
	const int nMembershipSnap = fx.nGroupMembership;
	const int nLeaveSnap = fx.nLeaveCalls;
	const int nEnterSnap = fx.nEnterCalls;

	if (fx.ApplyReset(256, 7, &AllocFail)) // resize would allocate
		return false;

	return fx.pHash == pHashSnap && fx.nHash == nHashSnap && fx.nBits == nBitsSnap
		&& fx.nInfinity == nInfinitySnap && fx.nGroupMembership == nMembershipSnap
		&& fx.nLeaveCalls == nLeaveSnap && fx.nEnterCalls == nEnterSnap
		&& fx.InvariantsHold();
}

static bool test_grouped_membership_roundtrip_on_success()
{
	QhtFixture fx;
	fx.bGrouped = true;
	fx.nGroupMembership = 1;
	if (!fx.ApplyReset(64, 1))
		return false;
	if (fx.nLeaveCalls != 1 || fx.nEnterCalls != 1 || fx.nGroupMembership != 1)
		return false;

	// Populate one slot so Leave must observe the old (non-ones) bitmap/dims.
	fx.pHash[0] = 0xFE;
	if (!fx.ApplyReset(128, 1))
		return false;
	return fx.nLeaveCalls == 2 && fx.nEnterCalls == 2 && fx.nGroupMembership == 1
		&& fx.nLeaveHash == 64 && fx.nLeaveBits == 6 && fx.bLeaveSawPopulated
		&& fx.nEnterHash == 128 && fx.nEnterBits == 7 && fx.bEnterAllOnes
		&& fx.InvariantsHold();
}

} // namespace

void register_query_hash_table_reset_tests(TestSuite& suite)
{
	suite.add_test("qht_broken_free_first_leaves_null_on_invalid",
		test_broken_free_first_leaves_null_on_invalid);
	suite.add_test("qht_invalid_reset_preserves_state", test_invalid_reset_preserves_state);
	suite.add_test("qht_valid_then_invalid_then_patch", test_valid_then_invalid_then_patch);
	suite.add_test("qht_reset_patch_invalid_reset_patch", test_reset_patch_invalid_reset_patch);
	suite.add_test("qht_invalid_then_valid_reset", test_invalid_then_valid_reset);
	suite.add_test("qht_valid_resize_and_same_size", test_valid_resize_and_same_size);
	suite.add_test("qht_allocation_failure_preserves_state", test_allocation_failure_preserves_state);
	suite.add_test("qht_grouped_membership_roundtrip_on_success",
		test_grouped_membership_roundtrip_on_success);
}
ENVY_REGISTER_TEST_MODULE(register_query_hash_table_reset_tests);
