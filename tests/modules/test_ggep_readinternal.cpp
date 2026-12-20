//
// test_ggep_readinternal.cpp
//
// Runtime regression coverage for CGGEPBlock::ReadInternal (#529, #709):
// an item rejected by the 255-item limit must be freed, and malformed input
// must be rejected without leaking items.
//
// Compiles the production CGGEPBlock/CGGEPItem read path extracted from
// GGEP.cpp. EnvyTests does not link MFC, so this module supplies the small
// set of symbols those methods reference. Live CString instances are counted
// to detect leaked items (every item owns exactly one CString).
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"

#include <cstring>
#include <vector>

#ifndef _WIN32
// Local host compile only. EnvyTests itself is built with the Windows SDK.
typedef unsigned long DWORD;
typedef unsigned char BYTE;
typedef int BOOL;
typedef wchar_t TCHAR;
typedef const wchar_t* LPCTSTR;
typedef void* LPVOID;
typedef const void* LPCVOID;
#ifndef TRUE
#define TRUE 1
#define FALSE 0
#endif
#ifndef NULL
#define NULL 0
#endif
#define CopyMemory(d, s, n) memcpy((d), (s), (n))
#else
#include <windows.h>
#endif

#define GGEP_MAGIC 0xC3
#define GGEP_HDR_LAST 0x80
#define GGEP_HDR_COBS 0x40
#define GGEP_HDR_DEFLATE 0x20
#define GGEP_HDR_RESERVE 0x10
#define GGEP_HDR_IDLEN 0x0F
#define GGEP_LEN_MORE 0x80
#define GGEP_LEN_LAST 0x40
#define GGEP_LEN_MASK 0x3F
#ifdef _WIN32
// The production limit is used directly so the test cannot drift from it.
#include "../../Envy/PacketLengthValidate.h"
#else
// Local host compile only: mirrors GGEP_ITEM_COUNT_MAX in PacketLengthValidate.h.
static const DWORD GGEP_ITEM_COUNT_MAX = 255u;
#endif

#ifndef ASSERT
#define ASSERT(expr) ((void)0)
#endif

static long g_nLiveStrings = 0;

// Counts live instances so a leaked CGGEPItem shows up as a non-zero delta.
class CString
{
public:
	CString(LPCTSTR = NULL) { ++g_nLiveStrings; }
	CString(const CString&) { ++g_nLiveStrings; }
	~CString() { --g_nLiveStrings; }
};

namespace augment
{
template<typename T>
class auto_ptr
{
public:
	explicit auto_ptr(T* p = NULL) : m_p(p) {}
	~auto_ptr() { delete m_p; }
	T* get() const { return m_p; }
	T* operator->() const { return m_p; }
	T* release()
	{
		T* p = m_p;
		m_p = NULL;
		return p;
	}
private:
	auto_ptr(const auto_ptr&);
	auto_ptr& operator=(const auto_ptr&);
	T* m_p;
};
}

#define CGGEPBlock CGGEPBlockUnderTest
#define CGGEPItem CGGEPItemUnderTest

class CGGEPItem;

class CGGEPBlock
{
public:
	CGGEPBlock();
	virtual ~CGGEPBlock();

	CGGEPItem* m_pFirst;
	CGGEPItem* m_pLast;
	DWORD m_nItemCount;
	const BYTE* m_pInput;
	DWORD m_nInput;

	void Clear();
	BOOL ReadInternal();
	BYTE ReadByte();
	CGGEPItem* ReadItem(BYTE nFlags);
};

class CGGEPItem
{
public:
	CGGEPItem(LPCTSTR pszID = NULL);
	virtual ~CGGEPItem();

	CGGEPItem* m_pNext;
	CString m_sID;
	BYTE* m_pBuffer;
	DWORD m_nLength;
	DWORD m_nPosition;

	// COBS and deflate payloads are not exercised by these tests.
	BOOL Decode() { return FALSE; }
	BOOL Inflate() { return FALSE; }
};

#include "ggep_readinternal_methods.inc"

// One-byte-ID, one-byte-payload item: flags, ID, length byte, payload.
static void append_item(std::vector<BYTE>& oWire, bool bLast)
{
	oWire.push_back((BYTE)((bLast ? GGEP_HDR_LAST : 0) | 1));
	oWire.push_back('A');
	oWire.push_back((BYTE)(GGEP_LEN_LAST | 1));
	oWire.push_back(0x55);
}

static std::vector<BYTE> make_block(unsigned nItems)
{
	std::vector<BYTE> oWire;
	oWire.push_back(GGEP_MAGIC);
	for (unsigned i = 0; i < nItems; ++i)
		append_item(oWire, i + 1 == nItems);
	return oWire;
}

static bool parse(const std::vector<BYTE>& oWire, BOOL& bResult, DWORD& nCount, long& nLeaked)
{
	const long nBefore = g_nLiveStrings;
	{
		CGGEPBlock oBlock;
		oBlock.m_pInput = oWire.data();
		oBlock.m_nInput = (DWORD)oWire.size();
		bResult = oBlock.ReadInternal();
		nCount = oBlock.m_nItemCount;
	}
	nLeaked = g_nLiveStrings - nBefore;
	return true;
}

static bool test_ggep_block_at_item_limit_accepted()
{
	BOOL bOk;
	DWORD nCount;
	long nLeaked;
	parse(make_block(GGEP_ITEM_COUNT_MAX), bOk, nCount, nLeaked);
	return bOk && nCount == GGEP_ITEM_COUNT_MAX && nLeaked == 0;
}

static bool test_ggep_block_over_item_limit_rejected_without_leak()
{
	BOOL bOk;
	DWORD nCount;
	long nLeaked;
	parse(make_block(GGEP_ITEM_COUNT_MAX + 1), bOk, nCount, nLeaked);
	return !bOk && nCount == GGEP_ITEM_COUNT_MAX && nLeaked == 0;
}

static bool test_ggep_block_truncated_item_rejected_without_leak()
{
	std::vector<BYTE> oWire = make_block(3);
	oWire.pop_back();		// payload byte missing
	BOOL bOk;
	DWORD nCount;
	long nLeaked;
	parse(oWire, bOk, nCount, nLeaked);
	return !bOk && nLeaked == 0;
}

static bool test_ggep_block_reserved_flag_rejected_without_leak()
{
	std::vector<BYTE> oWire = make_block(2);
	oWire[1 + 4] |= GGEP_HDR_RESERVE;		// second item header
	BOOL bOk;
	DWORD nCount;
	long nLeaked;
	parse(oWire, bOk, nCount, nLeaked);
	return !bOk && nCount == 1 && nLeaked == 0;
}

static bool test_ggep_block_missing_last_flag_rejected_without_leak()
{
	std::vector<BYTE> oWire = make_block(2);
	oWire[1 + 4] &= (BYTE)~GGEP_HDR_LAST;		// no item carries the last flag
	BOOL bOk;
	DWORD nCount;
	long nLeaked;
	parse(oWire, bOk, nCount, nLeaked);
	return !bOk && nLeaked == 0;
}

void register_ggep_readinternal_tests(TestSuite& suite)
{
	suite.add_test("GGEP ReadInternal: 255 items are accepted", test_ggep_block_at_item_limit_accepted);
	suite.add_test("GGEP ReadInternal: item over the limit is rejected and freed", test_ggep_block_over_item_limit_rejected_without_leak);
	suite.add_test("GGEP ReadInternal: truncated item is rejected without leaks", test_ggep_block_truncated_item_rejected_without_leak);
	suite.add_test("GGEP ReadInternal: reserved header bit is rejected without leaks", test_ggep_block_reserved_flag_rejected_without_leak);
	suite.add_test("GGEP ReadInternal: missing last flag is rejected without leaks", test_ggep_block_missing_last_flag_rejected_without_leak);
}

ENVY_REGISTER_TEST_MODULE(register_ggep_readinternal_tests);
