// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of Envy (getenvy.com) (C) 2016-2026

#include "../test_framework.h"
#include "../../Envy/PacketLengthValidate.h"

#include <array>
#include <cstring>
#include <cwchar>

namespace
{
using QWORD = ULONGLONG;
struct ItemId
{
	explicit ItemId(LPCTSTR text)
	    : value(text)
	{
	}

	LPCTSTR value;

	int Compare(LPCTSTR other) const { return std::wcscmp(value, other); }
};

// Only the state used by the extracted GGEP methods is needed here.
struct CGGEPItem
{
	CGGEPItem(LPCTSTR pszID);
	~CGGEPItem();

	CGGEPItem* m_pNext;
	BYTE* m_pBuffer;
	ItemId m_sID;
	DWORD m_nLength;
	DWORD m_nPosition;

	void Read(LPVOID pData, int nLength);
	void Write(LPCVOID pData, int nLength);
	void WriteVary(QWORD nValue);
};

struct CGGEPBlock
{
	CGGEPBlock();
	~CGGEPBlock();

	CGGEPItem* m_pFirst;
	CGGEPItem* m_pLast;
	const BYTE* m_pInput;
	DWORD m_nInput;
	DWORD m_nItemCount;

	CGGEPItem* Add(LPCTSTR pszID);
	CGGEPItem* Find(LPCTSTR pszID, DWORD nMinLength) const;
	void Clear();
};

struct StableTime
{
	DWORD value;

	DWORD GetStableTime() const { return value; }
};

#include "ggep_du_test_methods.inc"

bool test_ggep_du_compatibility()
{
	const struct
	{
		DWORD value;
		DWORD length;
		std::array<BYTE, 4> bytes;
	} cases[] = {
		{ 0, 1, { 0 } },
		{ 0xff, 1, { 0xff } },
		{ 0x1234, 2, { 0x34, 0x12 } },
		{ 0x012345, 3, { 0x45, 0x23, 0x01 } },
		{ 0x01234567, 4, { 0x67, 0x45, 0x23, 0x01 } },
	};

	for (const auto& test : cases)
	{
		for (auto write : { WriteNeighbourDU, WritePacketDU })
		{
			CGGEPBlock block;
			write(block, { test.value });
			CGGEPItem* item = block.m_pFirst;
			if (!item || std::wcscmp(item->m_sID.value, L"DU") != 0 ||
			    item->m_nLength != test.length ||
			    std::memcmp(item->m_pBuffer, test.bytes.data(), test.length) != 0)
				return false;

			for (auto read : { ReadNeighbourDU, ReadPacketDU })
			{
				item->m_nPosition = 0;
				if (read(block) != test.value || item->m_nPosition != test.length)
					return false;
			}
		}
	}
	return true;
}
} // namespace

void register_ggep_du_compatibility_tests(TestSuite& suite)
{
	suite.add_test("ggep_du_compatibility", test_ggep_du_compatibility);
}
ENVY_REGISTER_TEST_MODULE(register_ggep_du_compatibility_tests);
