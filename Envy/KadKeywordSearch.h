//
// KadKeywordSearch.h
//
// Pure helpers for Kad2 keyword SEARCH_KEY_REQ framing and keyword
// SEARCH_RES parsing. Shared by CKademlia / CManagedSearch and EnvyTests.
// No MFC windows or download UI coupling.
//
// Wire reference (aMule Search.cpp / SearchManager.cpp / Kademlia.cpp):
//   Keyword hash: MD4 of the first keyword token, UTF-8, length >= 3.
//   Separators: space ()[]{}<>,._-!?:;\/"
//   KADEMLIA2_SEARCH_KEY_REQ (version >= 3): <Target 16><StartPos uint16 LE>
//   Keyword SEARCH_RES entries require TAG_FILENAME and TAG_FILESIZE.
//   TAG_SOURCES availability > 65500 is treated as 0.
//   SEARCHKEYWORD_TOTAL = 300, SEARCHKEYWORD_LIFETIME = 45s.
//
// Keyword hits are file-search results. They must never be mapped to
// AddSourceED2K merely because they arrived in SEARCH_RES.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include "KadSearchResDelivery.h"
#include "../HashLib/HashLib.h"
#include "../HashLib/MD4.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

constexpr DWORD KAD_KEYWORD_RESULT_MAX = 300; // aMule SEARCHKEYWORD_TOTAL
constexpr size_t KAD_KEYWORD_MIN_UTF8 = 3;
constexpr DWORD KAD_KEYWORD_FILENAME_MAX = 1024;
constexpr BYTE KAD_TAG_FILENAME = 0x01;
constexpr BYTE KAD_TAG_FILESIZE = 0x02;
constexpr BYTE KAD_TAG_SOURCES = 0x15;
constexpr BYTE KAD_TAG_FILESIZE_HI = 0x3A;
constexpr DWORD KAD_KEYWORD_AVAILABILITY_MAX = 65500;
constexpr size_t KAD_SEARCH_KEY_REQ_BODY_SIZE = KAD_ID_SIZE + 2;

struct KadKeywordHit
{
	BYTE fileHash[KAD_ID_SIZE]{};
	std::string filenameUtf8;
	uint64_t fileSize = 0;
	DWORD availability = 0;
	bool sawFilename = false;
	bool sawFilesize = false;
};

inline bool KadKeywordSeparator(unsigned char ch)
{
	switch (ch)
	{
	case ' ':
	case '(':
	case ')':
	case '[':
	case ']':
	case '{':
	case '}':
	case '<':
	case '>':
	case ',':
	case '.':
	case '_':
	case '-':
	case '!':
	case '?':
	case ':':
	case ';':
	case '\\':
	case '/':
	case '"':
		return true;
	default:
		return false;
	}
}

// Select the first aMule-style keyword token from already UTF-8 text.
// ASCII letters are lowercased. Returns false when no token has >= 3 bytes.
inline bool KadSelectFirstKeywordUtf8(
    const char* pUtf8,
    size_t nLen,
    char* pOut,
    size_t nOutCap,
    size_t& nOutLen)
{
	nOutLen = 0;
	if (!pUtf8 || !pOut || nOutCap == 0)
		return false;

	size_t i = 0;
	while (i < nLen)
	{
		while (i < nLen && KadKeywordSeparator(static_cast<unsigned char>(pUtf8[i])))
			++i;
		const size_t nStart = i;
		while (i < nLen && !KadKeywordSeparator(static_cast<unsigned char>(pUtf8[i])))
			++i;
		const size_t nTok = i - nStart;
		if (nTok < KAD_KEYWORD_MIN_UTF8)
			continue;
		if (nTok + 1 > nOutCap)
			return false;
		for (size_t k = 0; k < nTok; ++k)
		{
			unsigned char ch = static_cast<unsigned char>(pUtf8[nStart + k]);
			if (ch >= 'A' && ch <= 'Z')
				ch = static_cast<unsigned char>(ch - 'A' + 'a');
			pOut[k] = static_cast<char>(ch);
		}
		pOut[nTok] = 0;
		nOutLen = nTok;
		return true;
	}
	return false;
}

// MD4 digest bytes are the Kad keyword target written on the wire.
// aMule SetValueBE + ToByteArray round-trips the digest unchanged.
inline bool KadHashKeywordUtf8(const char* pUtf8, size_t nLen, BYTE* pHashOut)
{
	if (!pUtf8 || !pHashOut || nLen < KAD_KEYWORD_MIN_UTF8)
		return false;
	CMD4 md4;
	md4.Reset();
	md4.Add(pUtf8, nLen);
	md4.Finish();
	md4.GetHash(pHashOut);
	return true;
}

inline size_t KadEncodeSearchKeyRequest(
    BYTE* pOut,
    size_t nOutCap,
    const BYTE* pTarget,
    WORD nStartPos)
{
	if (!pOut || !pTarget || nOutCap < KAD_SEARCH_KEY_REQ_BODY_SIZE)
		return 0;
	memcpy(pOut, pTarget, KAD_ID_SIZE);
	pOut[KAD_ID_SIZE] = static_cast<BYTE>(nStartPos & 0xFF);
	pOut[KAD_ID_SIZE + 1] = static_cast<BYTE>((nStartPos >> 8) & 0xFF);
	return KAD_SEARCH_KEY_REQ_BODY_SIZE;
}

inline bool KadReadKeywordString(KadByteCursor& cur, BYTE nType, std::string& out)
{
	out.clear();
	if (nType == KAD_ED2K_TAG_STRING)
	{
		WORD nLen = 0;
		if (!cur.ReadWordLE(nLen))
			return false;
		if (nLen == 0 || nLen > KAD_KEYWORD_FILENAME_MAX)
			return false;
		if (!cur.Need(nLen))
			return false;
		out.assign(reinterpret_cast<const char*>(cur.p + cur.nPos), nLen);
		cur.nPos += nLen;
	}
	else if (nType >= KAD_ED2K_TAG_SHORTSTRING &&
	         nType <= static_cast<BYTE>(KAD_ED2K_TAG_SHORTSTRING + 15))
	{
		const BYTE nLen = static_cast<BYTE>(nType - (KAD_ED2K_TAG_SHORTSTRING - 1));
		if (nLen == 0 || !cur.Need(nLen))
			return false;
		out.assign(reinterpret_cast<const char*>(cur.p + cur.nPos), nLen);
		cur.nPos += nLen;
	}
	else
		return false;

	if (out.find('\0') != std::string::npos)
		return false;
	return !out.empty();
}

inline bool KadReadKeywordFilesize(KadByteCursor& cur, BYTE nType, uint64_t& nSize)
{
	nSize = 0;
	if (nType == KAD_ED2K_TAG_BSOB)
	{
		BYTE nLen = 0;
		if (!cur.ReadByte(nLen) || nLen != 8)
			return false;
		BYTE b[8];
		if (!cur.ReadBytes(b, 8))
			return false;
		for (int i = 7; i >= 0; --i)
			nSize = (nSize << 8) | b[i];
		return true;
	}
	return KadReadEd2kIntTagValue(cur, nType, nSize);
}

inline bool KadConsumeKeywordTag(KadByteCursor& cur, KadKeywordHit& hit)
{
	if (!cur.Need(1))
		return false;

	BYTE nTypeRaw = 0;
	if (!cur.ReadByte(nTypeRaw))
		return false;

	BYTE nType = nTypeRaw;
	BYTE nKey = 0;
	bool bHasNameId = false;

	if (nTypeRaw & 0x80)
	{
		nType = static_cast<BYTE>(nTypeRaw & 0x7F);
		if (!cur.ReadByte(nKey))
			return false;
		bHasNameId = true;
	}
	else
	{
		WORD nNameLen = 0;
		if (!cur.ReadWordLE(nNameLen))
			return false;
		if (nNameLen == 0 || !KadSearchResTagLengthOk(nNameLen))
			return false;
		if (nNameLen == 1)
		{
			if (!cur.ReadByte(nKey))
				return false;
			bHasNameId = true;
		}
		else
		{
			if (!cur.Skip(nNameLen))
				return false;
			return KadSkipEd2kTagValue(cur, nType);
		}
	}

	if (!bHasNameId)
		return KadSkipEd2kTagValue(cur, nType);

	if (nKey == KAD_TAG_FILENAME)
	{
		std::string name;
		if (!KadReadKeywordString(cur, nType, name))
			return false;
		hit.filenameUtf8 = name;
		hit.sawFilename = true;
		return true;
	}

	if (nKey == KAD_TAG_FILESIZE || nKey == KAD_TAG_FILESIZE_HI)
	{
		uint64_t nValue = 0;
		if (!KadReadKeywordFilesize(cur, nType, nValue))
			return false;
		if (nKey == KAD_TAG_FILESIZE_HI)
			hit.fileSize = (hit.fileSize & 0xFFFFFFFFull) | (nValue << 32);
		else
			hit.fileSize = (hit.fileSize & 0xFFFFFFFF00000000ull) | (nValue & 0xFFFFFFFFull);
		hit.sawFilesize = true;
		return true;
	}

	if (nKey == KAD_TAG_SOURCES)
	{
		uint64_t nValue = 0;
		if (!KadReadEd2kIntTagValue(cur, nType, nValue))
			return false;
		DWORD nAvail = static_cast<DWORD>(nValue > 0xFFFFFFFFull ? 0xFFFFFFFFull : nValue);
		if (nAvail > KAD_KEYWORD_AVAILABILITY_MAX)
			nAvail = 0;
		hit.availability = nAvail;
		return true;
	}

	return KadSkipEd2kTagValue(cur, nType);
}

inline bool KadKeywordHitAcceptable(const KadKeywordHit& hit)
{
	return hit.sawFilename && hit.sawFilesize && !hit.filenameUtf8.empty();
}

inline bool KadParseKeywordSearchResEntry(KadByteCursor& cur, KadKeywordHit& hit)
{
	hit = KadKeywordHit{};
	if (!cur.ReadBytes(hit.fileHash, KAD_ID_SIZE))
		return false;

	BYTE nTagCount = 0;
	if (!cur.ReadByte(nTagCount))
		return false;
	if (nTagCount > 64)
		return false;

	for (BYTE i = 0; i < nTagCount; ++i)
	{
		if (!KadConsumeKeywordTag(cur, hit))
			return false;
	}
	return true;
}

// Parse keyword SEARCH_RES. Entries missing filename or filesize are
// skipped, matching aMule ProcessResultKeyword. Truncation fails closed.
// pHitsOut receives only acceptable entries. Zero results are valid.
inline bool KadParseKeywordSearchResBody(
    const BYTE* pData,
    size_t nLen,
    BYTE* pSenderOut,
    BYTE* pTargetOut,
    WORD& nCountOut,
    std::vector<KadKeywordHit>* pHitsOut)
{
	nCountOut = 0;
	if (pHitsOut)
		pHitsOut->clear();

	if (!pData || nLen < KAD_SEARCH_RES_MIN_HEADER)
		return false;

	KadByteCursor cur{ pData, nLen, 0 };
	BYTE sender[KAD_ID_SIZE];
	BYTE target[KAD_ID_SIZE];
	if (!cur.ReadBytes(sender, KAD_ID_SIZE))
		return false;
	if (!cur.ReadBytes(target, KAD_ID_SIZE))
		return false;
	if (!cur.ReadWordLE(nCountOut))
		return false;

	if (pSenderOut)
		memcpy(pSenderOut, sender, KAD_ID_SIZE);
	if (pTargetOut)
		memcpy(pTargetOut, target, KAD_ID_SIZE);

	for (WORD i = 0; i < nCountOut; ++i)
	{
		KadKeywordHit hit;
		if (!KadParseKeywordSearchResEntry(cur, hit))
			return false;
		if (pHitsOut && KadKeywordHitAcceptable(hit))
			pHitsOut->push_back(hit);
	}
	return true;
}

inline void KadAppendKeywordStringTag(std::vector<BYTE>& buf, BYTE nKey, const char* psz)
{
	const size_t nLen = psz ? strlen(psz) : 0;
	buf.push_back(static_cast<BYTE>(0x80 | KAD_ED2K_TAG_STRING));
	buf.push_back(nKey);
	buf.push_back(static_cast<BYTE>(nLen & 0xFF));
	buf.push_back(static_cast<BYTE>((nLen >> 8) & 0xFF));
	if (nLen)
		buf.insert(buf.end(), psz, psz + nLen);
}

inline void KadAppendKeywordHitEntry(
    std::vector<BYTE>& buf,
    BYTE hashFill,
    const char* pszName,
    uint64_t nSize,
    DWORD nAvailability = 0,
    bool bIncludeAvailability = false)
{
	for (int i = 0; i < KAD_ID_SIZE; ++i)
		buf.push_back(hashFill);
	BYTE nTags = 2;
	if (bIncludeAvailability)
		++nTags;
	buf.push_back(nTags);
	KadAppendKeywordStringTag(buf, KAD_TAG_FILENAME, pszName);
	if (nSize > 0xFFFFFFFFull)
	{
		KadAppendCompactIntTag(buf, KAD_ED2K_TAG_UINT64, KAD_TAG_FILESIZE, nSize);
	}
	else
	{
		KadAppendCompactIntTag(buf, KAD_ED2K_TAG_INT, KAD_TAG_FILESIZE, nSize);
	}
	if (bIncludeAvailability)
		KadAppendCompactIntTag(buf, KAD_ED2K_TAG_INT, KAD_TAG_SOURCES, nAvailability);
}
