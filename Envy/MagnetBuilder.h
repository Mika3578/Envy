//
// MagnetBuilder.h
//
// Magnet URI body composition for collection and export templates.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <string>

// Composes the magnet URI for collection/export templates from a file's
// exact-topic hash strings. An empty string means the hash is absent.
//
// The branch order reproduces the historical template behavior: a bitprint
// supersedes a lone SHA-1 or Tiger topic, later hashes append. Separators
// are XML-escaped ("&amp;") because the templates embed the result in
// HTML/XML documents. Each exact topic is built from its own hash, never a
// different hash's bytes (BEP 9: xt=urn:btih carries the v1 info-hash).
//
// A BTH that is not a well-formed v1 info-hash is dropped rather than
// emitted as a mislabeled btih topic.
//
// Callers pass the hashes positionally; the caller owns mapping each file
// hash to its parameter (a swapped argument at a call site would compile),
// so call sites must pass each hash in its named slot.
// A BitTorrent v1 info-hash is 20 bytes, written as 40 hex digits or as 32
// base32 characters (BEP 9 / magnet URIs). Anything else is not a btih and
// must not be advertised as one.
inline bool IsWellFormedBtih(const wchar_t* pszBTH)
{
	if ( ! pszBTH ) return false;

	size_t nLength = 0;
	bool bHex = true, bBase32 = true;
	for ( const wchar_t* p = pszBTH ; *p ; ++p, ++nLength )
	{
		const wchar_t c = *p;
		if ( ! ( ( c >= L'0' && c <= L'9' ) || ( c >= L'a' && c <= L'f' ) || ( c >= L'A' && c <= L'F' ) ) )
			bHex = false;
		if ( ! ( ( c >= L'A' && c <= L'Z' ) || ( c >= L'a' && c <= L'z' ) || ( c >= L'2' && c <= L'7' ) ) )
			bBase32 = false;
	}

	return ( nLength == 40 && bHex ) || ( nLength == 32 && bBase32 );
}

inline std::wstring BuildMagnetQuery(
    const wchar_t* pszNameURI, const wchar_t* pszSize,
    const wchar_t* pszSHA1, const wchar_t* pszTiger,
    const wchar_t* pszED2K, const wchar_t* pszMD5, const wchar_t* pszBTH)
{
	std::wstring strMagnet;

	if (pszSHA1 && *pszSHA1)
		strMagnet = std::wstring(L"xt=urn:sha1:") + pszSHA1;

	if (pszTiger && *pszTiger)
		strMagnet = std::wstring(L"xt=urn:tree:tiger/:") + pszTiger;

	if (pszSHA1 && *pszSHA1 && pszTiger && *pszTiger)
		strMagnet = std::wstring(L"xt=urn:bitprint:") + pszSHA1 + L'.' + pszTiger;

	if (pszED2K && *pszED2K)
	{
		if (!strMagnet.empty()) strMagnet += L"&amp;";
		strMagnet += std::wstring(L"xt=urn:ed2khash:") + pszED2K;
	}

	if (pszMD5 && *pszMD5)
	{
		if (!strMagnet.empty()) strMagnet += L"&amp;";
		strMagnet += std::wstring(L"xt=urn:md5:") + pszMD5;
	}

	if (IsWellFormedBtih(pszBTH))
	{
		if (!strMagnet.empty()) strMagnet += L"&amp;";
		strMagnet += std::wstring(L"xt=urn:btih:") + pszBTH;
	}

	if (!strMagnet.empty())
		strMagnet += std::wstring(L"&amp;xl=") + (pszSize ? pszSize : L"");

	return std::wstring(L"magnet:?") + strMagnet + L"&amp;dn=" + (pszNameURI ? pszNameURI : L"");
}
