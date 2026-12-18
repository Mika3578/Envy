//
// DcNmdcText.h
//
// NMDC hub text encode/decode using an explicit Windows code page.
// Default 0 resolves to CP_ACP (system ANSI), matching DC++ blank hub encoding.
// ADC/ADCS is out of scope — never apply these helpers to ADC UTF-8 framing.
//
// Pure helpers (std::wstring / std::string) so EnvyTests can cover them without MFC.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <windows.h>

#include <cstring>
#include <cwchar>
#include <string>

// 0 means "use the Windows ANSI code page" (DC++ default when hub encoding is blank).
// Unsupported / invalid nonzero pages also fall back to CP_ACP so a settings typo
// cannot silently drop all NMDC text.
inline UINT DcResolveNmdcCodePage(UINT nCodePage)
{
	if (nCodePage == 0)
		return static_cast<UINT>(CP_ACP);
	if (::IsValidCodePage(nCodePage))
		return nCodePage;
	return static_cast<UINT>(CP_ACP);
}

// Decode nInput bytes (not necessarily NUL-terminated) with the hub code page.
// nInput <= 0 or a null pointer yields an empty string. Does not scan past nInput.
inline std::wstring DecodeNmdcText(__in_bcount(nInput) LPCSTR psInput, __in int nInput, __in UINT nCodePage)
{
	std::wstring strWide;
	if (psInput == nullptr || nInput <= 0)
		return strWide;

	const UINT cp = DcResolveNmdcCodePage(nCodePage);
	int nWide = ::MultiByteToWideChar(cp, 0, psInput, nInput, nullptr, 0);
	if (nWide <= 0)
		return strWide;

	strWide.resize(static_cast<size_t>(nWide));
	nWide = ::MultiByteToWideChar(cp, 0, psInput, nInput, &strWide[0], nWide);
	if (nWide <= 0)
	{
		strWide.clear();
		return strWide;
	}
	strWide.resize(static_cast<size_t>(nWide));
	return strWide;
}

// Decode a NUL-terminated C string (legacy strchr-split NMDC fields).
inline std::wstring DecodeNmdcText(__in LPCSTR psInput, __in UINT nCodePage)
{
	if (psInput == nullptr || *psInput == 0)
		return std::wstring();
	return DecodeNmdcText(psInput, static_cast<int>(strlen(psInput)), nCodePage);
}

// NMDC commands are terminated by ASCII '|'. On double-byte code pages a trail
// byte can equal 0x7C ('|') and prematurely end the command. Replace that
// lead+trail pair with ASCII '?' so framing stays intact.
inline void SanitizeNmdcDbcsPipeTerminators(std::string& strBytes, UINT nCodePage)
{
	CPINFO oInfo = {};
	if (!::GetCPInfo(nCodePage, &oInfo) || oInfo.MaxCharSize != 2)
		return;

	for (size_t i = 0; i + 1 < strBytes.size(); ++i)
	{
		if (!::IsDBCSLeadByteEx(nCodePage, static_cast<BYTE>(strBytes[i])))
			continue;

		if (strBytes[i + 1] == '|')
			strBytes.replace(i, 2, 1, '?');
		else
			++i;
	}
}

// Encode Unicode to the hub code page.
// Policy for characters that cannot be represented: substitute ASCII '?' (default char).
// WC_NO_BEST_FIT_CHARS is used for non-UTF-8 pages so we do not silently remap glyphs.
// After encoding, DBCS trail-byte '|' sequences are sanitized (NMDC framing).
inline std::string EncodeNmdcText(__in_ecount(nWide) LPCWSTR pszString, __in int nWide, __in UINT nCodePage)
{
	std::string strBytes;
	if (pszString == nullptr || nWide <= 0)
		return strBytes;

	const UINT cp = DcResolveNmdcCodePage(nCodePage);
	BOOL bUsedDefault = FALSE;
	// lpDefaultChar "?" — deterministic substitution when a glyph is missing in the code page.
	// (UTF-8 ignores lpDefaultChar; every Unicode scalar is representable.)
	const bool bUtf8 = (cp == CP_UTF8);
	const DWORD dwFlags = bUtf8 ? 0 : WC_NO_BEST_FIT_CHARS;
	const char* pszDefault = bUtf8 ? nullptr : "?";
	BOOL* pbUsed = bUtf8 ? nullptr : &bUsedDefault;

	int nByte = ::WideCharToMultiByte(cp, dwFlags, pszString, nWide, nullptr, 0, pszDefault, pbUsed);
	if (nByte <= 0)
		return strBytes;

	strBytes.resize(static_cast<size_t>(nByte));
	nByte = ::WideCharToMultiByte(cp, dwFlags, pszString, nWide, &strBytes[0], nByte, pszDefault, pbUsed);
	if (nByte <= 0)
	{
		strBytes.clear();
		return strBytes;
	}
	strBytes.resize(static_cast<size_t>(nByte));
	SanitizeNmdcDbcsPipeTerminators(strBytes, cp);
	return strBytes;
}

inline std::string EncodeNmdcText(__in LPCWSTR pszString, __in UINT nCodePage)
{
	if (pszString == nullptr || *pszString == 0)
		return std::string();
	// Bound the NUL scan (hub nick/path fields); refuse absurd lengths.
	constexpr size_t kMaxWide = 1u << 20;
	const size_t nWide = wcsnlen(pszString, kMaxWide);
	if (nWide == 0 || nWide >= kMaxWide || nWide > static_cast<size_t>(INT_MAX))
		return std::string();
	return EncodeNmdcText(pszString, static_cast<int>(nWide), nCodePage);
}
