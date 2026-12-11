//
// ChmCharsetParse.h
//
// Parse the decimal ANSI code page text that GetLocaleInfo returns for
// LOCALE_IDEFAULTANSICODEPAGE. ReadCHM stores that value and maps it with
// TranslateCharsetInfo using TCI_SRCCODEPAGE.
//
// The scan writes through the address of the destination. A failed
// conversion leaves the previous value unchanged.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <windows.h>
#include <stdio.h>

inline bool ParseChmCharset(const wchar_t* pszText, DWORD& nCharSet) noexcept
{
	if ( pszText == NULL || pszText[0] == L'\0' )
		return false;

	DWORD nValue = 0;
	if ( swscanf( pszText, L"%lu", &nValue ) != 1 )
		return false;

	nCharSet = nValue;
	return true;
}
