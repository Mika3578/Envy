//
// GWebCachePeriod.h
//
// Parse GWebCache "i|access|period|<seconds>" / "i|update|period|<seconds>"
// numeric fields. Shared by CDiscoveryServices and EnvyTests.
//
// Compare the sscanf conversion count to 1. A truthy check treats EOF (-1)
// as success and would store an uninitialized period from a GWebCache body.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstddef>
#include <wchar.h>

constexpr wchar_t GWebCacheAccessPeriodPrefix[] = L"i|access|period|";
constexpr wchar_t GWebCacheUpdatePeriodPrefix[] = L"i|update|period|";
constexpr size_t GWebCachePeriodPrefixLen = 16;

static_assert(
	( sizeof( GWebCacheAccessPeriodPrefix ) / sizeof( wchar_t ) ) - 1 == GWebCachePeriodPrefixLen,
	"access period prefix must be 16 wide characters" );
static_assert(
	( sizeof( GWebCacheUpdatePeriodPrefix ) / sizeof( wchar_t ) ) - 1 == GWebCachePeriodPrefixLen,
	"update period prefix must be 16 wide characters" );

// pszValue is the text after the 16-character prefix, or a tokenized field.
// Returns true only when exactly one unsigned long conversion succeeds.
inline bool GWebCacheParsePeriodValue( const wchar_t* pszValue, unsigned long* pnPeriod )
{
	if ( pszValue == nullptr || pnPeriod == nullptr )
		return false;

	unsigned long nPeriod = 0;
	if ( swscanf( pszValue, L"%lu", &nPeriod ) != 1 )
		return false;

	*pnPeriod = nPeriod;
	return true;
}
