//
// RemoteCidrPrefix.h
//
// Strict IPv4 CIDR prefix-length parse for Remote access lists (no MFC),
// shared by CRemoteSecurity and EnvyTests.
//
// _ttoi accepted "", "abc", "24x" or "+8" and turned them into a prefix (an
// empty or non-numeric suffix became /0, which matches every address). A
// misconfigured entry must fail closed instead.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

// Parses 1 or 2 ASCII decimal digits with a value of 0..32 and nothing else.
// Returns -1 for any other input, including signs, spaces and leading zeros
// beyond "0" itself (so "032" is rejected).
inline int ParseRemoteCidrPrefix(const wchar_t* pszPrefix) noexcept
{
	if (pszPrefix == nullptr || pszPrefix[0] == L'\0')
		return -1;

	int nValue = 0;
	int nDigits = 0;
	for (const wchar_t* p = pszPrefix; *p; ++p)
	{
		++nDigits;
		if (*p < L'0' || *p > L'9' || nDigits > 2)
			return -1;
		nValue = nValue * 10 + static_cast<int>(*p - L'0');
	}

	if (nDigits == 2 && pszPrefix[0] == L'0')
		return -1;

	return nValue <= 32 ? nValue : -1;
}
