// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <string_view>

// A .torrent or magnet link chooses the tracker URL. An http tracker that
// names this machine is never a real peer source, so Envy does not announce
// to it. LAN trackers stay allowed (private trackers run on the LAN).
// URLs with userinfo are refused too, as a conservative choice.
// Redirects followed by WinINet are not covered here.
namespace TrackerUrlPolicy
{
// Parses a dotted-quad IPv4 literal into its four octets.
// Returns false for anything else (DNS names, short forms, bad octets).
inline bool ParseIPv4Octets(std::wstring_view host, unsigned int (&nOctet)[4]) noexcept
{
	unsigned int nCount = 0;
	size_t i = 0;
	while (nCount < 4)
	{
		const size_t nStart = i;
		unsigned int nValue = 0;
		while (i < host.size() && host[i] >= L'0' && host[i] <= L'9')
		{
			nValue = nValue * 10 + static_cast<unsigned int>(host[i] - L'0');
			if (nValue > 255 || i - nStart >= 3)
				return false;
			++i;
		}
		if (i == nStart)
			return false;
		nOctet[nCount++] = nValue;
		if (nCount < 4)
		{
			if (i >= host.size() || host[i] != L'.')
				return false;
			++i;
		}
	}
	return i == host.size();
}

// Parses an IPv6 literal (without brackets) into eight 16-bit groups.
// Accepts "::" compression and a trailing dotted IPv4 part. Returns false for
// anything else, including zone identifiers.
inline bool ParseIPv6Groups(std::wstring_view addr, unsigned int (&r)[8]) noexcept
{
	unsigned int g[8] = {};
	size_t n = 0;
	size_t nGap = addr.npos;
	size_t i = 0;
	if (addr.substr(0, 2) == L"::")
	{
		nGap = 0;
		i = 2;
	}
	while (i < addr.size())
	{
		size_t j = i;
		while (j < addr.size() && addr[j] != L':')
			++j;
		const std::wstring_view tok = addr.substr(i, j - i);
		if (tok.find(L'.') != tok.npos)
		{
			// Embedded IPv4 is only valid as the last part
			unsigned int o[4] = {};
			if (j != addr.size() || n > 6 || !ParseIPv4Octets(tok, o))
				return false;
			g[n++] = (o[0] << 8) | o[1];
			g[n++] = (o[2] << 8) | o[3];
		}
		else
		{
			if (tok.empty() || tok.size() > 4 || n >= 8)
				return false;
			unsigned int nValue = 0;
			for (const wchar_t ch : tok)
			{
				unsigned int nDigit = 0;
				if (ch >= L'0' && ch <= L'9')
					nDigit = static_cast<unsigned int>(ch - L'0');
				else if (ch >= L'a' && ch <= L'f')
					nDigit = static_cast<unsigned int>(ch - L'a' + 10);
				else if (ch >= L'A' && ch <= L'F')
					nDigit = static_cast<unsigned int>(ch - L'A' + 10);
				else
					return false;
				nValue = nValue * 16 + nDigit;
			}
			g[n++] = nValue;
		}
		i = j;
		if (i < addr.size())
		{
			++i; // consume one ':'
			if (i < addr.size() && addr[i] == L':')
			{
				if (nGap != addr.npos)
					return false;
				nGap = n;
				++i;
				if (i == addr.size())
					break;
			}
			else if (i == addr.size())
			{
				return false; // trailing single ':'
			}
		}
	}

	if (nGap == addr.npos)
	{
		if (n != 8)
			return false;
	}
	else if (n > 7)
	{
		return false;
	}

	for (unsigned int& v : r)
		v = 0;
	if (nGap == addr.npos)
	{
		for (size_t k = 0; k < 8; ++k)
			r[k] = g[k];
	}
	else
	{
		const size_t nSkip = 8 - n;
		for (size_t k = 0; k < nGap; ++k)
			r[k] = g[k];
		for (size_t k = nGap; k < n; ++k)
			r[k + nSkip] = g[k];
	}
	return true;
}

// True for the unspecified address, ::1, and IPv4-mapped or IPv4-compatible
// addresses whose IPv4 part is 0.x.x.x or 127.x.x.x. A literal that does not
// parse is treated as local (refused), as a conservative choice.
inline bool IsLocalIPv6Literal(std::wstring_view addr) noexcept
{
	unsigned int r[8] = {};
	if (!ParseIPv6Groups(addr, r))
		return true;

	bool bAllZero = true;
	for (const unsigned int v : r)
		bAllZero = bAllZero && v == 0;
	if (bAllZero)
		return true; // ::

	bool bLoopback = true;
	for (size_t k = 0; k < 7; ++k)
		bLoopback = bLoopback && r[k] == 0;
	if (bLoopback && r[7] == 1)
		return true; // ::1

	bool bPrefixZero = true;
	for (size_t k = 0; k < 5; ++k)
		bPrefixZero = bPrefixZero && r[k] == 0;
	if (bPrefixZero && (r[5] == 0 || r[5] == 0xffff))
	{
		const unsigned int nFirst = r[6] >> 8; // first octet of the embedded IPv4
		return nFirst == 0 || nFirst == 127;
	}
	return false;
}

inline bool IsLoopbackHttpTracker(std::wstring_view url) noexcept
{
	constexpr std::wstring_view kScheme = L"://";
	const size_t nScheme = url.find(kScheme);
	if (nScheme == url.npos)
		return false;
	url.remove_prefix(nScheme + kScheme.size());

	const std::wstring_view authority = url.substr(0, url.find_first_of(L"/?#"));
	if (authority.find(L'@') != authority.npos)
		return true; // Userinfo: refuse rather than guess which host is used

	std::wstring_view host = authority;
	if (!host.empty() && host.front() == L'[')
	{
		const size_t nClose = host.find(L']');
		if (nClose == host.npos)
			return true;
		return IsLocalIPv6Literal(host.substr(1, nClose - 1));
	}

	if (const size_t nColon = authority.find(L':'); nColon != authority.npos)
		host = authority.substr(0, nColon);
	if (host.empty())
		return false;

	// A single trailing dot names the same host ("localhost.", "127.0.0.1.").
	// Any further dot is refused rather than guessed.
	if (host.back() == L'.')
	{
		host.remove_suffix(1);
		if (host.empty() || host.back() == L'.')
			return true;
	}

	if (host.size() == 9)
	{
		const wchar_t* pszLocal = L"localhost";
		bool bMatch = true;
		for (size_t i = 0; i < 9 && bMatch; ++i)
		{
			wchar_t ch = host[i];
			if (ch >= L'A' && ch <= L'Z')
				ch = static_cast<wchar_t>(ch - L'A' + L'a');
			bMatch = ch == pszLocal[i];
		}
		if (bMatch)
			return true;
	}

	// Only a literal IPv4 address counts here: a DNS name such as
	// "127.example.org" is not a loopback address.
	// Digits and dots only but not four valid octets ("127.1", "0"): inet_aton()
	// reads these as IPv4 too, so refuse them rather than guess.
	// Hex labels ("0x7f.0.0.1", "0x7f000001") are IPv4 for inet_aton() too:
	// a host made only of decimal or 0x-hex labels is refused unless it is a
	// plain dotted quad.
	unsigned int nOctet[4] = {};
	if (!ParseIPv4Octets(host, nOctet))
	{
		bool bAllNumeric = true;
		for (size_t nStart = 0; nStart <= host.size() && bAllNumeric;)
		{
			size_t nEnd = host.find(L'.', nStart);
			if (nEnd == host.npos)
				nEnd = host.size();
			std::wstring_view label = host.substr(nStart, nEnd - nStart);
			const bool bHexPrefix = label.size() >= 2 && label[0] == L'0' && (label[1] == L'x' || label[1] == L'X');
			if (bHexPrefix)
				label.remove_prefix(2);
			for (const wchar_t ch : label)
			{
				const bool bDigit = ch >= L'0' && ch <= L'9';
				const bool bHex = (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F');
				bAllNumeric = bAllNumeric && (bDigit || (bHexPrefix && bHex));
			}
			nStart = nEnd + 1;
		}
		return bAllNumeric;
	}
	return nOctet[0] == 0 || nOctet[0] == 127;
}
} // namespace TrackerUrlPolicy
