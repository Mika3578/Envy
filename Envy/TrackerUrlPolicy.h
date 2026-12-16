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
// Parses a dotted-quad IPv4 literal and returns its first octet.
// Returns false for anything else (DNS names, short forms, bad octets).
inline bool ParseIPv4FirstOctet(std::wstring_view host, unsigned int& nFirst) noexcept
{
	unsigned int nOctets = 0;
	size_t i = 0;
	while (nOctets < 4)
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
		if (nOctets == 0)
			nFirst = nValue;
		++nOctets;
		if (nOctets < 4)
		{
			if (i >= host.size() || host[i] != L'.')
				return false;
			++i;
		}
	}
	return i == host.size();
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
		return host.find(L"::1") != host.npos || host.find(L"::") == 1;

	if (const size_t nColon = authority.find(L':'); nColon != authority.npos)
		host = authority.substr(0, nColon);
	if (host.empty())
		return false;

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
	unsigned int nFirst = 0;
	if (!ParseIPv4FirstOctet(host, nFirst))
		return host.find_first_not_of(L"0123456789.") == host.npos;
	return nFirst == 0 || nFirst == 127;
}
} // namespace TrackerUrlPolicy
