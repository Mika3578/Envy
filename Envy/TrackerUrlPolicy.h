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

	// First octet of a literal IPv4 address: 127.x.x.x or 0.x.x.x.
	if (host.size() >= 2 && host[0] == L'1' && host[1] == L'2' && host.size() >= 4 &&
	    host[2] == L'7' && host[3] == L'.')
		return true;
	if (host == L"0" || (host.size() >= 2 && host[0] == L'0' && host[1] == L'.'))
		return true;
	return false;
}
} // namespace TrackerUrlPolicy
