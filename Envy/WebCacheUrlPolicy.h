// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string_view>

// A GWebCache answer lists other caches as "u|http://host/...". Those URLs come
// from a remote server, so Envy must not follow one that points at the local
// machine or a private network. Only literal IPv4 hosts and "localhost" are
// checked here; a name that resolves to a private address is not detected.
namespace WebCacheUrlPolicy
{
inline bool IsPrivateOrLocalIpv4(std::uint32_t a, std::uint32_t b) noexcept
{
	(void)b;
	return a == 0 || a == 10 || a == 127 ||
	       (a == 169 && b == 254) ||
	       (a == 172 && b >= 16 && b <= 31) ||
	       (a == 192 && b == 168);
}

// Returns true when the URL must not be used as a cache address.
inline bool IsLocalOrPrivateTarget(std::wstring_view url) noexcept
{
	constexpr std::wstring_view kScheme = L"://";
	const size_t nScheme = url.find(kScheme);
	if (nScheme == url.npos)
		return true;
	url.remove_prefix(nScheme + kScheme.size());
	// Userinfo, IPv6 literals and percent-encoding are rejected outright.
	const std::wstring_view authority = url.substr(0, url.find_first_of(L"/?#"));
	if (authority.empty() || authority.find_first_of(L"@[]%\\ \t") != authority.npos)
		return true;

	std::wstring_view host = authority;
	if (const size_t nColon = authority.find(L':'); nColon != authority.npos)
		host = authority.substr(0, nColon);

	if (host.empty())
		return true;
	// Non-ASCII hosts are refused: the resolver applies IDN mapping, which can
	// turn fullwidth digits or dots into an ASCII local or private address.
	for (const wchar_t ch : host)
	{
		if (ch > 0x7F)
			return true;
	}
	// A single trailing dot names the same host ("localhost.", "10.0.0.1.").
	// Any further dot is refused rather than trimmed by the caller.
	if (host.back() == L'.')
	{
		host.remove_suffix(1);
		if (host.empty() || host.back() == L'.')
			return true;
	}
	if (host.size() == 9)
	{
		bool bLocalhost = true;
		const wchar_t* pszLocal = L"localhost";
		for (size_t i = 0; i < 9 && bLocalhost; ++i)
		{
			wchar_t ch = host[i];
			if (ch >= L'A' && ch <= L'Z')
				ch = static_cast<wchar_t>(ch - L'A' + L'a');
			bLocalhost = ch == pszLocal[i];
		}
		if (bLocalhost)
			return true;
	}

	// A host made only of digits and dots must be a complete dotted quad.
	// Short forms such as "192.168.1" are accepted by inet_addr(), so they
	// are rejected here rather than passed to the resolver.
	bool bNumeric = host[0] >= L'0' && host[0] <= L'9';
	for (const wchar_t ch : host)
	{
		if (!((ch >= L'0' && ch <= L'9') || ch == L'.'))
		{
			bNumeric = false;
			break;
		}
	}
	if (bNumeric)
	{
		unsigned int nParts = 1;
		for (const wchar_t ch : host)
			nParts += ch == L'.' ? 1u : 0u;
		if (nParts != 4)
			return true;
	}

	// Any other name is left to the resolver.
	std::uint32_t octets[4] = {};
	size_t nPart = 0;
	size_t i = 0;
	while (nPart < 4)
	{
		size_t nDigits = 0;
		std::uint32_t nValue = 0;
		while (i < host.size() && host[i] >= L'0' && host[i] <= L'9')
		{
			if (++nDigits > 3)
				return false;
			nValue = nValue * 10 + static_cast<std::uint32_t>(host[i] - L'0');
			++i;
		}
		if (nDigits == 0)
			return false;
		if (nValue > 255)
			return true;
		octets[nPart++] = nValue;
		if (nPart < 4)
		{
			if (i >= host.size() || host[i] != L'.')
				return false;
			++i;
		}
	}
	if (i != host.size())
		return false;
	return IsPrivateOrLocalIpv4(octets[0], octets[1]);
}
} // namespace WebCacheUrlPolicy
