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
	{
		// Exactly one decimal port, 1-65535. Anything else ("h:80:x", "h:")
		// is refused instead of being left to the HTTP layer.
		const std::wstring_view port = authority.substr(nColon + 1);
		if (port.empty() || port.size() > 5)
			return true;
		std::uint32_t nPort = 0;
		for (const wchar_t ch : port)
		{
			if (ch < L'0' || ch > L'9')
				return true;
			nPort = nPort * 10 + static_cast<std::uint32_t>(ch - L'0');
		}
		if (nPort == 0 || nPort > 65535)
			return true;
		host = authority.substr(0, nColon);
	}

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

	// A host whose labels all look numeric (decimal, or 0x hex) is read as
	// an IPv4 address by inet_addr(), which also accepts short forms, hex and
	// octal (leading zero). Only a strict dotted quad of plain decimal octets
	// is checked; every other numeric form is refused rather than guessed.
	bool bAllNumeric = true;
	for (size_t nStart = 0; nStart <= host.size() && bAllNumeric;)
	{
		size_t nEnd = host.find(L'.', nStart);
		if (nEnd == host.npos)
			nEnd = host.size();
		std::wstring_view label = host.substr(nStart, nEnd - nStart);
		if (label.size() >= 2 && label[0] == L'0' && (label[1] == L'x' || label[1] == L'X'))
		{
			for (const wchar_t ch : label.substr(2))
			{
				const bool bHex = (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f') ||
				                  (ch >= L'A' && ch <= L'F');
				bAllNumeric = bAllNumeric && bHex;
			}
		}
		else
		{
			for (const wchar_t ch : label)
				bAllNumeric = bAllNumeric && ch >= L'0' && ch <= L'9';
		}
		nStart = nEnd + 1;
	}
	if (!bAllNumeric)
		return false; // A DNS name: left to the resolver

	std::uint32_t octets[4] = {};
	size_t nPart = 0;
	size_t i = 0;
	while (nPart < 4)
	{
		const size_t nStart = i;
		std::uint32_t nValue = 0;
		while (i < host.size() && host[i] >= L'0' && host[i] <= L'9')
		{
			nValue = nValue * 10 + static_cast<std::uint32_t>(host[i] - L'0');
			++i;
		}
		const size_t nDigits = i - nStart;
		if (nDigits == 0 || nDigits > 3 || nValue > 255)
			return true;
		if (nDigits > 1 && host[nStart] == L'0')
			return true; // Leading zero: octal for inet_addr()
		octets[nPart++] = nValue;
		if (nPart < 4)
		{
			if (i >= host.size() || host[i] != L'.')
				return true;
			++i;
		}
	}
	if (i != host.size())
		return true;
	return IsPrivateOrLocalIpv4(octets[0], octets[1]);
}
} // namespace WebCacheUrlPolicy
