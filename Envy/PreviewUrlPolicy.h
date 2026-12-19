// SPDX-License-Identifier: AGPL-3.0-or-later
//
// PreviewUrlPolicy.h
//
// A Gnutella2 query hit may carry a PVU (preview URL) string chosen by the
// remote peer. Envy fetches it over WinINet, which follows redirects, so an
// unchecked value lets any peer make Envy send GET requests to loopback or
// LAN services. Shareaza-lineage peers (Envy included) send an empty PVU, and
// the client then builds http://<hit address>:<port>/gnutella/preview/v1?...
// This policy keeps a non-empty PVU only when it is a plain http URL whose
// host is the hit's own IPv4 address written as a dotted quad.

#pragma once

#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>

namespace PreviewUrlPolicy
{
inline bool ParseDottedQuad(std::wstring_view host, unsigned char (&octets)[4]) noexcept
{
	size_t nPart = 0;
	size_t nPos = 0;
	while (nPart < 4)
	{
		size_t nDigits = 0;
		unsigned int nValue = 0;
		while (nPos < host.size() && host[nPos] >= L'0' && host[nPos] <= L'9')
		{
			if (++nDigits > 3)
				return false;
			nValue = nValue * 10 + static_cast<unsigned int>(host[nPos] - L'0');
			++nPos;
		}
		// Reject empty parts, leading zeros (octal on some resolvers) and > 255.
		if (nDigits == 0 || nValue > 255 || (nDigits > 1 && host[nPos - nDigits] == L'0'))
			return false;
		octets[nPart++] = static_cast<unsigned char>(nValue);
		if (nPart < 4)
		{
			if (nPos >= host.size() || host[nPos] != L'.')
				return false;
			++nPos;
		}
	}
	return nPos == host.size();
}

// nAddress is an IPv4 address in network byte order (IN_ADDR::s_addr).
inline bool TargetsHost(std::wstring_view url, std::uint32_t nAddress) noexcept
{
	for (const wchar_t ch : url)
	{
		if (ch <= L' ' || ch == L'\\' || ch == L'"' || ch == 0x7f)
			return false;
	}

	// The Gnutella preview URL is plain HTTP by protocol; https is not offered.
	constexpr std::wstring_view kScheme = L"http://"; // NOSONAR cpp:S5332 - G2 preview URLs are HTTP
	if (url.size() <= kScheme.size())
		return false;
	for (size_t i = 0; i < kScheme.size(); ++i)
	{
		const wchar_t ch = url[i];
		if ((ch >= L'A' && ch <= L'Z' ? ch + (L'a' - L'A') : ch) != kScheme[i])
			return false;
	}
	url.remove_prefix(kScheme.size());

	const std::wstring_view authority = url.substr(0, url.find_first_of(L"/?#"));
	// Userinfo, percent-encoding and IPv6 literals are never needed here and
	// are parsed differently by different URL parsers.
	if (authority.empty() || authority.find_first_of(L"@%[]") != authority.npos)
		return false;

	std::wstring_view host = authority;
	const size_t nColon = authority.find(L':');
	if (nColon != authority.npos)
	{
		host = authority.substr(0, nColon);
		const std::wstring_view port = authority.substr(nColon + 1);
		if (port.empty() || port.size() > 5)
			return false;
		unsigned int nPort = 0;
		for (const wchar_t ch : port)
		{
			if (ch < L'0' || ch > L'9')
				return false;
			nPort = nPort * 10 + static_cast<unsigned int>(ch - L'0');
		}
		if (nPort == 0 || nPort > 65535)
			return false;
	}

	unsigned char octets[4] = {};
	if (!ParseDottedQuad(host, octets))
		return false;
	std::uint32_t nHost = 0;
	std::memcpy(&nHost, octets, sizeof(nHost));
	return nHost == nAddress;
}

// Keep a peer PVU only when TargetsHost accepts it; otherwise return empty so
// Resolve() can fall back to the standard hit-host preview URL.
inline std::wstring KeepMatchingPreview(std::wstring_view url, std::uint32_t nAddress)
{
	if (url.empty() || !TargetsHost(url, nAddress))
		return {};
	return std::wstring(url);
}
} // namespace PreviewUrlPolicy
