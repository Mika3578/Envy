// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <string_view>

namespace BitprintsUrlPolicy
{
inline constexpr bool EqualsAsciiNoCase(std::wstring_view text, std::wstring_view lower) noexcept
{
	if (text.size() != lower.size())
		return false;
	for (size_t i = 0; i < text.size(); ++i)
	{
		const wchar_t ch = text[i];
		if ((ch >= L'A' && ch <= L'Z' ? ch + (L'a' - L'A') : ch) != lower[i])
			return false;
	}
	return true;
}

inline constexpr bool IsDigit(wchar_t ch) noexcept
{
	return ch >= L'0' && ch <= L'9';
}

inline constexpr bool Allows(std::wstring_view url) noexcept
{
	for (const wchar_t ch : url)
	{
		if (ch <= L' ' || ch == L'\\' || ch == L'"' || ch == 0x7f)
			return false;
	}

	const size_t scheme = url.find(L"://");
	if (scheme == url.npos || (!EqualsAsciiNoCase(url.substr(0, scheme), L"http") &&
	                           !EqualsAsciiNoCase(url.substr(0, scheme), L"https")))
		return false;
	url.remove_prefix(scheme + 3);
	auto authority = url.substr(0, url.find_first_of(L"/?#"));
	if (authority.empty())
		return false;

	// Different HTTP clients normalize escaped and non-ASCII authorities
	// differently. Require literal addresses or ASCII (including punycode).
	const bool ipv6 = authority.front() == L'[';
	const size_t end = ipv6 ? authority.find(L']') : authority.find(L':');
	if (ipv6 && (end == authority.npos || end <= 1))
		return false;
	auto host = ipv6 ? authority.substr(1, end - 1) : authority.substr(0, end);
	auto port = end == authority.npos ? std::wstring_view() : authority.substr(end + (ipv6 ? 1 : 0));
	if (end != authority.npos && (!ipv6 || !port.empty()))
	{
		if (port.size() < 2 || port.front() != L':')
			return false;
		unsigned int value = 0;
		for (const wchar_t ch : port.substr(1))
		{
			if (!IsDigit(ch))
				return false;
			value = value * 10 + (ch - L'0');
			if (value > 65535)
				return false;
		}
		if (value == 0)
			return false;
	}

	if (!ipv6 && !host.empty() && host.back() == L'.')
		host.remove_suffix(1);
	if (host.empty() || (!ipv6 && (host.front() == L'.' || host.back() == L'.')) ||
	    host.find(L"..") != host.npos)
		return false;

	for (const wchar_t ch : host)
	{
		const wchar_t lower = (ch >= L'A' && ch <= L'Z') ? ch + (L'a' - L'A') : ch;
		if (IsDigit(ch) || ch == L'.')
			continue;
		if (ipv6 ? (ch != L':' && (lower < L'a' || lower > L'f')) : (ch != L'-' && (lower < L'a' || lower > L'z')))
			return false;
	}
	if (ipv6)
		return host.find(L':') != host.npos;

	constexpr std::wstring_view retired = L"getenvy.com";
	if (EqualsAsciiNoCase(host, retired))
		return false;
	return host.size() <= retired.size() || host[host.size() - retired.size() - 1] != L'.' ||
	       !EqualsAsciiNoCase(host.substr(host.size() - retired.size()), retired);
}
}
