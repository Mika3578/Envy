// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace Ed2kSourceUrl
{
struct PushEndpoint
{
	std::uint32_t clientId;
	std::wstring_view host;
	std::uint16_t port;
};

// Both fields are positive. Reject partial conversions, signs and wrapping.
inline std::uint32_t PositiveDecimal(std::wstring_view field, std::uint32_t limit) noexcept
{
	std::uint64_t value = 0;
	for (wchar_t ch : field)
	{
		if (ch < L'0' || ch > L'9')
			return 0;
		value = value * 10 + static_cast<unsigned>(ch - L'0');
		if (value > limit)
			return 0;
	}
	return static_cast<std::uint32_t>(value);
}

// The returned host borrows the authority. Resolve only after validating both numbers.
inline std::optional<PushEndpoint> ParsePushAuthority(std::wstring_view authority, std::uint16_t defaultPort) noexcept
{
	const auto at = authority.find(L'@');
	if (at == std::wstring_view::npos)
		return std::nullopt;
	const auto id = PositiveDecimal(authority.substr(0, at), 0x00ffffffu);
	const auto server = authority.substr(at + 1);
	const auto colon = server.find(L':');
	const auto host = server.substr(0, colon);
	if (!id || host.empty() || host.find_first_of(L"@/\\") != std::wstring_view::npos ||
	    host.find(L'\0') != std::wstring_view::npos)
		return std::nullopt;
	const auto port = colon == std::wstring_view::npos ? defaultPort : PositiveDecimal(server.substr(colon + 1), 65535u);
	if (!port)
		return std::nullopt;
	return PushEndpoint{ id, host, static_cast<std::uint16_t>(port) };
}
} // namespace Ed2kSourceUrl
