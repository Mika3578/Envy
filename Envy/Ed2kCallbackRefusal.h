// SPDX-License-Identifier: AGPL-3.0-or-later

#pragma once

#include <cstddef>
#include <cstdint>

struct Ed2kCallbackRefusal
{
	enum class Form
	{
		Invalid,
		Anonymous,
		Targeted
	};

	Form form;
	std::uint32_t target = 0;
	std::uint8_t reason = 0;
};

// OP_CALLBACK_FAIL is empty on classic servers. Extended replies start
// with a little-endian LowID and a reason byte. Neither form proves that
// the identified peer has an outstanding request on this connection.
inline Ed2kCallbackRefusal Ed2kReadCallbackRefusal(const std::uint8_t* data, std::size_t length) noexcept
{
	using Form = Ed2kCallbackRefusal::Form;
	if (length == 0)
		return { Form::Anonymous };
	if (!data || length < 5)
		return { Form::Invalid };

	const auto target = std::uint32_t(data[0]) | (std::uint32_t(data[1]) << 8) |
	                    (std::uint32_t(data[2]) << 16) | (std::uint32_t(data[3]) << 24);
	if (!target || target >= 0x01000000u)
		return { Form::Invalid };

	return { Form::Targeted, target, data[4] };
}
