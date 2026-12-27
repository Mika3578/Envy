//
// Ed2kServerOffer.h
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <cstdint>

struct Ed2kOfferEndpoint
{
	std::uint32_t id;
	std::uint16_t port;
};

constexpr Ed2kOfferEndpoint Ed2kServerOfferEndpoint(bool connected, std::uint32_t assignedId,
                                                    std::uint16_t tcpPort, bool compression, bool partial) noexcept
{
	if (!connected || !assignedId)
		return {};

	// The markers depend on the negotiated feature, even if the payload
	// turns out to be smaller without compression.
	if (compression)
		return partial ? Ed2kOfferEndpoint{ 0xfcfcfcfcu, 0xfcfc } : Ed2kOfferEndpoint{ 0xfbfbfbfbu, 0xfbfb };

	// A LowID is scoped to the issuing server and cannot be dialed as IPv4.
	if (assignedId < 0x01000000u)
		return {};
	return { assignedId, tcpPort };
}
