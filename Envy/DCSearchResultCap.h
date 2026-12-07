//
// DCSearchResultCap.h
//
// NMDC responder result cap (no network / MFC), shared by CLocalSearch and
// EnvyTests.
//
// NMDC asks a responder to send at most 10 $SR results to an active
// searcher (results go straight to its UDP address) and at most 5 to a
// passive one (results are relayed by the hub), and AirDC++ applies the
// same limits. Envy previously reused the Gnutella responder limit
// (Settings.Gnutella.MaxHits, 64 by default), which floods the hub with
// passive results.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

constexpr long long kDcActiveSearchResultCap = 10;
constexpr long long kDcPassiveSearchResultCap = 5;

// Result limit for one incoming NMDC $Search. nLocalMaximum is the user's
// responder limit (0 = unlimited); a smaller positive value still applies.
// The result is always positive, so it never means "unlimited".
constexpr long long DcSearchResultCap(bool bActiveSearcher, long long nLocalMaximum) noexcept
{
	const long long nProtocolCap = bActiveSearcher ? kDcActiveSearchResultCap : kDcPassiveSearchResultCap;
	return (nLocalMaximum > 0 && nLocalMaximum < nProtocolCap) ? nLocalMaximum : nProtocolCap;
}
