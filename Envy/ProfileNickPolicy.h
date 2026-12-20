//
// ProfileNickPolicy.h
//
// Default profile nickname (no MFC), shared by the profile wizard, the NMDC
// nick builder and EnvyTests.
//
// Like eMule and aMule, the proposed nickname names the client and its
// project page instead of the Windows account name, which is personal data
// that would otherwise be sent to every ED2K server, peer and hub. The field
// stays editable; a nickname the user typed is never replaced.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <string>

constexpr const wchar_t* kProfileNickClient = L"Envy";
constexpr const wchar_t* kProfileNickUrlSuffix = L" - https://github.com/GetEnvy/Envy";

// "Envy <version> - https://github.com/GetEnvy/Envy"; "Envy - ..." without a
// version string.
inline std::wstring DefaultProfileNick(const std::wstring& sVersion)
{
	std::wstring sNick(kProfileNickClient);
	if (!sVersion.empty())
		sNick += L" " + sVersion;
	return sNick + kProfileNickUrlSuffix;
}

inline bool IsDefaultProfileNick(const std::wstring& sNick)
{
	const std::wstring sClient(kProfileNickClient);
	const std::wstring sSuffix(kProfileNickUrlSuffix);
	return sNick.size() >= sClient.size() + sSuffix.size() && sNick.compare(0, sClient.size(), sClient) == 0 &&
	       sNick.compare(sNick.size() - sSuffix.size(), sSuffix.size(), sSuffix) == 0;
}

// NMDC nicks cannot carry the URL (no spaces, and hubs cap the length), so
// the default nickname contributes only its "Envy <version>" part there. A
// user-chosen nickname is returned unchanged for the existing NMDC cleanup.
inline std::wstring NmdcNickBase(const std::wstring& sNick)
{
	if (!IsDefaultProfileNick(sNick))
		return sNick;
	return sNick.substr(0, sNick.size() - std::wstring(kProfileNickUrlSuffix).size());
}

// IRC NICK rejects spaces and most punctuation in the default profile form
// ("Envy <ver> - https://..."). Reuse the NMDC base, then replace spaces and
// '.' (version major.minor) so an empty Settings.IRC.Nick never persists an
// invalid value. User-chosen nicknames are returned unchanged.
inline std::wstring IrcNickBase(const std::wstring& sNick)
{
	std::wstring sBase = NmdcNickBase(sNick);
	if (!IsDefaultProfileNick(sNick))
		return sBase;
	for (wchar_t& ch : sBase)
	{
		if (ch == L' ' || ch == L'.')
			ch = L'_';
	}
	return sBase;
}
