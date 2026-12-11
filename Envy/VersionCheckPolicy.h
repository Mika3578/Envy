//
// VersionCheckPolicy.h
//
// Portable gates for the in-app version / upgrade checker (#535).
// Keep this header free of MFC so EnvyTests can include it without the app.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

// Preview 2 freeze: the legacy HTTP update channel (SourceForge / GetEnvy /
// SHA-1 "UpgradeSHA1") is not an authenticity mechanism. Automatic polling
// and upgrade-launch based on that metadata stay off until a dedicated
// GitHub Releases + stronger integrity path lands in a later PR.

constexpr bool VersionCheckNetworkRequestsAllowed() noexcept
{
	return false;
}

constexpr bool VersionCheckSha1UpgradeAuthenticityTrusted() noexcept
{
	return false;
}

template<typename Profile>
void ClearLegacyUpgrade(Profile& profile)
{
	profile.UpgradeVersion.Empty();
	profile.UpgradeFile.Empty();
	profile.UpgradeDate.Empty();
	profile.UpgradeSize.Empty();
	profile.UpgradeSHA1.Empty();
	profile.UpgradeTiger.Empty();
	profile.UpgradePrompt.Empty();
	profile.UpgradeSources.Empty();
}

// Older profiles may still opt in and carry untrusted installer metadata.
template<typename Profile>
void DisableLegacyVersionCheck(Profile& profile)
{
	profile.UpdateCheck = false;
	ClearLegacyUpgrade(profile);
}

// The General settings monthly-update checkbox stays unavailable while the
// legacy network update channel is closed. A checked box must not write
// UpdateCheck=true, because that would store an update opt-in until the
// next SmartUpgrade clears it.
constexpr bool VersionCheckUpdateControlEnabled() noexcept
{
	return VersionCheckNetworkRequestsAllowed();
}

constexpr bool VersionCheckUpdateControlChecked(bool storedUpdateCheck) noexcept
{
	return VersionCheckNetworkRequestsAllowed() && storedUpdateCheck;
}

constexpr bool VersionCheckSavedUpdateCheck(bool checkboxChecked) noexcept
{
	return VersionCheckNetworkRequestsAllowed() && checkboxChecked;
}
