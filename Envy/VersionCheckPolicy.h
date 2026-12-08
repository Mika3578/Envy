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

constexpr bool VersionCheckAutomaticUpdatesEnabledByDefault() noexcept
{
	return false;
}

constexpr bool VersionCheckNetworkRequestsAllowed() noexcept
{
	return false;
}

constexpr bool VersionCheckSha1UpgradeAuthenticityTrusted() noexcept
{
	return false;
}

// Stored profiles may still have UpdateCheck=true from older builds. Always
// force the setting off at SmartUpgrade until a secure updater ships.
constexpr bool VersionCheckForceDisableStoredAutoCheck() noexcept
{
	return true;
}
