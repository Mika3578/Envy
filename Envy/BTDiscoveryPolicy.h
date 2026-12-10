// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

enum class BtSingleTracker
{
	Announced,
	PublicDefault,
	Inactive
};

// Expected CBTInfo tracker mode after applying a single-announce disposition.
// Values match CBTInfo::tNull / CBTInfo::tSingle without pulling MFC headers.
enum class BtTrackerModeIntent
{
	Inactive = 0, // CBTInfo::tNull - retain announce URL, do not contact
	Single = 1    // CBTInfo::tSingle - active single tracker
};

struct BtSingleAnnouncePlan
{
	BtSingleTracker selection;
	BtTrackerModeIntent mode;
	bool retainRejectedAnnounce;
	bool usePublicDefault;
};

constexpr bool BtAllowsPublicDiscovery(bool privateTorrent) noexcept
{
	return !privateTorrent;
}

// BEP 9 metadata exchange is not peer discovery; private torrents may still
// advertise and serve ut_metadata to peers that already reached them.
constexpr bool BtAllowsUtMetadata(bool /*privateTorrent*/) noexcept
{
	return true;
}

// Magnet/link source hints (xs=/as=) are out-of-band peers, not tracker results.
constexpr bool BtAllowsMagnetSourceHints(bool privateTorrent) noexcept
{
	return BtAllowsPublicDiscovery(privateTorrent);
}

// Late announce replies must not bridge an old private tracker into the new
// one after multi-tracker failover or a magnet-to-private transition.
constexpr bool BtAllowsTrackerSourceIngest(bool privateTorrent,
                                           bool announceMatchesCurrent) noexcept
{
	return BtAllowsPublicDiscovery(privateTorrent) || announceMatchesCurrent;
}

// Length/scheme gate used by CBTInfo::LoadTorrentTree before IsDeadTracker.
// Minimum 10 matches the historical "http://x" / "udp://xxxx" floor.
constexpr bool BtAnnounceLooksSupported(int length, bool httpOrUdpScheme) noexcept
{
	return length >= 10 && httpOrUdpScheme;
}

constexpr BtSingleTracker BtSelectSingleTracker(bool privateTorrent, bool usableAnnounce) noexcept
{
	if (usableAnnounce)
		return BtSingleTracker::Announced;
	return BtAllowsPublicDiscovery(privateTorrent) ? BtSingleTracker::PublicDefault : BtSingleTracker::Inactive;
}

constexpr BtSingleAnnouncePlan BtPlanSingleAnnounce(bool privateTorrent, bool usableAnnounce) noexcept
{
	const BtSingleTracker selection = BtSelectSingleTracker(privateTorrent, usableAnnounce);
	BtSingleAnnouncePlan plan{};
	plan.selection = selection;
	switch (selection)
	{
	case BtSingleTracker::Inactive:
		plan.mode = BtTrackerModeIntent::Inactive;
		plan.retainRejectedAnnounce = true;
		plan.usePublicDefault = false;
		break;
	case BtSingleTracker::PublicDefault:
		plan.mode = BtTrackerModeIntent::Single;
		plan.retainRejectedAnnounce = false;
		plan.usePublicDefault = true;
		break;
	case BtSingleTracker::Announced:
		plan.mode = BtTrackerModeIntent::Single;
		plan.retainRejectedAnnounce = false;
		plan.usePublicDefault = false;
		break;
	}
	return plan;
}
