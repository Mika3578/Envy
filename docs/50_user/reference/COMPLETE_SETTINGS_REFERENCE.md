# Envy Complete Settings Reference

This document records the settings registered by `CSettings::Load()` in `Envy/Settings.cpp`, with the defaults and ranges that registration uses.

**Source of truth:** `CSettings::Add()` in `Envy/Settings.cpp`.
**Compared against:** `develop` settings sources, including `Envy/Settings.h`, `Envy/Ed2kKadSettingsPolicy.h`, `Envy/DcHublistSources.h`, and `Envy/Schema.cpp`.
**Last Updated:** 2026-12-22

Live Uploads/Downloads limit mapping: [transfer-settings.md](../transfer-settings.md). That page remains the detailed source for transfer-limit semantics.

A registered setting records a persisted preference. It does not by itself mean that every related protocol feature is fully implemented.

## How to read an entry

- **Key** is the persisted name. An empty registration section is stored under the application registry root and is shown here with the `General.` prefix used by `CSettings::GetValue`.
- **Default** is the value used when the registry key is absent. For scaled integers, the displayed value and unit come first, and the stored integer follows when the scale is not 1.
- **Range** is the registered minimum and maximum in displayed units. Load clamps a stored value to `min * scale` through `max * scale` when a range is registered.
- **Class** is `visible`, `hidden`, `read-only`, or `runtime`. Hidden entries are registered with the hidden flag and are not normal tuning controls.
- Settings persist in the registry under `Software\Envy\Envy`, read from `HKEY_CURRENT_USER` and then `HKEY_LOCAL_MACHINE`, and written to `HKEY_CURRENT_USER`.

## Runtime adjustments after registration

These steps run after defaults are loaded. They change the live value and do not change the registered default.

- On first run, `OnChangeConnectionSpeed()` rewrites download concurrency, `Search.GeneralThrottle`, `Gnutella2.NumLeafs`, `BitTorrent.DownloadTorrents`, and related limits from `Connection.InSpeed`.
- After load, `Gnutella2.Enabled` and `BitTorrent.Enabled` are set from the matching `EnableAlways` flag. `Gnutella1.Enabled`, `eDonkey.Enabled`, and `DC.Enabled` are set from `EnableAlways` and `ShowInterface`. `BitTorrent.Enabled` is registered with default true, then replaced by `BitTorrent.EnableAlways`. The other `Enabled` flags are not registered.
- If the outgoing bandwidth heuristic is below 2, Gnutella1, eDonkey, Direct Connect, and BitTorrent are turned off for that session start.
- `BitTorrent.DownloadTorrents` is then limited to `GetOutgoingBandwidth() / 2 + 2`.
- `Downloads.ConnectThrottle` is raised to at least `Connection.ConnectThrottle + 50`.
- If `Connection.RandomPort` is true, `Connection.InPort` becomes 0. If `InPort` is 0, `RandomPort` becomes true.
- `Interface.LowResMode` is set from the screen height. On first run, `Search.AdvancedPanel` follows that result.
- Empty path settings are filled at load: user data, incomplete downloads, completed downloads, torrents, and collections.
- When the process starts with `/profile`, those user-data paths are then forced under the isolated profile directory for that session. Registered path defaults stay empty.

## Table of Contents

- [General](#general)
- [Version check](#version-check)
- [Connection](#connection)
- [Bandwidth](#bandwidth)
- [Community](#community)
- [Search](#search)
- [Media player](#media-player)
- [Web protocol handlers](#web-protocol-handlers)
- [Library](#library)
- [Web services](#web-services)
- [Downloads](#downloads)
- [Uploads](#uploads)
- [IRC](#irc)
- [Live](#live)
- [Remote access](#remote-access)
- [Scheduler](#scheduler)
- [Security](#security)
- [Experimental](#experimental)
- [Discovery](#discovery)
- [Gnutella (shared)](#gnutella-shared)
- [Gnutella1](#gnutella1)
- [Gnutella2](#gnutella2)
- [eDonkey2000](#edonkey2000)
- [Direct Connect](#direct-connect)
- [BitTorrent](#bittorrent)
- [Interface](#interface)
- [Skin](#skin)
- [Fonts](#fonts)
- [Windows](#windows)
- [Toolbars](#toolbars)
- [Runtime-only status](#runtime-only-status)
- [Unregistered members listed by earlier revisions](#unregistered-members-listed-by-earlier-revisions)

## General

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `General.DebugBTSources` | bool | false | true / false | visible | Display received sources for BT download when seeding |
| `General.DebugLog` | bool | false | true / false | visible | Create a log file |
| `General.DiskSpaceStop` | dword | 50 MB | 0–1000 MB | visible | Value at which to pause all downloads due to low disk space |
| `General.DiskSpaceWarning` | dword | 550 MB | 1–2000 MB | visible | Value at which to warn the user about low disk space |
| `General.HashIntegrity` | bool | true | true / false | visible | Registered setting. |
| `General.MaxDebugLogSize` | dword | 10 MB (stored 10485760) | 0–100 MB; stored units use scale 1048576 | visible | Max size of the log file |
| `General.MinTransfersRest` | dword | 40 ms | 1–100 ms | visible | For how long at least to suspend Transfers each round |
| `General.MultiUser` | bool | false | true / false | hidden | Multiuser installation |
| `General.Path` | string | (empty) | — | read-only | Installation path for Envy |
| `General.UserPath` | string | (empty) | — | read-only | Path for user data. (May be the same as above for single user installs) |
| `General.DataPath` | string | (empty) | — | read-only | Full path for user data. (Same as above plus \Data\) |
| `General.LogLevel` | dword | 3 | 0–4 (MSG_ERROR–MSG_DEBUG) | visible | Log severity (0 - MSG_ERROR .. 4 - MSG_DEBUG) MSG_INFO. |
| `General.SearchLog` | bool | true | true / false | visible | Display search facility log information |
| `General.DialogScan` | bool | false | true / false | visible | Create "C:\Dialogs.xml" translation template, with Skin engine in "dialog scan" mode. |
| `Settings.AlwaysOpenURLs` | bool | false | true / false | visible | Registered setting. |
| `Settings.AntiVirus` | string | (empty) | — | visible | Anti-virus path or CLSID |
| `Settings.CloseMode` | dword | 0 | 0–3 | visible | 0 means unset. The close dialog writes 1 minimize, 2 tray, 3 close after transfers, or 4 close now. The registered range is 0–3. |
| `Settings.FirstRun` | bool | true | true / false | hidden | Original installation |
| `Settings.GUIMode` | dword | 1 | — | visible | GUI_TABBED. |
| `Settings.Language` | string | `en` | — | visible | Registered setting. |
| `Settings.LanguageRTL` | bool | false | true / false | visible | Right-to-Left GUI |
| `Settings.LanguageDefault` | bool | true | true / false | visible | Assume English |
| `Settings.LastSettingsPage` | string | (empty) | — | hidden | Last selected Settings dialog page |
| `Settings.LastSettingsIndex` | dword | 0 | — | visible | Top item index of Advanced Settings list |
| `Settings.LockTimeout` | dword | 2000 ms | 1–30000 ms | visible | Timeout release for overloaded lock attempts |
| `Settings.RatesInBytes` | bool | true | true / false | visible | Show speeds in bits or Bytes per second |
| `Settings.RatesUnit` | dword | 0 | 0–3 | visible | Units that rates are to be displayed in (B/KB/MB) |
| `Settings.Running` | bool | false | true / false | hidden | ToDo: Detect abnormal shutdown on startup |
| `Settings.ShowTimestamp` | bool | true | true / false | visible | Registered setting. |
| `Settings.SizeLists` | bool | false | true / false | visible | Registered setting. |
| `Settings.SmartVersion` | dword | 4 | — | visible | Settings version INTERNAL_VERSION |
| `Settings.TrayMinimise` | bool | false | true / false | visible | Registered setting. |

## Version check

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `VersionCheck.NextCheck` | dword | 0 | — | visible | Registered setting. |
| `VersionCheck.Quote` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpdateCheck` | bool | false | true / false | visible | Does Envy check for new versions? |
| `VersionCheck.UpgradeFile` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpgradePrompt` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpgradeSHA1` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpgradeSize` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpgradeSources` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpgradeTiger` | string | (empty) | — | visible | Registered setting. |
| `VersionCheck.UpgradeVersion` | string | (empty) | — | visible | Registered setting. |

## Connection

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Connection.AutoConnect` | bool | true | true / false | visible | Registered setting. |
| `Connection.ConnectThrottle` | dword | 0 ms | 0–5000 ms | visible | Delay between connection attempts to neighbors (milliseconds) |
| `Connection.DeleteFirewallException` | bool | false | true / false | visible | Delete Firewall exception on shutdown |
| `Connection.DeleteUPnPPorts` | bool | true | true / false | visible | UPnP: Delete forwarded ports on shutdown |
| `Connection.DetectConnectionLoss` | bool | true | true / false | visible | Detect loss of internet connection |
| `Connection.DetectConnectionReset` | bool | false | true / false | visible | Detect regaining of internet connection |
| `Connection.EnableFirewallException` | bool | true | true / false | visible | Create Firewall exception at startup |
| `Connection.EnableUPnP` | bool | true | true / false | visible | UPnP: Enable forwarded ports on startup |
| `Connection.FailureLimit` | dword | 3 | 1–512 | visible | Max allowed connection failures (default = 3) (Neighbour connections) |
| `Connection.FailurePenalty` | dword | 300 s | 30–3600 s | visible | Delay after connection failure (seconds, default = 300) (Neighbour connections) |
| `Connection.FirewallState` | dword | 0 | 0–4 | visible | Registered setting. |
| `Connection.ForceConnectedState` | bool | true | true / false | visible | Force WinINet into a connected state on startup. (Put IE into online mode) |
| `Connection.IgnoreLocalIP` | bool | true | true / false | visible | Ingnore all 'local' (LAN) IPs |
| `Connection.IgnoreOwnIP` | bool | true | true / false | visible | Do not accept any ports on your external IP as a source |
| `Connection.IgnoreOwnUDP` | bool | true | true / false | visible | Do not accept any ports on your external IP as a source of UDP |
| `Connection.InBind` | bool | false | true / false | visible | Registered setting. |
| `Connection.InHost` | string | (empty) | — | visible | Registered setting. |
| `Connection.InPort` | dword | 6480 | 1–65535 | visible | protocolPorts[PROTOCOL_NULL], which is 6480. Range 1–65535. |
| `Connection.InSpeed` | dword | 4096 | — | visible | Inbound internet connection speed in Kilobits/seconds |
| `Connection.OutSpeed` | dword | 768 | — | visible | Outbound internet connection speed in Kilobits/seconds |
| `Connection.OutHost` | string | (empty) | — | visible | Registered setting. |
| `Connection.RandomPort` | bool | false | true / false | visible | Registered setting. |
| `Connection.RequireForTransfers` | bool | true | true / false | visible | Only upload/download to connected networks |
| `Connection.SendBuffer` | dword | 8192 B | 0–65536 B | visible | Registered setting. |
| `Connection.SkipWANIPSetup` | bool | false | true / false | visible | UPnP: Skip WANIPConn1 device setup |
| `Connection.SkipWANPPPSetup` | bool | false | true / false | visible | UPnP: Skip WANPPPConn1 device setup |
| `Connection.SlowConnect` | bool | false | true / false | visible | Connect to one network at a time. Don't download while connecting. (XPsp2) |
| `Connection.TimeoutConnect` | dword | 15 s (stored 15000) | 1–120 s; stored units use scale 1000 | visible | Registered setting. |
| `Connection.TimeoutHandshake` | dword | 40 s (stored 40000) | 1–300 s; stored units use scale 1000 | visible | Registered setting. |
| `Connection.TimeoutTraffic` | dword | 140 s (stored 140000) | 10–3600 s; stored units use scale 1000 | visible | Registered setting. |
| `Connection.UPnPTimeout` | dword | 5000 ms | 0–60000 ms | visible | UPnP: Maximum time for waiting on any device response (milliseconds) |
| `Connection.UPnPRefreshTime` | dword | 30 m (stored 1800000) | 5–1440 m; stored units use scale 60000 | visible | UPnP: Refresh time of port mappings |
| `Connection.EnableBroadcast` | bool | false | true / false | visible | Send and accept broadcast packets (default false, for LAN) Registered default is the Experimental.LAN_Mode value at registration time. That member is still false, so the default is false. |
| `Connection.EnableMulticast` | bool | true | true / false | visible | Send and accept multi-cast packets (default true) |
| `Connection.MulticastLoop` | bool | false | true / false | visible | Use multi-cast loopback (default false, for debugging) |
| `Connection.MulticastTTL` | dword | 1 | 0–255 | visible | TTL for multi-cast packets (default 1) |
| `Connection.ZLibCompressionLevel` | dword | 2 | 0–9 | visible | ZLib compression level: 0-9. Registered default is 2. Range 0–9. |

## Bandwidth

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Bandwidth.Downloads` | dword | 0 | — | visible | Inbound speed limit in Bytes/seconds |
| `Bandwidth.HubIn` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.HubOut` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.HubUploads` | dword | 50 % | 1–90 % | visible | Registered setting. |
| `Bandwidth.LeafIn` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.LeafOut` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.PeerIn` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.PeerOut` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.Request` | dword | 32 Kb/s (stored 4096) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.UdpOut` | dword | 0 Kb/s (stored 0) | 0–8192 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Bandwidth.Uploads` | dword | 0 | — | visible | Outbound speed limit in Bytes/seconds |

## Community

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Community.AwayMessageIdleTime` | dword | 20 m (stored 1200) | 5–60 m; stored units use scale 60 | visible | Time in secs of idle system time before showing away message |
| `Community.ChatAllNetworks` | bool | true | true / false | visible | Is chat allowed over other protocols? (ed2k, etc) |
| `Community.ChatCensor` | bool | false | true / false | visible | Censor 'bad' words from chat. (Uses adult filter) |
| `Community.ChatEnable` | bool | true | true / false | visible | Is chat enabled with compatible clients? |
| `Community.ChatFilter` | bool | true | true / false | visible | Filter out chat spam |
| `Community.ChatFilterED2K` | bool | true | true / false | visible | Filter known ed2k spam. (pretty bad- always on) |
| `Community.ServeFiles` | bool | true | true / false | visible | Registered setting. |
| `Community.ServeProfile` | bool | true | true / false | visible | Registered setting. |
| `Community.Timestamp` | bool | true | true / false | visible | Registered setting. |
| `Community.UserPanelSize` | dword | 150 px | 0–1024 px | visible | Width of chat users sidepanel (in pixels) |

## Search

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Search.AdultFilter` | bool | false | true / false | visible | Registered setting. |
| `Search.AutoPreview` | bool | true | true / false | visible | Default thumbnail selected hit |
| `Search.AdvancedPanel` | bool | true | true / false | visible | Registered setting. |
| `Search.BlankSchemaURI` | string | `http://schemas.getenvy.com/Audio.xsd` | — | visible | CSchema::uriAudio. |
| `Search.BrowseTreeSize` | dword | 180 | — | visible | Registered setting. |
| `Search.DetailPanelSize` | dword | 100 | — | visible | Registered setting. |
| `Search.DetailPanelVisible` | bool | true | true / false | visible | Registered setting. |
| `Search.ExpandMatches` | bool | false | true / false | visible | Registered setting. |
| `Search.FilterMask` | dword | 640 | — | visible | Registered setting. |
| `Search.GeneralThrottle` | dword | 200 ms | 200–1000 ms | visible | A general throttle for how often each individual search may run. Low values may cause source finding to get overlooked. |
| `Search.HideSearchPanel` | bool | false | true / false | visible | Registered setting. |
| `Search.HighlightNew` | bool | true | true / false | visible | Registered setting. |
| `Search.LastSchemaURI` | string | (empty) | — | visible | Registered setting. |
| `Search.MaxPreviewLength` | dword | 20 KB (stored 20480) | 1–5120 KB; stored units use scale 1024 | visible | Registered setting. |
| `Search.MonitorFilter` | string | (empty) | — | visible | Registered setting. |
| `Search.MonitorQueue` | dword | 128 | 1–4096 | visible | Registered setting. |
| `Search.MonitorSchemaURI` | string | `http://schemas.getenvy.com/Audio.xsd` | — | visible | CSchema::uriAudio. |
| `Search.ResultsPanel` | bool | true | true / false | visible | Search Results Box state (open or closed) (Was Settings.General.SearchPanelResults) |
| `Search.SearchPanel` | bool | true | true / false | visible | Registered setting. |
| `Search.ShowNames` | bool | true | true / false | visible | Registered setting. |
| `Search.SchemaTypes` | bool | true | true / false | visible | Registered setting. |
| `Search.SpamFilterThreshold` | dword | 20 % | 0–100 % | visible | Percentage of spam hits which triggers file sources to be treated as a spam |
| `Search.SwitchToTransfers` | bool | true | true / false | visible | Registered setting. |
| `Search.SanityCheck` | bool | true | true / false | visible | Drop hits of banned hosts |
| `Search.ClearPrevious` | dword | 0 | 0–2 | visible | Clear previous search results? 0 - ask user; 1 - no; 2 - yes. |

## Media player

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `MediaPlayer.Aspect` | dword | 1 | — | visible | smaDefault. |
| `MediaPlayer.EnableEnqueue` | bool | true | true / false | visible | Registered setting. |
| `MediaPlayer.EnablePlay` | bool | true | true / false | visible | Registered setting. |
| `MediaPlayer.FileTypes` | string set | `\|aac\|asx\|wax\|m3u\|wvx\|wmx\|asf\|wav\|snd\|au\|aif\|aifc\|aiff\|flac\|mp3\|ogg\|wma\|cda\|mid\|rmi\|midi\|avi\|flv\|mkv\|mpeg\|mpg\|m1v\|mp2\|mp4\|mpa\|mpe\|ogm\|wmv\|` | — | visible | Registered setting. |
| `MediaPlayer.ListSize` | dword | 200 | — | visible | Registered setting. |
| `MediaPlayer.ListVisible` | bool | true | true / false | visible | Registered setting. |
| `MediaPlayer.Random` | bool | false | true / false | visible | Registered setting. |
| `MediaPlayer.Repeat` | bool | false | true / false | visible | Registered setting. |
| `MediaPlayer.ServicePath` | string | (empty) | — | visible | Keeps track of external players, trailing asterisk indicates selected |
| `MediaPlayer.ShortPaths` | bool | false | true / false | visible | Rarely set true, some players handle unicode paths differently but can launch files using 8.3 paths |
| `MediaPlayer.StatusVisible` | bool | true | true / false | visible | Registered setting. |
| `MediaPlayer.VisPath` | string | (empty) | — | visible | Registered setting. |
| `MediaPlayer.VisSize` | dword | 1 | — | visible | Registered setting. |
| `MediaPlayer.Volume` | double | 1.0 | — | visible | Registered setting. |
| `MediaPlayer.Zoom` | dword | 1 | — | visible | smzOne. |
| `MediaPlayer.MediaServicesCLSID` | string | `{CCE7B109-15D6-4223-B6FF-0C6C851B6680}` | — | visible | Registered setting. |
| `MediaPlayer.VisCLSID` | string | `{591A5CFF-3172-4020-A067-238542DDE9C2}` | — | visible | Registered setting. |

## Web protocol handlers

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Web.Torrent` | bool | conditional | true / false | visible | Handle .torrent files true when the .torrent shell association string is shorter than 4 characters. |
| `Web.Magnet` | bool | true | true / false | visible | Handle magnet: links (.magma 0.2 files?) |
| `Web.Gnutella` | bool | true | true / false | visible | Handle gnutella: links |
| `Web.ED2K` | bool | true | true / false | visible | Handle ed2k: links |
| `Web.DC` | bool | true | true / false | visible | Handle dcfile: dchub: links |
| `Web.Foxy` | bool | true | true / false | visible | Handle foxy: links (slightly altered magnet) |
| `Web.Piolet` | bool | true | true / false | visible | Handle .mp2p links (obsolete?) |

## Library

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Library.CreateGhosts` | bool | true | true / false | visible | Default action in the delete file dialog |
| `Library.GhostLimit` | dword | 2000 files | 0–100000 files | visible | Maximum number of retained files (~1000) |
| `Library.FilterURI` | string | (empty) | — | visible | Registered setting. |
| `Library.HashWindow` | bool | true | true / false | visible | Display annoying hashing window |
| `Library.HighPriorityHash` | bool | true | true / false | visible | Use high priority hashing or not |
| `Library.HighPriorityHashing` | dword | 80 MB/s | 0–500 MB/s | visible | desired speed in MB/s when hashing with hi priority |
| `Library.LowPriorityHashing` | dword | 8 MB/s | 1–50 MB/s | visible | desired speed in MB/s when hashing with low priority |
| `Library.HistoryDays` | dword | 10 d | 0–365 d | visible | Registered setting. |
| `Library.HistoryTotal` | dword | 36 files | 0–150 files | visible | Registered setting. |
| `Library.QueryRouteSize` | dword | 20 | 8–24 | visible | Registered setting. |
| `Library.MarkFileAsDownload` | bool | true | true / false | visible | Mark downloaded file using NTFS stream as Internet Explorer |
| `Library.ManyFilesWarning` | dword | 0 | 0–2 | visible | Too many files selected warning. 0 -ask user, 1 -no, 2 -yes |
| `Library.ExecuteFilesLimit` | dword | 20 files | 0–1000 files | visible | Minimum number of selected files to trigger warning (TOO_MANY_FILES_LIMIT) |
| `Library.MaliciousFileCount` | dword | 5 files | 2–50 files | visible | Minimum number of duplicate files to trigger warning |
| `Library.MaliciousFileSize` | dword | 2048 KB (stored 2097152) | 1024–10485760 KB; stored units use scale 1024 | visible | Size range for which to trigger malicious software search |
| `Library.MaliciousFileTypes` | string set | `\|exe\|com\|bat\|vbs\|scr\|zip\|rar\|ace\|7z\|cab\|lzh\|tar\|tgz\|bz2\|wma\|wmv\|` | — | visible | Malicious software file extensions |
| `Library.PrivateTypes` | string set | `\|vbs\|js\|jc!\|fb!\|bc!\|!ut\|db3\|dbx\|part\|partial\|pst\|reget\|getright\|crdownload\|pif\|lnk\|url\|pd\|sd\|wab\|m4p\|infodb\|racestats\|svn\|chk\|tmp\|temp\|ini\|inf\|log\|old\|manifest\|met\|bak\|$$$\|---\|~~~\|###\|__incomplete___\|` | — | visible | Registered setting. |
| `Library.SafeExecute` | string set | `\|3gp\|7z\|aac\|ace\|ape\|asf\|avi\|bmp\|cbr\|cbz\|co\|collection\|divx\|envy\|env\|flv\|flac\|gif\|iso\|jpg\|jpeg\|lit\|mid\|mov\|m1v\|m2v\|m3u\|m4v\|m4a\|mka\|mkv\|mp2\|mp3\|mp4\|mpa\|mpe\|mpg\|mpeg\|ogg\|ogm\|pdf\|png\|psk\|qt\|rar\|rm\|sks\|swf\|rtf\|tar\|tgz\|torrent\|txt\|wav\|webm\|webp\|zip\|` | — | visible | Registered setting. |
| `Library.SchemaURI` | string | `http://schemas.getenvy.com/Audio.xsd` | — | visible | CSchema::uriAudio. |
| `Library.ScanAPE` | bool | true | true / false | visible | Enable .ape,.mac,.apl metadata extraction by internals |
| `Library.ScanASF` | bool | true | true / false | visible | Enable .asf,.wma,.wmv metadata extraction by internals |
| `Library.ScanAVI` | bool | true | true / false | visible | Enable .avi metadata extraction by internals |
| `Library.ScanCHM` | bool | true | true / false | visible | Enable .chm metadata extraction by internals |
| `Library.ScanEXE` | bool | true | true / false | visible | Enable .exe,.dll metadata extraction by internals |
| `Library.ScanFLV` | bool | true | true / false | visible | Enable .flv metadata extraction by internals |
| `Library.ScanImage` | bool | true | true / false | visible | Enable .jpg,.jpeg,.gif,.png,.bmp metadata extraction by internals |
| `Library.ScanMP3` | bool | true | true / false | visible | Enable .mp3 +.aac,.flac,.mpc metadata extraction by internals |
| `Library.ScanMPEG` | bool | true | true / false | visible | Enable .mpeg,.mpg metadata extraction by internals |
| `Library.ScanMSI` | bool | true | true / false | visible | Enable .msi metadata extraction by internals |
| `Library.ScanOGG` | bool | true | true / false | visible | Enable .ogg metadata extraction by internals |
| `Library.ScanPDF` | bool | true | true / false | visible | Enable .pdf metadata extraction by internals |
| `Library.ScanProperties` | bool | true | true / false | visible | Enable Windows properties metadata extraction by internals |
| `Library.ShowPanel` | bool | true | true / false | visible | Registered setting. |
| `Library.ShowVirtual` | bool | true | true / false | visible | Registered setting. |
| `Library.SourceMesh` | bool | true | true / false | visible | Registered setting. |
| `Library.SourceExpire` | dword | 1440 m (stored 86400) | 60–604800 m; stored units use scale 60 | visible | Registered setting. |
| `Library.TigerHeight` | dword | 9 | 1–64 | visible | Registered setting. |
| `Library.ThumbQuality` | dword | 75 % | 10–99 % | visible | Registered setting. |
| `Library.ThumbSize` | dword | 128 px | 16–256 px | visible | Registered setting. |
| `Library.TreeSize` | dword | 200 px | 0–1024 px | visible | Registered setting. |
| `Library.PanelSize` | dword | 120 px | 0–1024 px | visible | Registered setting. |
| `Library.URLExportFormat` | string | `<a href="magnet:?xt=urn:bitprint:[SHA1].[TIGER]&amp;xt=urn:ed2khash:[ED2K]&amp;xt=urn:md5:[MD5]&amp;xl=[ByteSize]&amp;dn=[NameURI]">[Name]</a><br>` | — | visible | Template for URL export |
| `Library.UseCustomFolders` | bool | true | true / false | visible | Use desktop.ini |
| `Library.UseWindowsLibrary` | bool | true | true / false | visible | Use Windows 7 Libraries true when the Windows version is Windows 7 or later. |
| `Library.UseFolderGUID` | bool | true | true / false | visible | Save/Load folder GUID using NTFS stream |
| `Library.VirtualFiles` | bool | false | true / false | visible | Registered setting. |
| `Library.WatchFolders` | bool | true | true / false | visible | Registered setting. |
| `Library.WatchFoldersTimeout` | dword | 10 s | 1–60 s | visible | Registered setting. |
| `Library.SmartSeriesDetection` | bool | true | true / false | visible | Organize video files in Library by using predefined patterns |

## Web services

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `WebServices.BitprintsAgent` | string | `.` | — | visible | Registered setting. |
| `WebServices.BitprintsOkay` | bool | false | true / false | hidden | Registered setting. |
| `WebServices.BitprintsWebSubmit` | string | (empty) | — | visible | Registered setting. |
| `WebServices.BitprintsWebView` | string | (empty) | — | visible | Registered setting. |
| `WebServices.BitprintsXML` | string | (empty) | — | visible | Registered setting. |

## Downloads

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Downloads.AllowBackwards` | bool | true | true / false | visible | Permit download to run in reverse when appropriate |
| `Downloads.AutoClear` | bool | false | true / false | visible | Registered setting. |
| `Downloads.AutoExpand` | bool | false | true / false | visible | Registered setting. |
| `Downloads.BufferSize` | dword | 80 KB (stored 81920) | 0–512 KB; stored units use scale 1024 | visible | Registered setting. |
| `Downloads.ChunkSize` | dword | 512 KB (stored 524288) | 0–10240 KB; stored units use scale 1024 | visible | Registered setting. |
| `Downloads.ChunkStrap` | dword | 128 KB (stored 131072) | 0–10240 KB; stored units use scale 1024 | visible | Registered setting. |
| `Downloads.ClearDelay` | dword | 60 s (stored 60000) | 1–1800 s; stored units use scale 1000 | visible | Registered setting. |
| `Downloads.ConnectThrottle` | dword | 250 ms | 0–5000 ms | visible | Delay between download attempts. (Very important for routers) |
| `Downloads.CollectionPath` | string | (empty) | — | visible | Where .collection and .co files are stored |
| `Downloads.CompletePath` | string | (empty) | — | visible | Where downloads are moved when they complete |
| `Downloads.IncompletePath` | string | (empty) | — | visible | Where incomplete downloads are stored |
| `Downloads.TorrentPath` | string | (empty) | — | visible | Where .torrent files are stored |
| `Downloads.FilterMask` | dword | 4294967295 | — | visible | Registered setting. |
| `Downloads.FlushPD` | bool | true | true / false | visible | Force .pd flush (Used once, why change at all?) |
| `Downloads.MaxAllowedFailures` | dword | 10 | 3–40 | visible | Registered setting. |
| `Downloads.MaxConnectingSources` | dword | 28 | 5–99 | visible | The maximum number of sources that can be in the 'connecting' state. (Important for XPsp2) |
| `Downloads.MaxFileSearches` | dword | 2 | 0–8 | visible | Number number of files over the download limit that prepare to start. (Search, etc) |
| `Downloads.MaxFileTransfers` | dword | 40 | 1–300 | visible | How many transfers are allowed per file |
| `Downloads.MaxFiles` | dword | 200 | 1–400 | visible | How many files download at once |
| `Downloads.MaxTransfers` | dword | 100 | 1–400 | visible | How many total transfers take place |
| `Downloads.MaxReviews` | dword | 64 | 0–256 | visible | Maximum number of reviews to store per download |
| `Downloads.Metadata` | bool | true | true / false | visible | Registered setting. |
| `Downloads.MinSources` | dword | 1 | 0–6 | visible | The minimum number of sources a download has before Envy regards it as having a problem |
| `Downloads.NeverDrop` | bool | false | true / false | visible | Do not drop bad sources (may pollute source list with many dead sources) |
| `Downloads.PushTimeout` | dword | 45 s (stored 45000) | 5–180 s; stored units use scale 1000 | visible | Registered setting. |
| `Downloads.QueueLimit` | dword | 0 | 0–20000 | visible | Longest queue to wait in. (0 to disable. This should be >800 or 0 to get good performance from ed2k) |
| `Downloads.RequestHTTP11` | bool | true | true / false | visible | Registered setting. |
| `Downloads.RequestHash` | bool | true | true / false | visible | Registered setting. |
| `Downloads.RequestURLENC` | bool | true | true / false | visible | Registered setting. |
| `Downloads.RenameExisting` | bool | true | true / false | visible | Append to filename on move when confilict (or fail) ToDo: CString for "%s (%i)" or "%s.%i" or "" ? |
| `Downloads.RetryDelay` | dword | 600 s (stored 600000) | 120–3600 s; stored units use scale 1000 | visible | Registered setting. |
| `Downloads.SaveInterval` | dword | 60 s (stored 60000) | 1–120 s; stored units use scale 1000 | visible | Registered setting. |
| `Downloads.SearchPeriod` | dword | 120 s (stored 120000) | 10–240 s; stored units use scale 1000 | visible | Registered setting. |
| `Downloads.ShowGroups` | bool | true | true / false | visible | Registered setting. |
| `Downloads.ShowMonitorURLs` | bool | true | true / false | visible | Registered setting. |
| `Downloads.ShowPercent` | bool | false | true / false | visible | Display small green % complete bar on progress graphic |
| `Downloads.ShowAllSources` | bool | false | true / false | visible | Registered setting. |
| `Downloads.SimpleBar` | bool | false | true / false | visible | Displays a simplified progress bar (lower CPU use) |
| `Downloads.SortColumns` | bool | true | true / false | visible | Allow user to sort downloads by clicking column headers |
| `Downloads.SortSources` | bool | true | true / false | visible | Automatically sort sources (Status, protocol, queue) |
| `Downloads.SourcesWanted` | dword | 800 | 10–5000 | visible | Number of sources Envy 'wants'. (Will not request more than this number of sources from ed2k) |
| `Downloads.SparseThreshold` | dword | 8 MB (stored 8192) | 0–256 MB; stored units use scale 1024 | visible | NTFS 'sparse files' are not used on files below this size. (0 = Disable) |
| `Downloads.StaggardStart` | bool | false | true / false | visible | Registered setting. |
| `Downloads.StarveGiveUp` | dword | 3 h | 3–120 h | visible | How long (in hours) before Envy will give up and try another download if it gets no data. (+ 0-9 h, depending on sources) |
| `Downloads.StarveTimeout` | dword | 30 m (stored 1800000) | 20–1440 m; stored units use scale 60000 | visible | How long (in ticks) Envy will starve without new downloaded data before trying to search for more sources |
| `Downloads.VerifyFiles` | bool | true | true / false | visible | Registered setting. |
| `Downloads.VerifyED2K` | bool | true | true / false | visible | Registered setting. |
| `Downloads.VerifyTiger` | bool | true | true / false | visible | Registered setting. |
| `Downloads.VerifyTorrent` | bool | true | true / false | visible | Registered setting. |
| `Downloads.NoRandomFragments` | bool | false | true / false | visible | ToDo: Streaming Download and Rarest Piece Selection |
| `Downloads.WebHookEnable` | bool | false | true / false | visible | Registered setting. |
| `Downloads.WebHookExtensions` | string set | `\|zip\|zipx\|7z\|rar\|r0\|ace\|z\|gz\|tgz\|tar\|arj\|lzh\|sit\|hqx\|fml\|grs\|cbr\|cbz\|aac\|mp3\|mp4\|mkv\|iso\|msi\|exe\|bin\|psk\|sks\|env\|envy` | — | visible | Registered setting. |

## Uploads

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Uploads.AllowBackwards` | bool | true | true / false | visible | Data sent from end of range to beginning where supported |
| `Uploads.AutoClear` | bool | false | true / false | visible | Remove completed uploads |
| `Uploads.BlockAgents` | string set | `\|Mozilla\|Foxy\|` | — | visible | Registered setting. |
| `Uploads.ChunkSize` | dword | 1000 KB (stored 1024000) | 1–2048 KB; stored units use scale 1024 | visible | Registered setting. |
| `Uploads.ClampdownFactor` | dword | 20 % | 0–100 % | visible | Registered setting. |
| `Uploads.ClampdownFloor` | dword | 8 Kb/s (stored 1024) | 0–4096 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Uploads.ClearDelay` | dword | 60 s (stored 60000) | 1–1800 s; stored units use scale 1000 | visible | Delay between auto-clears |
| `Uploads.DynamicPreviews` | bool | true | true / false | visible | Registered setting. |
| `Uploads.FairUseMode` | bool | false | true / false | visible | Limit audio/video library files to 10% per remote IPv4 client |
| `Uploads.FilterMask` | dword | 4294967293 | — | visible | Registered setting. |
| `Uploads.FreeBandwidthFactor` | dword | 8 % | 0–99 % | visible | Registered setting. |
| `Uploads.FreeBandwidthValue` | dword | 20 Kb/s (stored 2560) | 0–4096 Kb/s; stored units use scale 128 | visible | Registered setting. |
| `Uploads.HubUnshare` | bool | true | true / false | visible | Registered setting. |
| `Uploads.History` | dword | 30 Max | 1–500 Max | visible | Completed uploads display count |
| `Uploads.MaxPerHost` | dword | 2 | 1–64 | visible | Simultaneous uploads per remote client |
| `Uploads.PreviewQuality` | dword | 80 % | 5–100 % | visible | Registered setting. |
| `Uploads.PreviewTransfers` | dword | 3 | 1–64 | visible | Registered setting. |
| `Uploads.QueuePollMax` | dword | 120 s (stored 120000) | 30–180 s; stored units use scale 1000 | visible | Registered setting. |
| `Uploads.QueuePollMin` | dword | 45 s (stored 45000) | 0–60 s; stored units use scale 1000 | visible | Registered setting. |
| `Uploads.RewardQueuePercentage` | dword | 10 % | 0–99 % | visible | The percentage of each reward queue reserved for uploaders |
| `Uploads.RotateChunkLimit` | dword | 1024 KB (stored 1048576) | 0–10240 KB; stored units use scale 1024 | visible | Registered setting. |
| `Uploads.ShareHashset` | bool | true | true / false | visible | Registered setting. |
| `Uploads.ShareMetadata` | bool | true | true / false | visible | Registered setting. |
| `Uploads.SharePartials` | bool | true | true / false | visible | Registered setting. |
| `Uploads.SharePreviews` | bool | true | true / false | visible | Registered setting. |
| `Uploads.ShareTiger` | bool | true | true / false | visible | Registered setting. |
| `Uploads.ThrottleMode` | bool | false | true / false | visible | false = Average (soft) limit, true = Maximum (strict) never-exceed |

## IRC

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `IRC.Colors[0]` | dword | RGB(254,254,252) | — | visible | IRC interface color. |
| `IRC.Colors[1]` | dword | RGB(0,0,0) | — | visible | IRC interface color. |
| `IRC.Colors[2]` | dword | RGB(40,40,40) | — | visible | IRC interface color. |
| `IRC.Colors[3]` | dword | RGB(10,140,10) | — | visible | IRC interface color. |
| `IRC.Colors[4]` | dword | RGB(180,120,220) | — | visible | IRC interface color. |
| `IRC.Colors[5]` | dword | RGB(0,0,0) | — | visible | IRC interface color. |
| `IRC.Colors[6]` | dword | RGB(240,20,10) | — | visible | IRC interface color. |
| `IRC.Colors[7]` | dword | RGB(10,20,240) | — | visible | IRC interface color. |
| `IRC.Colors[8]` | dword | RGB(200,100,120) | — | visible | IRC interface color. |
| `IRC.Colors[9]` | dword | RGB(240,20,10) | — | visible | IRC interface color. |
| `IRC.Colors[10]` | dword | RGB(200,30,30) | — | visible | IRC interface color. |
| `IRC.Colors[11]` | dword | RGB(230,230,230) | — | visible | IRC interface color. |
| `IRC.Show` | bool | true | true / false | visible | Registered setting. |
| `IRC.Nick` | string | (empty) | — | visible | Registered setting. |
| `IRC.Alternate` | string | (empty) | — | visible | Registered setting. |
| `IRC.ServerName` | string | `irc.p2pchat.net` | — | visible | Registered setting. |
| `IRC.ServerPort` | dword | 6667 | 1024–65530 | visible | Registered setting. |
| `IRC.FloodEnable` | bool | true | true / false | visible | Registered setting. |
| `IRC.FloodLimit` | dword | 24 | 2–100 | visible | Registered setting. |
| `IRC.Timestamp` | bool | false | true / false | visible | Registered setting. |
| `IRC.UserName` | string | `EnvyIRC` | — | visible | Registered setting. |
| `IRC.RealName` | string | `EnvyIRC` | — | visible | Registered setting. |
| `IRC.ScreenFont` | string | `Segoe UI` | — | visible | Segoe UI when the process is not running on Windows XP. |
| `IRC.FontSize` | dword | 12 px | 6–50 px | visible | Registered setting. |
| `IRC.OnConnect` | string | (empty) | — | visible | Registered setting. |

## Live

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Live.BandwidthScaleIn` | dword | 101 % | 0–101 % | runtime | MonitorBar Download slider setting |
| `Live.BandwidthScaleOut` | dword | 101 % | 0–101 % | runtime | MonitorBar Upload slider setting |

## Remote access

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Remote.Enable` | bool | false | true / false | visible | Registered setting. |
| `Remote.Password` | string | (empty) | — | visible | Registered setting. |
| `Remote.Username` | string | (empty) | — | visible | Registered setting. |
| `Remote.BindAddress` | string | `127.0.0.1` | — | visible | Remote access-policy gate (D-017), not a socket bind (default: "127.0.0.1" = localhost-only clients) |
| `Remote.AllowExternal` | bool | false | true / false | visible | Allow external access (requires explicit user configuration) - DEPRECATED, use AllowLAN/AllowWAN |
| `Remote.AllowLAN` | bool | false | true / false | visible | Allow access from RFC1918 private networks + local subnet (default: false) |
| `Remote.AllowWAN` | bool | false | true / false | visible | Allow access from WAN/Internet (default: false, shows warning) |
| `Remote.AllowedCIDRs` | string | (empty) | — | visible | Optional whitelist of allowed CIDR ranges |
| `Remote.RateLimitRequests` | dword | 10 | 1–100 | visible | Maximum requests per minute per IP (default: 10) |
| `Remote.RateLimitWindow` | dword | 60 (stored 60000) | 10–300; stored units use scale 1000 | visible | Rate limit window in milliseconds (default: 60000 = 1 minute) |

## Scheduler

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Scheduler.ValidityPeriod` | dword | 60 m | 1–1400 m | visible | Active trigger window in minutes |

## Security

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Security.ListRangeLimit` | dword | 100 | 1–65550 | visible | External Blacklist max load for a given IP range (single-line limit) |
| `Security.DefaultBan` | dword | 100 d (stored 8640000) | 1–1000 d; stored units use scale 86400 | visible | Custom Ban expiration in seconds |

## Experimental

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Experimental.EnableDIPPSupport (GDNA)` | bool | true | true / false | visible | Registered setting. |
| `Experimental.LAN_Mode` | bool | false | true / false | visible | Local Private Network optimizations (Force G2 only, was #ifdef LAN_MODE) |

## Discovery

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Discovery.AccessThrottle` | dword | 60 m (stored 3600) | 1–180 m; stored units use scale 60 | visible | Registered setting. |
| `Discovery.BootstrapCount` | dword | 10 | 0–20 | visible | Registered setting. |
| `Discovery.CacheCount` | dword | 50 | 1–256 | visible | Limit ability to learn new caches |
| `Discovery.DefaultUpdate` | dword | 60 m (stored 3600) | 1–1440 m; stored units use scale 60 | visible | Registered setting. |
| `Discovery.EnableG1GWC` | bool | true | true / false | visible | Registered setting. |
| `Discovery.FailureLimit` | dword | 2 | 1–512 | visible | Registered setting. |
| `Discovery.Lowpoint` | dword | 10 | 1–512 | visible | Registered setting. |
| `Discovery.AccessPeriod` | dword | 30 m (stored 1800) | 1–1440 m; stored units use scale 60 | visible | Registered setting. |

## Gnutella (shared)

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Gnutella.ConnectFactor` | dword | 4 x | 1–20 x | visible | Number of hosts simultaneously tried when connecting to single hub |
| `Gnutella.ConnectThrottle` | dword | 30 s | 0–3600 s | visible | Delay between connection attempts for same host (seconds) |
| `Gnutella.DeflateHub2Hub` | bool | true | true / false | visible | Registered setting. |
| `Gnutella.DeflateHub2Leaf` | bool | true | true / false | visible | Registered setting. |
| `Gnutella.DeflateLeaf2Hub` | bool | true | true / false | visible | Registered setting. |
| `Gnutella.HostCacheSize` | dword | 1024 hosts | 32–16384 hosts | visible | Number of hosts of each type in Host cache |
| `Gnutella.HostCacheView` | dword | 3 | — | visible | Host cache view protocol. Registered default is PROTOCOL_ED2K. PROTOCOL_ED2K (3). |
| `Gnutella.HitsPerPacket` | dword | 8 files | 1–255 files | visible | Maximum file hits in single search result packet |
| `Gnutella.MaxResults` | dword | 150 hits | 1–300 hits | visible | Maximum new results we want on single Search button press |
| `Gnutella.MaxHits` | dword | 64 files | 0–4096 files | visible | Maximum file hits in search result (divided to packets by HitsPerPacket) |
| `Gnutella.MaxHitWords` | dword | 30 words | 3–100 words | visible | Maximum number of words in a hit filename ~30 |
| `Gnutella.MaxHitLength` | dword | 180 chars | 50–255 chars | visible | Maximum number of chars in a hit filename ~160 |
| `Gnutella.MaximumPacket` | dword | 64 KB (stored 65536) | 32–256 KB; stored units use scale 1024 | visible | Drop packets large than specified (32-256 KB) |
| `Gnutella.RouteCache` | dword | 10 m (stored 600) | 1–120 m; stored units use scale 60 | visible | Life time of node route (seconds) |
| `Gnutella.SpecifyProtocol` | bool | true | true / false | visible | Specify G1 or G2 when initiating a connection |

## Gnutella1

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Gnutella1.ShowInterface` | bool | true | true / false | visible | Allow hiding some UI features |
| `Gnutella1.ClientMode` | dword | 1 | 0–2 (MODE_AUTO–MODE_HUB) | visible | Desired mode of operation: MODE_AUTO, MODE_LEAF, MODE_ULTRAPEER MODE_LEAF. Range MODE_AUTO (0) through MODE_HUB (2). |
| `Gnutella1.DefaultTTL` | dword | 3 | 1–3 | visible | Registered setting. |
| `Gnutella1.EnableAlways` | bool | true | true / false | visible | Whether this network is enabled when settings are loaded. |
| `Gnutella1.EnableGGEP` | bool | true | true / false | visible | Registered setting. |
| `Gnutella1.EnableOOB` | bool | false | true / false | visible | Registered setting. |
| `Gnutella1.HostCount` | dword | 15 | 1–50 | visible | Number of hosts in X-Try-Ultrapeers |
| `Gnutella1.HostExpire` | dword | 2 d (stored 172800) | 1–100 d; stored units use scale 86400 | visible | Registered setting. |
| `Gnutella1.MulticastPingRate` | dword | 60 s (stored 60000) | 60–3600 s; stored units use scale 1000 | visible | Multicast ping rate (ticks) |
| `Gnutella1.MaxHostsInPongs` | dword | 10 | 5–30 | visible | The number of hosts included in the response of pings having SCP GGEP block |
| `Gnutella1.MaximumQuery` | dword | 256 | 32–262144 | visible | Registered setting. |
| `Gnutella1.MaximumTTL` | dword | 10 | 1–10 | visible | Registered setting. |
| `Gnutella1.NumHubs` | dword | 3 | 1–6 | visible | Number of ultrapeers a leaf has |
| `Gnutella1.NumLeafs` | dword | 50 | 5–1024 | visible | Number of leafs an ultrapeer has |
| `Gnutella1.NumPeers` | dword | 32 | 15–64 | visible | Number of peers an ultrapeer has |
| `Gnutella1.PacketBufferSize` | dword | 64 packets | 1–1024 packets | visible | Number of packets in packet buffer |
| `Gnutella1.PacketBufferTime` | dword | 60 s (stored 60000) | 10–180 s; stored units use scale 1000 | visible | Life time of packet in packet buffer before drop (milliseconds) |
| `Gnutella1.PingFlood` | dword | 3 s (stored 3000) | 0–30 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella1.PingRate` | dword | 30 s (stored 30000) | 15–180 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella1.PongCache` | dword | 10 s (stored 10000) | 1–180 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella1.PongCount` | dword | 10 | 1–64 | visible | Registered setting. |
| `Gnutella1.QueryHitUTF8` | bool | true | true / false | visible | Use UTF-8 encoding to read Gnutella1 QueryHit packets |
| `Gnutella1.QuerySearchUTF8` | bool | true | true / false | visible | Use UTF-8 encoding to create Gnutella1 Query packets |
| `Gnutella1.QueryThrottle` | dword | 60 s | 20–1800 s | visible | Registered setting. |
| `Gnutella1.QueryGlobalThrottle` | dword | 60 s (stored 60000) | 60–3600 s; stored units use scale 1000 | visible | Multicast query rate (ticks) |
| `Gnutella1.RequeryDelay` | dword | 30 s | 5–60 s | visible | Registered setting. |
| `Gnutella1.SearchTTL` | dword | 3 | 1–3 | visible | Registered setting. |
| `Gnutella1.TranslateTTL` | dword | 2 | 1–2 | visible | Registered setting. |
| `Gnutella1.VendorMsg` | bool | true | true / false | visible | Registered setting. |

## Gnutella2

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Gnutella2.ClientMode` | dword | 0 | — | visible | Desired mode of operation: MODE_AUTO, MODE_LEAF, MODE_HUB MODE_AUTO. |
| `Gnutella2.EnableAlways` | bool | true | true / false | visible | Whether this network is enabled when settings are loaded. |
| `Gnutella2.HAWPeriod` | dword | 300 s (stored 300000) | 1–3600 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.HostCount` | dword | 15 | 1–50 | visible | Number of hosts in X-Try-Hubs |
| `Gnutella2.HostCurrent` | dword | 10 m (stored 600) | 1–1440 m; stored units use scale 60 | visible | Registered setting. |
| `Gnutella2.HostExpire` | dword | 2 d (stored 172800) | 1–100 d; stored units use scale 86400 | visible | Registered setting. |
| `Gnutella2.HubHorizonSize` | dword | 128 | 32–512 | visible | Registered setting. |
| `Gnutella2.HubVerified` | bool | false | true / false | visible | Registered setting. |
| `Gnutella2.KHLHubCount` | dword | 50 | 1–256 | visible | Registered setting. |
| `Gnutella2.KHLPeriod` | dword | 60 s (stored 60000) | 1–3600 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.LNIPeriod` | dword | 60 s (stored 60000) | 1–3600 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.NumHubs` | dword | 1 | 1–3 | visible | Number of hubs a leaf has Registered only when Experimental.LAN_Mode is already true at registration. Load() reads persisted values after registration, and LAN_Mode starts false, so the live registration uses the non-LAN defaults. |
| `Gnutella2.NumLeafs` | dword | 1024 | 50–1024 | visible | Number of leafs a hub has Registered only when Experimental.LAN_Mode is already true at registration. Load() reads persisted values after registration, and LAN_Mode starts false, so the live registration uses the non-LAN defaults. |
| `Gnutella2.NumPeers` | dword | 1 | 0–64 | visible | Number of peers a hub has Registered only when Experimental.LAN_Mode is already true at registration. Load() reads persisted values after registration, and LAN_Mode starts false, so the live registration uses the non-LAN defaults. |
| `Gnutella2.NumHubs` | dword | 2 | 1–3 | visible | Number of hubs a leaf has Default registration used while Experimental.LAN_Mode is false. |
| `Gnutella2.NumLeafs` | dword | 400 | 50–1024 | visible | Number of leafs a hub has |
| `Gnutella2.NumPeers` | dword | 6 | 2–64 | visible | Number of peers a hub has |
| `Gnutella2.PingRate` | dword | 15 s (stored 15000) | 5–180 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.PingRelayLimit` | dword | 10 | 10–30 | visible | Number of other leafs to forward a /PI/UDP to: 10 - 30 |
| `Gnutella2.QueryThrottle` | dword | 120 s | 20–1800 s | visible | Throttle for G2 neighbor searches (sec) (was QueryHostThrottle) |
| `Gnutella2.QueryGlobalThrottle` | dword | 125 ms | 1–60000 ms | visible | Max G2 query rate (Cannot exceed 8/sec) |
| `Gnutella2.QueryHostDeadline` | dword | 600 s | 1–7200 s | visible | Registered setting. |
| `Gnutella2.QueryLimit` | dword | 2400 | 0–10000 | visible | Registered setting. |
| `Gnutella2.RequeryDelay` | dword | 4 h (stored 14400) | 1–24 h; stored units use scale 3600 | visible | Throttle for G2 neighbor UDP searches (hr?) |
| `Gnutella2.UdpBuffers` | dword | 512 | 16–2048 | visible | Registered setting. |
| `Gnutella2.UdpGlobalThrottle` | dword | 1 | 0–10000 | visible | Registered setting. |
| `Gnutella2.UdpInExpire` | dword | 30 s (stored 30000) | 1–300 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.UdpInFrames` | dword | 256 | 16–2048 | visible | Registered setting. |
| `Gnutella2.UdpOutExpire` | dword | 26 s (stored 26000) | 1–300 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.UdpOutFrames` | dword | 256 | 16–2048 | visible | Registered setting. |
| `Gnutella2.UdpOutResend` | dword | 6 s (stored 6000) | 1–300 s; stored units use scale 1000 | visible | Registered setting. |
| `Gnutella2.UdpMTU` | dword | 500 | 16–10240 | visible | Registered setting. |

## eDonkey2000

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `eDonkey.ShowInterface` | bool | true | true / false | visible | Allow hiding some UI features |
| `eDonkey.EnableAlways` | bool | true | true / false | visible | Whether this network is enabled when settings are loaded. |
| `eDonkey.AutoDiscovery` | bool | true | true / false | visible | Auto query for a new met server list using discovery services |
| `eDonkey.DefaultServerFlags` | dword | 4294967295 | — | visible | Default server flags (for UDP searches) |
| `eDonkey.DequeueTime` | dword | 60 m (stored 3600) | 2–512 m; stored units use scale 60 | visible | Registered setting. |
| `eDonkey.Endgame` | bool | true | true / false | visible | Allow endgame mode when completing downloads. (Download same chunk from multiple sources) |
| `eDonkey.ExtendedRequest` | dword | 2 | 0–2 | visible | Registered setting. |
| `eDonkey.FastConnect` | bool | false | true / false | visible | Try connecting to 2 servers to get online faster |
| `eDonkey.ForceHighID` | bool | true | true / false | visible | Reconnect if low-id |
| `eDonkey.FrameSize` | dword | 30 KB (stored 30720) | 1–1024 KB; stored units use scale 1024 | visible | Registered setting. |
| `eDonkey.GetSourcesThrottle` | dword | 8 h (stored 28800000) | 1–24 h; stored units use scale 3600000 | visible | Max rate a general GetSources can done |
| `eDonkey.LargeFileSupport` | bool | true | true / false | visible | Allow 64 bit file sizes (for server) |
| `eDonkey.LearnNewServers` | bool | false | true / false | visible | Get new servers from servers |
| `eDonkey.LearnNewServersClient` | bool | false | true / false | visible | Get new servers from clients |
| `eDonkey.MagnetSearch` | bool | true | true / false | visible | Search for magnets over ed2k (lower server load) |
| `eDonkey.MaxLinks` | dword | 200 | 1–2048 | visible | Max ed2k client links |
| `eDonkey.MaxResults` | dword | 400 | 1–999 | visible | Registered setting. |
| `eDonkey.MaxShareCount` | dword | 1000 | 25–20000 | visible | Hard limit on file list sent to server |
| `eDonkey.MinServerFileSize` | dword | 0 MB | 0–50 MB | visible | Minimum size a file in the library must be in order to be included in the server file list. (In KB) |
| `eDonkey.NumServers` | dword | 1 | 0–2 | visible | 1 Connection |
| `eDonkey.PacketThrottle` | dword | 500 ms | 250–5000 ms | visible | ED2K packet rate limiter |
| `eDonkey.QueryFileThrottle` | dword | 60 m (stored 3600000) | 30–120 m; stored units use scale 60000 | visible | Max rate a file can have GetSources done |
| `eDonkey.QueryGlobalThrottle` | dword | 1000 ms | 1000–20000 ms | visible | Global throttle for all ed2k searches (TCP, UDP, manual and auto) |
| `eDonkey.QueueRankThrottle` | dword | 120 s (stored 120000) | 60–600 s; stored units use scale 1000 | visible | How frequently queue ranks are sent |
| `eDonkey.QueryThrottle` | dword | 120 s | 60–600 s | visible | Max rate at which an individual server can be queried (sec) (was QueryServerThrottle) |
| `eDonkey.ReAskTime` | dword | 29 m (stored 1740) | 20–360 m; stored units use scale 60 | visible | Registered setting. |
| `eDonkey.RequestPipe` | dword | 3 | 1–10 | visible | Registered setting. |
| `eDonkey.RequestSize` | dword | 90 KB (stored 92160) | 10–1024 KB; stored units use scale 1024 | visible | Registered setting. |
| `eDonkey.SendPortServer` | bool | false | true / false | visible | Send port in tag to ed2k servers. (not needed for newer servers) |
| `eDonkey.ServerListURL` | string | `https://upd.emule-security.org/server.met` | — | visible | Registered setting. |
| `eDonkey.ServerWalk` | bool | true | true / false | visible | Enable global UDP walk of servers |
| `eDonkey.SourceThrottle` | dword | 1000 ms | 250–5000 ms | visible | ED2K source rate limiter |
| `eDonkey.StatsGlobalThrottle` | dword | 30 m (stored 1800000) | 30–120 m; stored units use scale 60000 | visible | Global throttle for server UDP stats requests |
| `eDonkey.StatsServerThrottle` | dword | 240 m (stored 14400) | 1–10080 m; stored units use scale 60 | visible | Max rate at which an individual server can be asked for stats |
| `eDonkey.EnableAICH` | bool | true | true / false | visible | Enable Advanced Integrity Check Hashing |
| `eDonkey.AICHTrustEveryHash` | bool | false | true / false | visible | Trust every AICH hash received (less secure but faster) |
| `eDonkey.AICHHashSetTimeout` | dword | 30 s | 5–300 s | visible | Timeout for AICH hash set requests (seconds) |
| `eDonkey.AICHRecover` | bool | true | true / false | visible | Try to recover from AICH verification failures |
| `eDonkey.EnableKad` | bool | true | true / false | visible | Enable Kademlia DHT for eDonkey Ed2kEnableKadDefault(). |
| `eDonkey.EnableKadHello` | bool | true | true / false | visible | Enable KADEMLIA2_HELLO_REQ/RES protocol |
| `eDonkey.KadFindValue` | bool | true | true / false | visible | Enable KADEMLIA_FIND_VALUE searches |
| `eDonkey.KadHelloTimeout` | dword | 10 s | 1–60 s | visible | Timeout for Kad hello requests (seconds) |
| `eDonkey.KadFindValueTimeout` | dword | 15 s | 1–120 s | visible | Timeout for Kad find value requests (seconds) |
| `eDonkey.EnableMultiPacketExt2` | bool | true | true / false | visible | Enable MultiPacket Ext2 for bulk transfers |
| `eDonkey.EnableHashSetRequest2` | bool | true | true / false | visible | Enable HashSetRequest2 with FileIdentifier |
| `eDonkey.PreferIPv6` | bool | false | true / false | visible | Prefer IPv6 connections when available |
| `eDonkey.EnableDualStack` | bool | true | true / false | visible | Allow both IPv4 and IPv6 connections |
| `eDonkey.IPv6ConnectTimeout` | dword | 30 s | 5–300 s | visible | IPv6 connection timeout (seconds) |

## Direct Connect

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `DC.ShowInterface` | bool | true | true / false | visible | Allow hiding some UI features |
| `DC.EnableAlways` | bool | false | true / false | visible | Whether this network is enabled when settings are loaded. |
| `DC.AutoDiscovery` | bool | true | true / false | visible | Auto query for a new server list using discovery services |
| `DC.NumServers` | dword | 1 | 0–5 | visible | Default 1 hub |
| `DC.QueryThrottle` | dword | 120 s | 30–3600 s | visible | Throttle for DC++ neighbor searches (s), default 2 min delay |
| `DC.ReAskTime` | dword | 60 s (stored 60000) | 30–3600 s; stored units use scale 1000 | visible | How often to re-ask a remote client about download (ms), default every minute |
| `DC.DequeueTime` | dword | 300 s (stored 300000) | 120–3600 s; stored units use scale 1000 | visible | Timeout for remote client confirmation of upload queue (ms), default 5 min |
| `DC.HubListURL` | string | `https://dchublist.org/hublist.xml.bz2` | — | visible | Default hublist.xml.bz2 location DcDefaultHubListUrl(). |
| `DC.CodePage` | dword | 0 | 0–9999999 | visible | NMDC text code page (0 = CP_ACP; 65001 = UTF-8). Not used for ADC. |

## BitTorrent

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `BitTorrent.AutoClear` | bool | false | true / false | visible | Clear completed torrents when they meet the required share ratio |
| `BitTorrent.AutoMerge` | bool | true | true / false | visible | Automatically merge download with local files on start-up |
| `BitTorrent.AutoSeed` | bool | true | true / false | visible | Automatically re-seed most recently completed torrent on start-up |
| `BitTorrent.BandwidthPercentage` | dword | 90 % | 40–99 % | visible | Percentage of bandwidth to use when BT active. |
| `BitTorrent.ClearRatio` | dword | 120 % | 100–999 % | visible | Share ratio a torrent must reach to be cleared. (Minimum 100%) |
| `BitTorrent.ConnectThrottle` | dword | 360 s | 0–3600 s | visible | Throttle for DHT request (sec) |
| `BitTorrent.DefaultTracker` | string | `udp://tracker.openbittorrent.com:80/announce` | — | visible | Registered setting. |
| `BitTorrent.DefaultTrackerPeriod` | dword | 5 m (stored 300000) | 2–120 m; stored units use scale 60000 | visible | Delay between tracker contact attempts if one is not specified by tracker |
| `BitTorrent.DownloadConnections` | dword | 40 | 1–999 | visible | Number of active torrent connections allowed |
| `BitTorrent.DownloadTorrents` | dword | 3 | 1–12 | visible | Number of torrents to download at once |
| `BitTorrent.EnableDHT` | bool | true | true / false | visible | Enable Mainline DHT protocol |
| `BitTorrent.EnablePromote` | bool | true | true / false | visible | Enable regular to torrent download promotion |
| `BitTorrent.EnableAlways` | bool | true | true / false | visible | Whether this network is enabled when settings are loaded. |
| `BitTorrent.Enabled` | bool | true | true / false | visible | Was BitTorrent.EnableToday Replaced at load with BitTorrent.EnableAlways. |
| `BitTorrent.Endgame` | bool | true | true / false | visible | Allow endgame mode when completing torrents. (Download same chunk from multiple sources) |
| `BitTorrent.PeerID` | string | (empty) | — | visible | Use this peer ID for trackers in form of "CCvvvv" where "CC" = agent code ("PE" "SZ" "UT" etc.), v.v.v.v = version |
| `BitTorrent.PreferenceBTSources` | bool | true | true / false | visible | Preference downloading from BT sources where appropriate |
| `BitTorrent.Encryption` | dword | 1 | — | visible | MSE/PE: 0=disabled, 1=enabled (prefer), 2=required |
| `BitTorrent.LinkPing` | dword | 120 s (stored 120000) | 10–600 s; stored units use scale 1000 | visible | Registered setting. |
| `BitTorrent.LinkTimeout` | dword | 180 s (stored 180000) | 10–600 s; stored units use scale 1000 | visible | Registered setting. |
| `BitTorrent.HostExpire` | dword | 60 d (stored 5184000) | 1–120 d; stored units use scale 86400 | visible | DHT hosts expiration time (seconds) Was DhtPruneTime |
| `BitTorrent.QueryHostDeadline` | dword | 30 s | 1–3600 s | visible | Time to wait for DHT reply (sec) |
| `BitTorrent.UtPexPeriod` | dword | 60 s (stored 60000) | 10–600 s; stored units use scale 1000 | visible | uTorrent Peer Exchange in Seconds |
| `BitTorrent.RandomPeriod` | dword | 30 s (stored 30000) | 1–300 s; stored units use scale 1000 | visible | Registered setting. |
| `BitTorrent.RequestLimit` | dword | 128 KB (stored 131072) | 1–1024 KB; stored units use scale 1024 | visible | Registered setting. |
| `BitTorrent.RequestPipe` | dword | 4 | 1–10 | visible | Registered setting. |
| `BitTorrent.RequestSize` | dword | 16 KB (stored 16384) | 8–128 KB; stored units use scale 1024 | visible | Registered setting. |
| `BitTorrent.SourceExchangePeriod` | dword | 10 m | 1–300 m | visible | Registered setting. |
| `BitTorrent.SkipPaddingFiles` | bool | true | true / false | visible | Deselect BitComet "____padding_file_..." |
| `BitTorrent.SkipTrackerFiles` | bool | false | true / false | visible | Deselect "Torrent downloaded from ... .txt" files |
| `BitTorrent.TorrentCodePage` | dword | 0 | 0–9999999 | visible | The code page to assume for a .torrent file if it isn't UTF-8 |
| `BitTorrent.TorrentCreatorPath` | string | (empty) | — | visible | Location of the program used to create .torrent files |
| `BitTorrent.TrackerKey` | bool | true | true / false | visible | Send a key (random value) to trackers |
| `BitTorrent.UploadCount` | dword | 4 | 2–20 | visible | Number of active torrent uploads allowed |

## Interface

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Interface.AutoComplete` | bool | true | true / false | visible | Use text field histories |
| `Interface.CoolMenuEnable` | bool | true | true / false | visible | Use skinned menus |
| `Interface.LowResMode` | bool | false | true / false | visible | Registered setting. |
| `Interface.PreferImageServices` | bool | false | true / false | visible | Do not use ATL Image Loading (Slow) |
| `Interface.DisplayScaling` | dword | 100 % | 100–200 % | visible | Windows High DPI Modes 100/125/150/200 (96dpi = 100%) |
| `Interface.RefreshRateGraph` | dword | 72 ms | 10–60000 ms | visible | Data display update in milliseconds (set speed) |
| `Interface.RefreshRateText` | dword | 650 ms | 10–10000 ms | visible | Data display update in milliseconds |
| `Interface.RefreshRateUI` | dword | 100 ms | 10–2000 ms | visible | Button availability update in milliseconds (~4 chances per second) 100 ms on Windows Vista or later; 300 ms if the Windows version is below Vista. Supported Windows 10 uses 100 ms. Range 10–2000 ms. |
| `Interface.SaveOpenWindows` | bool | true | true / false | visible | Remember open windows next session Registered as General.GUIMode != GUI_BASIC. GUIMode is still at its zero-initialized value when this default is evaluated, so the registered default is true. |
| `Interface.TipDelay` | dword | 250 ms | 50–9999 ms | visible | Registered setting. |
| `Interface.TipAlpha` | dword | 240 | 50–255 | visible | Registered setting. |
| `Interface.TipDownloads` | bool | true | true / false | visible | Registered setting. |
| `Interface.TipUploads` | bool | true | true / false | visible | Registered setting. |
| `Interface.TipLibrary` | bool | true | true / false | visible | Registered setting. |
| `Interface.TipNeighbours` | bool | true | true / false | visible | Registered setting. |
| `Interface.TipMedia` | bool | true | true / false | visible | Registered setting. |
| `Interface.TipSearch` | bool | true | true / false | visible | Registered setting. |
| `Interface.TipShadow` | bool | true | true / false | visible | Registered setting. |
| `Interface.Snarl` | bool | true | true / false | visible | Use Snarl notifications (getsnarl.info) |
| `Interface.SearchWindowsLimit` | dword | 10 windows | 0–50 windows | visible | Maximum number of opened Search windows |
| `Interface.BrowseWindowsLimit` | dword | 12 windows | 0–50 windows | visible | Maximum number of opened Browse Host windows |

## Skin

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Skin.DropMenu` | bool | false | true / false | visible | Registered setting. |
| `Skin.DropMenuLabel` | dword | 0 char | 0–100 char | visible | Registered setting. |
| `Skin.MenuBorders` | bool | true | true / false | visible | Registered setting. |
| `Skin.MenuGripper` | bool | true | true / false | visible | Registered setting. |
| `Skin.RoundedSelect` | bool | false | true / false | visible | Registered setting. |
| `Skin.FrameEdge` | bool | true | true / false | visible | Registered setting. |
| `Skin.ButtonEdge` | dword | 4 px | 0–100 px | visible | Registered setting. |
| `Skin.MenubarHeight` | dword | 28 px | 0–100 px | visible | Registered setting. |
| `Skin.StatusbarHeight` | dword | 0 px | 0–100 px | visible | Registered setting. |
| `Skin.ToolbarHeight` | dword | 28 px | 0–100 px | visible | Registered setting. |
| `Skin.TaskbarHeight` | dword | 26 px | 0–100 px | visible | Registered setting. |
| `Skin.TaskbarTabWidth` | dword | 200 px | 0–1000 px | visible | Registered setting. |
| `Skin.GroupsbarHeight` | dword | 24 px | 0–100 px | visible | Registered setting. |
| `Skin.HeaderbarHeight` | dword | 64 px | 0–100 px | visible | Registered setting. |
| `Skin.MonitorbarWidth` | dword | 120 px | 0–1000 px | visible | Registered setting. |
| `Skin.SidebarWidth` | dword | 200 px | 0–800 px | visible | SCALE(200); 200 px at 100% scaling. Range 0–800 px. |
| `Skin.SidebarPadding` | dword | 12 px | 0–100 px | visible | Registered setting. |
| `Skin.Splitter` | dword | 6 px | 1–100 px | visible | Registered setting. |
| `Skin.RowSize` | dword | 17 px | 16–40 px | visible | ~17 pixel ITEM_HEIGHT in custom-draw lists (or ~26 HiRes) SCALE(17); 17 px at 100% scaling. Range 16–40 px. |
| `Skin.LibIconsX` | dword | 220 px | 30–500 px | visible | Registered setting. |
| `Skin.LibIconsY` | dword | 56 px | 30–100 px | visible | Registered setting. |
| `Skin.AltIcons` | bool | false | true / false | visible | true when the Windows version is below Windows 10; false on Windows 10 or later. |

## Fonts

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Fonts.Quality` | dword | 0 | 0–6 | visible | Cleartype |
| `Fonts.DefaultSize` | dword | 11 px | 8–16 px | visible | Basic font size SCALE(11); 11 px at 100% scaling. Range 8–16 px. |
| `Fonts.DefaultFont` | string | `Segoe UI` | — | visible | Main font |
| `Fonts.SystemLogFont` | string | `Segoe UI` | — | visible | System Window font |
| `Fonts.PacketDumpFont` | string | `Consolas` | — | visible | Packet Window font |

## Windows

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Windows.RunWizard` | bool | false | true / false | visible | Registered setting. |
| `Windows.RunWarnings` | bool | false | true / false | visible | Registered setting. |
| `Windows.RunPromote` | bool | false | true / false | visible | Registered setting. |

## Toolbars

| Key | Type | Default | Range | Class | Description |
| --- | --- | --- | --- | --- | --- |
| `Toolbars.ShowRemote` | bool | true | true / false | visible | Registered setting. |
| `Toolbars.ShowMonitor` | bool | true | true / false | visible | Registered setting. |

## Runtime-only status

These `Settings.Live` members are process state. Only the two bandwidth scale values are registered.

| Member | Initial value | Notes |
| --- | --- | --- |
| `Live.FirstRun` | false | Set from `General.FirstRun` during load, then `General.FirstRun` is cleared. |
| `Live.WizardUploadLimitSeeded` | false | Session-only flag. |
| `Live.AutoClose` | false | Runtime flag. |
| `Live.AdultWarning` | false | Runtime flag. |
| `Live.MaliciousWarning` | false | Runtime flag. |
| `Live.DiskSpaceStop` | false | Runtime flag. |
| `Live.DiskSpaceWarning` | false | Runtime flag. |
| `Live.DiskWriteWarning` | false | Runtime flag. |
| `Live.UploadLimitWarning` | false | Runtime flag. |
| `Live.QueueLimitWarning` | false | Runtime flag. |
| `Live.DonkeyServerWarning` | false | Runtime flag. |
| `Live.DefaultED2KServersLoaded` | false | Runtime flag. |
| `Live.DefaultDCServersLoaded` | false | Runtime flag. |
| `Live.LoadWindowState` | false | Runtime flag. |
| `Live.LastDuplicateHash` | (empty) | Runtime value. |
| `Live.BandwidthScaleIn` | 101 | Registered as `Live.BandwidthScaleIn`, default 101, range 0–101 %. |
| `Live.BandwidthScaleOut` | 101 | Registered as `Live.BandwidthScaleOut`, default 101, range 0–101 %. |

## Unregistered members listed by earlier revisions

- `Scheduler.Enable` and `Scheduler.ForceShutdown` are not registered by `CSettings::Add()`. `Scheduler.Enable` is updated by the scheduler from `Scheduler.dat`.
- `Gnutella1.Enabled`, `Gnutella2.Enabled`, `eDonkey.Enabled`, `DC.Enabled`, and `BitTorrent.Enabled` are runtime flags derived at load.
- `Library.LastUsedView` registration is commented out.

## Configuration notes

- User data files live under the resolved `General.UserPath` and `General.DataPath`. The preference values themselves are registry values.
- `docs/50_user/transfer-settings.md` describes `Bandwidth.Downloads`, `Bandwidth.Uploads`, `Uploads.MaxPerHost`, `Uploads.ThrottleMode`, and `Uploads.FairUseMode`.
- `Uploads.MaxPerHost` default is 2, range 1–64. The value 64 is the maximum, not the default.
- `Bandwidth.Downloads` and `Bandwidth.Uploads` default to 0, which means no extra user speed cap. See the transfer settings page for the unlimited encoding.

