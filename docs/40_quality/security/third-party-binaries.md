# Tracked third-party and prebuilt binaries

Status: inventory, 2026-12-15 (`develop` at `8407676`). This is a register of
the executables, DLLs, import libraries and archives committed to the
repository, with their SHA-256 so a later change to any of them is visible in
review. It does not change or remove any file.

How to read the **Provenance evidence** column:

- **Hash-pinned / signed**: an in-tree manifest or upstream signature can
  verify the file.
- **Rebuildable**: the source is in the tree; the binary has not been checked
  to match a rebuild unless stated.
- **Version only** or **None**: origin cannot be verified from the repository.

## Findings

- BugSplat and Inno Setup are verifiable (`SDK-HASHES.json`, `.issig`).
- `Repository/Tools/Bittorrent Tempfile Chopper.exe` and
  `Repository/Tools/Pilo Torrent Tempfile Splitter.exe` have no source,
  version, licence or hash, and nothing in the build, installer or scripts
  references them. Removal needs a maintainer decision.
- `Envy/Res/gzip.exe` is used by the `Envy.vcxproj` build and has no
  recorded origin. Pin its version and hash, or replace it with a vcpkg or
  PowerShell step.
- `Plugins/PluginWizard/PluginBuilder.exe` has no source in the tree.
- `Services/zlibwapi.dll`, `Services/zlibwapi.64.dll` and
  `Services/zlib/zlibwapi.lib` are recorded as zlib 1.2.10 (2017,
  `Services/zlib/Version.txt`; the DLL versions were not checked). That version
  predates several zlib CVE fixes (for example CVE-2018-25032 and
  CVE-2022-37434). Rebuild them from a current zlib or vcpkg (#83).
- `Plugins/7ZipBuilder/7zxa*.dll` are LZMA SDK 19.00 (2019); refresh with a
  recorded hash.

## Inventory

| Path | Size | SHA-256 | Origin | Provenance evidence | Use |
| --- | ---: | --- | --- | --- | --- |
| `Envy/Res/gzip.exe` | 64 KiB | `8a80621395515002a900c062ee9f7d023a7c36a0d6d6b3caf3085bd90530433e` | Unknown gzip build | None | Build (referenced by `Envy.vcxproj`) |
| `Installer/InnoSetup/ISCC.exe` | 1,422 KiB | `0a8757031b33777e4c9cbffee40f11a5062b36d25cbe144c1db73b6102b80ad7` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/ISCmplr.dll` | 1,489 KiB | `85a1e3090d3a5b85319f001b7c8f9ecfad45f37eff030a67bbe29ef58b7aa2c3` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/ISPP.dll` | 983 KiB | `bde04be7f4a55ca56afb6b06600d7cbe8326fac468ac3f2885b80eefb3ed2a7a` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/is7z.dll` | 972 KiB | `f97cda058bfe97a7e9ced5cde7018bbc26e35155c3c7405c6146808f8d06806d` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/is7zxa.dll` | 254 KiB | `e3cef67858843c554100126f04932be327097777865e4eb82951dd97cdb28942` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/is7zxr.dll` | 207 KiB | `728b368dc4f2831cc4d13291f46eeaf9f89b7e3a91356cf793c330e953b8e17b` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/isbunzip.dll` | 35 KiB | `31d04c1e4bfdfa34704c142fa98f80c0a3076e4b312d6ada57c4be9d9c7dcf26` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/isbzip.dll` | 38 KiB | `8072e83385afc4a84006271a87a11fc0a22b149cbd77322669ca56c470d28ced` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/islzma.dll` | 136 KiB | `8af307ce3738ab1d37cc7e76b2f76615e2045597d4367c3e40d52b5f2fbd353d` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/islzma32.exe` | 199 KiB | `fd977c3ac44c56997d2b4fd6647e97e2457c43991a6ae26a4b2252c0eabdfebb` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/islzma64.exe` | 221 KiB | `87a50495aff580b78cad57906a765d3cf28ca508cfa95c24c1247c286ddf71b2` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/isunzlib.dll` | 29 KiB | `8287d0e287a66ee78537c8d1d98e426562b95c50f569b92cea9ce36a9fa57e64` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Installer/InnoSetup/iszlib.dll` | 34 KiB | `14c0d4a2a41572384f8309cdf03de5c6e7ed46bef64cce70d989b2665eff1a47` | Inno Setup 6.7.3 (`Version.txt`) | Upstream `.issig` signature next to each file; `scripts/installer/sync-innosetup-from-install.ps1` | Build (installer compiler) |
| `Languages/Tools/SkinExtract.exe` | 40 KiB | `06ede7fe6eb6e305b40669173d90882a381b5ce094cb7057304c0c271a136838` | Envy skin translation tools (source under `Languages/Tools/*/`) | Rebuildable from in-tree source (SkinUpdater: unverified) | Developer tool |
| `Languages/Tools/SkinTranslate.exe` | 142 KiB | `e442c7f0077c173b4f3a2d24686ad428ec7771477bf0df01e69c32cad4d68163` | Envy skin translation tools (source under `Languages/Tools/*/`) | Rebuildable from in-tree source (SkinUpdater: unverified) | Developer tool |
| `Languages/Tools/SkinUpdater.Common.dll` | 67 KiB | `54770e5897c8d34f9657037023e55fdccfa7854854dcb19408893a6a34225391` | Envy skin translation tools (source under `Languages/Tools/*/`) | Rebuildable from in-tree source (SkinUpdater: unverified) | Developer tool |
| `Languages/Tools/SkinUpdater.exe` | 43 KiB | `eea0ed778536f322d32a7a7d3c45415013e68b7f604c7de92dc1b3692898deb5` | Envy skin translation tools (source under `Languages/Tools/*/`) | Rebuildable from in-tree source (SkinUpdater: unverified) | Developer tool |
| `Plugins/7ZipBuilder/7zxa.64.dll` | 204 KiB | `fc831c36755602b29b042e7e8079cea4639489bd72fbaca0835cde93aff7885e` | LZMA SDK 19.00 `7z1900-extra.7z` (`Version.txt`) | Version only, no hash | Ship |
| `Plugins/7ZipBuilder/7zxa.dll` | 155 KiB | `d0680ac62e94f953df031533acd0acb718ad8494f938d84198c655507709e5df` | LZMA SDK 19.00 `7z1900-extra.7z` (`Version.txt`) | Version only, no hash | Ship |
| `Plugins/NETInterop/Envy.Interop.dll` | 56 KiB | `a14abd496c1ef91e2c19ff989c3faed0dfac819145633639a7e9411708973c41` | Envy .NET interop / FictionBook reader | Rebuildable from in-tree source (unverified) | Plugin |
| `Plugins/NETInterop/FictionBookReader.dll` | 32 KiB | `4631f71f936045ac966051712bb7709c810252af05f7d23a3b68307bbcbe923c` | Envy .NET interop / FictionBook reader | Rebuildable from in-tree source (unverified) | Plugin |
| `Plugins/PluginWizard/PluginBuilder.exe` | 189 KiB | `203c7c9c99d3f85dfb8a46a75e434648e06487e4a07cd20630fb74ac569edfa6` | Plugin wizard tool | None, no source in tree | Developer tool |
| `Plugins/RARBuilder/Unrar.dll` | 256 KiB | `1f84b111678bfa05ec25d413b78e0fc5b2295dbcedd31f112742426543235e8e` | UnRAR 7.3.2, rebuilt from `Services/UnRAR` | Rebuildable from in-tree source; smoke test `tests/modules/test_unrar_dll_smoke.cpp` | Ship |
| `Plugins/RARBuilder/Unrar64.dll` | 325 KiB | `b1393ea0de8a97cb14e7fa572abc6d7def955f71e480148687b90d94031e8f11` | UnRAR 7.3.2, rebuilt from `Services/UnRAR` | Rebuildable from in-tree source; smoke test `tests/modules/test_unrar_dll_smoke.cpp` | Ship |
| `Repository/Plugins/MediaVis/VisPluginSample.zip` | 35 KiB | `95e28ef6b5a9a693a1ca8f32e00b81fa5854476296d7ab7cd783f2ac9aa4eb32` | Media visualisation plugin sample (`license.txt` beside it) | None | Not referenced anywhere |
| `Repository/Tools/Bittorrent Tempfile Chopper.exe` | 68 KiB | `a532006b9eabd3d4ed3c25caaa89a5aea98adce042c268cbff1345c1d67c9cd0` | Unknown third-party tool | **None**: no source, version, licence or hash | Not referenced anywhere |
| `Repository/Tools/Pilo Torrent Tempfile Splitter.exe` | 426 KiB | `a27723df9e317ca8ad641d5e13ee1b38725fd104ae300a9357b46548b5544c2c` | Unknown third-party tool | **None**: no source, version, licence or hash | Not referenced anywhere |
| `Repository/Tools/RTFCompact.exe` | 234 KiB | `e5cb2d24211c42b399f841ab16dfc9c6534249fe55916c9205d2ec32d4109786` | RTFCompact (source in `Repository/Tools/RTFCompact/`) | Rebuildable from in-tree source (unverified) | Developer tool |
| `Schemas/Database/Schemas.mdb.zip` | 149 KiB | `2ca477613f82d2274dd7d3d895f3f2304fd19c8ae30c3746e7d0edc7388320ea` | Schema database source (`Readme.txt` beside it) | None | Not referenced anywhere |
| `Services/LibGFL/Win32/LibGFL.lib` | 40 KiB | `5325403605f7f228e0fc1b53caf2c42570c8bd158cd22df407c40c82ae06cb5c` | XnView LibGFL 3.40 | Version from file name only; not redistributed since #404 | Plugin link / not shipped |
| `Services/LibGFL/Win32/LibGFL340.dll` | 1,144 KiB | `7a00b2c60f914205371cd49ec683c0720ac7ac90360d604def30227b4e6fabd2` | XnView LibGFL 3.40 | Version from file name only; not redistributed since #404 | Plugin link / not shipped |
| `Services/LibGFL/x64/LibGFL.lib` | 38 KiB | `c73fc91c8242d14240382fed166ca734dbd7553af9722178095193398a380a9d` | XnView LibGFL 3.40 | Version from file name only; not redistributed since #404 | Plugin link / not shipped |
| `Services/LibGFL/x64/LibGFL340.dll` | 1,484 KiB | `a843208b935adbe5c587603573191300d79bb86d5f22a56d6fa38333ab905378` | XnView LibGFL 3.40 | Version from file name only; not redistributed since #404 | Plugin link / not shipped |
| `Services/zlib/zlibwapi.lib` | 18 KiB | `928097a924168caad66fead2633e4d44e4f585e0d33d05deb50b9c2d34cda246` | zlib 1.2.10 (`Services/zlib/Version.txt`) | Version only; 1.2.10 (2017) is outdated | Build + ship |
| `Services/zlibwapi.64.dll` | 87 KiB | `1f047faec08d9a35c304fb4a7cf13853589359a8f7cbfdd48c5d5807712dcf05` | zlib 1.2.10 (`Services/zlib/Version.txt`) | Version only; 1.2.10 (2017) is outdated | Build + ship |
| `Services/zlibwapi.dll` | 72 KiB | `21582b3a68e8753322a1b1c7e550ae7fd305de4935de68fbde9f87570f484d00` | zlib 1.2.10 (`Services/zlib/Version.txt`) | Version only; 1.2.10 (2017) is outdated | Build + ship |
| `ThirdParty/BugSplat/x64/Debug/bin/BugSplatMonitor.exe` | 2,067 KiB | `1244e02665dac1e1ab88898b72255673878d5a67214525a583e0b309fb0a5d44` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Debug/bin/BugSplatRc.dll` | 281 KiB | `7ce7a37ee36d86879839688f80b12f63fd273f49ee8dab6046df4a00753734a4` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Debug/bin/BugSplatWer.dll` | 827 KiB | `1fdaf865018e709efa01cbcbb7bb7e37fc56ea0e6e3ddfeb89af6137c73af4bf` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Debug/lib/mt/BugSplat.lib` | 13,735 KiB | `a4f2df9220cf1086766a902ab7828ee16dc6157228d1549c71bc1659e659a640` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Release/bin/BugSplatMonitor.exe` | 584 KiB | `e0e8e1f23b47acd5c6c229b9966b6782bf08f50bd76b000ba0d45bfe9c68ac63` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Release/bin/BugSplatRc.dll` | 281 KiB | `449a856fb659d7f7c66de6e6380d085e3a8bbd7b8803a1c3da6f87851beac2b1` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Release/bin/BugSplatWer.dll` | 43 KiB | `0d87a5ccac502315b54bd625b24b69e4559c82e3a5d00d6600d80dc8efa8f4ca` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |
| `ThirdParty/BugSplat/x64/Release/lib/mt/BugSplat.lib` | 4,948 KiB | `d04a18d27604d90f84b2e680d25f218a215430f1cbbde9eef61fe56595917f3c` | BugSplat 8.0.0 SDK | Hash-pinned in `ThirdParty/BugSplat/SDK-HASHES.json` | Build + ship (x64) |

## Keeping this file current

When a PR adds, replaces or removes one of these files, update its row and
SHA-256 in the same PR (`sha256sum <file>` or
`Get-FileHash -Algorithm SHA256 <file>`).
