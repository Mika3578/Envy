Only Microsoft Visual Studio is supported for building Envy.

Required:
 - Visual Studio 2026 (platform toolset v145) with the
   "Desktop development with C++" workload
 - "C++ MFC for latest build tools" and "C++ ATL for latest build tools"
 - A current Windows 10/11 SDK

Open Envy.sln from this folder. Run scripts\bootstrap-vcpkg.cmd once before
the first build. See docs/10_dev/build.md for the full build instructions.

SetVS2026.bat / SetVS2026.ps1 retarget the project files to the VS2026
toolset if a project still names an older one. Older Visual Studio versions
and the legacy .vcproj/.icproj project files are no longer supported.
