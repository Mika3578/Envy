# Local Setup

## Requirements
- Windows host (native) for full build + runtime validation
- Visual Studio with:
  - Desktop development with C++
  - MFC/ATL components
  - Windows SDK 10.x
- vcpkg for the root `vcpkg.json` manifest (Crashpad). See `docs/10_dev/build.md`.
- NuGet (for restore step used in workflows)

## Clone and Build
```bash
git clone <repo-url>
cd Envy
```

### Visual Studio path (recommended)
1. Restore vcpkg. Visual Studio does not restore `vcpkg_installed` before `PreBuildEvent`.
   - x64 only: `scripts/bootstrap-vcpkg.cmd`
   - Win32: `scripts/bootstrap-vcpkg.cmd -Triplet x86-windows-static`
   - both (e.g. before `build_all.ps1`): `scripts/bootstrap-vcpkg.cmd -All`
2. Open `Visual Studio/Envy.sln`.
3. Restore NuGet packages if prompted.
4. Build `Release|x64` (or the platform whose triplet you restored).

### CMake path (portable slice only; D-015)

Full app: use `Visual Studio/Envy.sln` above. CMake is for `EnvyCore` / HashLib.

```bash
# Portable EnvyCore + ctest (Linux cloud agents / any host)
cmake --preset portable-core-debug
cmake --build --preset portable-core-debug
ctest --preset portable-core-debug --output-on-failure

# Windows MSVC + EnvyCore (requires VS 2026 + VCPKG_ROOT)
cmake --preset windows-x64-debug
cmake --build --preset windows-x64-debug
ctest --preset windows-x64-debug --output-on-failure
```

Optional local overrides: copy `CMakeUserPresets.json.example` to
`CMakeUserPresets.json` (gitignored).

## Runtime Assets
The app expects data/resources from repository folders such as `Data/`, `Languages/`, `Skins/`, and service DLL outputs. Visual Studio post-build steps copy selected assets (e.g., `Vendors.xml`) into output directories.

## Environment Variables
- `VCPKG_ROOT` or `VCPKG_INSTALLATION_ROOT`: bootstrapped vcpkg tree used by `scripts/bootstrap-vcpkg.ps1` (falls back to `.\vcpkg` or PATH).
- No other mandatory project-wide env var file is currently defined in-repo. Most configuration appears to be runtime settings managed by the application itself.
