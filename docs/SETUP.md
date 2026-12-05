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

### CMake path (portable slice only)
`Visual Studio/Envy.sln` remains authoritative for the full Windows MFC app.
Root CMake builds the **portable HashLib + CMake tests** slice (D-015), not
the GUI client. Linux/macOS stay **`planned`**: a green HashLib job is not
Linux GUI support.

```bash
# Portable slice (HashLib + registered CMake tests)
cmake -S . -B build -G Ninja \
  -DENVY_PORTABLE_SLICE=ON -DBUILD_TESTS=ON -DENVY_USE_ASM=OFF \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER=g++
cmake --build build
ctest --test-dir build --output-on-failure
```

Presets: `portable-linux-gcc` / `portable-windows-msvc` in `CMakePresets.json`.
Advisory CI: `.github/workflows/portable-slice.yml` (ubuntu-latest +
windows-latest). That workflow is **not** a Protect develop required check.

## Runtime Assets
The app expects data/resources from repository folders such as `Data/`, `Languages/`, `Skins/`, and service DLL outputs. Visual Studio post-build steps copy selected assets (e.g., `Vendors.xml`) into output directories.

## Environment Variables
- `VCPKG_ROOT` or `VCPKG_INSTALLATION_ROOT`: bootstrapped vcpkg tree used by `scripts/bootstrap-vcpkg.ps1` (falls back to `.\vcpkg` or PATH).
- No other mandatory project-wide env var file is currently defined in-repo. Most configuration appears to be runtime settings managed by the application itself.
