# AGENTS.md — `tests/`

Parent rules: root [`../AGENTS.md`](../AGENTS.md). Layout notes: [`README.md`](./README.md).

## What exists today

- **Primary Windows suite:** `EnvyTests.vcxproj` built with `Visual Studio/Envy.sln`
  (MSBuild). Modules under `tests/modules/*.cpp` self-register via
  `ENVY_REGISTER_TEST_MODULE`; `tests/check_test_registration.py` gates the
  build. See `tests/README.md` before adding modules.
- **Other MSBuild test projects:** e.g. `PeerXmlTests.vcxproj`,
  `UnpackerTests.vcxproj`, plus `HashLib/HashTest`.
- **CMake / CTest (limited slice):** root `CMakeLists.txt` may
  `enable_testing()` and `add_subdirectory(tests)` when `-DBUILD_TESTS=ON`.
  `tests/CMakeLists.txt` currently builds a **small** `EnvyTests` executable
  (explicit source list, links HashLib) and registers `add_test(NAME EnvyTests …)`.
  That CMake target is **not** a full mirror of every MSBuild EnvyTests module.

## Conventions

- Prefer extending the existing registration pattern over new parallel runners.
- Do not claim full-solution CTest coverage; document which harness you ran.
- Typical CMake path when used:
  `cmake -B build -DBUILD_TESTS=ON && cmake --build build && ctest --test-dir build`
- Interop harness tests under `tools/interop/tests/` are separate; follow
  `tools/interop/README.md` and Evidence @ SHA for live claims.
