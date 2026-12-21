# Local runtime benchmarks

For issue #111, build this standalone Release x64 console project from a
Visual Studio 2026 developer shell with MSVC v145 and MFC installed.

```powershell
msbuild benchmarks/EnvyBenchmarks.vcxproj /m:2 /p:Configuration=Release /p:Platform=x64
$exe = Resolve-Path 'benchmarks/Release x64/EnvyBenchmarks.exe'
& $exe --self-test
& $exe --list
& $exe --ci --filter buffer --json buffer.json
```

The example writes JSON in the current directory. Use a disposable output
directory. Compare successive captures with
`python scripts/compare-benchmark-results.py --help` and keep the machine,
build settings and input selection fixed. Warm-up iterations are excluded.
Short runs exercise the harness and cannot establish a regression threshold.

The separate project links HashLib and compiles the current Envy/Buffer.cpp
with its own minimal precompiled header. The benchmark excludes compression
paths, supplies a link-only string conversion helper and checks allocation
failures. It leaves the application, default solution build and CI unchanged.
The file I/O cases use temporary files. Review available disk space before
running all workloads.
