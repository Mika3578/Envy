"""Run in an x64 VS developer shell. No database or upload in the faulting children."""

from pathlib import Path
import shutil
import struct
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SDK = ROOT / "ThirdParty" / "BugSplat"


def verify(path, code):
    data = path.read_bytes()
    if data[:4] != b"MDMP":
        raise ValueError("Invalid minidump signature")
    count, offset = struct.unpack_from("<II", data, 8)
    streams = {}
    for index in range(count):
        kind, _, start = struct.unpack_from("<III", data, offset + 12 * index)
        streams[kind] = start
    actual = struct.unpack_from("<I", data, streams[6] + 8)[0]
    if actual != code or not struct.unpack_from("<I", data, streams[3])[0]:
        raise ValueError(f"Unexpected exception {actual:#x} or empty thread list")


def main():
    with tempfile.TemporaryDirectory() as directory:
        work = Path(directory)
        for name in ("CrashReporter.cpp", "BugSplatHost.cpp"):
            shutil.copy(ROOT / "Envy" / name, work)
        shutil.copy(Path(__file__).with_name("LocalCaptureProbe.cpp"), work)
        (work / "StdAfx.h").write_text(
            "#include <windows.h>\n#include <atlstr.h>\n#include <exception>\n",
            encoding="ascii",
        )
        subprocess.run([
            "cl", "/nologo", "/std:c++17", "/EHsc", "/DUNICODE", "/D_UNICODE",
            "/MTd", "/D_DEBUG", f"/I{ROOT / 'Envy'}", f"/I{SDK / 'inc'}",
            "LocalCaptureProbe.cpp", "BugSplatHost.cpp", "/link",
            f"/libpath:{SDK / 'x64/Debug/lib/mt'}", "BugSplat.lib", "dbghelp.lib",
            "shell32.lib", "comctl32.lib", "user32.lib", "ole32.lib", "wer.lib",
            "version.lib", "advapi32.lib", "winhttp.lib", "uuid.lib",
        ], cwd=work, check=True)
        for mode, code in (("assert", 0xC0000420), ("abort", 0x40000015), ("seh", 0xE0001234)):
            case = work / mode
            case.mkdir()
            result = subprocess.run([work / "LocalCaptureProbe.exe", mode], cwd=case, timeout=60)
            if result.returncode == 0:
                raise RuntimeError(f"{mode} unexpectedly returned normally")
            dump, = case.glob("Envy-local-x64-*.dmp")
            verify(dump, code)
            print(f"{mode} captured {code:#x}")


if __name__ == "__main__":
    main()
