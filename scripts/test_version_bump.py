"""Exercise release metadata updates in disposable copies of the input files."""

import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class VersionBumpTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for name in ("scripts/auto-version.ps1", "scripts/bump-version.ps1",
                     "scripts/release/verify-version.ps1", "Envy/Envy.rc", "CHANGELOG.md"):
            target = self.root / name
            target.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(ROOT / name, target)
        self.version = self.root / "version.json"
        self.version.write_text(json.dumps(dict(major=4, minor=2, patch=0, build=2,
                                              preRelease="preview.2")), encoding="utf-8")
        self.rc = self.root / "Envy/Envy.rc"
        self.rc.write_bytes(self.rc.read_bytes() + b"\r\n// legacy \x96\r\n")

    def bump(self, *args):
        return subprocess.run(["pwsh", "-NoProfile", "-File", "scripts/bump-version.ps1",
                               "-UpdateFiles", *args], cwd=self.root, capture_output=True)

    def test_release_sequence(self):
        for kind, version, build in (("prerelease", "4.2.0-preview.3", 3),
                                     ("final", "4.2.0", 4), ("patch", "4.2.1", 1)):
            result = self.bump("-Type", kind)
            self.assertEqual(result.returncode, 0, result.stderr)
            actual = json.loads(self.version.read_bytes())
            self.assertEqual(actual["fullVersion"], version)
            self.assertEqual(actual["git"]["intendedTag"], "v" + version)
            self.assertEqual(actual["build"], build)
            self.assertIn(b"// legacy \x96", self.rc.read_bytes())
            self.assertIn("## [" + version + "]", (self.root / "CHANGELOG.md").read_text(encoding="utf-8-sig"))

    def test_invalid_input_preserves_files(self):
        self.rc.write_bytes(self.rc.read_bytes().replace(b"PRODUCTVERSION", b"MISSING"))
        for label in ("bad\n", "bad label", "preview"):
            before = [p.read_bytes() for p in (self.version, self.rc)]
            self.assertNotEqual(self.bump("-Type", "prerelease", "-PreReleaseLabel", label).returncode, 0)
            self.assertEqual(before, [p.read_bytes() for p in (self.version, self.rc)])


if __name__ == "__main__":
    unittest.main()
