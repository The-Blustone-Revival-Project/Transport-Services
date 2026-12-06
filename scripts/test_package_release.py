"""Portable archive and Compose invariants for release tooling."""
import json
from pathlib import Path
import tarfile
import tempfile
import unittest

import package_release


class ReleasePackagingTests(unittest.TestCase):
    def test_linux_executable_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "stage"
            (source / "bin").mkdir(parents=True)
            (source / "bin" / "adapter").write_bytes(b"synthetic executable")
            (source / "README.md").write_text("synthetic documentation", encoding="utf-8")
            output = root / "bundle.tar.gz"
            package_release.linux_archive(source, output)
            with tarfile.open(output) as archive:
                self.assertEqual(archive.getmember("bin/adapter").mode, 0o755)
                self.assertEqual(archive.getmember("README.md").mode, 0o644)
                self.assertEqual(archive.getmember("bin").mode, 0o755)

    def test_release_compose_uses_prebuilt_images(self):
        compose = package_release.release_compose()
        self.assertNotIn("build:", compose)
        self.assertNotIn("context:", compose)
        self.assertIn("TRANSPORT_VERSION", compose)
        self.assertIn("session-data:/data", compose)
        self.assertIn("/launcher", (package_release.ROOT / "config/routes.demo.json").read_text())

    def test_module_json_stream(self):
        self.assertEqual(list(package_release.json_stream(' {"Path":"a"}\n {"Path":"b"}\n')), [{"Path": "a"}, {"Path": "b"}])


if __name__ == "__main__":
    unittest.main()
