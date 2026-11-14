import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from refresh import run
from release_evidence import archive


class ReleaseTests(unittest.TestCase):
    def test_outside_output_is_rejected_before_fetching(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.baseline"
        ) as fetch:
            root = pathlib.Path(directory)
            with self.assertRaisesRegex(ValueError, "inside the project root"):
                run(root, release=root.parent / "outside-release")
            fetch.assert_not_called()

    def test_missing_scanner_is_explicit_before_fetching(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.baseline"
        ) as fetch:
            with self.assertRaisesRegex(ValueError, "Build bin/xeol"):
                run(directory)
            fetch.assert_not_called()

    def test_evidence_archive_is_deterministic_and_preserves_execution(self):
        import tarfile

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            program = root / "build.sh"
            program.write_text("#!/bin/sh\nexit 0\n")
            program.chmod(0o755)
            a, b = root / "first.gz", root / "second.gz"
            archive(a, [("project/build.sh", program)])
            archive(b, [("project/build.sh", program)])
            self.assertEqual(a.read_bytes(), b.read_bytes())
            with tarfile.open(a) as data:
                self.assertEqual(data.getmember("project/build.sh").mode, 0o755)
