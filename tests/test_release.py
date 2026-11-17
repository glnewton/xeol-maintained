import pathlib
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from refresh import run
from release_evidence import archive
from restore import extract, relative_path, reference_sha


class ReleaseTests(unittest.TestCase):
    def test_compressed_only_references_are_compared_as_decoded_bytes(self):
        import gzip, hashlib, io, tarfile, json

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            data = b"original database bytes"
            digest = hashlib.sha256(data).hexdigest()
            (root / "knowledge.db.gz").write_bytes(gzip.compress(data))
            with tarfile.open(root / "xeol-db.tar.gz", "w:gz") as archive:
                item = tarfile.TarInfo("xeol.db")
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            self.assertEqual(reference_sha(root, "knowledge.db"), digest)
            self.assertEqual(reference_sha(root, "1/xeol.db"), digest)
            (root / "summary.json").write_text(
                json.dumps({"knowledge_database_sha256": "0" * 64})
            )
            with self.assertRaisesRegex(ValueError, "release summary"):
                reference_sha(root, "knowledge.db")
            with self.assertRaises(ValueError):
                reference_sha(root, "../escape")

    def test_reference_scanner_archive_cannot_choose_between_duplicate_databases(self):
        import io, tarfile

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with tarfile.open(root / "xeol-db.tar.gz", "w:gz") as archive:
                for name in ["xeol.db", "another/xeol.db"]:
                    item = tarfile.TarInfo(name)
                    archive.addfile(item, io.BytesIO())
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                reference_sha(root, "1/xeol.db")

    def test_restore_rejects_traversal_links_and_duplicate_files(self):
        import io
        import tarfile

        for name in ["../escape", "/absolute"]:
            with self.assertRaises(ValueError):
                relative_path(name)
        for kinds in [[tarfile.SYMTYPE], [tarfile.REGTYPE, tarfile.REGTYPE]]:
            with tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                source = root / "bad.tar"
                with tarfile.open(source, "w") as output:
                    for kind in kinds:
                        member = tarfile.TarInfo("payload")
                        member.type = kind
                        member.linkname = "outside"
                        output.addfile(member, io.BytesIO())
                destination = root / "out"
                destination.mkdir()
                with self.assertRaises(ValueError):
                    extract(source, destination)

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
