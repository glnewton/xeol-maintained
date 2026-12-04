import hashlib
import io
import json
import os
import pathlib
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from release_evidence import archive
from restore import restore

# A stand-in builder: proves the child runs isolated, finds src/ modules and
# sees only the minimal environment, then writes the four release outputs.
FAKE_REFRESH = '''
import argparse, json, os, pathlib, sys
import helper
p = argparse.ArgumentParser()
p.add_argument("--sources")
p.add_argument("--out")
p.add_argument("--data-only", action="store_true")
a = p.parse_args()
out = pathlib.Path(a.out)
(out / "1").mkdir(parents=True)
for name in ["knowledge.db", "1/xeol.db", "knowledge.db.gz", "xeol-db.tar.gz"]:
    (out / name).write_bytes(helper.PAYLOAD + name.encode())
(out.parent / "diagnostics.json").write_text(json.dumps({
    "isolated": sys.flags.isolated,
    "path0": sys.path[0],
    "cwd_on_path": "" in sys.path or os.getcwd() in sys.path,
    "home": os.environ.get("HOME"),
    "leaked": os.environ.get("XEOL_RESTORE_TEST_SECRET"),
    "pythonpath": os.environ.get("PYTHONPATH"),
    "data_only": a.data_only,
}))
'''


def digest(data):
    return hashlib.sha256(data).hexdigest()


def tar_bytes(members):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as output:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            output.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def make_bundle(root, extra_code=None, extra_input=None):
    """Write a minimal, internally consistent evidence archive under root."""
    stage = root / "stage"
    stage.mkdir()
    db, meta = b"base database", b"{}"
    baseline = tar_bytes({"xeol.db": db, "metadata.json": meta})
    code = {
        "src/refresh.py": FAKE_REFRESH.encode(),
        "src/helper.py": b"PAYLOAD = b'rebuilt:'\n",
        "historical-target.json": json.dumps(
            {
                "actual_foundation": {
                    "archive_sha256": digest(baseline),
                    "database_sha256": digest(db),
                }
            }
        ).encode(),
    }
    listed_code = {name: digest(data) for name, data in code.items()}
    if extra_code:
        code.update(extra_code)
    for name, data in code.items():
        path = stage / "code" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    source_code = stage / "source-code.tar.gz"
    archive(
        source_code,
        [("xeol-maintained/" + n, stage / "code" / n) for n in code],
    )
    inputs = {
        "data/base/baseline.tar.gz": baseline,
        "data/sources/snap/manifest.json": b"[]",
        "source-code.tar.gz": source_code.read_bytes(),
    }
    context = {
        "source_revision": None,
        "source_snapshot": "snap",
        "code_files": listed_code,
        "input_files": {
            n: {"sha256": digest(d), "bytes": len(d)} for n, d in inputs.items()
        },
    }
    inputs["build-context.json"] = json.dumps(context).encode()
    inputs["RESTORE.txt"] = b"instructions\n"
    if extra_input:
        inputs.update(extra_input)
    entries = []
    for name, data in inputs.items():
        path = stage / "inputs" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        entries.append((name, path))
    evidence = root / "release-evidence.tar.gz"
    archive(evidence, entries)
    return evidence, digest(evidence.read_bytes())


class RestoreTrustTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_restore_refuses_without_an_external_trust_anchor(self):
        evidence, _ = make_bundle(self.root)
        out = self.root / "out"
        with self.assertRaisesRegex(ValueError, "unauthenticated"):
            restore(evidence, out)
        self.assertFalse(out.exists())

    def test_wrong_or_conflicting_anchor_is_rejected_before_extraction(self):
        evidence, good = make_bundle(self.root)
        out = self.root / "out"
        with self.assertRaisesRegex(ValueError, "differs from the trusted anchor"):
            restore(evidence, out, expected_sha256="0" * 64)
        self.assertFalse(out.exists())
        pointer = self.root / "latest.json"
        pointer.write_text(json.dumps({"release_evidence_sha256": "1" * 64}))
        with self.assertRaisesRegex(ValueError, "disagree"):
            restore(evidence, out, expected_sha256=good, pointer=pointer)
        with self.assertRaisesRegex(ValueError, "hexadecimal"):
            restore(evidence, out, expected_sha256="not-a-hash")
        self.assertFalse(out.exists())

    def test_pointer_anchor_runs_isolated_child_with_minimal_environment(self):
        evidence, good = make_bundle(self.root)
        pointer = self.root / "latest.json"
        pointer.write_text(json.dumps({"release_evidence_sha256": good.upper()}))
        out = self.root / "out"
        with patch.dict(
            os.environ,
            {"XEOL_RESTORE_TEST_SECRET": "leak", "PYTHONPATH": str(self.root)},
        ):
            proof = restore(evidence, out, pointer=pointer)
        self.assertEqual(proof["trust"]["mode"], "pointer")
        self.assertEqual(proof["trust"]["expected_evidence_sha256"], good)
        self.assertEqual(proof["verified_code_files"], 3)
        diagnostics = json.loads((out / "releases/diagnostics.json").read_text())
        self.assertEqual(diagnostics["isolated"], 1)
        self.assertEqual(diagnostics["path0"], str(out / "src"))
        self.assertFalse(diagnostics["cwd_on_path"])
        self.assertEqual(diagnostics["home"], os.devnull)
        self.assertIsNone(diagnostics["leaked"])
        self.assertIsNone(diagnostics["pythonpath"])
        self.assertTrue(diagnostics["data_only"])
        self.assertEqual(
            (out / "releases/restored/knowledge.db").read_bytes(),
            b"rebuilt:knowledge.db",
        )
        recorded = json.loads((out / "restore-proof.json").read_text())
        self.assertEqual(recorded["trust"]["mode"], "pointer")

    def test_insecure_restore_is_recorded_as_such(self):
        evidence, good = make_bundle(self.root)
        proof = restore(evidence, self.root / "out", insecure=True)
        self.assertEqual(proof["trust"]["mode"], "insecure-unverified")
        self.assertEqual(proof["evidence_sha256"], good)
        recorded = json.loads((self.root / "out/restore-proof.json").read_text())
        self.assertEqual(recorded["trust"]["mode"], "insecure-unverified")

    def test_unlisted_code_file_cannot_shadow_modules(self):
        evidence, good = make_bundle(
            self.root, extra_code={"src/json.py": b"raise SystemExit('planted')\n"}
        )
        out = self.root / "out"
        with self.assertRaisesRegex(ValueError, "unlisted file: src/json.py"):
            restore(evidence, out, expected_sha256=good)
        self.assertFalse((out / "src/json.py").exists())

    def test_unlisted_top_level_input_is_rejected(self):
        evidence, good = make_bundle(self.root, extra_input={"bin/xeol": b"#!/bin/sh\n"})
        with self.assertRaisesRegex(ValueError, "unlisted file: bin/xeol"):
            restore(evidence, self.root / "out", expected_sha256=good)


if __name__ == "__main__":
    unittest.main()
