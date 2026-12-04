from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from mapping_evidence import database


class MappingReplayTests(unittest.TestCase):
    def check(self, mutation=None):
        with tempfile.TemporaryDirectory() as directory:
            published = Path(directory) / "reference ?#.db"
            source = Path(directory) / "input.json"
            evidence = [
                dict(
                    name="apple.html", policies=["ipad"], observations=[{"model": "A"}]
                )
            ]
            source.write_text(json.dumps(evidence))
            database(evidence, published)
            if mutation:
                with closing(sqlite3.connect(published)) as db, db:
                    db.execute(mutation)
            return subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts/check-mapping-replay.py"),
                    "--input",
                    str(source),
                    "--database",
                    str(published),
                ],
                capture_output=True,
                text=True,
            )

    def test_replay_matches_fixture(self):
        result = self.check()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_replay_detects_changed_value_and_missing_row(self):
        for mutation in (
            "UPDATE mapping_observations SET payload='{}'",
            "DELETE FROM mapping_observations",
        ):
            with self.subTest(mutation=mutation):
                result = self.check(mutation)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("mapping_observations differs", result.stderr)

    def test_replay_detects_missing_view_and_index(self):
        for mutation in (
            "DROP VIEW mapping_policy_observations",
            "DROP INDEX mapping_policy_slug",
        ):
            with self.subTest(mutation=mutation):
                result = self.check(mutation)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("schema differs", result.stderr)
