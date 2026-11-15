import pathlib
import subprocess
import sys
import unittest
import tempfile
import sqlite3

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from query import Database

ROOT = pathlib.Path(__file__).resolve().parents[1]


class QueryCLIErrorTests(unittest.TestCase):
    def test_special_filename_uses_the_intended_read_only_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "knowledge ?#.db"
            c = sqlite3.connect(path)
            c.execute("create table quarantine(table_name,original_row,reason)")
            c.close()
            database = Database(path)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    database.db.execute("create table unexpected(value)")
            finally:
                database.close()

    def test_execution_and_argument_errors_are_not_policy_exit_codes(self):
        for arguments in [
            [],
            ["--db", "/missing/xeol.db", "package", "pkg:pypi/example@1"],
            ["--db", "unused", "vendor", "Product", "--phase", "invented"],
        ]:
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/query.py"), *arguments],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 3)
            self.assertNotIn("Traceback", result.stderr)
