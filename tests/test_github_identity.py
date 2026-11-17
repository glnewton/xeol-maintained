import datetime
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from query import Database


class GitHubCompatibilityTests(unittest.TestCase):
    def test_older_case_spelling_is_supported_and_conflicting_owners_remain_unknown(
        self,
    ):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "knowledge.db"
            writer = sqlite3.connect(path)
            writer.executescript(
                """
              create table quarantine(table_name,original_row,reason);
              create table identity_map(identity,product_id,scope,source,as_of,reason);
              create table products(id,name);
              create table cycles(product_id,release_cycle,eol,eol_bool);
              create table lifecycle_evidence(product_id,cycle,payload);
              insert into products values(1,'Old spelling'),(2,'Conflicting owner');
              insert into cycles values(1,'1','2020-01-01',null);
              insert into identity_map values('pkg:github/Publisher/Project',1,'upstream','endoflife.date','2026-11-17T00:00:00Z','retained spelling');
            """
            )
            writer.commit()
            reader = Database(
                path, now=datetime.datetime(2026, 11, 17, tzinfo=datetime.timezone.utc)
            )
            try:
                for raw in [
                    "pkg:github/publisher/project@1.2.3",
                    "pkg:github/PUBLISHER/PROJECT@1.2.3",
                ]:
                    self.assertEqual(
                        reader.package(raw, advisories=False)["status"], "eol"
                    )
                self.assertEqual(
                    reader.package(
                        "pkg:github/Publisher/Project@" + "a" * 40, advisories=False
                    )["status"],
                    "unknown",
                )
                writer.execute(
                    "insert into identity_map values('pkg:github/publisher/project',2,'upstream','endoflife.date','2026-11-17T00:00:00Z','contradiction')"
                )
                writer.commit()
                result = reader.package(
                    "pkg:github/publisher/project@1.2.3", advisories=False
                )
                self.assertEqual(result["status"], "unknown")
                self.assertEqual(result["coverage"], "ambiguous")
            finally:
                reader.close()
                writer.close()
