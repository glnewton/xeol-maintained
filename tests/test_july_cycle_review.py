import csv
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from collect import Collector
import july_cycle_review as review


class JulyCycleReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.folder = self.root / review.REVIEW_DIR
        self.folder.mkdir(parents=True)
        self.collector = Collector(self.root / "snapshot")
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(
            """
            CREATE TABLE current_products(slug,product_id);
            CREATE TABLE cycles(id,product_id,release_cycle,eol,eol_bool);
            CREATE TABLE lifecycle_evidence(product_id,cycle,payload);
            INSERT INTO lifecycle_evidence VALUES (100,'2.6','{"isEol":true,"isMaintained":false}');
            CREATE TABLE row_provenance(table_name,row_id,source,as_of,reason);
            INSERT INTO current_products VALUES ('ruby',100);
            INSERT INTO cycles VALUES (1,2,'2.6','2022-03-31',NULL),(2,100,'2.6','2022-03-31',NULL);
            INSERT INTO row_provenance VALUES ('cycles',1,'july-mirror','old','old'),('cycles',2,'endoflife.date','2026-12-04','original');
        """
        )
        self.row = dict(
            slug="ruby",
            cycle="2.6",
            catalog_end="2022-03-31",
            publisher_end="2022-04-12",
            source_url="https://www.ruby-lang.org/en/downloads/branches/",
            source_sha256="a" * 64,
            retrieved_at="2026-12-02T00:25:05+00:00",
            phase="upstream community support EOL",
        )
        self.disposition = dict(
            self.row,
            project="ruby",
            july_release_cycle="2.6",
            decision="revised_date",
            precision="day",
            resolved_end=self.row["publisher_end"],
        )

    def register(self):
        for name, row in (
            ("scanner-corrections.csv", self.row),
            ("dispositions.csv", self.disposition),
        ):
            with (self.folder / name).open("w", newline="") as output:
                writer = csv.DictWriter(output, fieldnames=row)
                writer.writeheader()
                writer.writerow(row)
        review.register_snapshot(self.root, self.collector)

    def apply(self):
        return review.apply(
            self.db,
            self.collector.path,
            self.collector.records,
            "2026-12-04T00:00:00+00:00",
            self.root,
        )

    def test_current_row_only_with_original_source_age(self):
        self.assertIsNone(self.apply())
        self.register()
        self.assertEqual(self.apply()[0]["outcome"], "applied")
        self.assertEqual(
            self.db.execute("SELECT eol FROM cycles ORDER BY id").fetchall(),
            [("2022-03-31",), ("2022-04-12",)],
        )
        source, as_of, details = self.db.execute(
            "SELECT source,as_of,reason FROM row_provenance WHERE row_id=2"
        ).fetchone()
        self.assertEqual(
            (source, as_of, json.loads(details)),
            (review.RESOURCE, self.row["retrieved_at"], self.row),
        )

    def test_already_correct_third_date_and_missing_cycle(self):
        self.register()
        for current, outcome in [
            ("2022-04-12", "already_matches_publisher"),
            ("2022-04-13", "catalog_changed_needs_review"),
        ]:
            self.db.execute("UPDATE cycles SET eol=? WHERE id=2", (current,))
            self.assertEqual(self.apply()[0]["outcome"], outcome)
            self.assertEqual(
                self.db.execute("SELECT eol FROM cycles WHERE id=2").fetchone()[0],
                current,
            )
        self.db.execute("DELETE FROM cycles WHERE id=2")
        self.assertEqual(self.apply()[0]["outcome"], "no_unique_current_catalog_cycle")

    def test_wrong_digest_unapproved_or_ambiguous_source(self):
        self.row["source_sha256"] = "b" * 64
        self.register()
        with self.assertRaisesRegex(ValueError, "unverified scanner correction"):
            self.apply()
        self.row["source_sha256"] = self.disposition["source_sha256"]
        self.disposition["decision"] = "unresolved"
        self.register()
        with self.assertRaisesRegex(ValueError, "unverified scanner correction"):
            self.apply()
        self.row.update(slug="kubernetes", cycle="1.22")
        self.disposition.update(
            project="kubernetes", july_release_cycle="1.22", decision="revised_date"
        )
        self.register()
        with self.assertRaisesRegex(ValueError, "unverified scanner correction"):
            self.apply()

    def test_reopened_or_unconfirmed_support_withheld(self):
        self.register()
        for evidence in ({"isEol": False, "isMaintained": True}, {}):
            self.db.execute(
                "UPDATE lifecycle_evidence SET payload=?", (json.dumps(evidence),)
            )
            self.assertEqual(
                self.apply()[0]["outcome"], "catalog_terminal_status_needs_review"
            )

    def test_tampered_or_nonterminal_date_rejected(self):
        self.register()
        (self.collector.path / review.RESOURCE).write_text("replacement")
        with self.assertRaisesRegex(ValueError, "differ"):
            self.apply()
        self.row.update(publisher_end="2027-01-01")
        self.disposition.update(publisher_end="2027-01-01", resolved_end="2027-01-01")
        self.register()
        with self.assertRaisesRegex(ValueError, "unverified scanner correction"):
            self.apply()
