import csv
import hashlib
import json
from pathlib import Path
import runpy
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
import zipfile

MODULE = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "scripts/review-july-lifecycle.py")
)
review = MODULE["review"]
check_decision = MODULE["check_decision"]


class JulyLifecycleReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.csv = self.directory / "dispositions.csv"
        self.proof = b"Retained publisher statement"
        self.digest = hashlib.sha256(self.proof).hexdigest()
        self.base = {
            "row_id": "10",
            "july_product_id": "2",
            "july_release_cycle": "5",
            "july_eol": "2025-04-30",
            "publisher_end": "2025-04-02",
            "decision": "refined_day",
            "resolved_end": "2025-04-02",
            "precision": "day",
            "phase": "end of extended support",
            "source_url": "https://example.org/policy",
            "source_sha256": self.digest,
        }
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript(
            """
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, permalink TEXT);
        CREATE TABLE cycles(id INTEGER PRIMARY KEY,product_id INTEGER,release_cycle TEXT,eol TEXT,product_permalink TEXT);
        INSERT INTO products VALUES (2,'Example','https://example.org/product');
        INSERT INTO cycles VALUES (10,2,'5','2025-04-30',NULL);
        INSERT INTO cycles VALUES (11,2,'6','2026-04-30','https://example.org/line');"""
        )

    def write(self, *rows):
        with self.csv.open("w", newline="") as stream:
            w = csv.DictWriter(stream, fieldnames=self.base)
            w.writeheader()
            w.writerows(rows)

    def test_verifies_rows_and_content_addressed_proof(self):
        self.write(self.base)
        path = self.directory / "proof.zip"
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("proofs/" + self.digest, self.proof)
        result = review(self.csv, self.db, 10, path)
        self.assertEqual(result["row"], self.base)
        self.assertEqual(result["baseline_rows_verified"], 1)
        self.assertEqual(result["proof_blobs_verified"], 1)
        self.assertEqual(result["decisions"], {"refined_day": 1})

    def test_rejects_wrong_baseline_values_and_duplicate_rows(self):
        for column, new in (
            ("july_product_id", "7"),
            ("july_release_cycle", "6"),
            ("july_eol", "2025-04-29"),
        ):
            with self.subTest(column=column):
                self.write(dict(self.base, **{column: new}))
                with self.assertRaisesRegex(ValueError, "baseline"):
                    review(self.csv, self.db)
        self.write(self.base, self.base)
        with self.assertRaisesRegex(ValueError, "duplicate cycle row"):
            review(self.csv, self.db)

    def test_rejects_missing_or_corrupt_proof(self):
        self.write(self.base)
        path = self.directory / "proof.zip"
        for name, body in (
            ("unused", self.proof),
            ("proofs/" + self.digest, b"changed"),
        ):
            with self.subTest(name=name):
                with zipfile.ZipFile(path, "w") as z:
                    z.writestr(name, body)
                with self.assertRaises(ValueError):
                    review(self.csv, self.db, proof_zip=path)

    def test_published_summary_matches_ledger_and_database_counts(self):
        self.write(self.base)
        summary = {
            "audited_count": 1,
            "unique_product_ids": 1,
            "decisions": {"refined_day": 1},
            "july_cycle_rows": 2,
            "outside_this_review": 1,
        }
        summary_path = self.csv.with_name("summary.json")
        with patch.dict(review.__globals__, PUBLISHED=self.csv):
            summary_path.write_text(json.dumps(summary))
            self.assertEqual(review(self.csv, self.db)["baseline_rows_verified"], 1)
            for key in summary:
                with self.subTest(key=key):
                    summary_path.write_text(json.dumps(dict(summary, **{key: 0})))
                    with self.assertRaisesRegex(ValueError, key):
                        review(self.csv, self.db)

    def test_decision_rules_preserve_date_precision_and_vendor_boundary(self):
        for original, publisher, precision, expected, url in (
            (
                "2026-05-17",
                "2026-05-17",
                "day",
                "confirmed_day",
                "https://example.org/support",
            ),
            (
                "2026-05-17",
                "2026-05",
                "month",
                "confirmed_month",
                "https://example.org/support",
            ),
            (
                "2026-05-17",
                "2026-04-16",
                "day",
                "revised_date",
                "https://example.org/support",
            ),
            (
                "2026-05-01",
                "2026-04-30",
                "day",
                "boundary_convention",
                "https://learn.microsoft.com/en-us/lifecycle/products/sample",
            ),
            (
                "",
                "2026-05-17",
                "day",
                "established_date",
                "https://example.org/support",
            ),
            (
                "0001-01-01",
                "2026-05-17",
                "day",
                "established_date",
                "https://example.org/support",
            ),
        ):
            with self.subTest(expected=expected):
                row = dict(
                    self.base,
                    july_eol=original,
                    publisher_end=publisher,
                    resolved_end=(
                        original if expected == "boundary_convention" else publisher
                    ),
                    precision=precision,
                    decision=expected,
                    source_url=url,
                )
                check_decision(row)
                with self.assertRaises(ValueError):
                    check_decision(dict(row, decision="refined_day"))

    def test_conflicts_and_unverified_boundaries_cannot_claim_a_resolved_date(self):
        row = dict(
            self.base,
            decision="conflicting_sources",
            resolved_end="",
            precision="unresolved",
            other_source_url="https://other.example/versions",
            other_source_sha256=self.digest,
        )
        check_decision(row)
        with self.assertRaises(ValueError):
            check_decision(dict(row, other_source_url=""))
        with self.assertRaises(ValueError):
            check_decision(dict(row, resolved_end="2025-04-02"))
        boundary = dict(
            self.base,
            decision="boundary_unverified",
            precision="unresolved",
            resolved_end="",
            july_eol="2025-04-03",
            source_url="https://learn.microsoft.com/en-us/lifecycle/products/example",
        )
        check_decision(boundary)
        with self.assertRaises(ValueError):
            check_decision(dict(boundary, resolved_end="2025-04-02"))

    def test_lookup_without_database_distinguishes_unknown_membership(self):
        self.write(self.base)
        found = review(self.csv, None, row_id=10)
        self.assertEqual(found["lookup_status"], "reviewed")
        self.assertIsNone(found["baseline_rows_verified"])
        self.assertIsNone(found["proof_blobs_verified"])
        unknown = review(self.csv, None, row_id=11)
        self.assertEqual(unknown["lookup_status"], "july_membership_unverified")
        self.assertIsNone(unknown["row"]["publisher_reference"])

    def test_lookup_reports_unreviewed_july_row_and_rejects_nonexistent_id(self):
        self.write(self.base)
        result = review(self.csv, self.db, row_id=11)
        self.assertEqual(result["lookup_status"], "unreviewed")
        self.assertEqual(result["audited_count"], 1)
        self.assertEqual(
            result["row"],
            {
                "row_id": 11,
                "july_product_id": 2,
                "july_product": "Example",
                "july_release_cycle": "6",
                "july_eol": "2026-04-30",
                "july_cycle_product_permalink": "https://example.org/line",
                "july_parent_product_permalink": "https://example.org/product",
                "publisher_reference": None,
            },
        )
        with self.assertRaisesRegex(ValueError, "absent from the July database"):
            review(self.csv, self.db, row_id=12)
