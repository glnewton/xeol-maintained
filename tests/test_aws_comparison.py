import csv
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import aws_comparison as aws
from mapping_evidence import AWS, targets


EKS = "amazon-eks"
RDS = "amazon-rds-postgresql"


def calendar(slug, rows, outcome="observed"):
    return dict(
        name=slug + ".html",
        policies=[slug],
        url=AWS[slug],
        observations=rows,
        outcome=outcome,
    )


class AWSComparisonTests(unittest.TestCase):
    def test_calendars_remain_selected_after_policy_leaves_queue(self):
        self.assertEqual(set(targets([], set())), {EKS + ".html", RDS + ".html"})

    def test_dates_disagree_only_at_the_precision_the_publisher_supplies(self):
        cases = [
            ("April 2023", "2023-04-30", "month_matches_day_unverified"),
            ("April 2023", "2023-05-01", "month_differs"),
            ("30 April 2023", "2023-04-17", "day_differs"),
            ("April 30, 2023", "2023-04", "month_matches_day_unverified"),
            ("April 30, 2023", None, "catalog_undated"),
            ("TBA", "2023-04-30", "publisher_date_unrecognized"),
            ("", "2023-04-30", "publisher_date_unavailable"),
            ("N/A", None, "publisher_not_applicable_catalog_undated"),
            ("N/A", "2023-04-30", "publisher_not_applicable_catalog_dated"),
        ]
        for pub, catalog, expected in cases:
            with self.subTest(publisher=pub, catalog=catalog):
                self.assertEqual(aws.assess(pub, catalog), expected)

    def test_rds_major_standard_and_extended_phases_are_kept_separate(self):
        record = {
            "PostgreSQL major version": "PostgreSQL 10 Deprecated",
            "RDS end of standard support date": "April 2023",
            "RDS end of Extended Support date": "N/A",
            "Community end of life date": "December 1, 2022",
            "RDS start of Extended Support year 1 pricing": "May 2023",
        }
        catalog = [
            {
                "name": RDS,
                "releases": [dict(name="10", eolFrom="2023-04-30", eoesFrom=None)],
            }
        ]
        rows = [
            r for r in aws.compare(catalog, [calendar(RDS, [record])]) if r[0] == RDS
        ]
        self.assertEqual(
            [r[1:6] for r in rows],
            [
                (
                    "10",
                    "standard",
                    "April 2023",
                    "2023-04-30",
                    "month_matches_day_unverified",
                ),
                (
                    "10",
                    "extended",
                    "N/A",
                    "",
                    "publisher_not_applicable_catalog_undated",
                ),
            ],
        )

    def test_calendar_and_cycle_gaps_are_attributed_to_the_correct_input(self):
        catalog = [
            dict(name=EKS, releases=[dict(name="1.35")]),
            dict(name=RDS, releases=[dict(name="18")]),
        ]
        evidence = [
            calendar(
                EKS,
                [
                    {
                        "Kubernetes version": "1.36",
                        "End of standard support": "July 1, 2027",
                    }
                ],
            ),
            calendar(RDS, [], "unavailable"),
        ]
        rows = {r[:3]: r[5] for r in aws.compare(catalog, evidence)}
        self.assertEqual(rows[EKS, "1.35", "standard"], "publisher_cycle_missing")
        self.assertEqual(rows[EKS, "1.36", "standard"], "catalog_cycle_missing")
        self.assertEqual(rows[RDS, "18", "extended"], "publisher_calendar_unavailable")
        dup = calendar(
            EKS,
            [
                {"Kubernetes version": "1.35", "End of standard support": d}
                for d in ("July 1, 2027", "June 1, 2027")
            ],
        )
        first = next(aws.compare(catalog, [dup]))
        self.assertEqual(first[3], "July 1, 2027 | June 1, 2027")
        self.assertEqual(first[5], "publisher_cycle_ambiguous")

    def test_older_snapshot_replay_only_uses_verified_retained_policy_pages(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            name = f"policies/{EKS}.body"
            (root / "policies").mkdir()
            body = b"<table><tr><th>Kubernetes version</th><th>End of standard support</th><th>End of extended support</th></tr><tr><td>1.35</td><td>January 4, 2027</td><td>January 4, 2028</td></tr></table>"
            (root / name).write_bytes(body)
            row = dict(
                name=name,
                file=name,
                url=AWS[EKS],
                status=200,
                sha256=hashlib.sha256(body).hexdigest(),
            )
            (root / "manifest.json").write_text(json.dumps([row]))
            source = aws.include_legacy_calendars(root, [])
            catalog = [
                dict(
                    name=EKS,
                    releases=[
                        dict(name="1.35", eolFrom="2027-01-04", eoesFrom="2028-01-04")
                    ],
                )
            ]
            aws.write(root / "report.csv", catalog, source)
            with (root / "report.csv").open() as file:
                report = list(csv.DictReader(file))
            self.assertEqual(
                [r["assessment"] for r in report if r["policy"] == EKS],
                ["day_matches"] * 2,
            )
            self.assertEqual(
                [r["assessment"] for r in report if r["policy"] == RDS],
                ["publisher_calendar_not_collected"] * 2,
            )
            # A recorded primary failure remains visible over any earlier successful copy.
            self.assertEqual(
                aws.include_legacy_calendars(root, [calendar(EKS, [], "unavailable")])[
                    0
                ]["outcome"],
                "unavailable",
            )
            (root / name).write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                aws.include_legacy_calendars(root, [])
