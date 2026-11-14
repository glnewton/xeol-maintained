import datetime
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from freshness import evaluate
from core import parse_cpe, choose_cycle
from osv_ranges import SemVer, assess, evaluate_range
from query import Database

NOW = datetime.datetime(2026, 11, 14, tzinfo=datetime.timezone.utc)


class FreshnessTests(unittest.TestCase):
    def test_shared_python_go_matching_contract(self):
        path = pathlib.Path(__file__).parent / "fixtures/lifecycle-matching.json"
        for case in json.loads(path.read_text()):
            selected = choose_cycle(
                case["version"], [{"release_cycle": label} for label in case["cycles"]]
            )
            self.assertEqual(
                selected["release_cycle"] if selected else None,
                case["expected"],
                case["version"],
            )

    def test_age_boundary_future_and_unknown(self):
        self.assertTrue(evaluate("2026-11-09T00:00:00Z", NOW)["usable"])
        self.assertFalse(evaluate("2026-11-08T23:59:59Z", NOW)["usable"])
        self.assertFalse(evaluate("2026-11-14T00:06:00Z", NOW)["usable"])
        for value in [None, "invalid", "2026-11-14T00:00:00"]:
            self.assertEqual(evaluate(value, NOW)["status"], "unknown")


class RangeTests(unittest.TestCase):
    def test_semver_precedence_and_build_metadata(self):
        order = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ]
        self.assertEqual(sorted(order, key=SemVer), order)
        self.assertEqual(SemVer("1.0.0+build.2"), SemVer("1.0.0+build.9"))
        for raw in ["1.0", "01.0.0", "1.0.0-01", "1.0.0-", "1.0.0+"]:
            with self.assertRaises(ValueError):
                SemVer(raw)

    def test_fixed_boundary_multiple_intervals_and_prerelease(self):
        record = {
            "type": "SEMVER",
            "events": [
                {"introduced": "0"},
                {"fixed": "1.2.3"},
                {"introduced": "2.0.0"},
                {"fixed": "2.1.0"},
            ],
        }
        for version, expected in [
            ("1.2.2", True),
            ("1.2.3", False),
            ("1.2.3-rc.1", True),
            ("1.9.0", False),
            ("2.0.0", True),
            ("2.1.0", False),
        ]:
            self.assertIs(evaluate_range(version, record)[0], expected, version)

    def test_last_affected_and_open_interval(self):
        self.assertTrue(
            evaluate_range(
                "1.2.3",
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"last_affected": "1.2.3"}],
                },
            )[0]
        )
        self.assertFalse(
            evaluate_range(
                "1.2.4",
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"last_affected": "1.2.3"}],
                },
            )[0]
        )
        self.assertTrue(
            evaluate_range(
                "9.0.0", {"type": "SEMVER", "events": [{"introduced": "1.0.0"}]}
            )[0]
        )

    def test_unsupported_ordering_and_malformed_ranges_stay_unknown(self):
        for record in [
            {"type": "GIT"},
            {"type": "ECOSYSTEM"},
            {"type": "SEMVER", "events": [{"fixed": "1.0.0"}]},
            {"type": "SEMVER", "events": [{"introduced": "0"}, {"limit": "2.0.0"}]},
            {
                "type": "SEMVER",
                "events": [{"introduced": "1.0.0"}, {"introduced": "2.0.0"}],
            },
        ]:
            self.assertIsNone(evaluate_range("1.0.0", record)[0])
        self.assertEqual(
            assess(
                "v1.2.0",
                {
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "1.3.0"}],
                        }
                    ]
                },
                "Go",
            )[0],
            "affected",
        )


class ScopedQueryTests(unittest.TestCase):
    def test_sbom_version_conflicts_and_malformed_components_are_unknown(self):
        db = Database(self.path, now=NOW)
        result = db.sbom(
            {
                "components": [
                    {
                        "name": "lucene",
                        "purl": "pkg:maven/org.apache.lucene/lucene-core@8.11.0",
                        "version": "9.0.0",
                    },
                    {"name": "bad", "purl": "not a PURL"},
                    None,
                ]
            }
        )
        self.assertEqual(result["summary"], {"unknown": 3})
        self.assertEqual(result["packages"][0]["coverage"], "conflicting_version")
        db.close()

    def test_spdx_and_syft_cpe_only_components(self):
        db = Database(self.path, now=NOW)
        spdx = db.sbom(
            {
                "packages": [
                    {
                        "name": "lucene",
                        "versionInfo": "8.11.0",
                        "externalRefs": [
                            {
                                "referenceType": "cpe23Type",
                                "referenceLocator": "cpe:2.3:a:apache:lucene:8.11.0:*:*:*:*:*:*:*",
                            }
                        ],
                    }
                ]
            }
        )
        syft = db.sbom(
            {
                "artifacts": [
                    {
                        "name": "lucene",
                        "version": "8.11.0",
                        "cpes": [
                            {"cpe": "cpe:2.3:a:apache:lucene:8.11.0:*:*:*:*:*:*:*"}
                        ],
                    }
                ]
            }
        )
        self.assertEqual(spdx["summary"], {"eol": 1})
        self.assertEqual(syft["summary"], {"eol": 1})
        self.assertEqual(db.sbom({"components": []})["inventory_status"], "empty")
        db.close()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.temp.name) / "knowledge.db"
        connection = sqlite3.connect(self.path)
        connection.executescript(
            """
            create table quarantine(table_name,row_id,original_row,reason);
            create table current_products(slug,product_id,source,as_of);
            create table products(id,name);
            create table cycles(product_id,release_cycle,eol,eol_bool);
            create table cpes(cpe,product_id);
            create table resources(name,as_of);
            create table advisories(id,modified,withdrawn,payload,source);
            create table advisory_packages(advisory_id,identity,affected);
            insert into current_products values('apache-lucene',1,'endoflife.date','2026-11-13T00:00:00Z');
            insert into products values(1,'Apache Lucene');
            insert into cycles values(1,'8','2024-10-14',null);
            insert into cpes values('cpe:2.3:a:apache:lucene',1);
            insert into resources values('osv/npm.zip','2026-11-13T00:00:00Z');
        """
        )
        advisory = {
            "affected": [
                {
                    "package": {"ecosystem": "npm", "name": "example"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "1.2.3"}],
                        }
                    ],
                }
            ]
        }
        connection.execute(
            "insert into advisories values(?,?,?,?,?)",
            ("ADV-1", "2026-01-01", None, json.dumps(advisory), "osv/npm.zip"),
        )
        connection.execute(
            "insert into advisory_packages values(?,?,?)",
            ("ADV-1", "pkg:npm/example", "{}"),
        )
        connection.commit()
        connection.close()

    def tearDown(self):
        self.temp.cleanup()

    def test_cpe_exact_identity_conflict_and_constraints(self):
        db = Database(self.path, now=NOW)
        self.assertEqual(
            db.cpe("cpe:2.3:a:apache:lucene:8.11.0:*:*:*:*:*:*:*")["status"], "eol"
        )
        self.assertEqual(
            db.cpe("cpe:/a:apache:lucene:8.11.0", "9.0.0")["status"], "unknown"
        )
        self.assertEqual(
            db.cpe("cpe:2.3:a:apache:lucene:8.11.0:*:enterprise:*:*:*:*:*")["status"],
            "unknown",
        )
        db.close()

    def test_stale_cpe_and_advisory_sources_cannot_produce_verdict(self):
        db = Database(self.path, now=NOW + datetime.timedelta(days=10))
        self.assertEqual(db.cpe("cpe:/a:apache:lucene:8.11.0")["status"], "unknown")
        result = db.advisories("pkg:npm/example", "1.2.2")
        self.assertFalse(result["semver_range_matches"])
        self.assertEqual(
            len(result["package_advisories_requiring_range_evaluation"]), 1
        )
        db.close()

    def test_current_range_boundary_and_withdrawal(self):
        db = Database(self.path, now=NOW)
        self.assertEqual(
            len(db.advisories("pkg:npm/example", "1.2.2")["semver_range_matches"]), 1
        )
        self.assertEqual(
            len(db.advisories("pkg:npm/example", "1.2.3")["outside_evaluated_ranges"]),
            1,
        )
        db.close()
        connection = sqlite3.connect(self.path)
        connection.execute("update advisories set withdrawn='2026-11-13'")
        connection.commit()
        connection.close()
        db = Database(self.path, now=NOW)
        self.assertFalse(
            db.advisories("pkg:npm/example", "1.2.2")["semver_range_matches"]
        )
        db.close()
