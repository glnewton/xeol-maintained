import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from mapping_evidence import observations, database, targets, transform


class MappingTests(unittest.TestCase):
    def test_apple_hardware_scope(self):
        html = b"<h2>iPhone products vintage worldwide</h2><ul><li>A</li></ul><h2>iPad products obsolete worldwide</h2><ul><li>B</li></ul>"
        self.assertEqual(
            list(observations("apple.html", html, ["ipad", "iphone"]))[0],
            {"policy": "iphone", "model": "A", "worldwide_hardware_service": "vintage"},
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "evidence.db"
            database(
                [
                    dict(
                        name="apple.html",
                        policies=["ipad", "iphone"],
                        observations=list(
                            observations("apple.html", html, ["ipad", "iphone"])
                        ),
                    )
                ],
                path,
            )
            with sqlite3.connect(path) as db:
                self.assertEqual(
                    db.execute(
                        "select json_extract(payload,'$.model') from mapping_policy_observations where slug='ipad'"
                    ).fetchall(),
                    [("B",)],
                )

    def test_shared_repology_name_is_one_request(self):
        products = [
            {"name": s, "identifiers": [{"type": "repology", "id": "varnish"}]}
            for s in ("varnish", "vinyl-cache")
        ]
        self.assertEqual(
            targets(products, {"varnish", "vinyl-cache"})["repology-varnish.json"][1],
            ["varnish", "vinyl-cache"],
        )

    def test_nvd_refuses_partial_and_foreign_product(self):
        for d in (
            {"startIndex": 0, "totalResults": 2, "products": []},
            {
                "startIndex": 0,
                "totalResults": 1,
                "products": [{"cpe": {"cpeName": "cpe:2.3:a:wrong:name:*"}}],
            },
        ):
            with self.assertRaises(ValueError):
                list(
                    observations(
                        "nvd-apache-subversion.json",
                        json.dumps(d).encode(),
                        ["apache-subversion"],
                    )
                )

    def test_hash_mismatch_blocks_replay(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            (path / "apple.html").write_text("changed")
            (path / "manifest.json").write_text(
                json.dumps(
                    [
                        {
                            "name": "apple.html",
                            "file": "apple.html",
                            "sha256": "wrong",
                            "policies": ["ipad"],
                        }
                    ]
                )
            )
            with self.assertRaises(ValueError):
                transform(path)

    def test_authenticated_responses_keep_scope(self):
        cases = [
            (
                "amazon-eks-api.json",
                {
                    "clusterVersions": [
                        {
                            "clusterVersion": "1.33",
                            "endOfStandardSupportDate": "2026-07-29",
                        }
                    ]
                },
                "clusterVersion",
            ),
            (
                "amazon-rds-postgresql-api.json",
                {
                    "DBMajorEngineVersions": [
                        {
                            "Engine": "postgres",
                            "MajorEngineVersion": "15",
                            "SupportedEngineLifecycles": [],
                        }
                    ]
                },
                "major_version",
            ),
            (
                "cisco-api-1.json",
                {
                    "EOXRecord": [
                        {
                            "EOLProductID": "TEST",
                            "LastDateOfSupport": {"value": "2030-01-01"},
                        }
                    ]
                },
                "EOLProductID",
            ),
        ]
        for name, data, key in cases:
            self.assertIn(
                key, list(observations(name, json.dumps(data).encode(), []))[0]
            )
