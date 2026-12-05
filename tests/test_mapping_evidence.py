import contextlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import collect as collect_module
import mapping_evidence
from mapping_evidence import observations, database, targets, transform
from core import sha


def cpe(n, product="subversion"):
    return {"cpe": {"cpeName": f"cpe:2.3:a:apache:{product}:{n}:*", "cpeNameId": str(n)}}


def nvd_body(start, total, count):
    return json.dumps(
        {
            "startIndex": start,
            "totalResults": total,
            "resultsPerPage": count,
            "products": [cpe(start + i) for i in range(count)],
        }
    ).encode()


class Body(io.BytesIO):
    status = 200
    headers = {}


class NvdOpener:
    """Serves an NVD result set of `total` CPEs in pages of `size`."""

    def __init__(self, total, size):
        self.total, self.size, self.urls = total, size, []

    def open(self, req, timeout=None):
        self.urls.append(req.full_url)
        query = parse_qs(urlsplit(req.full_url).query)
        start = int(query.get("startIndex", ["0"])[0])
        response = Body(nvd_body(start, self.total, min(self.size, self.total - start)))
        response.url = req.full_url
        return response


def write_snapshot(path, pages):
    manifest = []
    for name, body in pages:
        if body is None:
            manifest.append({"name": name, "error": "HTTP 503", "policies": ["apache-subversion"]})
            continue
        (path / name).write_bytes(body)
        manifest.append(
            {
                "name": name,
                "file": name,
                "sha256": sha(path / name),
                "policies": ["apache-subversion"],
            }
        )
    (path / "manifest.json").write_text(json.dumps(manifest))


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
            with contextlib.closing(sqlite3.connect(path)) as db, db:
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


class NvdPaginationTests(unittest.TestCase):
    def test_collect_fetches_every_page_and_replay_is_complete(self):
        opener = NvdOpener(total=5, size=2)
        catalog = [{"name": "apache-subversion", "identifiers": []}]

        class Fake(collect_module.Collector):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, opener=opener, **kwargs)

        with tempfile.TemporaryDirectory() as tmp, patch.object(
            mapping_evidence, "Collector", Fake
        ), patch("collect.time.sleep") as sleep:
            snapshot = Path(tmp) / "mapping"
            mapping_evidence.collect(snapshot, catalog, {"apache-subversion"})
            self.assertEqual(
                [
                    parse_qs(urlsplit(u).query).get("startIndex")
                    for u in opener.urls
                    if "services.nvd.nist.gov" in u
                ],
                [None, ["2"], ["4"]],
            )
            # The NVD host interval still applies between pages.
            self.assertTrue(all(c.args[0] <= 6.1 for c in sleep.call_args_list))
            self.assertEqual(len(sleep.call_args_list), 2)
            # AWS calendar pages are always collected; only the NVD pages matter here.
            results = {
                r["name"]: r for r in transform(snapshot) if r["name"].startswith("nvd-")
            }
            self.assertEqual(
                sorted(results),
                ["nvd-apache-subversion-2.json", "nvd-apache-subversion-3.json", "nvd-apache-subversion.json"],
            )
            self.assertTrue(all(r["outcome"] == "observed" for r in results.values()))
            ids = [
                o["cpeNameId"]
                for name in sorted(results, key=lambda n: mapping_evidence.nvd_page(n)[1])
                for o in results[name]["observations"]
            ]
            self.assertEqual(ids, ["0", "1", "2", "3", "4"])
            self.assertEqual(transform(snapshot), transform(snapshot))

    def test_single_page_snapshot_replays_as_before(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            write_snapshot(path, [("nvd-apache-subversion.json", nvd_body(0, 2, 2))])
            (result,) = transform(path)
            self.assertEqual(result["outcome"], "observed")
            self.assertEqual(len(result["observations"]), 2)

    def test_missing_or_failed_page_invalidates_the_whole_query(self):
        for pages in (
            [("nvd-apache-subversion.json", nvd_body(0, 4, 2))],
            [
                ("nvd-apache-subversion.json", nvd_body(0, 4, 2)),
                ("nvd-apache-subversion-2.json", None),
            ],
            [
                ("nvd-apache-subversion.json", nvd_body(0, 4, 2)),
                ("nvd-apache-subversion-3.json", nvd_body(2, 4, 2)),
            ],
            [
                ("nvd-apache-subversion.json", nvd_body(0, 4, 2)),
                ("nvd-apache-subversion-2.json", nvd_body(1, 4, 3)),
            ],
        ):
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)
                write_snapshot(path, pages)
                results = {r["name"]: r for r in transform(path)}
                first = results["nvd-apache-subversion.json"]
                self.assertEqual(first["outcome"], "invalid_response", pages)
                self.assertEqual(first["observations"], [])

    def test_page_names_round_trip(self):
        self.assertEqual(mapping_evidence.nvd_page("nvd-ghc.json"), ("ghc", 1))
        self.assertEqual(mapping_evidence.nvd_page("nvd-ghc-12.json"), ("ghc", 12))
        self.assertIsNone(mapping_evidence.nvd_page("nvd-ghc-1.json"))
        self.assertIsNone(mapping_evidence.nvd_page("repology-ghc.json"))


class MappingHardeningTests(unittest.TestCase):
    def test_nested_apple_list_item_is_not_truncated(self):
        html = (
            b"<h2>iPhone products vintage worldwide</h2><ul>"
            b"<li>iPhone 8 <ul><li>(PRODUCT)RED</li></ul> Special Edition</li>"
            b"<li>iPhone X</li></ul>"
        )
        models = [o["model"] for o in observations("apple.html", html, ["iphone"])]
        self.assertEqual(models, ["iPhone 8 (PRODUCT)RED Special Edition", "iPhone X"])

    def test_api_response_is_written_atomically(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            with patch("mapping_evidence.os.replace", side_effect=OSError("interrupted")):
                with self.assertRaises(OSError):
                    mapping_evidence.write_atomic(path / "x.json", b"{}")
            self.assertEqual(list(path.iterdir()), [])
            mapping_evidence.write_atomic(path / "x.json", b"{}")
            self.assertEqual([p.name for p in path.iterdir()], ["x.json"])

    def test_failed_api_write_is_recorded_as_unavailable(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
            "mapping_evidence.write_atomic", side_effect=OSError("interrupted")
        ), patch(
            "mapping_evidence.subprocess.check_output",
            return_value=b'{"clusterVersions": []}',
        ), patch.object(
            mapping_evidence,
            "Collector",
            lambda *a, **k: collect_module.Collector(*a, opener=NvdOpener(0, 1), **k),
        ):
            snapshot = Path(tmp) / "mapping"
            mapping_evidence.collect(snapshot, [], {"amazon-eks"}, "us-east-1")
            manifest = json.loads((snapshot / "manifest.json").read_text())
            (row,) = [r for r in manifest if r["name"] == "amazon-eks-api.json"]
            self.assertEqual(row["error"], "OSError")
            self.assertNotIn("sha256", row)
            self.assertFalse((snapshot / "amazon-eks-api.json").exists())
