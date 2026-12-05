import contextlib
import hashlib
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from report import link, report, safe_href, validation_bound

COUNT_KEYS = [
    "vendor_lifecycle",
    "advisories",
    "advisory_packages",
    "distro_packages",
    "distro_security",
    "distro_support",
    "ubuntu_oval",
    "ubuntu_oval_packages",
    "registry_resources",
    "quarantine",
]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class LinkTests(unittest.TestCase):
    def test_only_http_https_and_relative_targets_are_links(self):
        for target in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,x",
            "vbscript:x",
            " javascript:alert(1)",
            "java\tscript:alert(1)",
            "//evil.example/x",
            "https:///nohost",
            None,
            "",
        ]:
            self.assertIsNone(safe_href(target), target)
            self.assertNotIn("<a", link("label", target))
        for target in ["https://example.org/a?b=1&c=2", "HTTP://example.org", "rel/x.json"]:
            self.assertEqual(safe_href(target), target)
        self.assertEqual(
            link("<b>", "https://example.org/?a=1&b=2"),
            '<a href="https://example.org/?a=1&amp;b=2">&lt;b&gt;</a>',
        )


class ReportBindingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)
        self.release = self.root / "releases/r1"
        (self.release / "1").mkdir(parents=True)
        knowledge = self.release / "knowledge.db"
        with contextlib.closing(sqlite3.connect(knowledge)) as db, db:
            db.executescript(
                """
                create table current_products(slug, product_id);
                create table cycles(product_id, release_cycle);
                create table purls(product_id, purl);
                create table cpes(product_id, cpe);
                create table vendor_lifecycle(vendor, product);
                create table registry_resources(payload);
                create table feed_coverage(ecosystem);
                insert into current_products values ('one', 1);
                insert into cycles values (1, '1');
                insert into purls values (1, 'pkg:pypi/one'), (1, 'not a purl');
                insert into feed_coverage values ('a'), ('b'), ('c');
                insert into registry_resources values ('{"signals": [1, 2]}');
                """
            )
        db.close()
        (self.release / "1/xeol.db").write_bytes(b"scanner")
        (self.release / "xeol-db.tar.gz").write_bytes(b"archive")
        hashes = {
            name: digest(self.release / name)
            for name in ["1/xeol.db", "knowledge.db", "xeol-db.tar.gz"]
        }
        self.summary = {
            "packaged_at": "2026-12-04T00:00:00Z",
            "source_generated_at": "2026-12-03T00:00:00Z",
            "base_sha256": "0" * 64,
            "database_sha256": hashes["1/xeol.db"],
            "knowledge_database_sha256": hashes["knowledge.db"],
            "archive_sha256": hashes["xeol-db.tar.gz"],
            "resources": {"retrieved": 2, "failed": 1},
            "current_products": 1,
            "counts": {k: 0 for k in COUNT_KEYS},
        }
        self.validation = {
            "passed": True,
            "checks": {"a": True},
            "validation_level": "data-only",
            "release_hashes": hashes,
        }
        self.write()
        (self.release / "resource-backlog-summary.json").write_text("{}")
        (self.release / "sources-manifest.json").write_text(
            json.dumps(
                [
                    {"name": "ok", "url": "https://example.org/a", "retrieved_at": None},
                    {
                        "name": "bad",
                        "url": "javascript:alert(1)",
                        "error": "x",
                        "retrieved_at": "2026-12-01T00:00:00Z",
                    },
                ]
            )
        )
        (self.root / "latest.json").write_text(json.dumps({"release": "releases/r1"}))

    def write(self):
        (self.release / "summary.json").write_text(json.dumps(self.summary))
        (self.release / "validation.json").write_text(json.dumps(self.validation))

    def tearDown(self):
        self.tmp.cleanup()

    def test_report_derives_feeds_and_binds_validation_to_outputs(self):
        metrics = report(self.root)
        self.assertEqual(metrics["advisory_bulk_feeds"], 3)
        self.assertTrue(metrics["all_validation_checks_pass"])
        self.assertEqual(metrics["validation_level"], "data-only")
        self.assertEqual(metrics["registry_deprecation_yank_signals"], 2)
        page = (self.root / "report.html").read_text()
        self.assertNotIn('href="javascript', page)
        self.assertIn('<a href="https://example.org/a">', page)
        self.assertIn("Validation level: data-only", page)

    def test_validation_without_matching_release_hashes_is_not_reported_as_passing(self):
        self.assertTrue(validation_bound(self.release, self.summary, self.validation))
        (self.release / "xeol-db.tar.gz").write_bytes(b"replaced")
        self.assertFalse(validation_bound(self.release, self.summary, self.validation))
        self.assertFalse(report(self.root)["all_validation_checks_pass"])
        (self.release / "xeol-db.tar.gz").write_bytes(b"archive")
        self.validation.pop("release_hashes")
        self.write()
        self.assertFalse(report(self.root)["all_validation_checks_pass"])
        self.validation["release_hashes"] = {}
        self.validation["passed"] = False
        self.assertFalse(validation_bound(self.release, self.summary, self.validation))


if __name__ == "__main__":
    unittest.main()
