import datetime
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from adapters import debian_source, debian_support
from query import Database
from ubuntu_oval import debian_compare

NOW = datetime.datetime(2026, 11, 15, tzinfo=datetime.timezone.utc)


class DebianContextTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.directory.name) / "knowledge.db"
        c = sqlite3.connect(self.path)
        c.executescript(
            """
        create table quarantine(table_name,row_id,original_row,reason);
        create table resources(name,as_of);
        create table distro_packages(suite,package,version,source_package,source_version,architecture,source);
        create table distro_support(suite,package_pattern,status,version,end_date,reason,source,as_of);
        create table distro_security(package,payload,source,as_of);
        insert into distro_packages values ('bookworm','example-bin','1.0+b1','example-src','1.0','amd64','debian/bookworm-packages.xz');
        insert into distro_support values ('bookworm','example-src','ended','1.0','2025-01-01','published exception','support','2026-11-15T00:00:00Z');
        """
        )
        for name in [
            "debian/bookworm-packages.xz",
            "debian/bookworm-security-packages.xz",
        ]:
            c.execute("insert into resources values (?,?)", (name, NOW.isoformat()))
        payload = {
            "CVE-EXAMPLE": {
                "releases": {
                    "bookworm": {"status": "resolved", "fixed_version": "1.0.1"}
                }
            }
        }
        c.execute(
            "insert into distro_security values (?,?,?,?)",
            ("example-src", json.dumps(payload), "tracker", NOW.isoformat()),
        )
        c.commit()
        c.close()
        self.db = Database(self.path, now=NOW)

    def tearDown(self):
        self.db.close()
        self.directory.cleanup()

    def lookup(self, raw):
        return self.db.package(raw, distro="debian:bookworm")["distro_evidence"]

    def test_explicit_binNMU_source_version_controls_the_support_ceiling(self):
        self.assertEqual(
            debian_source(
                {
                    "Package": "example-bin",
                    "Version": "1.0+b1",
                    "Source": "example-src (1.0)",
                }
            ),
            ("example-src", "1.0"),
        )
        result = self.lookup("pkg:deb/debian/example-bin@1.0+b1?arch=amd64")
        self.assertTrue(result["relationship_verified"])
        self.assertEqual(result["source_version"], "1.0")
        self.assertEqual(result["support_status"], "ended")

    def test_unindexed_old_version_and_wrong_architecture_are_not_inferred(self):
        for purl in [
            "pkg:deb/debian/example-bin@0.9?arch=amd64",
            "pkg:deb/debian/example-bin@1.0+b1?arch=arm64",
            "pkg:deb/debian/example-bin@1.0+b1",
        ]:
            result = self.lookup(purl)
            self.assertFalse(result["relationship_verified"])
            self.assertEqual(result["support_status"], "unknown")
            self.assertEqual(
                result["advisories"][0]["state"], "unassessed_source_relationship"
            )

    def test_declared_source_package_does_not_need_a_binary_alias(self):
        result = self.lookup("pkg:deb/debian/example-src@1.0?arch=source")
        self.assertTrue(result["relationship_verified"])
        self.assertEqual(result["support_status"], "ended")

    def test_source_index_can_establish_identity_without_any_advisory(self):
        c = sqlite3.connect(self.path)
        c.execute(
            "insert into distro_packages values ('bookworm','sqv','1.3.0-3','rust-sequoia-sqv','1.3.0-3','amd64','index')"
        )
        c.execute(
            "insert into distro_support values ('bookworm','rust-sequoia-sqv','supported',null,null,'explicit publisher exception','support',?)",
            (NOW.isoformat(),),
        )
        c.commit()
        c.close()
        result = self.lookup("pkg:deb/debian/rust-sequoia-sqv@1.3.0-3?arch=source")
        self.assertTrue(result["relationship_verified"])
        self.assertEqual(result["source_package"], "rust-sequoia-sqv")
        self.assertEqual(result["support_status"], "supported")
        self.assertFalse(result.get("advisories", []))

    def test_conflicting_purl_and_host_distribution_contexts_are_rejected(self):
        result = self.lookup(
            "pkg:deb/debian/example-bin@1.0+b1?arch=amd64&distro=debian-13"
        )
        self.assertEqual(result["support_status"], "unknown")
        self.assertIn("conflicts", result["reason"])
        self.db.host_context = {"distribution": "ubuntu:jammy", "architecture": "amd64"}
        result = self.lookup("pkg:deb/debian/example-bin@1.0+b1?arch=amd64")
        self.assertIn("conflicts", result["reason"])

    def test_missing_version_comparator_produces_unknown(self):
        debian_compare.cache_clear()
        try:
            with patch("ubuntu_oval.subprocess.run", side_effect=FileNotFoundError):
                result = self.lookup("pkg:deb/debian/example-bin@1.0+b1?arch=amd64")
            self.assertEqual(result["support_status"], "unknown")
            self.assertEqual(
                result["advisories"][0]["state"], "unassessed_version_ordering"
            )
        finally:
            debian_compare.cache_clear()

    def test_combined_trixie_support_format_retains_explicit_exceptions(self):
        records = debian_support(
            """# publisher format
wpewebkit non-supported 2.38.6-1 2026-01-04 published end
rust.* limited broad policy
rust-sequoia-sqv supported explicit exception
"""
        )
        self.assertEqual(
            [r["status"] for r in records], ["ended", "limited", "supported"]
        )
        self.assertEqual(records[0]["end_date"], "2026-01-04")
        for body in [
            "",
            "name new-status reason",
            "name non-supported 1.0",
            "name non-supported 1.0 unknown-date",
        ]:
            with self.assertRaises(ValueError):
                debian_support(body)

    def test_explicit_supported_exception_overrides_pattern_within_its_scope(self):
        c = sqlite3.connect(self.path)
        c.execute(
            "insert into distro_support values ('bookworm','example-.*','limited',null,null,'broad policy','support',?)",
            (NOW.isoformat(),),
        )
        c.execute(
            "insert into distro_support values ('bookworm','example-src','supported',null,null,'explicit exception','support',?)",
            (NOW.isoformat(),),
        )
        c.commit()
        c.close()
        result = self.lookup("pkg:deb/debian/example-src@1.0?arch=source")
        self.assertTrue(result["supported_exception_override"])
        self.assertEqual(result["support_status"], "supported")
        self.assertEqual(
            self.db.package(
                "pkg:deb/debian/example-src@1.0?arch=source", distro="debian:bookworm"
            )["status"],
            "unknown",
        )
        self.db.now = NOW + datetime.timedelta(days=6)
        self.assertEqual(
            self.lookup("pkg:deb/debian/example-src@1.0?arch=source")["support_status"],
            "unknown",
        )
