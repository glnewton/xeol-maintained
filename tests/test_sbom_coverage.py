import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from sbom_coverage import CoverageIndex, document_components, inspect_files


class SBOMCoverageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        self.path = self.folder / "test #1.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE id(schema_version, build_timestamp);
            INSERT INTO id VALUES(1,'2026-12-04');
            CREATE TABLE products(id, name, permalink);
            INSERT INTO products VALUES(1,'Framework','upstream'),(2,'Other','old');
            CREATE TABLE purls(product_id,purl);
            INSERT INTO purls VALUES(1,'pkg:pypi/my_project'),(2,'pkg:npm/other'),
               (2,'pkg:npm/pinned@2.0'),(2,'pkg:npm/ambiguous'),(1,'pkg:npm/ambiguous');
            CREATE TABLE cpes(product_id,cpe);
            INSERT INTO cpes VALUES(1,'cpe:/a:example:framework');
            CREATE TABLE cycles(product_id,release_cycle,eol,eol_bool);
            INSERT INTO cycles VALUES(1,'1','2025-01-01',NULL),(1,'1.2',NULL,0),
               (1,'3','0001-01-01',NULL),(1,'4','2020-01-01',NULL),(1,'4','2021-01-01',NULL);
        """)
        self.index = CoverageIndex(self.db)

    def test_version_and_product_coverage(self):
        for raw, expected in [
            ("pkg:pypi/My.Project@1.2.3", "covered"),
            ("pkg:pypi/my-project", "missing_version"),
            ("pkg:pypi/my-project@2", "no_matching_cycle"),
            ("pkg:pypi/my-project@3", "missing_cycle_data"),
            ("pkg:pypi/my-project@4", "conflicting_cycle_data"),
            ("pkg:npm/other@1", "no_lifecycle_cycles"),
            ("pkg:npm/pinned@3", "unmapped_identifier"),
            ("pkg:npm/pinned@2.0", "no_lifecycle_cycles"),
            ("pkg:npm/ambiguous@1", "ambiguous_product"),
            ("pkg:pypi/my-project@1?arch=amd64", "unmapped_identifier"),
            ("invalid", "invalid_identifier"),
        ]:
            with self.subTest(raw=raw):
                self.assertEqual(self.index.assess({"purl": raw})["coverage"], expected)
        self.assertEqual(
            self.index.assess({"purl": "pkg:pypi/my_project@1.2.3"})["cycle"], "1.2"
        )
        self.assertEqual(
            self.index.assess({"name": "Framework"})["coverage"], "missing_identifier"
        )

    def test_cross_identifier_conflicts_and_cpe_fallback(self):
        obj = {
            "purl": "pkg:npm/unmapped",
            "version": "1.2.3",
            "cpes": [{"cpe": "cpe:/a:example:framework"}],
        }
        self.assertEqual(self.index.assess(obj)["coverage"], "covered")
        obj["purl"] = "pkg:npm/other"
        self.assertEqual(self.index.assess(obj)["coverage"], "ambiguous_product")
        obj["purl"] = "pkg:pypi/my_project@1"
        self.assertEqual(self.index.assess(obj)["coverage"], "conflicting_version")
        self.assertEqual(
            self.index.assess({"cpes": "bad"})["coverage"], "invalid_component"
        )

    def test_formats_with_nested_and_root_components(self):
        cdx = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"name": "app"}},
            "components": [{"name": "parent", "components": [{"name": "child"}]}],
        }
        self.assertEqual(
            [c["name"] for c in document_components(cdx)[1]], ["app", "parent", "child"]
        )
        spdx = {
            "spdxVersion": "SPDX-2.3",
            "packages": [
                {
                    "SPDXID": "SPDXRef-Pkg",
                    "versionInfo": "1.2.3",
                    "externalRefs": [
                        {
                            "referenceType": "purl",
                            "referenceLocator": "pkg:pypi/my-project",
                        }
                    ],
                }
            ],
        }
        name, items = document_components(spdx)
        self.assertEqual(name, "SPDX 2")
        self.assertEqual(self.index.assess(items[0])["coverage"], "covered")
        self.assertIsNone(document_components({"artifacts": ["unrelated"]}))

    def test_batch_totals_deduplication_and_errors(self):
        path = self.folder / "one.json"
        path.write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "components": [{"purl": "pkg:pypi/my-project@1"}, {}],
                }
            )
        )
        (self.folder / "config.json").write_text("{}")
        (self.folder / "bad.json").write_text("{")
        report = inspect_files(self.path, [path, self.folder])
        self.assertEqual(len(report["documents"]), 1)
        self.assertEqual(report["summary"]["covered_percent"], 50)
        self.assertEqual(report["summary"]["identity_matched"], 1)
        self.assertEqual(len(report["skipped_json"]), 1)
        self.assertEqual(len(report["errors"]), 1)
        cmd = [
            sys.executable,
            str(ROOT / "scripts/sbom-coverage.py"),
            "--db",
            str(self.path),
            "--fail-on-gaps",
            "--json",
        ]
        self.assertEqual(
            subprocess.run([*cmd, str(path)], capture_output=True).returncode, 1
        )
        self.assertEqual(
            subprocess.run([*cmd, str(self.folder)], capture_output=True).returncode, 2
        )
        path.write_text('{"bomFormat":"CycloneDX","components":[]}')
        self.assertIsNone(
            inspect_files(self.path, [path])["summary"]["covered_percent"]
        )
