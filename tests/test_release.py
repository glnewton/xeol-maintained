import contextlib
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from package_release import project_scanner_database, sqlite_schema
from query import Database
from refresh import run
from release_evidence import archive
from restore import extract, relative_path, reference_sha


class ReleaseTests(unittest.TestCase):
    def test_stock_projection_preserves_schema_and_undated_non_eol(self):
        schema = """
        CREATE TABLE id(build_timestamp TEXT, schema_version INTEGER);
        CREATE TABLE products(id INTEGER PRIMARY KEY AUTOINCREMENT);
        CREATE TABLE cycles(product_id INTEGER, eol DATE, eol_bool BOOLEAN);
        CREATE TABLE purls(product_id INTEGER, purl TEXT);
        CREATE TABLE cpes(product_id INTEGER, cpe TEXT);
        CREATE TABLE vulns(product_id INTEGER);
        CREATE INDEX idx_cycles_product ON cycles(product_id);
        CREATE INDEX idx_purls_product ON purls(purl, product_id);
        CREATE INDEX idx_cpes_product ON cpes(cpe, product_id);
        CREATE INDEX idx_vulns_product ON vulns(product_id);
        """
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "xeol.db"
            db = sqlite3.connect(path)
            db.executescript(schema)
            expected = sqlite_schema(db)
            db.executescript(
                """
                CREATE TABLE identity_map(identity TEXT PRIMARY KEY);
                CREATE INDEX purl_casefold ON purls(purl COLLATE NOCASE);
                INSERT INTO id VALUES ('2026-07-23T02:52:49Z', 1);
                INSERT INTO cycles VALUES (1, NULL, 0), (2, NULL, 1), (3, '2024-01-01', NULL);
                """
            )
            db.close()
            built = "2026-12-02T00:00:00Z"
            project_scanner_database(path, built)
            db = sqlite3.connect(path)
            try:
                self.assertEqual(sqlite_schema(db), expected)
                self.assertEqual(
                    db.execute("SELECT * FROM id").fetchall(), [(built, 1)]
                )
                self.assertEqual(
                    db.execute(
                        "SELECT eol, eol_bool FROM cycles ORDER BY product_id"
                    ).fetchall(),
                    [("9999-12-31", 0), (None, 1), ("2024-01-01", None)],
                )
            finally:
                db.close()
            with self.assertRaisesRegex(ValueError, "Use knowledge.db"):
                Database(path)

    def test_compressed_only_references_are_compared_as_decoded_bytes(self):
        import gzip, hashlib, io, tarfile, json

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            data = b"original database bytes"
            digest = hashlib.sha256(data).hexdigest()
            (root / "knowledge.db.gz").write_bytes(gzip.compress(data))
            with tarfile.open(root / "xeol-db.tar.gz", "w:gz") as archive:
                item = tarfile.TarInfo("xeol.db")
                item.size = len(data)
                archive.addfile(item, io.BytesIO(data))
            self.assertEqual(reference_sha(root, "knowledge.db"), digest)
            self.assertEqual(reference_sha(root, "1/xeol.db"), digest)
            (root / "summary.json").write_text(
                json.dumps({"knowledge_database_sha256": "0" * 64})
            )
            with self.assertRaisesRegex(ValueError, "release summary"):
                reference_sha(root, "knowledge.db")
            with self.assertRaises(ValueError):
                reference_sha(root, "../escape")

    def test_reference_scanner_archive_cannot_choose_between_duplicate_databases(self):
        import io, tarfile

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            with tarfile.open(root / "xeol-db.tar.gz", "w:gz") as archive:
                for name in ["xeol.db", "another/xeol.db"]:
                    item = tarfile.TarInfo(name)
                    archive.addfile(item, io.BytesIO())
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                reference_sha(root, "1/xeol.db")

    def test_restore_rejects_traversal_links_and_duplicate_files(self):
        import io
        import tarfile

        for name in ["../escape", "/absolute"]:
            with self.assertRaises(ValueError):
                relative_path(name)
        for kinds in [[tarfile.SYMTYPE], [tarfile.REGTYPE, tarfile.REGTYPE]]:
            with tempfile.TemporaryDirectory() as directory:
                root = pathlib.Path(directory)
                source = root / "bad.tar"
                with tarfile.open(source, "w") as output:
                    for kind in kinds:
                        member = tarfile.TarInfo("payload")
                        member.type = kind
                        member.linkname = "outside"
                        output.addfile(member, io.BytesIO())
                destination = root / "out"
                destination.mkdir()
                with self.assertRaises(ValueError):
                    extract(source, destination)

    def test_outside_output_is_rejected_before_fetching(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.baseline"
        ) as fetch:
            root = pathlib.Path(directory)
            with self.assertRaisesRegex(ValueError, "inside the project root"):
                run(root, release=root.parent / "outside-release")
            fetch.assert_not_called()

    def test_missing_scanner_is_explicit_before_fetching(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.baseline"
        ) as fetch:
            with self.assertRaisesRegex(ValueError, "Build bin/xeol"):
                run(directory)
            fetch.assert_not_called()

    def test_evidence_archive_is_deterministic_and_preserves_execution(self):
        import tarfile

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            program = root / "build.sh"
            program.write_text("#!/bin/sh\nexit 0\n")
            program.chmod(0o755)
            a, b = root / "first.gz", root / "second.gz"
            archive(a, [("project/build.sh", program)])
            archive(b, [("project/build.sh", program)])
            self.assertEqual(a.read_bytes(), b.read_bytes())
            with tarfile.open(a) as data:
                self.assertEqual(data.getmember("project/build.sh").mode, 0o755)

    def test_python_audit_must_be_current_and_time_zone_aware(self):
        import datetime
        from release_evidence import check_python_audit

        now = datetime.datetime(2026, 12, 4, tzinfo=datetime.timezone.utc)
        good = {
            "vendor_manifest_sha256": "a" * 64,
            "findings": [],
            "checked_at": "2026-12-01T00:00:00+00:00",
        }
        check_python_audit(good, "a" * 64, now, now)
        for change, message in [
            ({"vendor_manifest_sha256": "b" * 64}, "stale"),
            ({"findings": [{"id": "X"}]}, "findings"),
            ({"checked_at": "2026-11-26T23:59:59+00:00"}, "older than 7 days"),
            ({"checked_at": "2026-12-01T00:00:00"}, "time-zone-aware"),
            ({"checked_at": None}, "time-zone-aware"),
            ({"checked_at": "2026-12-05T00:00:00Z"}, "future"),
        ]:
            with self.assertRaisesRegex(ValueError, message):
                check_python_audit(dict(good, **change), "a" * 64, now, now)

    def test_retained_scanner_requires_its_audit_context(self):
        import hashlib, json
        from release_evidence import retain

        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "src").mkdir()
            (root / "src/x.py").write_text("")
            (root / "scanner.patch").write_text("")
            baseline = root / "data/base/baseline.tar.gz"
            baseline.parent.mkdir(parents=True)
            baseline.write_bytes(b"base")
            (root / "historical-target.json").write_text(
                json.dumps(
                    {
                        "actual_foundation": {
                            "archive_sha256": hashlib.sha256(b"base").hexdigest()
                        }
                    }
                )
            )
            sources, release = root / "data/sources/snap", root / "release"
            sources.mkdir(parents=True)
            release.mkdir()
            scanner = root / "bin/xeol"
            scanner.parent.mkdir()
            scanner.write_bytes(b"binary")
            with self.assertRaisesRegex(ValueError, "scanner-audit-context.json is missing"):
                retain(root, sources, release, scanner)
            result = retain(root, sources, release)
            context = json.loads((release / "build-context.json").read_text())
            self.assertIn("absent", context["audits"]["python_dependency_audit"])
            self.assertEqual(result["file"], "release-evidence.tar.gz")

    def test_vendor_audit_rejects_unlisted_files(self):
        import hashlib, importlib.util

        script = pathlib.Path(__file__).resolve().parents[1] / "scripts/audit-python-vendor.py"
        spec = importlib.util.spec_from_file_location("audit_python_vendor", script)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        with tempfile.TemporaryDirectory() as directory:
            vendor = pathlib.Path(directory)
            (vendor / "pkg").mkdir()
            (vendor / "pkg/mod.py").write_text("X = 1\n")
            (vendor / "__init__.py").write_text('"""Marker."""\n')
            (vendor / "README.md").write_text("local\n")
            (vendor / "__pycache__").mkdir()
            (vendor / "__pycache__/x.pyc").write_bytes(b"")
            manifest = {
                "pkg": {
                    "files": {
                        "pkg/mod.py": {
                            "retained_sha256": hashlib.sha256(b"X = 1\n").hexdigest()
                        }
                    }
                }
            }
            result = module.check_files(vendor, manifest)
            self.assertEqual(
                result["local_unlisted_allowlisted"], ["README.md", "__init__.py"]
            )
            (vendor / "pkg/extra.py").write_text("")
            with self.assertRaisesRegex(ValueError, "not listed in VENDOR.json: pkg/extra.py"):
                module.check_files(vendor, manifest)
            (vendor / "pkg/extra.py").unlink()
            (vendor / "__init__.py").write_text("import os\n")
            with self.assertRaisesRegex(ValueError, "not a plain marker"):
                module.check_files(vendor, manifest)

    def test_packaging_binds_mapping_evidence_hashes(self):
        import hashlib, json
        import mapping_evidence
        from package_release import package

        schema = """
        CREATE TABLE id(build_timestamp TEXT, schema_version INTEGER);
        CREATE TABLE products(id INTEGER PRIMARY KEY AUTOINCREMENT);
        CREATE TABLE cycles(product_id INTEGER, eol DATE, eol_bool BOOLEAN);
        CREATE TABLE purls(product_id INTEGER, purl TEXT);
        CREATE TABLE cpes(product_id INTEGER, cpe TEXT);
        CREATE TABLE vulns(product_id INTEGER);
        CREATE INDEX idx_cycles_product ON cycles(product_id);
        CREATE INDEX idx_purls_product ON purls(purl, product_id);
        CREATE INDEX idx_cpes_product ON cpes(cpe, product_id);
        CREATE INDEX idx_vulns_product ON vulns(product_id);
        INSERT INTO id VALUES ('2026-07-23T02:52:49Z', 1);
        """
        with tempfile.TemporaryDirectory() as directory:
            release = pathlib.Path(directory)
            (release / "1").mkdir()
            with contextlib.closing(sqlite3.connect(release / "1/xeol.db")) as db, db:
                db.executescript(schema)
            db.close()
            (release / "1/metadata.json").write_text(
                json.dumps({"built": "2026-07-23T02:52:49Z", "version": 1, "checksum": ""})
            )
            (release / "summary.json").write_text(
                json.dumps({"source_generated_at": "2026-12-02T00:00:00+00:00"})
            )
            with contextlib.closing(sqlite3.connect(release / "mapping-evidence.db")) as db, db:
                db.executescript(mapping_evidence.SCHEMA)
            db.close()
            (release / "mapping-evidence.json").write_text("[]\n")
            (release / "package-evidence.db").write_bytes(b"unbound")
            with self.assertRaisesRegex(ValueError, "not bound"):
                package(release)
            (release / "package-evidence.db").unlink()
            summary = package(release)
            digest = lambda p: hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(
                summary["mapping_evidence_sha256"], digest(release / "mapping-evidence.db")
            )
            self.assertEqual(
                summary["mapping_input_sha256"], digest(release / "mapping-evidence.json")
            )
            stored = json.loads((release / "summary.json").read_text())
            self.assertEqual(stored["mapping_evidence_sha256"], summary["mapping_evidence_sha256"])

    def test_comparison_integrity_failure_leaves_no_output(self):
        import json
        from compare import EVIDENCE, compare

        legacy = """
        create table products(id integer primary key, name);
        create table cycles(id integer primary key, product_id, release_cycle, eol, eol_bool);
        create table purls(id integer primary key, product_id, purl);
        create table cpes(id integer primary key, product_id, cpe);
        create table vulns(id integer primary key, product_id);
        insert into purls values (1, 1, 'pkg:pypi/x');
        """
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            release = root / "release"
            (release / "1").mkdir(parents=True)
            for path in [root / "base.db", release / "1/xeol.db", release / "knowledge.db"]:
                with contextlib.closing(sqlite3.connect(path)) as db, db:
                    db.executescript(legacy)
                db.close()
            with contextlib.closing(sqlite3.connect(release / "knowledge.db")) as db, db:
                db.execute("delete from purls")
                db.executescript(
                    """
                    create table quarantine(table_name, row_id, original_row, reason);
                    create table current_products(slug, product_id);
                    create table identity_map(identity, product_id, source);
                    """
                    + "".join(f"create table {t}(x);" for t in EVIDENCE if t != "quarantine")
                )
                db.execute(
                    "insert into quarantine values ('purls', 1, ?, 'test')",
                    (json.dumps({"id": 1, "product_id": 2, "purl": "pkg:pypi/x"}),),
                )
            db.close()
            (release / "summary.json").write_text(
                json.dumps({"source_generated_at": "2026-12-02T00:00:00Z"})
            )
            out = root / "comparison"
            with self.assertRaisesRegex(ValueError, "does not reverse"):
                compare(root / "base.db", release, out)
            self.assertFalse(out.exists())
            with contextlib.closing(sqlite3.connect(release / "knowledge.db")) as db, db:
                db.execute(
                    "update quarantine set original_row=?",
                    (json.dumps({"id": 1, "product_id": 1, "purl": "pkg:pypi/x"}),),
                )
            db.close()
            scanner = root / "tools/failing-scanner"
            scanner.parent.mkdir()
            scanner.write_text("#!/bin/sh\nexit 3\n")
            scanner.chmod(0o755)
            cases = root / "tools/cases.json"
            cases.write_text(
                json.dumps([{"name": "x", "purl": "pkg:pypi/x@1", "expected": True}])
            )
            (root / "metadata.json").write_text("{}")
            (release / "1/metadata.json").write_text("{}")
            with self.assertRaisesRegex(RuntimeError, "scanner failed"):
                compare(root / "base.db", release, out, scanner, cases)
            self.assertFalse(out.exists())
            self.assertFalse([p for p in root.iterdir() if p.name.startswith(".")])
            result = compare(root / "base.db", release, out)
            self.assertEqual(result["quarantined_original_rows_verified"], 1)
            self.assertTrue((out / "comparison.json").is_file())
            self.assertEqual(
                sorted(p.name for p in root.iterdir()),
                ["base.db", "comparison", "metadata.json", "release", "tools"],
            )
