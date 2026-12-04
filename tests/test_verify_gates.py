import contextlib
import hashlib
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
import verify
from verify import attach_ro, connect_ro, same_rows, validate

KNOWLEDGE_TABLES = """
create table products(id integer primary key, name);
create table cycles(id integer primary key, product_id, release_cycle, eol, eol_bool);
create table purls(id integer primary key, product_id, purl);
create table cpes(id integer primary key, product_id, cpe);
create table vulns(id integer primary key, product_id);
create table quarantine(table_name, row_id, original_row, reason);
create table row_provenance(table_name, row_id, source);
create table feed_coverage(ecosystem);
create table vendor_lifecycle(vendor, product);
create table ubuntu_oval_packages(x);
create table ubuntu_oval_graph_coverage(suite, missing_references, unsupported_kinds);
create table distro_packages(x);
create table lifecycle_evidence(product_id, cycle, payload);
"""
BASE_TABLES = """
create table products(id integer primary key, name);
create table cycles(id integer primary key, product_id, release_cycle, eol, eol_bool);
create table purls(id integer primary key, product_id, purl);
create table vulns(id integer primary key, product_id);
"""


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class FakeQuery:
    def __init__(self, path):
        self.db = sqlite3.connect(":memory:")

    def close(self):
        self.db.close()


class VerifyGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_release_and_base_fail_without_creating_files(self):
        release, base, sources = (
            self.root / "release",
            self.root / "base.db",
            self.root / "sources",
        )
        release.mkdir()
        result = validate(release, base, sources)
        self.assertFalse(result["passed"])
        self.assertFalse(result["checks"]["required_inputs_present"])
        reason = result["failure_reasons"]["required_inputs_present"]
        self.assertIn("knowledge.db", reason)
        self.assertIn(str(base), reason)
        self.assertFalse((release / "knowledge.db").exists())
        self.assertFalse(base.exists())
        self.assertTrue((release / "validation.json").is_file())

    def test_compact_database_is_not_a_fallback(self):
        release = self.root / "release"
        (release / "1").mkdir(parents=True)
        sqlite3.connect(release / "1/xeol.db").close()
        result = validate(release, self.root / "base.db", self.root / "sources")
        self.assertFalse(result["checks"]["required_inputs_present"])
        self.assertIn("knowledge.db", result["failure_reasons"]["required_inputs_present"])

    def test_read_only_helpers_never_create_or_modify(self):
        missing = self.root / "absent.db"
        with self.assertRaises(FileNotFoundError):
            connect_ro(missing)
        self.assertFalse(missing.exists())
        path = self.root / "present.db"
        with contextlib.closing(sqlite3.connect(path)) as db, db:
            db.execute("create table t(x)")
        db.close()
        before = file_digest(path)
        db = connect_ro(path)
        try:
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("insert into t values (1)")
            with self.assertRaises(FileNotFoundError):
                attach_ro(db, missing, "other")
            attach_ro(db, path, "other")
            with self.assertRaises(sqlite3.OperationalError):
                db.execute("insert into other.t values (1)")
        finally:
            db.close()
        self.assertFalse(missing.exists())
        self.assertEqual(file_digest(path), before)

    def test_table_equality_is_multiset_exact(self):
        db = sqlite3.connect(":memory:")
        try:
            db.execute("attach database ':memory:' as other")
            for schema in ("main", "other"):
                db.execute(f"create table {schema}.t(a, b)")
            db.executemany("insert into main.t values (?,?)", [(1, None), (2, "x")])
            db.executemany("insert into other.t values (?,?)", [(2, "x"), (1, None)])
            self.assertTrue(same_rows(db, "main", "other", "t"))
            # Same set, different multiplicity, same total count.
            db.execute("delete from main.t")
            db.executemany(
                "insert into main.t values (?,?)", [(1, None), (1, None), (2, "x")]
            )
            db.executemany("insert into other.t values (?,?)", [(2, "x")])
            self.assertEqual(
                db.execute("select count(*) from main.t").fetchone(),
                db.execute("select count(*) from other.t").fetchone(),
            )
            self.assertFalse(same_rows(db, "main", "other", "t"))
            self.assertFalse(same_rows(db, "other", "main", "t"))
            # Duplicate only on one side.
            db.execute("delete from other.t")
            db.executemany("insert into other.t values (?,?)", [(1, None), (2, "x")])
            self.assertFalse(same_rows(db, "main", "other", "t"))
            db.execute("create table other.u(a)")
            db.execute("create table main.u(a, b)")
            self.assertFalse(same_rows(db, "main", "other", "u"))
            self.assertFalse(same_rows(db, "main", "other", "absent"))
        finally:
            db.close()

    def test_row_comparisons_fail_on_empty_input(self):
        release, sources = self.root / "release", self.root / "sources"
        (release / "1").mkdir(parents=True)
        sources.mkdir()
        knowledge = release / "knowledge.db"
        with contextlib.closing(sqlite3.connect(knowledge)) as db, db:
            db.executescript(KNOWLEDGE_TABLES)
        db.close()
        base = self.root / "base.db"
        with contextlib.closing(sqlite3.connect(base)) as db, db:
            db.executescript(BASE_TABLES)
        db.close()
        for name in ["1/xeol.db", "1/metadata.json", "xeol-db.tar.gz"]:
            (release / name).write_bytes(b"")
        (release / "summary.json").write_text("{}")
        (sources / "manifest.json").write_text("[]")
        (sources / "products-full.json").write_text('{"result": []}')
        before = file_digest(knowledge), file_digest(base)
        with patch.object(verify, "export_checks", return_value={}), patch.object(
            verify, "Database", FakeQuery
        ), patch("identity_rules.verified", return_value=[]):
            result = validate(release, base, sources)
        checks = result["checks"]
        self.assertFalse(result["passed"])
        for name in [
            "all_historical_purl_strings_preserved",
            "published_current_cycles_match_evidence",
            "reviewed_artifact_identities_have_publisher_evidence",
            "all_base_products_rows_retained",
        ]:
            self.assertIs(checks[name], False, name)
            self.assertIn(name, result["failure_reasons"])
        self.assertEqual((file_digest(knowledge), file_digest(base)), before)


if __name__ == "__main__":
    unittest.main()
