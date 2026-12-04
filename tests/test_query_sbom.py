"""SBOM inventory, identity and lifecycle-date handling in src/query.py."""

import datetime
import gc
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest
import warnings

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
import query
from query import Database, load_sbom, without_default_qualifiers
from core import parse_purl

NOW = datetime.datetime(2026, 11, 14, tzinfo=datetime.timezone.utc)
LUCENE = "pkg:maven/org.apache.lucene/lucene-core"
LUCENE_CPE = "cpe:2.3:a:apache:lucene:8.11.0:*:*:*:*:*:*:*"


def make_knowledge_db(path, as_of):
    """Write a minimal knowledge.db: Apache Lucene 8 is EOL, 9 is supported."""
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            create table quarantine(table_name,row_id,original_row,reason);
            create table current_products(slug,product_id,source,as_of);
            create table products(id,name);
            create table cycles(product_id,release_cycle,eol,eol_bool);
            create table cpes(cpe,product_id);
            create table resources(name,as_of);
            create table identity_map(identity,product_id,source,as_of);
            create table lifecycle_evidence(product_id,cycle,payload);
            create table advisories(id,modified,withdrawn,payload,source);
            create table advisory_packages(advisory_id,identity,affected);
            insert into products values(1,'Apache Lucene');
            insert into cycles values(1,'8','2024-10-14',null);
            insert into cycles values(1,'9',null,0);
            insert into cpes values('cpe:2.3:a:apache:lucene',1);
            """
        )
        connection.execute(
            "insert into current_products values('apache-lucene',1,'endoflife.date',?)",
            (as_of,),
        )
        connection.execute(
            "insert into identity_map values(?,1,'endoflife.date',?)", (LUCENE, as_of)
        )
        connection.commit()
    finally:
        connection.close()


def cyclonedx(*components, **extra):
    return dict({"bomFormat": "CycloneDX", "components": list(components)}, **extra)


def nested(depth, leaf):
    component = leaf
    for _ in range(depth - 1):
        component = {"name": "wrapper", "components": [component]}
    return cyclonedx(component)


class QueryFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.temp.name) / "knowledge.db"
        make_knowledge_db(self.path, "2026-11-13T00:00:00Z")
        self.db = Database(self.path, now=NOW)

    def tearDown(self):
        self.db.close()
        self.temp.cleanup()


class SBOMFormatTests(QueryFixture):
    def test_format_marker_selects_inventory_and_empty_is_invalid(self):
        eol = {"name": "lucene", "purl": LUCENE + "@8.11.0"}
        # artifacts: [] no longer shadows a CycloneDX components collection.
        result = self.db.sbom(cyclonedx(eol, artifacts=[]), strict=True)
        self.assertEqual((result["format"], result["summary"]), ("cyclonedx", {"eol": 1}))
        spdx = {"spdxVersion": "SPDX-2.3", "packages": [], "components": [eol]}
        with self.assertRaisesRegex(ValueError, "inventory is empty"):
            self.db.sbom(spdx, strict=True)
        syft = {"artifacts": [eol], "schema": {"version": "16"}}
        self.assertEqual(self.db.sbom(syft, strict=True)["summary"], {"eol": 1})
        for document in [
            {},
            {"components": [eol]},
            {"artifacts": [], "components": [eol]},
            {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []},
            {"bomFormat": "Other", "components": [eol]},
        ]:
            with self.assertRaisesRegex(ValueError, "unrecognised SBOM format"):
                self.db.sbom(document, strict=True)
        with self.assertRaisesRegex(ValueError, "conflicting format markers"):
            self.db.sbom(dict(syft, bomFormat="CycloneDX"), strict=True)
        with self.assertRaisesRegex(ValueError, "several component collections"):
            self.db.sbom({"artifacts": [], "components": [eol]})
        with self.assertRaisesRegex(ValueError, "must be an array"):
            self.db.sbom(cyclonedx(components={}), strict=True)

    def test_cyclonedx_metadata_component_is_inventory(self):
        document = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": {"name": "app", "purl": LUCENE + "@8.11.0"}},
        }
        result = self.db.sbom(document, strict=True)
        self.assertEqual(result["summary"], {"eol": 1})

    def test_iterative_walk_caps_depth_and_count(self):
        leaf = {"name": "lucene", "purl": LUCENE + "@9.1.0"}
        result = self.db.sbom(nested(query.MAX_SBOM_DEPTH, leaf), strict=True)
        self.assertEqual(result["summary"]["supported"], 1)
        for depth in [query.MAX_SBOM_DEPTH + 1, 5000]:
            with self.assertRaisesRegex(ValueError, "nesting exceeds"):
                self.db.sbom(nested(depth, leaf), strict=True)
        original = query.MAX_SBOM_COMPONENTS
        query.MAX_SBOM_COMPONENTS = 3
        try:
            with self.assertRaisesRegex(ValueError, "component limit"):
                self.db.sbom(cyclonedx(*[{"name": "x"}] * 4), strict=True)
        finally:
            query.MAX_SBOM_COMPONENTS = original

    def test_malformed_fields_mark_only_that_component(self):
        result = self.db.sbom(
            cyclonedx(
                {"name": "number", "cpes": 5},
                {"name": "string", "cpes": LUCENE_CPE},
                {"name": "purl", "purl": 7},
                {"name": "lucene", "purl": LUCENE + "@8.11.0"},
                {"name": "cpe", "version": "8.11.0", "cpes": [{"cpe": LUCENE_CPE}]},
            ),
            strict=True,
        )
        self.assertEqual(
            [(p["status"], p.get("coverage")) for p in result["packages"][:3]],
            [("unknown", "invalid_identifier")] * 3,
        )
        self.assertEqual([p["status"] for p in result["packages"][3:]], ["eol", "eol"])

    def test_version_is_percent_encoded_into_purl(self):
        for version in ["8.11.0?type=pom", "8.11.0#sub", "8@9", "8.11.0?x=1#y"]:
            result = self.db.sbom(
                cyclonedx({"name": "lucene", "purl": LUCENE, "version": version})
            )["packages"][0]
            self.assertEqual(result["identity"], LUCENE, version)
            self.assertEqual(result["version"], version)

    def test_size_cap_refuses_large_files(self):
        file = pathlib.Path(self.temp.name) / "sbom.json"
        file.write_text(json.dumps(cyclonedx()))
        self.assertEqual(load_sbom(file)["bomFormat"], "CycloneDX")
        with self.assertRaisesRegex(ValueError, "byte input limit"):
            load_sbom(file, limit=10)


class DefaultQualifierTests(QueryFixture):
    def test_spec_default_qualifier_does_not_unmap(self):
        jar = self.db.package(LUCENE + "@8.11.0?type=jar", advisories=False)
        self.assertEqual((jar["status"], jar["coverage"]), ("eol", "current_mapping"))
        self.assertEqual(jar["identity"], LUCENE + "?type=jar")
        self.assertEqual(jar["lookup_identity"], LUCENE)
        for raw in [LUCENE + "@8.11.0?type=pom", LUCENE + "@8.11.0?classifier=x&type=jar"]:
            self.assertEqual(self.db.package(raw, advisories=False)["coverage"], "unmapped")

    def test_only_spec_defaults_are_removed(self):
        self.assertEqual(
            without_default_qualifiers(parse_purl(LUCENE + "@1?classifier=x&type=jar")),
            LUCENE + "?classifier=x",
        )
        self.assertEqual(
            without_default_qualifiers(parse_purl("pkg:npm/x@1?type=jar")),
            "pkg:npm/x?type=jar",
        )


class StoredDateTests(QueryFixture):
    def set_cycle(self, eol, flag=None):
        self.db.close()
        connection = sqlite3.connect(self.path)
        connection.execute(
            "update cycles set eol=?, eol_bool=? where release_cycle='8'", (eol, flag)
        )
        connection.commit()
        connection.close()
        self.db = Database(self.path, now=NOW)

    def statuses(self):
        return (
            self.db.package(LUCENE + "@8.11.0", advisories=False)["status"],
            self.db.product("apache-lucene", "8.11.0")["status"],
        )

    def test_package_and_product_agree_on_dates(self):
        self.set_cycle("2026-11-14")  # EOL on the date itself
        self.assertEqual(self.statuses(), ("eol", "eol"))
        self.set_cycle("2026-11-15T00:00:00Z")
        self.assertEqual(self.statuses(), ("supported", "supported"))
        self.set_cycle("0001-01-01", 0)
        self.assertEqual(self.statuses(), ("supported", "supported"))

    def test_malformed_stored_date_is_unknown(self):
        for value in ["soon", "2026-13-01", "20261101", 20261101]:
            self.set_cycle(value)
            self.assertEqual(self.statuses(), ("unknown", "unknown"), value)
            self.assertEqual(
                self.db.product("apache-lucene", "8.11.0")["reason"],
                "stored EOL date is malformed",
            )


class DatabaseOpenTests(unittest.TestCase):
    def test_failed_open_closes_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "knowledge.db"
            make_knowledge_db(path, "2026-11-13T00:00:00Z")
            connection = sqlite3.connect(path)
            connection.execute(
                "insert into quarantine values('purls',1,'not json','reason')"
            )
            connection.commit()
            connection.close()
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always")
                with self.assertRaises(ValueError):
                    Database(path)
                gc.collect()
            self.assertFalse(
                [w for w in caught if issubclass(w.category, ResourceWarning)]
            )


if __name__ == "__main__":
    unittest.main()
