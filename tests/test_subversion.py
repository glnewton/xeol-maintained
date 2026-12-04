import datetime
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from core import sha
from query import Database
from subversion import (
    ANCHORS,
    CPE,
    DICTIONARY,
    ENDED,
    POLICY,
    URLS,
    apply,
    support_phases,
    verify_dictionary,
)

STAMP = "2026-12-04T08:00:00+00:00"
PHASE = "Security-only support and critical bugfixes"
POLICY_TABLE = (
    "<table><tr><th>Version</th><th>Type of support</th></tr>"
    f"<tr><td>1.14.x</td><td>{PHASE}</td></tr>"
    f"<tr><td>1.13.x and earlier</td><td>{ENDED}</td></tr></table>"
)


def nvd():
    return {
        "startIndex": 0,
        "totalResults": len(ANCHORS),
        "products": [
            {
                "cpe": {
                    "cpeName": f"{CPE}:{v}:*:*:*:*:*:*:*",
                    "deprecated": False,
                    "cpeNameId": uid,
                    "refs": [{"ref": "https://subversion.apache.org/"}],
                }
            }
            for v, uid in ANCHORS.items()
        ],
    }


class SubversionTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.folder = Path(temp.name)
        (self.folder / "subversion").mkdir()
        (self.folder / POLICY).write_text(POLICY_TABLE)
        (self.folder / DICTIONARY).write_text(json.dumps(nvd()))
        self.records = {
            k: dict(
                url=v,
                file=k,
                status=200,
                retrieved_at=STAMP,
                sha256=sha(self.folder / k),
            )
            for k, v in URLS.items()
        }
        self.path = self.folder / "knowledge.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(
            """
        create table quarantine(table_name,original_row,reason);
        create table identity_map(identity,product_id,scope,source,as_of,reason);
        create table current_products(slug, product_id, source, as_of);
        create table products(id,name);
        create table cycles(id integer primary key,product_id,release_cycle,eol,eol_bool,support);
        create table cpes(id integer primary key,cpe,product_id);
        create table resources(name,url);
        create table row_provenance(table_name,row_id,source,as_of,reason);
        insert into products values(1,'Apache Subversion');
        insert into cycles values(1,1,'1.14',NULL,1,0),(2,1,'1.12',NULL,1,0);
        insert into row_provenance values('cycles',1,'endoflife.date',NULL,''),('cycles',2,'endoflife.date',NULL,'');
        """
        )
        self.db.execute(
            "insert into current_products values('apache-subversion',1,'endoflife.date',?)",
            (STAMP,),
        )
        self.db.executemany("insert into resources values(?,?)", URLS.items())
        self.products = [
            dict(
                name="apache-subversion",
                links=dict(releasePolicy="https://subversion.apache.org/roadmap.html"),
            )
        ]

    def apply(self):
        def insert(table, data, source, stamp, reason):
            self.assertEqual(table, "cpes")
            row = self.db.execute(
                "insert into cpes(cpe,product_id) values(?,?)",
                (data["cpe"], data["product_id"]),
            )
            self.db.execute(
                "insert into row_provenance values('cpes',?,?,?,?)",
                (row.lastrowid, source, stamp, reason),
            )

        return apply(
            self.db,
            self.folder,
            self.records,
            self.products,
            {"apache-subversion": 1},
            insert,
        )

    def test_current_and_ended_upstream_releases_and_downstream_scope(self):
        self.assertEqual(self.apply()["changed_cycles"], ["1.14"])
        self.db.commit()
        q = Database(self.path, now=datetime.datetime.fromisoformat(STAMP))
        self.addCleanup(q.close)
        for v, expected in (("1.14.5", "supported"), ("1.12.2", "eol")):
            self.assertEqual(q.product("apache-subversion", v)["status"], expected)
            record = q.cpe(f"{CPE}:{v}:*:*:*:*:*:*:*")
            self.assertEqual(record["status"], expected)
            self.assertEqual(
                record["support_phase"], PHASE if expected == "supported" else ENDED
            )
            self.assertEqual(record["source_url"], URLS[POLICY])
        self.assertEqual(q.cpe(CPE + ":1.13.0:rc1:*:*:*:*:*:*")["status"], "unknown")
        for v in ("1.14.2-4+deb12u1", "1.14.5-3"):
            self.assertEqual(
                q.package("pkg:deb/debian/subversion@" + v)["status"], "unknown"
            )
        q.now += datetime.timedelta(days=6)
        self.assertEqual(q.product("apache-subversion", "1.14.5")["status"], "unknown")

    def test_other_owner_withholds_the_mapping(self):
        self.db.execute(
            "insert into cpes(cpe,product_id) values('cpe:/a:apache:subversion',2)"
        )
        self.assertTrue(self.apply()["mapping"].startswith("withheld"))
        self.assertEqual(
            self.db.execute("select count(*) from cpes where product_id=1").fetchone()[
                0
            ],
            0,
        )

    def test_legacy_inputs_and_partial_snapshots(self):
        records = self.records
        self.records = {}
        self.assertIsNone(self.apply())
        self.assertEqual(
            self.db.execute("select eol_bool from cycles where id=1").fetchone()[0], 1
        )
        self.records = {POLICY: records[POLICY]}
        with self.assertRaisesRegex(ValueError, "invalid Subversion source"):
            self.apply()

    def test_failed_nvd_request_withholds_only_the_cpe_mapping(self):
        self.records[DICTIONARY] = dict(
            url=URLS[DICTIONARY],
            status=503,
            error="HTTP Error 503: Service Unavailable",
            retrieved_at=STAMP,
        )
        review = self.apply()
        self.assertEqual(review["mapping"], "withheld: NVD dictionary unavailable")
        self.assertIsNone(
            self.db.execute("select 1 from cpes where cpe=?", (CPE,)).fetchone()
        )
        # Release-line phases still come from the Apache table.
        self.assertEqual(
            self.db.execute("select eol_bool from cycles where id=1").fetchone()[0], 0
        )
        self.records[DICTIONARY]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "claims a retained file"):
            self.apply()

    def test_rejects_changed_publisher_scope_and_deprecated_dictionary_anchor(self):
        with self.assertRaisesRegex(ValueError, "overlapping"):
            support_phases(POLICY_TABLE.replace("1.13.x", "1.14.x"), ["1.14", "1.12"])
        with self.assertRaisesRegex(ValueError, "does not cover"):
            support_phases(POLICY_TABLE, ["1.14", "2.0"])
        data = nvd()
        data["products"][0]["cpe"]["deprecated"] = True
        with self.assertRaisesRegex(ValueError, "no longer establishes"):
            verify_dictionary(data)
