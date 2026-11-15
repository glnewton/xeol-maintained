import hashlib
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from policy_coverage import measure
from report import reproducibility_checked
from restore import OUTPUTS


class CoverageReportTests(unittest.TestCase):
    def test_ambiguous_cpe_and_missing_cycles_do_not_inflate_coverage(self):
        database = sqlite3.connect(":memory:")
        database.executescript(
            """
          create table current_products(slug,product_id);
          create table cycles(product_id);
          create table purls(product_id,purl);
          create table cpes(product_id,cpe);
          insert into current_products values('one',1),('two',2),('no-cycles',3);
          insert into cycles values(1),(2);
          insert into purls values(1,'pkg:pypi/one'),(3,'pkg:pypi/three');
          insert into cpes values(1,'cpe:2.3:a:example:shared'),(2,'cpe:2.3:a:example:shared');
          insert into cpes values(2,'cpe:2.3:a:example:literal\\!');
        """
        )
        result = measure(database)
        self.assertEqual(result["policy_resources"], 3)
        self.assertEqual(result["scanner_purl_policy_products"], 1)
        self.assertEqual(result["unambiguous_literal_cpe_policy_products"], 1)
        self.assertEqual(result["purl_cpe_union_policy_products"], 2)
        self.assertEqual(result["project_query_policy_products"], 2)
        self.assertEqual(
            len(result["policies"][0]["ambiguous_cpes"]), 0
        )  # no-cycles sorts first
        database.close()

    def test_reproducibility_claim_requires_every_current_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            release = pathlib.Path(directory)
            proof = {}
            for name in OUTPUTS:
                path = release / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(name.encode())
                digest = hashlib.sha256(name.encode()).hexdigest()
                proof[name] = {"first": digest, "second": digest, "identical": True}
            self.assertTrue(reproducibility_checked(release, proof))
            partial = dict(proof)
            partial.pop(OUTPUTS[0])
            self.assertFalse(reproducibility_checked(release, partial))
            (release / OUTPUTS[0]).write_bytes(b"another release")
            self.assertFalse(reproducibility_checked(release, proof))
