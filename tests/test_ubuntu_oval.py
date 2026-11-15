import bz2
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from adapters import import_ubuntu_oval
from ubuntu_oval import Evaluator, combine, debian_compare


class UbuntuOVALTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute(
            "create table ubuntu_oval(suite,id,title,cves,criteria_xml,source,asof)"
        )
        self.db.execute("create table ubuntu_oval_packages(suite,id,package)")
        raw = (pathlib.Path(__file__).parent / "fixtures/ubuntu-oval.xml").read_bytes()
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "fixture.xml.bz2"
            path.write_bytes(bz2.compress(raw))
            import_ubuntu_oval(self.db, path, "jammy", "fixture", "2026-11-15")

    def tearDown(self):
        self.db.close()

    def engine(self, version=None, complete=False, kernel=None):
        context = {
            "distribution": "ubuntu:jammy",
            "complete_inventory": complete,
            "packages": [{"name": "openssl", "version": version}] if version else [],
            "kernel": kernel or {},
        }
        return Evaluator(self.db, "jammy", context)

    def test_native_debian_epochs_backports_and_fixed_boundary(self):
        for value, expected in [
            ("3.0.2-0ubuntu1.18", True),
            ("3.0.2-0ubuntu1.19", False),
            ("1:3.0.2-0ubuntu1.1", False),
            ("3.0.2-0ubuntu1.19~esm1", True),
        ]:
            self.assertIs(
                debian_compare(value, "less than", "3.0.2-0ubuntu1.19"), expected
            )
        self.assertIsNone(debian_compare("invalid version", "less than", "1"))

    def test_full_definition_positive_and_fixed_inventory(self):
        self.assertEqual(
            self.engine("3.0.2-0ubuntu1.18").assess("ssl")["status"], "affected"
        )
        self.assertEqual(
            self.engine("3.0.2-0ubuntu1.19", complete=True).assess("ssl")["status"],
            "not_affected",
        )

    def test_missing_packages_are_unknown_until_inventory_is_complete(self):
        self.assertEqual(
            self.engine("3.0.2-0ubuntu1.19").assess("ssl")["status"], "unknown"
        )
        self.assertEqual(self.engine().assess("absence")["status"], "unknown")
        self.assertEqual(
            self.engine(complete=True).assess("absence")["status"], "affected"
        )

    def test_kernel_uname_and_computed_variable_require_host_facts(self):
        self.assertEqual(self.engine().assess("kernel")["status"], "unknown")
        for release, expected in [
            ("5.15.0-52-generic", "affected"),
            ("5.15.0-53-generic", "not_affected"),
        ]:
            engine = self.engine(kernel={"release": release, "machine": "x86_64"})
            self.assertEqual(engine.assess("kernel")["status"], expected)

    def test_cycles_dangling_references_and_context_conflicts(self):
        engine = self.engine(complete=True)
        for name in ["cycle", "unsupported"]:
            self.assertEqual(engine.assess(name)["status"], "unknown")
        with self.assertRaises(ValueError):
            Evaluator(self.db, "noble", {"distribution": "ubuntu:jammy"})
        with self.assertRaises(ValueError):
            Evaluator(
                self.db,
                "jammy",
                {"distribution": "ubuntu:jammy", "complete_inventory": "yes"},
            )

    def test_three_valued_boolean_operations(self):
        self.assertIs(combine([False, None], "AND"), False)
        self.assertIs(combine([True, None], "OR"), True)
        self.assertIsNone(combine([True, None], "AND"))
        self.assertIsNone(combine([False, None], "OR"))
        self.assertIsNone(combine([], "AND"))
