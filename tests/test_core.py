import pathlib, sys, tempfile, unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from core import parse_purl, choose_cycle
from adapters import Tables, parse_date, excel_date


class IdentityTests(unittest.TestCase):
    def test_case_scopes_and_qualifiers(self):
        self.assertNotEqual(
            parse_purl("pkg:golang/github.com/IBM/x@1.0.0")["identity"],
            parse_purl("pkg:golang/github.com/ibm/x@1.0.0")["identity"],
        )
        self.assertEqual(
            parse_purl("pkg:npm/%40angular/core@16.0.0")["identity"],
            "pkg:npm/@angular/core",
        )
        self.assertEqual(
            parse_purl("pkg:pypi/Foo_Bar@1.0.0")["identity"], "pkg:pypi/foo-bar"
        )
        self.assertNotEqual(
            parse_purl("pkg:deb/debian/x@1?distro=debian-12")["identity"],
            parse_purl("pkg:deb/debian/x@1?distro=debian-13")["identity"],
        )

    def test_case_insensitive_scheme_type_and_qualifier_keys(self):
        self.assertEqual(
            parse_purl("PKG:NPM/left-pad@1.0.0")["identity"], "pkg:npm/left-pad"
        )
        self.assertEqual(parse_purl("Pkg:PyPI/Django@4.2")["type"], "pypi")
        upper = parse_purl("pkg:deb/debian/x@1?Distro=debian-12&ARCH=amd64")
        self.assertEqual(
            upper["identity"], "pkg:deb/debian/x?arch=amd64&distro=debian-12"
        )
        self.assertEqual(upper["qualifiers"], {"arch": "amd64", "distro": "debian-12"})
        # Already-canonical input keeps exactly the identity it had before.
        for raw, identity in [
            ("pkg:deb/debian/x@1?distro=debian-12", "pkg:deb/debian/x?distro=debian-12"),
            ("pkg:maven/org.a/b@1?type=jar", "pkg:maven/org.a/b?type=jar"),
            ("pkg:golang/github.com/IBM/x@1.0.0", "pkg:golang/github.com/IBM/x"),
            ("pkg:npm/%40angular/core@16.0.0#sub", "pkg:npm/@angular/core#sub"),
        ]:
            self.assertEqual(parse_purl(raw)["identity"], identity)
        for raw in ["PKGX:npm/x", "npm/x", None]:
            with self.assertRaises(ValueError):
                parse_purl(raw)

    def test_malformed_namespace_and_inline_comment(self):
        for raw in ["", "pkg:npm/x # inline comment", "pkg:docker/library/istio/base"]:
            with self.assertRaises(ValueError):
                parse_purl(raw)

    def test_most_specific_cycle_and_unknown_version(self):
        records = [
            {"release_cycle": "1", "eol": "2020-01-01"},
            {"release_cycle": "1.2", "eol": "2030-01-01"},
        ]
        self.assertEqual(choose_cycle("1.2.3", records)["release_cycle"], "1.2")
        self.assertIsNone(choose_cycle("1.2.3-rc1", records))

    def test_rowspan_and_colspan_do_not_shift_dates(self):
        t = Tables()
        t.feed(
            '<table><tr><td rowspan="2">Product</td><td>1</td><td>2025-01-01</td></tr><tr><td>2</td><td>2026-01-01</td></tr></table>'
        )
        self.assertEqual(t.tables[0][1], ["Product", "2", "2026-01-01"])

    def test_date_precision_and_excel_epoch(self):
        self.assertEqual(parse_date("4/27/26"), "2026-04-27")
        self.assertIsNone(parse_date("Nov 2028"))
        self.assertEqual(excel_date("44117"), "2020-10-13")


if __name__ == "__main__":
    unittest.main()


class SourceGateTests(unittest.TestCase):
    def test_corrupt_source_refuses_release(self):
        import json, hashlib
        from build import build

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "payload").write_text("tampered")
            (p / "manifest.json").write_text(
                json.dumps(
                    [
                        {
                            "name": "products-full.json",
                            "file": "payload",
                            "sha256": "0" * 64,
                        }
                    ]
                )
            )
            with self.assertRaisesRegex(ValueError, "hash mismatch"):
                build(p / "base.db", p, p / "out", verify_base=False)
            self.assertFalse((p / "out").exists())

    def test_missing_required_feed_refuses_release(self):
        import json
        from build import build

        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp)
            (p / "manifest.json").write_text("[]")
            with self.assertRaisesRegex(ValueError, "required source unavailable"):
                build(p / "base.db", p, p / "out", verify_base=False)
            self.assertFalse((p / "out").exists())

    def test_oval_constant_variable_resolves_package(self):
        import bz2, sqlite3
        from adapters import import_ubuntu_oval

        xml = """<oval_definitions xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5" xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux"><definitions><definition id="def1"><metadata><title>Example</title><reference source="CVE" ref_id="CVE-2026-0001"/></metadata><criteria><criterion test_ref="test1"/></criteria></definition></definitions><tests><linux:dpkginfo_test id="test1"><linux:object object_ref="obj1"/></linux:dpkginfo_test></tests><objects><linux:dpkginfo_object id="obj1"><linux:name var_ref="var1"/></linux:dpkginfo_object></objects><variables><constant_variable id="var1"><value>python3.10</value><value>libpython3.10</value></constant_variable></variables></oval_definitions>"""
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "oval.bz2"
            p.write_bytes(bz2.compress(xml.encode()))
            c = sqlite3.connect(":memory:")
            self.addCleanup(c.close)
            c.execute(
                "create table ubuntu_oval(suite,id,title,cves,criteria_xml,source,asof)"
            )
            c.execute("create table ubuntu_oval_packages(suite,id,package)")
            import_ubuntu_oval(c, p, "jammy", "fixture", "2026-11-13")
            self.assertEqual(
                {r[0] for r in c.execute("select package from ubuntu_oval_packages")},
                {"python3.10", "libpython3.10"},
            )
