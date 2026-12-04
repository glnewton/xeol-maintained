import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from build import legacy_ecosystem, scanner_spelling, source_coordinate_candidates
from osv_ranges import assess


class ScannerSpellingTests(unittest.TestCase):
    """Stock Xeol matches the text of Syft's PURL before '@version' verbatim."""

    def test_spelling_matches_packageurl_go(self):
        cases = {
            "pkg:npm/@strapi/strapi": "pkg:npm/%40strapi/strapi",
            "pkg:npm/%40strapi/strapi": "pkg:npm/%40strapi/strapi",
            "pkg:golang/github.com%2Finfluxdata%2Ftelegraf": "pkg:golang/github.com/influxdata/telegraf",
            "pkg:nuget/Walter.Web.FireWall": "pkg:nuget/Walter.Web.FireWall",
            "pkg:gem/c++x": "pkg:gem/c%2B%2Bx",
            "pkg:maven/org.apache.grails/grails-core": "pkg:maven/org.apache.grails/grails-core",
        }
        for raw, expected in cases.items():
            self.assertEqual(scanner_spelling(raw), expected, raw)

    def test_unmatchable_identities_get_no_scanner_spelling(self):
        for raw in [
            "pkg:oci/airflow?repository_url=cgr.dev/chainguard",
            "pkg:pypi/django@5.2",
            "pkg:generic/tool#sub/path",
        ]:
            self.assertIsNone(scanner_spelling(raw), raw)


class LegacyLinkTests(unittest.TestCase):
    exact = {
        ("npm", "redis"): {1},
        ("generic", "redis"): {2},
        ("pypi", "numpy"): {3},
        ("maven", "org.example/lib"): {4},
    }

    def link(self, name, permalink):
        product = {"name": name, "permalink": permalink}
        return source_coordinate_candidates(product, self.exact, {})[0]

    def test_registry_products_link_only_within_their_ecosystem(self):
        self.assertEqual(self.link("redis", "https://www.npmjs.com/package/redis"), {1})
        self.assertEqual(self.link("numpy", "https://crates.io/crates/numpy"), set())
        self.assertEqual(self.link("numpy", "https://pypi.org/project/numpy"), {3})
        self.assertEqual(
            self.link(
                "org.example:lib", "https://central.sonatype.com/artifact/org.example/lib"
            ),
            {4},
        )

    def test_products_without_an_ecosystem_do_not_link_by_bare_name(self):
        self.assertEqual(self.link("redis", "pkg.xeol.io/component/c_1"), set())
        self.assertIsNone(legacy_ecosystem({"name": "Redis", "permalink": "redis"}))


class ListedVersionTests(unittest.TestCase):
    def test_listed_versions_compare_with_native_ordering(self):
        self.assertEqual(assess("1.0", {"versions": ["1.0.0"]}, "PyPI")[0], "explicit")
        self.assertEqual(assess("1.0", {"versions": ["1.0.1"]}, "PyPI")[0], "unknown")
        self.assertEqual(assess("1.0", {"versions": ["1.0.0"]}, "Debian")[0], "unknown")


if __name__ == "__main__":
    unittest.main()
