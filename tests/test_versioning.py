import json
import pathlib
import sys
import unittest
import doctest
import hashlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from osv_ranges import evaluate_range, parser_for


class NativeOrderingTests(unittest.TestCase):
    def test_pinned_vendor_files_and_comparison_vectors_have_not_drifted(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        vendor = root / "src/_vendor"
        for package in json.loads((vendor / "VENDOR.json").read_text()).values():
            for label, hashes in package["files"].items():
                with (vendor / label).open("rb") as stream:
                    self.assertEqual(
                        hashlib.file_digest(stream, "sha256").hexdigest(),
                        hashes["retained_sha256"],
                        label,
                    )
            for label, checksum in package.get("comparison_fixtures", {}).items():
                with (root / label).open("rb") as stream:
                    self.assertEqual(
                        hashlib.file_digest(stream, "sha256").hexdigest(),
                        checksum,
                        label,
                    )

    def test_upstream_parser_documentation_examples(self):
        from _vendor.packaging import version
        from _vendor.univers import gem

        for module in [version, gem]:
            # Ignore changed exception module qualification after namespace vendoring.
            result = doctest.testmod(
                module,
                verbose=False,
                optionflags=doctest.NORMALIZE_WHITESPACE
                | doctest.IGNORE_EXCEPTION_DETAIL,
            )
            self.assertEqual(result.failed, 0)

    def test_upstream_maven_and_nuget_comparison_corpora(self):
        root = pathlib.Path(__file__).parent / "fixtures/versioning"
        for filename, ecosystem in [
            ("maven_version_cmp.json", "Maven"),
            ("nuget_version_cmp.json", "NuGet"),
        ]:
            parser, _ = parser_for({"type": "ECOSYSTEM"}, ecosystem)
            for number, case in enumerate(json.loads((root / filename).read_text())):
                versions = case["input"]["versions"]
                with self.subTest(ecosystem=ecosystem, number=number):
                    if case["test_type"] == "equality":
                        actual = parser(versions[0]) == parser(versions[1])
                    else:
                        actual = [str(v) for v in sorted(map(parser, versions))]
                    self.assertEqual(actual, case["expected_output"])

    def test_native_boundaries_epochs_revisions_and_prereleases(self):
        for ecosystem, before, fixed, after in [
            ("PyPI", "1!2.0rc2", "1!2.0", "1!2.0.post1"),
            ("PyPI", "2026.9", "2026.10", "2026.11"),
            ("Maven", "1.0-rc1", "1.0.Final", "1.0-sp1"),
            ("NuGet", "1.0.0.1-beta", "1.0.0.1", "1.0.0.2"),
            ("RubyGems", "4.0.0.rc1", "4.0.0", "4.0.0.1"),
            ("Go", "v1.2.2", "v1.2.3", "v1.2.4"),
            ("Packagist", "v1.2.2", "v1.2.3", "v1.2.4"),
            ("Packagist", "v4.4.15.7", "v4.4.15.8", "v4.4.15.9"),
            ("Packagist", "4.6RC1", "4.6", "4.6pl1"),
        ]:
            record = {
                "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": fixed}],
            }
            for version, expected in [(before, True), (fixed, False), (after, False)]:
                with self.subTest(ecosystem=ecosystem, version=version):
                    self.assertIs(
                        evaluate_range(version, record, ecosystem)[0], expected
                    )

    def test_limits_are_independent_existential_upper_bounds(self):
        record = {
            "type": "SEMVER",
            "events": [{"introduced": "0"}, {"limit": "2.0.0"}, {"limit": "3.0.0"}],
        }
        for version, expected in [
            ("1.0.0", True),
            ("2.0.0", True),
            ("2.9.0", True),
            ("3.0.0", False),
        ]:
            self.assertIs(evaluate_range(version, record)[0], expected)
        record["events"].append({"limit": "*"})
        self.assertTrue(evaluate_range("4.0.0", record)[0])
        record["events"].append({"fixed": "1.0.0"})
        self.assertFalse(evaluate_range("4.0.0", record)[0])
        self.assertTrue(
            evaluate_range(
                "2.1.0",
                {
                    "type": "SEMVER",
                    "events": [{"introduced": "2.0.0"}, {"introduced": "1.0.0"}],
                },
            )[0]
        )

    def test_unknown_graph_and_malformed_versions_do_not_become_unaffected(self):
        for version, kind, ecosystem in [
            ("deadbeef", "GIT", "PyPI"),
            ("not-a-version", "ECOSYSTEM", "PyPI"),
            ("1.0.x-dev", "ECOSYSTEM", "Packagist"),
            (None, "SEMVER", None),
        ]:
            self.assertIsNone(
                evaluate_range(
                    version, {"type": kind, "events": [{"introduced": "0"}]}, ecosystem
                )[0]
            )

    def test_retained_semver_rejects_oversized_versions_without_backtracking(self):
        # GHSA-3qgw-g8j9-rcg4: semver <= 3.1.2 backtracked super-quadratically
        # on long non-digit build metadata. 3.1.3 bounds input length.
        from _vendor import semver
        from osv_ranges import assess

        with self.assertRaises(ValueError):
            semver.Version.parse("1.0.0+" + "a" * 32000)
        self.assertEqual(
            str(semver.Version.parse("1.0.0+b9.x").bump_build()), "1.0.0+b10.x"
        )
        affected = {
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2"}]}
            ]
        }
        self.assertEqual(assess("1.0.0-" + "a" * 60, affected, "NuGet")[0], "unknown")
        self.assertEqual(assess("1.0.0", affected, "NuGet")[0], "affected")
