import contextlib
import datetime
import json
import pathlib
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from core import parse_purl, sha
from package_evidence import (
    GITHUB_API,
    SCORECARD_API,
    lookup,
    request_for,
    write_database,
)

NOW = datetime.datetime(2026, 12, 2, tzinfo=datetime.UTC)
COMMIT = "a" * 40


class PackageEvidenceTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.snapshot = pathlib.Path(work.name)
        self.records = []

    def record(self, target, body=None):
        name, url = target
        row = {"name": name, "url": url, "retrieved_at": NOW.isoformat()}
        if body is None:
            row.update(status=404, error="HTTP 404")
        else:
            path = self.snapshot / name
            path.parent.mkdir(exist_ok=True)
            path.write_text(json.dumps(body))
            row.update(status=200, file=name, sha256=sha(path))
        self.records.append(row)
        return row

    def database(self):
        output = self.snapshot / "evidence.db"
        write_database(self.snapshot, output, self.records)
        db = sqlite3.connect(output)
        db.row_factory = sqlite3.Row
        self.addCleanup(db.close)
        return db

    def report(self, name="Org/Repo"):
        return {
            "date": "2026-09-01",
            "repo": {"name": "github.com/" + name, "commit": COMMIT},
            "scorecard": {"version": "v5", "commit": "b" * 40},
            "score": 0,
            "checks": [{"name": "Maintained", "score": -1}],
        }

    def test_targets_preserve_ecosystem_and_repository_spelling(self):
        cases = {
            "pkg:npm/%40Scope/core": "NPM/packages/%40scope%2Fcore",
            "pkg:maven/org.example/artifact": "MAVEN/packages/org.example%3Aartifact",
            "pkg:golang/github.com/Owner/Project/v2": "GO/packages/github.com%2FOwner%2FProject%2Fv2",
            "pkg:gem/rails": "RUBYGEMS/packages/rails",
            "pkg:nuget/Newtonsoft.Json": "NUGET/packages/newtonsoft.json",
        }
        for identity, path in cases.items():
            self.assertEqual(
                request_for(identity)[1], "https://api.deps.dev/v3/systems/" + path
            )
        self.assertEqual(
            request_for("pkg:github/Org/Repo")[1], SCORECARD_API + "Org/Repo"
        )
        for raw in [
            "pkg:composer/a/b",
            "pkg:npm/example?repository_url=private",
            "pkg:github/../repo",
            "pkg:pypi/example#src",
        ]:
            self.assertIsNone(request_for(raw))

    def test_exact_version_preserves_unknown_and_false_and_omits_other_scopes(self):
        key = {"system": "NPM", "name": "example"}
        self.record(
            request_for("pkg:npm/example"),
            {
                "packageKey": key,
                "versions": [
                    {
                        "versionKey": {**key, "version": "1"},
                        "isDefault": True,
                        "isDeprecated": False,
                    },
                    {
                        "versionKey": {**key, "version": "2"},
                        "isDeprecated": True,
                        "deprecatedReason": "retired",
                    },
                    {"versionKey": {**key, "version": "3"}},
                ],
            },
        )
        db = self.database()

        def query(version):
            return lookup(db, parse_purl("pkg:npm/example@" + version), NOW)[
                "deps_dev_evidence"
            ]

        self.assertIs(query("1")["is_deprecated"], False)
        self.assertEqual(query("2")["deprecated_reason"], "retired")
        self.assertIsNone(query("3")["is_deprecated"])
        self.assertEqual(query("1.0")["default_version"], "1")
        self.assertFalse(query("1.0")["version_observed"])
        self.assertNotIn("is_deprecated", query("1.0"))
        self.assertEqual(
            lookup(db, parse_purl("pkg:npm/example@1?repository_url=other")), {}
        )

    def test_canonical_retry_binds_scan_date_and_commit_to_exact_repository(self):
        target = request_for("pkg:github/org/repo")
        filename = target[0].split("/")[1]
        self.record(target)
        self.record(
            ("scorecard-repositories/" + filename, GITHUB_API + "org/repo"),
            {"full_name": "Org/Repo"},
        )
        self.record(
            ("scorecard-canonical/" + filename, SCORECARD_API + "Org/Repo"),
            self.report(),
        )
        db = self.database()

        def query(version):
            return lookup(db, parse_purl("pkg:github/ORG/Repo@" + version), NOW)[
                "scorecard_evidence"
            ]

        report = query(COMMIT)
        self.assertEqual(report["url"], SCORECARD_API + "Org/Repo")
        self.assertTrue(report["requested_commit_matches"])
        self.assertFalse(query("b" * 40)["requested_commit_matches"])
        self.assertIsNone(query("v1")["requested_commit_matches"])
        self.assertEqual(report["scan_freshness"]["status"], "stale")
        self.assertEqual(report["retrieval_freshness"]["status"], "current")
        self.assertEqual(report["score"], 0)
        self.assertIsNone(report["checks"]["Maintained"])
        self.assertNotIn("status", report)

    def test_cross_package_or_repository_data_is_withheld_and_failures_remain_visible(
        self,
    ):
        self.record(
            request_for("pkg:pypi/example"),
            {
                "packageKey": {"system": "PYPI", "name": "example"},
                "versions": [
                    {
                        "versionKey": {
                            "system": "PYPI",
                            "name": "someone-else",
                            "version": "1",
                        }
                    }
                ],
            },
        )
        self.record(request_for("pkg:github/org/repo"), self.report("other/repo"))
        self.record(request_for("pkg:github/org/missing"))
        db = self.database()
        for identity in ("pkg:pypi/example", "pkg:github/org/repo"):
            self.assertEqual(
                next(iter(lookup(db, parse_purl(identity)).values()))["outcome"],
                "invalid_response",
            )
        missing = lookup(db, parse_purl("pkg:github/org/missing"))["scorecard_evidence"]
        self.assertEqual(missing["outcome"], "unavailable")
        self.assertNotIn("score", missing)
        self.assertEqual(
            db.execute("SELECT count(*) FROM depsdev_versions").fetchone()[0], 0
        )

    def test_changed_bytes_abort_replay_before_publishing(self):
        row = self.record(request_for("pkg:github/org/repo"), self.report())
        (self.snapshot / row["name"]).write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "hash or path mismatch"):
            self.database()
        self.assertFalse((self.snapshot / "evidence.db").exists())

    def test_redirect_to_renamed_project_cannot_authorize_retry(self):
        target = request_for("pkg:github/previous/name")
        filename = target[0].split("/")[1]
        self.record(target)
        self.record(
            ("scorecard-repositories/" + filename, GITHUB_API + "previous/name"),
            {"full_name": "Different/Project"},
        )
        self.record(
            ("scorecard-canonical/" + filename, SCORECARD_API + "Different/Project"),
            self.report("Different/Project"),
        )
        with self.assertRaisesRegex(ValueError, "matching repository name"):
            self.database()

    def test_old_snapshot_returns_no_supplemental_evidence(self):
        with contextlib.closing(sqlite3.connect(":memory:")) as db:
            self.assertEqual(lookup(db, parse_purl("pkg:github/org/repo")), {})
