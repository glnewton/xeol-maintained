import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
import sqlite3
import json
import datetime

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from osv_ranges import evaluate_range
from query import Database


@unittest.skipUnless(shutil.which("git"), "Git graph tests require git")
class GitRangeTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.path = pathlib.Path(self.directory.name)
        self.git("init", "--quiet")
        self.git("config", "user.name", "Fixture")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("remote", "add", "origin", "https://example.invalid/project.git")
        self.root = self.commit("root")
        self.introduced = self.commit("introduced")
        self.fixed = self.commit("fixed")
        self.git("checkout", "--quiet", "-b", "unfixed-branch", self.introduced)
        self.branch = self.commit("other branch")

    def tearDown(self):
        self.directory.cleanup()

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.path), *args], text=True, stderr=subprocess.DEVNULL
        ).strip()

    def commit(self, message):
        self.git(
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--quiet",
            "--allow-empty",
            "--no-gpg-sign",
            "-m",
            message,
        )
        return self.git("rev-parse", "HEAD")

    def assess(self, commit, events, repo="https://example.invalid/project"):
        return evaluate_range(
            "declared-version",
            {"type": "GIT", "repo": repo, "events": events},
            git_context={"repository": str(self.path), "commit": commit},
        )

    def test_introduction_fixed_and_divergent_branch(self):
        events = [{"introduced": self.introduced}, {"fixed": self.fixed}]
        for commit, expected in [
            (self.root, False),
            (self.introduced, True),
            (self.fixed, False),
            (self.branch, True),
        ]:
            self.assertIs(self.assess(commit, events)[0], expected)

    def test_reintroduction_after_fix_is_unknown_not_unaffected(self):
        self.git("checkout", "--quiet", "--detach", self.fixed)
        reintroduced = self.commit("reintroduced")
        refixed = self.commit("fixed again")
        events = [
            {"introduced": self.introduced},
            {"fixed": self.fixed},
            {"introduced": reintroduced},
            {"fixed": refixed},
        ]
        self.assertIs(self.assess(self.introduced, events)[0], True)
        self.assertIs(self.assess(self.fixed, events)[0], False)
        self.assertIsNone(self.assess(reintroduced, events)[0])
        self.assertIs(self.assess(refixed, events)[0], False)

    def test_finite_limit_and_last_affected_are_ancestry_constraints(self):
        events = [{"introduced": "0"}, {"limit": self.fixed}]
        self.assertTrue(self.assess(self.introduced, events)[0])
        self.assertFalse(self.assess(self.fixed, events)[0])
        self.assertFalse(self.assess(self.branch, events)[0])
        events = [{"introduced": self.introduced}, {"last_affected": self.introduced}]
        self.assertTrue(self.assess(self.introduced, events)[0])
        self.assertFalse(self.assess(self.fixed, events)[0])

    def test_missing_objects_or_mismatched_repository_remain_unknown(self):
        self.assertIsNone(self.assess("0" * 40, [{"introduced": "0"}])[0])
        self.assertIsNone(
            self.assess(
                self.root,
                [{"introduced": "0"}],
                repo="https://different.invalid/project",
            )[0]
        )
        self.assertIsNone(self.assess("main", [{"introduced": "0"}])[0])
        self.assertIsNone(
            evaluate_range(
                self.root,
                {
                    "type": "GIT",
                    "repo": "https://example.invalid/project",
                    "events": [{"introduced": "0"}],
                },
            )[0]
        )

    def test_shallow_or_grafted_graph_is_not_used_for_negative_claims(self):
        shallow = self.path / ".git/shallow"
        shallow.write_text(self.branch + "\n")
        self.assertIsNone(self.assess(self.branch, [{"introduced": "0"}])[0])
        shallow.unlink()
        graft = self.path / ".git/info/grafts"
        graft.write_text(self.branch + "\n")
        self.assertIsNone(self.assess(self.branch, [{"introduced": "0"}])[0])

    def test_query_requires_matching_package_version_to_commit_association(self):
        path = self.path / "evidence.db"
        c = sqlite3.connect(path)
        c.executescript(
            "create table quarantine(table_name,original_row,reason); create table resources(name,as_of); create table advisories(id,modified,withdrawn,payload,source); create table advisory_packages(advisory_id,identity);"
        )
        payload = {
            "affected": [
                {
                    "package": {"ecosystem": "PyPI", "name": "example"},
                    "ranges": [
                        {
                            "type": "GIT",
                            "repo": "https://example.invalid/project",
                            "events": [
                                {"introduced": self.introduced},
                                {"fixed": self.fixed},
                            ],
                        }
                    ],
                }
            ]
        }
        c.execute(
            "insert into advisories values (?,?,?,?,?)",
            ("GIT-FIXTURE", "2026-11-15", None, json.dumps(payload), "fixture"),
        )
        c.execute(
            "insert into advisory_packages values (?,?)",
            ("GIT-FIXTURE", "pkg:pypi/example"),
        )
        c.execute(
            "insert into resources values (?,?)", ("fixture", "2026-11-15T00:00:00Z")
        )
        c.commit()
        c.close()
        context = {
            "git": [
                {
                    "purl": "pkg:pypi/example@1.0.0",
                    "repository": str(self.path),
                    "commit": self.fixed,
                }
            ]
        }
        q = Database(
            path,
            now=datetime.datetime(2026, 11, 15, tzinfo=datetime.timezone.utc),
            host_context=context,
        )
        try:
            result = q.advisories("pkg:pypi/example", "1.0.0")
            self.assertEqual(len(result["outside_evaluated_ranges"]), 1)
            result = q.advisories("pkg:pypi/example", "2.0.0")
            self.assertEqual(
                len(result["package_advisories_requiring_range_evaluation"]), 1
            )
        finally:
            q.close()
