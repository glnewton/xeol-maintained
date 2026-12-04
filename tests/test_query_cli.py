import contextlib
import datetime
import io
import json
import pathlib
import subprocess
import sys
import unittest
import tempfile
import sqlite3

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import query
from query import Database
from test_query_sbom import LUCENE, LUCENE_CPE, cyclonedx, make_knowledge_db, nested

ROOT = pathlib.Path(__file__).resolve().parents[1]


class QueryCLIErrorTests(unittest.TestCase):
    def test_special_filename_uses_the_intended_read_only_database(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "knowledge ?#.db"
            c = sqlite3.connect(path)
            c.execute("create table quarantine(table_name,original_row,reason)")
            c.close()
            database = Database(path)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    database.db.execute("create table unexpected(value)")
            finally:
                database.close()

    def test_execution_and_argument_errors_are_not_policy_exit_codes(self):
        for arguments in [
            [],
            ["--db", "/missing/xeol.db", "package", "pkg:pypi/example@1"],
            ["--db", "unused", "vendor", "Product", "--phase", "invented"],
        ]:
            result = subprocess.run(
                [sys.executable, str(ROOT / "src/query.py"), *arguments],
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 3)
            self.assertNotIn("Traceback", result.stderr)


class QueryCLIExitCodeTests(unittest.TestCase):
    """Policy codes 1/2 come only from assessed results; invalid input is 3."""

    EOL = {"name": "lucene", "purl": LUCENE + "@8.11.0"}
    UNKNOWN = {"name": "other", "purl": "pkg:pypi/unmapped-example@1.0"}

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.temp.name)
        as_of = (
            datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)
        ).isoformat()
        make_knowledge_db(self.dir / "knowledge.db", as_of)

    def tearDown(self):
        self.temp.cleanup()

    def run_sbom(self, document, *flags):
        file = self.dir / "sbom.json"
        file.write_text(document if isinstance(document, str) else json.dumps(document))
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "src/query.py"),
                "--db",
                str(self.dir / "knowledge.db"),
                "sbom",
                str(file),
                *flags,
            ],
            capture_output=True,
            text=True,
        )
        self.assertNotIn("Traceback", result.stderr)
        if result.returncode == 3:
            self.assertEqual(json.loads(result.stderr)["status"], "error")
        return result

    def test_fail_on_eol_exits_1(self):
        self.assertEqual(self.run_sbom(cyclonedx(self.EOL)).returncode, 0)
        self.assertEqual(
            self.run_sbom(cyclonedx(self.EOL), "--fail-on-eol").returncode, 1
        )

    def test_strict_unknown_exits_2_and_takes_precedence_over_eol(self):
        document = cyclonedx(self.EOL, self.UNKNOWN)
        self.assertEqual(self.run_sbom(document, "--strict-unknown").returncode, 2)
        self.assertEqual(self.run_sbom(document, "--fail-on-eol").returncode, 1)
        self.assertEqual(
            self.run_sbom(document, "--fail-on-eol", "--strict-unknown").returncode, 2
        )

    def test_empty_or_unrecognised_sbom_exits_3(self):
        for document in [
            {},
            cyclonedx(),
            {"spdxVersion": "SPDX-2.3", "packages": []},
            {"artifacts": [], "components": [self.EOL]},
            {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": []},
            "not json",
        ]:
            self.assertEqual(
                self.run_sbom(document, "--fail-on-eol").returncode, 3, document
            )
        # A format marker decides the inventory; an empty artifacts list does not
        # shadow CycloneDX components, and metadata.component is assessed.
        self.assertEqual(
            self.run_sbom(cyclonedx(self.EOL, artifacts=[]), "--fail-on-eol").returncode,
            1,
        )
        metadata = {"bomFormat": "CycloneDX", "metadata": {"component": self.EOL}}
        self.assertEqual(self.run_sbom(metadata, "--fail-on-eol").returncode, 1)

    def test_deep_nesting_exits_3(self):
        self.assertEqual(
            self.run_sbom(nested(1000, self.EOL), "--fail-on-eol").returncode, 3
        )
        # Deep enough to exhaust the JSON decoder's recursion limit.
        depth = 200000
        document = (
            '{"bomFormat":"CycloneDX","components":['
            + '{"components":[' * depth
            + "]}" * depth
            + "]}"
        )
        self.assertEqual(self.run_sbom(document, "--fail-on-eol").returncode, 3)

    def test_malformed_cpes_field_keeps_other_results(self):
        result = self.run_sbom(
            cyclonedx(
                {"name": "number", "cpes": 5},
                {"name": "string", "cpes": LUCENE_CPE},
                self.EOL,
            ),
            "--fail-on-eol",
        )
        self.assertEqual(result.returncode, 1)
        packages = json.loads(result.stdout)["packages"]
        self.assertEqual(
            [p.get("coverage") for p in packages[:2]], ["invalid_identifier"] * 2
        )
        self.assertEqual(packages[2]["status"], "eol")

    def run_main(self, *arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        argv = sys.argv
        sys.argv = ["query.py", *arguments]
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = query.main()
        finally:
            sys.argv = argv
        return code, stderr.getvalue()

    def test_oversized_sbom_and_unexpected_errors_exit_3(self):
        file = self.dir / "sbom.json"
        file.write_text(json.dumps(cyclonedx(self.EOL)))
        arguments = ["--db", str(self.dir / "knowledge.db"), "sbom", str(file)]
        original = query.MAX_SBOM_BYTES
        query.MAX_SBOM_BYTES = 16
        try:
            code, stderr = self.run_main(*arguments, "--fail-on-eol")
        finally:
            query.MAX_SBOM_BYTES = original
        self.assertEqual(code, 3)
        self.assertIn("byte input limit", json.loads(stderr)["error"])
        sbom = Database.sbom

        def explode(*args, **kwargs):
            raise RecursionError("maximum recursion depth exceeded")

        Database.sbom = explode
        try:
            code, stderr = self.run_main(*arguments, "--fail-on-eol")
        finally:
            Database.sbom = sbom
        self.assertEqual(code, 3)
        self.assertEqual(json.loads(stderr)["status"], "error")
