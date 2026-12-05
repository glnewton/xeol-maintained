import datetime
import io
import json
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
import adapters
import freshness
import refresh
import registry

BASE_ARCHIVE_SHA = "0d2459c42e021d90560f00ef3dfe07f6d72d17d979b944a26690ef14a45cdae1"


class MicrosoftLinkTests(unittest.TestCase):
    def test_link_stops_at_quotes_and_brackets(self):
        page = (
            '<a href="https://download.microsoft.com/download/1/2/Lifecycle.xlsx">x</a>'
            "(https://download.microsoft.com/other.xlsx)"
        )
        self.assertEqual(
            refresh.microsoft_download(page),
            "https://download.microsoft.com/download/1/2/Lifecycle.xlsx",
        )

    def test_lookalike_hosts_are_rejected(self):
        for page in [
            '"https://downloadXmicrosoft.com/a.xlsx"',
            '"https://download.microsoft.com.evil.example/a.xlsx"',
            '"https://download.microsoft.com"/a.xlsx',
            "no link",
        ]:
            with self.assertRaises(ValueError, msg=page):
                refresh.microsoft_download(page)


def pointer(stamp):
    return {"release": "releases/x", "source_generated_at": stamp}


class PointerTests(unittest.TestCase):
    def test_pointer_is_written_and_may_repeat_the_same_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            refresh.advance_pointer(root, pointer("2026-12-01T00:00:00Z"))
            refresh.advance_pointer(root, pointer("2026-12-01T00:00:00+00:00"))
            refresh.advance_pointer(root, pointer("2026-12-02T00:00:00Z"))
            self.assertEqual(
                json.loads((root / "latest.json").read_text())["source_generated_at"],
                "2026-12-02T00:00:00Z",
            )
            self.assertEqual([p.name for p in root.iterdir()], ["latest.json"])

    def test_pointer_refuses_older_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            refresh.advance_pointer(root, pointer("2026-12-02T00:00:00Z"))
            with self.assertRaisesRegex(RuntimeError, "backwards"):
                refresh.advance_pointer(root, pointer("2026-11-30T00:00:00Z"))
            self.assertIn(
                "2026-12-02", (root / "latest.json").read_text()
            )

    def test_unparseable_timestamp_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            refresh.advance_pointer(root, pointer("2026-12-02T00:00:00Z"))
            with self.assertRaisesRegex(ValueError, "time-zone-aware"):
                refresh.advance_pointer(root, pointer("2026-12-03"))

    def test_failed_write_keeps_previous_pointer_and_no_temp(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            refresh.advance_pointer(root, pointer("2026-12-01T00:00:00Z"))
            with patch("refresh.os.replace", side_effect=OSError("crash")):
                with self.assertRaises(OSError):
                    refresh.advance_pointer(root, pointer("2026-12-02T00:00:00Z"))
            self.assertEqual([p.name for p in root.iterdir()], ["latest.json"])
            self.assertIn("2026-12-01", (root / "latest.json").read_text())


def baseline_archive(path, members):
    with tarfile.open(path, "w:gz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))


class FakeCollector:
    members = {}

    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.path.mkdir(parents=True, exist_ok=True)

    def get(self, name, url, required=False):
        baseline_archive(self.path / name, self.members)
        return {"sha256": BASE_ARCHIVE_SHA}


class BaselineTests(unittest.TestCase):
    def test_extraction_publishes_database_last_and_atomically(self):
        FakeCollector.members = {
            "db/xeol.db": b"database",
            "db/metadata.json": b"{}",
        }
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.Collector", FakeCollector
        ):
            root = pathlib.Path(directory)
            path = refresh.baseline(root)
            self.assertEqual(path.read_bytes(), b"database")
            self.assertEqual(
                sorted(p.name for p in path.parent.iterdir()),
                ["baseline.tar.gz", "metadata.json", "xeol.db"],
            )

    def test_incomplete_archive_leaves_no_database(self):
        FakeCollector.members = {"db/xeol.db": b"database"}
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.Collector", FakeCollector
        ):
            root = pathlib.Path(directory)
            with self.assertRaises(StopIteration):
                refresh.baseline(root)
            self.assertFalse((root / "data/base/xeol.db").exists())


def git(root, *args):
    subprocess.run(
        ["git", "-C", str(root), *args],
        check=True,
        capture_output=True,
        env=dict(
            os.environ,
            GIT_AUTHOR_NAME="t",
            GIT_AUTHOR_EMAIL="t@example.invalid",
            GIT_COMMITTER_NAME="t",
            GIT_COMMITTER_EMAIL="t@example.invalid",
        ),
    )


class PreflightTests(unittest.TestCase):
    def test_dirty_tree_fails_before_collection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            git(root, "init", "-q")
            (root / "file.txt").write_text("x")
            with self.assertRaisesRegex(ValueError, "Commit code changes"):
                refresh.preflight(root)
            git(root, "add", "file.txt")
            git(root, "commit", "-q", "-m", "x")
            refresh.preflight(root)

    def test_existing_base_requires_retained_archive(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            (root / "data/base").mkdir(parents=True)
            (root / "data/base/xeol.db").write_bytes(b"db")
            (root / "historical-target.json").write_text(
                json.dumps({"actual_foundation": {"archive_sha256": "0" * 64}})
            )
            with self.assertRaisesRegex(ValueError, "baseline.tar.gz"):
                refresh.preflight(root)
            (root / "data/base/baseline.tar.gz").write_bytes(b"other")
            with self.assertRaisesRegex(ValueError, "baseline.tar.gz"):
                refresh.preflight(root)

    def test_missing_stock_binary_is_reported_first(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(ValueError, "--stock-xeol"):
                refresh.preflight(pathlib.Path(directory), pathlib.Path(directory) / "nope")

    def test_run_checks_prerequisites_before_fetching(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.baseline"
        ) as fetch:
            root = pathlib.Path(directory)
            with self.assertRaisesRegex(ValueError, "--stock-xeol"):
                refresh.run(root, require_scanner=False, stock_xeol=root / "missing")
            fetch.assert_not_called()


class StockCheckTests(unittest.TestCase):
    def test_report_is_written_into_validation(self):
        report = json.dumps({"version": "0.10.8", "checks": {}})
        completed = subprocess.CompletedProcess([], 0, stdout=report, stderr="")
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.subprocess.run", return_value=completed
        ) as runner:
            release = pathlib.Path(directory)
            output = refresh.stock_check(release, release / "xeol")
            self.assertEqual(output, release / "validation/stock-xeol-v0.10.8.json")
            self.assertEqual(output.read_text(), report)
            command = runner.call_args.args[0]
            self.assertIn("--binary", command)
            self.assertEqual(command[command.index("--release") + 1], str(release))
            self.assertTrue(command[2].endswith("scripts/check-xeol-compat.py"))

    def test_failure_raises_without_report(self):
        completed = subprocess.CompletedProcess([], 1, stdout="", stderr="bad import")
        with tempfile.TemporaryDirectory() as directory, patch(
            "refresh.subprocess.run", return_value=completed
        ):
            release = pathlib.Path(directory)
            with self.assertRaisesRegex(RuntimeError, "bad import"):
                refresh.stock_check(release, release / "xeol")
            self.assertFalse((release / "validation").exists())

    def _run(self, stock_effect):
        calls = []
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = pathlib.Path(directory.name)
        source = root / "sources"
        source.mkdir()
        (source / "products-full.json").write_text('{"result": []}')
        binary = root / "stock-xeol"
        binary.write_text("")
        release = root / "releases/new"

        def built(base, src, rel):
            rel.mkdir(parents=True)
            (rel / "xeol-db.tar.gz").write_bytes(b"archive")

        summary = {"database_sha256": "d", "source_generated_at": "2026-12-01T00:00:00Z"}
        with patch("refresh.baseline", return_value=root / "base.db"), patch(
            "refresh.build", side_effect=built
        ), patch("package_release.package", return_value=summary), patch(
            "verify.validate",
            side_effect=lambda *a, **k: calls.append("validate")
            or {"passed": True, "validation_level": "data"},
        ), patch("backlog.analyze"), patch("refresh.aws_comparison.write"), patch(
            "refresh.aws_comparison.include_legacy_calendars", return_value=[]
        ), patch(
            "refresh.stock_check",
            side_effect=lambda *a: calls.append("stock") or stock_effect(*a),
        ), patch(
            "release_evidence.retain",
            side_effect=lambda *a: calls.append("retain") or {"sha256": "e"},
        ):
            try:
                result = refresh.run(root, source, release, False, binary)
            except RuntimeError as error:
                result = error
        return root, calls, result

    def test_run_orders_stock_check_between_validation_and_retention(self):
        def ok(release, binary):
            path = release / refresh.STOCK_CHECK
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("{}")
            return path

        root, calls, result = self._run(ok)
        self.assertEqual(calls, ["validate", "stock", "retain"])
        self.assertIn("stock_xeol_check_sha256", result)
        self.assertTrue((root / "latest.json").exists())

    def test_stock_failure_stops_before_pointer(self):
        def fail(release, binary):
            raise RuntimeError("stock Xeol compatibility check failed")

        root, calls, result = self._run(fail)
        self.assertIsInstance(result, RuntimeError)
        self.assertEqual(calls, ["validate", "stock"])
        self.assertFalse((root / "latest.json").exists())


def xlsx(path, rows, strings=("Product Listing Name",)):
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    shared = "".join(f"<si><t>{s}</t></si>" for s in strings)
    body = "".join(
        "<row>" + "".join(f"<c><v>{v}</v></c>" for v in row) + "</row>" for row in rows
    )
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("xl/sharedStrings.xml", f'<sst xmlns="{ns}">{shared}</sst>')
        archive.writestr(
            "xl/worksheets/sheet1.xml",
            f'<worksheet xmlns="{ns}"><sheetData>{body}</sheetData></worksheet>',
        )


class AdapterTests(unittest.TestCase):
    def test_spans_are_tolerant_and_clamped(self):
        t = adapters.Tables()
        t.feed(
            '<table><tr><td rowspan="2px">a</td><td colspan="x">b</td></tr>'
            "<tr><td>c</td></tr></table>"
        )
        self.assertEqual(t.tables, [[["a", "b"], ["a", "c"]]])
        self.assertEqual(adapters.span("999999999"), adapters.MAX_SPAN)
        self.assertEqual(adapters.span("0"), 1)
        self.assertEqual(adapters.span(None), 1)

    def test_excel_date_overflow_is_unknown(self):
        self.assertIsNone(adapters.excel_date("1e300"))
        self.assertIsNone(adapters.excel_date("99999999"))
        self.assertEqual(adapters.excel_date("45000"), "2023-03-15")

    def test_cells_without_reference_follow_previous_column(self):
        rows = [[f"Product {i}", "Edition", "", "", "", "45000"] for i in range(120)]
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "export.xlsx"
            xlsx(path, rows)
            parsed = adapters.microsoft(path)
            self.assertEqual(parsed[0]["product"], "Product 0")
            self.assertEqual(parsed[0]["edition"], "Edition")
            self.assertEqual(parsed[0]["start"], "2023-03-15")

    def test_oversized_part_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / "export.xlsx"
            xlsx(path, [["a"]])
            with zipfile.ZipFile(path) as archive:
                with self.assertRaisesRegex(ValueError, "size limit"):
                    adapters.read_part(archive, "xl/sharedStrings.xml", limit=10)
            with patch("adapters.MAX_XLSX_PART", 10):
                with self.assertRaisesRegex(ValueError, "size limit"):
                    adapters.microsoft(path)


class MiscTests(unittest.TestCase):
    def test_freshness_reason_uses_configured_limit(self):
        now = datetime.datetime(2026, 12, 10, tzinfo=datetime.timezone.utc)
        result = freshness.evaluate("2026-12-01T00:00:00Z", now=now, max_days=3)
        self.assertEqual(result["reason"], "source exceeds 3-day freshness limit")

    def test_registry_path_segments_are_encoded(self):
        self.assertEqual(
            registry.registry_url("composer", "laravel/laravel"),
            "https://repo.packagist.org/p2/laravel/laravel.json",
        )
        self.assertEqual(
            registry.registry_url("gem", "a/../b?x"),
            "https://rubygems.org/api/v1/gems/a%2F..%2Fb%3Fx.json",
        )
        self.assertEqual(
            registry.registry_url("maven", "dev.zio/zio-schema-json_2.13"),
            "https://repo.maven.apache.org/maven2/dev/zio/zio-schema-json_2.13/maven-metadata.xml",
        )
        self.assertIn("%23", registry.registry_url("cargo", "x#y"))
        self.assertIn("%3F", registry.registry_url("nuget", "x?y"))
        with self.assertRaises(ValueError):
            registry.registry_url("composer", "../x")


if __name__ == "__main__":
    unittest.main()
