import io
import os
import pathlib
import sys
import tempfile
import unittest
import urllib.error
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
from collect import Collector, collect_policy_alternatives


class Response(io.BytesIO):
    status = 200
    url = "https://example.invalid/policy"
    headers = {}


class CollectionTests(unittest.TestCase):
    def test_host_pacing_and_identification(self):
        with tempfile.TemporaryDirectory() as path, patch(
            "collect.urllib.request.urlopen",
            side_effect=[Response(b"a"), Response(b"b")],
        ) as request, patch("collect.time.monotonic", return_value=10), patch(
            "collect.time.sleep"
        ) as pause:
            c = Collector(path, host_intervals={"example.invalid": 1.1})
            c.get("a", "https://example.invalid/a")
            c.get("b", "https://example.invalid/b")
            self.assertAlmostEqual(pause.call_args.args[0], 1.1)
            self.assertIn(
                "github.com/glnewton/xeol-maintained",
                request.call_args.args[0].get_header("User-agent"),
            )

    def test_manifest_update_does_not_modify_a_linked_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            original = root / "retained-manifest.json"
            original.write_text("[]")
            collector = Collector(root / "new")
            os.link(original, collector.path / "manifest.json")
            collector.records["new"] = {"name": "new"}
            collector.save()
            self.assertEqual(original.read_text(), "[]")
            self.assertNotEqual((collector.path / "manifest.json").read_text(), "[]")

    def test_policy_alternative_keeps_original_failure_and_scope(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.urllib.request.urlopen", return_value=Response(b"publisher policy")
        ) as request:
            collector = Collector(directory)
            collector.records["policies/wordpress.body"] = {
                "name": "policies/wordpress.body",
                "error": "HTTP 403",
                "status": 403,
            }
            collect_policy_alternatives(collector)
            self.assertEqual(request.call_count, 1)
            original = collector.records["policies/wordpress.body"]
            self.assertEqual(original["error"], "HTTP 403")
            alternate = collector.records[original["alternative_evidence"]]
            self.assertEqual(alternate["alternative_for"], original["name"])
            self.assertIn("courtesy backports", alternate["evidence_scope"])
            self.assertIn("sha256", alternate)

    def test_rate_limit_retries_and_preserves_attempts(self):
        failure = urllib.error.HTTPError(
            "https://example.invalid/policy",
            429,
            "rate limited",
            {"Retry-After": "0"},
            None,
        )
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.urllib.request.urlopen", side_effect=[failure, Response(b"policy")]
        ) as request:
            result = Collector(directory).get("policy.json", failure.url)
            self.assertEqual(request.call_count, 2)
            self.assertNotIn("error", result)
            self.assertEqual([r["status"] for r in result["attempts"]], [429, 200])
            self.assertEqual(
                (pathlib.Path(directory) / "policy.json").read_bytes(), b"policy"
            )

    def test_permanent_failure_is_not_retried(self):
        failure = urllib.error.HTTPError(
            "https://example.invalid/x", 404, "missing", {}, None
        )
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.urllib.request.urlopen", side_effect=failure
        ) as request:
            result = Collector(directory).get("policy", failure.url)
            self.assertEqual(request.call_count, 1)
            self.assertIn("error", result)
            self.assertFalse((pathlib.Path(directory) / "policy").exists())

    def test_long_retry_after_is_recorded_without_retrying_early(self):
        failure = urllib.error.HTTPError(
            "https://example.invalid/x", 503, "busy", {"Retry-After": "90"}, None
        )
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.urllib.request.urlopen", side_effect=failure
        ) as request, patch("collect.time.sleep") as sleep:
            result = Collector(directory).get("policy", failure.url)
            self.assertEqual(request.call_count, 1)
            self.assertEqual(result["retry_after_seconds"], 90)
            sleep.assert_not_called()

    def test_oversize_source_leaves_no_payload(self):
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.urllib.request.urlopen", return_value=Response(b"oversize")
        ) as request:
            result = Collector(directory).get("policy", Response.url, limit=2)
            self.assertEqual(request.call_count, 1)
            self.assertIn("size limit", result["error"])
            self.assertNotIn("sha256", result)
            self.assertFalse((pathlib.Path(directory) / "policy").exists())
