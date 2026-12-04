import email.message
import io
import os
import pathlib
import socket
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
import urllib.response
from unittest.mock import patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))
import collect
from collect import (
    Collector,
    SafeRedirectHandler,
    UnsafeSource,
    check_public_host,
    collect_policy_alternatives,
    policy_slug,
)

TOKEN = "ghp_secretvalue123"


class Response(io.BytesIO):
    status = 200
    url = "https://example.invalid/policy"
    headers = {}


class Opener:
    """A fake opener: returns or raises the queued items in order."""

    def __init__(self, *items, repeat=False):
        self.items = list(items)
        self.repeat = repeat
        self.requests = []

    @property
    def call_count(self):
        return len(self.requests)

    def open(self, req, timeout=None):
        self.requests.append(req)
        item = self.items[0] if self.repeat else self.items.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def http_error(url, code, headers):
    message = email.message.Message()
    for k, v in headers.items():
        message[k] = v
    return urllib.error.HTTPError(url, code, "error", message, None)


class FakeHTTPS(urllib.request.BaseHandler):
    """Serves canned responses (including redirects) for https and http URLs."""

    handler_order = 100

    def __init__(self, routes):
        self.routes = routes
        self.seen = []

    def _serve(self, req):
        self.seen.append((req.full_url, dict(req.header_items())))
        code, headers, body = self.routes[req.full_url]
        message = email.message.Message()
        for k, v in headers.items():
            message[k] = v
        response = urllib.response.addinfourl(
            io.BytesIO(body), message, req.full_url, code
        )
        response.msg = "OK" if code == 200 else "Redirect"
        return response

    https_open = _serve
    http_open = _serve


class CollectionTests(unittest.TestCase):
    def test_host_pacing_and_identification(self):
        opener = Opener(Response(b"a"), Response(b"b"))
        with tempfile.TemporaryDirectory() as path, patch(
            "collect.time.monotonic", return_value=10
        ), patch("collect.time.sleep") as pause:
            c = Collector(path, host_intervals={"example.invalid": 1.1}, opener=opener)
            c.get("a", "https://example.invalid/a")
            c.get("b", "https://example.invalid/b")
            self.assertAlmostEqual(pause.call_args.args[0], 1.1)
            self.assertIn(
                "github.com/glnewton/xeol-maintained",
                opener.requests[-1].get_header("User-agent"),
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
        opener = Opener(Response(b"publisher policy"))
        with tempfile.TemporaryDirectory() as directory:
            collector = Collector(directory, opener=opener)
            collector.records["policies/wordpress.body"] = {
                "name": "policies/wordpress.body",
                "error": "HTTP 403",
                "status": 403,
            }
            collect_policy_alternatives(collector)
            self.assertEqual(opener.call_count, 1)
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
        opener = Opener(failure, Response(b"policy"))
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get("policy.json", failure.url)
            self.assertEqual(opener.call_count, 2)
            self.assertNotIn("error", result)
            self.assertEqual([r["status"] for r in result["attempts"]], [429, 200])
            self.assertEqual(
                (pathlib.Path(directory) / "policy.json").read_bytes(), b"policy"
            )

    def test_permanent_failure_is_not_retried(self):
        failure = urllib.error.HTTPError(
            "https://example.invalid/x", 404, "missing", {}, None
        )
        opener = Opener(failure, repeat=True)
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get("policy", failure.url)
            self.assertEqual(opener.call_count, 1)
            self.assertIn("error", result)
            self.assertFalse((pathlib.Path(directory) / "policy").exists())

    def test_long_retry_after_is_recorded_without_retrying_early(self):
        failure = urllib.error.HTTPError(
            "https://example.invalid/x", 503, "busy", {"Retry-After": "90"}, None
        )
        opener = Opener(failure, repeat=True)
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.time.sleep"
        ) as sleep:
            result = Collector(directory, opener=opener).get("policy", failure.url)
            self.assertEqual(opener.call_count, 1)
            self.assertEqual(result["retry_after_seconds"], 90)
            sleep.assert_not_called()

    def test_oversize_source_leaves_no_payload(self):
        opener = Opener(Response(b"oversize"))
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get(
                "policy", Response.url, limit=2
            )
            self.assertEqual(opener.call_count, 1)
            self.assertIn("size limit", result["error"])
            self.assertNotIn("sha256", result)
            self.assertNotIn("status", result)
            self.assertEqual(os.listdir(directory), [])

    def test_streamed_download_hashes_exact_bytes_at_the_limit(self):
        body = b"x" * (collect.CHUNK * 2 + 7)
        opener = Opener(Response(body))
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get(
                "big", Response.url, limit=len(body)
            )
            import hashlib

            self.assertEqual(result["sha256"], hashlib.sha256(body).hexdigest())
            self.assertEqual(result["bytes"], len(body))
            self.assertEqual(os.listdir(directory), ["big"])

    def test_deadline_stops_a_slow_download_without_retry(self):
        opener = Opener(Response(b"x" * 10), repeat=True)
        clock = iter([0, 0, 0, 0, 1000, 1000, 1000, 1000])
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.time.monotonic", side_effect=lambda: next(clock, 1000)
        ):
            result = Collector(directory, opener=opener).get(
                "slow", Response.url, deadline=5
            )
            self.assertIn("deadline", result["error"])
            self.assertEqual(opener.call_count, 1)
            self.assertEqual(os.listdir(directory), [])

    def test_failed_write_records_error_and_no_success_status(self):
        opener = Opener(Response(b"payload"))
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.os.replace", side_effect=OSError("disk full")
        ):
            result = Collector(directory, opener=opener).get("policy", Response.url)
            self.assertIn("disk full", result["error"])
            self.assertNotIn("status", result)
            self.assertNotIn("sha256", result)
            self.assertEqual(os.listdir(directory), [])

    def test_unsafe_filename_does_not_abort_the_batch(self):
        opener = Opener(Response(b"ok"), repeat=True)
        with tempfile.TemporaryDirectory() as directory:
            c = Collector(pathlib.Path(directory) / "snap", opener=opener)
            c.parallel(
                [
                    ("../escape", Response.url),
                    ("good", Response.url),
                    (None, Response.url),
                ]
            )
            self.assertIn("escapes", c.records["../escape"]["error"])
            self.assertEqual(c.records["good"]["status"], 200)
            self.assertIn("error", c.records[None])
            self.assertEqual(opener.call_count, 1)

    def test_policy_slugs_are_sanitised(self):
        self.assertEqual(policy_slug("Amazon CDK"), "amazon-cdk")
        self.assertEqual(policy_slug("go.dev_1"), "go.dev_1")
        self.assertIsNone(policy_slug("../.."))
        self.assertIsNone(policy_slug(""))
        self.assertEqual(policy_slug("../etc/passwd"), "etc-passwd")

    def test_non_https_final_url_is_rejected(self):
        response = Response(b"downgraded")
        response.url = "http://example.invalid/policy"
        opener = Opener(response)
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get("policy", Response.url)
            self.assertIn("non-HTTPS", result["error"])
            self.assertNotIn("sha256", result)
            self.assertFalse((pathlib.Path(directory) / "policy").exists())

    def test_redirect_to_http_is_refused_end_to_end(self):
        fake = FakeHTTPS(
            {
                "https://example.invalid/a": (
                    302,
                    {"Location": "http://example.invalid/b"},
                    b"",
                ),
                "http://example.invalid/b": (200, {}, b"plain"),
            }
        )
        opener = urllib.request.build_opener(SafeRedirectHandler, fake)
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get(
                "a", "https://example.invalid/a"
            )
            self.assertIn("non-HTTPS", result["error"])
            self.assertEqual([u for u, _ in fake.seen], ["https://example.invalid/a"])
            self.assertEqual(result["attempts"][0]["number"], 1)
            self.assertEqual(len(result["attempts"]), 1)

    def test_https_redirect_records_final_url(self):
        fake = FakeHTTPS(
            {
                "https://example.invalid/a": (
                    301,
                    {"Location": "https://mirror.invalid/b"},
                    b"",
                ),
                "https://mirror.invalid/b": (200, {}, b"moved"),
            }
        )
        opener = urllib.request.build_opener(SafeRedirectHandler, fake)
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get(
                "a", "https://example.invalid/a"
            )
            self.assertEqual(result["final_url"], "https://mirror.invalid/b")
            self.assertEqual(result["status"], 200)

    def test_initial_non_https_url_is_rejected(self):
        opener = Opener(Response(b"x"))
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get(
                "a", "http://example.invalid/a"
            )
            self.assertIn("non-HTTPS", result["error"])
            self.assertEqual(opener.call_count, 0)


def addresses(*ips):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443)) for ip in ips]


class PublicHostTests(unittest.TestCase):
    def test_literal_and_local_hosts_are_rejected(self):
        for url in [
            "https://127.0.0.1/x",
            "https://[::1]/x",
            "https://10.0.0.1/x",
            "https://8.8.8.8/x",
            "https://localhost/x",
            "https://api.localhost/x",
            "https://2130706433/x",
            "https://0x7f000001/x",
            "http://example.com/x",
        ]:
            with self.assertRaises(UnsafeSource, msg=url):
                check_public_host(url)

    def test_names_resolving_to_private_addresses_are_rejected(self):
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "0.0.0.0"]:
            with patch("collect.socket.getaddrinfo", return_value=addresses(ip)):
                with self.assertRaises(UnsafeSource, msg=ip):
                    check_public_host("https://policy.example.com/x")
        with patch(
            "collect.socket.getaddrinfo",
            return_value=[(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 443, 0, 0))],
        ):
            with self.assertRaises(UnsafeSource):
                check_public_host("https://policy.example.com/x")

    def test_public_name_is_accepted(self):
        with patch(
            "collect.socket.getaddrinfo", return_value=addresses("93.184.216.34")
        ):
            check_public_host("https://policy.example.com/x")

    def test_unresolvable_host_without_proxy_is_rejected(self):
        with patch(
            "collect.socket.getaddrinfo", side_effect=socket.gaierror("nope")
        ), patch("collect.urllib.request.getproxies", return_value={}):
            with self.assertRaises(UnsafeSource):
                check_public_host("https://policy.example.com/x")

    def test_public_only_request_is_not_fetched_for_private_host(self):
        opener = Opener(Response(b"x"))
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.socket.getaddrinfo", return_value=addresses("10.0.0.5")
        ):
            c = Collector(directory, opener=opener)
            c.parallel(
                [
                    (
                        "policies/x.body",
                        "https://internal.example.com/",
                        False,
                        1024,
                        {"public_only": True},
                    )
                ]
            )
            self.assertIn("non-public", c.records["policies/x.body"]["error"])
            self.assertEqual(opener.call_count, 0)

    def test_redirect_of_public_only_request_to_private_host_is_refused(self):
        req = urllib.request.Request("https://policy.example.com/")
        req.public_only = True
        fp = io.BytesIO()
        with patch("collect.socket.getaddrinfo", return_value=addresses("127.0.0.1")):
            with self.assertRaises(UnsafeSource):
                SafeRedirectHandler().redirect_request(
                    req, fp, 302, "Found", {}, "https://evil.example.com/"
                )
        self.assertTrue(fp.closed)


class GitHubAuthTests(unittest.TestCase):
    def test_token_is_sent_only_to_api_github_com(self):
        opener = Opener(Response(b"{}"), repeat=True)
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"GITHUB_TOKEN": TOKEN}, clear=False
        ):
            c = Collector(directory, opener=opener)
            c.get("gh.json", "https://api.github.com/repos/a/b")
            for url in [
                "https://raw.githubusercontent.com/a/b/main/x",
                "https://api.github.com.evil.example/x",
                "https://github.com/a/b",
                "https://api.github.com:8443/x",
            ]:
                c.get("other", url)
            first, *others = opener.requests
            self.assertEqual(first.get_header("Authorization"), "Bearer " + TOKEN)
            self.assertEqual(first.get_header("X-github-api-version"), "2022-11-28")
            self.assertIn("Authorization", first.unredirected_hdrs)
            for req in others:
                self.assertIsNone(req.get_header("Authorization"), req.full_url)
                self.assertIsNone(req.get_header("X-github-api-version"))

    def test_gh_token_fallback_and_absent_token(self):
        opener = Opener(Response(b"{}"), repeat=True)
        env = {k: v for k, v in os.environ.items() if k not in ("GITHUB_TOKEN", "GH_TOKEN")}
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ, dict(env, GH_TOKEN=TOKEN), clear=True):
                Collector(directory, opener=opener).get("a", "https://api.github.com/x")
            with patch.dict(os.environ, env, clear=True):
                Collector(directory, opener=opener).get("b", "https://api.github.com/x")
            self.assertEqual(
                opener.requests[0].get_header("Authorization"), "Bearer " + TOKEN
            )
            self.assertIsNone(opener.requests[1].get_header("Authorization"))

    def test_token_is_stripped_on_cross_host_redirect(self):
        fake = FakeHTTPS(
            {
                "https://api.github.com/repos/a/b": (
                    301,
                    {"Location": "https://elsewhere.example/b"},
                    b"",
                ),
                "https://elsewhere.example/b": (200, {}, b"{}"),
            }
        )
        opener = urllib.request.build_opener(SafeRedirectHandler, fake)
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"GITHUB_TOKEN": TOKEN}
        ):
            result = Collector(directory, opener=opener).get(
                "repo.json", "https://api.github.com/repos/a/b"
            )
            self.assertEqual(result["status"], 200)
            (first_url, first_headers), (second_url, second_headers) = fake.seen
            self.assertEqual(first_headers.get("Authorization"), "Bearer " + TOKEN)
            self.assertNotIn("Authorization", second_headers)
            self.assertNotIn(TOKEN, repr(second_headers))

    def test_rate_limit_waits_until_reset_then_succeeds(self):
        reset = str(int(time.time()) + 5)
        failure = http_error(
            "https://api.github.com/repos/a/b",
            403,
            {"x-ratelimit-remaining": "0", "x-ratelimit-reset": reset},
        )
        opener = Opener(failure, Response(b"{}"))
        with tempfile.TemporaryDirectory() as directory, patch(
            "collect.time.sleep"
        ) as sleep:
            result = Collector(directory, opener=opener).get(
                "repo.json", "https://api.github.com/repos/a/b"
            )
            self.assertNotIn("error", result)
            self.assertEqual([a["status"] for a in result["attempts"]], [403, 200])
            self.assertTrue(result["attempts"][0]["rate_limited"])
            self.assertGreater(sleep.call_args.args[0], 3)
            self.assertLessEqual(sleep.call_args.args[0], 7)

    def test_rate_limit_beyond_cap_fails_clearly_and_never_leaks_token(self):
        reset = str(int(time.time()) + 3600)
        failure = http_error(
            "https://api.github.com/repos/a/b",
            403,
            {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset},
        )
        opener = Opener(failure, repeat=True)
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"GITHUB_TOKEN": TOKEN}
        ), patch("collect.time.sleep") as sleep:
            c = Collector(directory, opener=opener)
            result = c.get("repo.json", "https://api.github.com/repos/a/b")
            c.save()
            self.assertEqual(opener.call_count, 1)
            self.assertIn("rate limit exhausted", result["error"])
            self.assertIn("wait cap", result["error"])
            sleep.assert_not_called()
            self.assertNotIn(TOKEN, (pathlib.Path(directory) / "manifest.json").read_text())

    def test_plain_403_is_not_retried(self):
        failure = http_error("https://api.github.com/x", 403, {"x-ratelimit-remaining": "12"})
        opener = Opener(failure, repeat=True)
        with tempfile.TemporaryDirectory() as directory:
            result = Collector(directory, opener=opener).get("x", "https://api.github.com/x")
            self.assertEqual(opener.call_count, 1)
            self.assertEqual(result["status"], 403)

    def test_errors_redact_the_token(self):
        opener = Opener(ValueError("boom " + TOKEN), repeat=True)
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            os.environ, {"GITHUB_TOKEN": TOKEN}
        ):
            result = Collector(directory, opener=opener).get("x", "https://api.github.com/x")
            self.assertNotIn(TOKEN, repr(result))
            self.assertIn("[redacted]", result["error"])


if __name__ == "__main__":
    unittest.main()


class PublicPeerTests(unittest.TestCase):
    """The connected peer is checked, not only the earlier DNS answer."""

    def connect_to(self, peer, tunnel=None):
        import collect as module

        class Socket:
            closed = False

            def getpeername(self):
                return (peer, 443)

            def close(self):
                self.closed = True

        connection = module.PublicPeerHTTPSConnection("example.org")
        if tunnel:
            connection.set_tunnel(tunnel)
        sock = Socket()

        def fake_connect(self):
            self.sock = sock

        with patch("http.client.HTTPSConnection.connect", fake_connect):
            try:
                connection.connect()
            except module.UnsafeSource:
                return False, sock.closed
        return True, sock.closed

    def test_private_peer_is_refused_after_connect(self):
        for peer in ["127.0.0.1", "10.0.0.5", "169.254.169.254", "::ffff:192.168.1.1"]:
            self.assertEqual(self.connect_to(peer), (False, True), peer)

    def test_public_peer_and_proxy_tunnel_are_allowed(self):
        self.assertEqual(self.connect_to("93.184.216.34"), (True, False))
        self.assertEqual(self.connect_to("10.0.0.1", tunnel="example.org"), (True, False))

    def test_only_public_only_requests_use_the_checked_connection(self):
        import collect as module

        handler = module.PublicPeerHTTPSHandler()
        seen = []
        handler.do_open = lambda cls, req, **kw: seen.append(cls)
        plain = module.urllib.request.Request("https://example.org/")
        checked = module.urllib.request.Request("https://example.org/")
        checked.public_only = True
        with patch.object(module.urllib.request.HTTPSHandler, "https_open", lambda s, r: seen.append("default")):
            handler.https_open(plain)
        handler.https_open(checked)
        self.assertEqual(seen, ["default", module.PublicPeerHTTPSConnection])
