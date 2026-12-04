"""Exercise a release with an official Xeol v0.10.8 binary and isolated caches."""

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Thread

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from core import sha
from xeol_listing import listing


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


@contextmanager
def serve(directory):
    with ThreadingHTTPServer(
        ("127.0.0.1", 0), partial(Handler, directory=directory)
    ) as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()


def check(binary, release):
    binary, release = binary.resolve(), release.resolve()
    archive = release / "xeol-db.tar.gz"
    expected = json.loads((release / "summary.json").read_text())["database_sha256"]
    with tempfile.TemporaryDirectory(prefix="xeol-upstream-check-") as directory:
        root = Path(directory)
        config = root / "xeol.yaml"
        config.write_text("{}\n")
        sbom = json.loads((ROOT / "examples/inventory.syft.json").read_text())
        fixture = root / "scan.syft.json"
        django = next(p for p in sbom["artifacts"] if p["name"] == "django")
        django.update(version="2.2.0", purl="pkg:pypi/django@2.2.0")
        thumbor = dict(
            django,
            id="example-thumbor",
            name="thumbor",
            version="7.8.0",
            purl="pkg:pypi/thumbor@7.8.0",
        )
        sbom["artifacts"] = [
            django,
            thumbor,
            next(p for p in sbom["artifacts"] if p["name"] == "caddy"),
        ]
        fixture.write_text(json.dumps(sbom))
        env = {k: v for k, v in os.environ.items() if not k.startswith("XEOL_")}
        env.update(
            XEOL_CHECK_FOR_APP_UPDATE="false",
            XEOL_DB_VALIDATE_BY_HASH_ON_START="true",
            XEOL_DB_VALIDATE_AGE="true",
            XEOL_DB_AUTO_UPDATE="false",
            XEOL_API_KEY="",
            NO_PROXY="127.0.0.1,localhost",
        )
        checks = {}

        def run(label, *args, exit_code=0, stderr_contains=None):
            result = subprocess.run(
                [str(binary), "--config", str(config), *args],
                env=env,
                text=True,
                capture_output=True,
                timeout=120,
            )
            if result.returncode != exit_code:
                raise RuntimeError(
                    f"{label} returned {result.returncode}: {result.stderr}"
                )
            if stderr_contains and stderr_contains not in result.stderr:
                raise RuntimeError(
                    f"{label} produced unexpected stderr: {result.stderr}"
                )
            checks[label] = result.returncode
            return result.stdout

        version = run("version", "version")
        if not any(
            line.split() == ["Version:", "0.10.8"] for line in version.splitlines()
        ):
            raise ValueError("expected stock Xeol v0.10.8")
        env["XEOL_DB_CACHE_DIR"] = str(root / "import-cache")
        run("import", "db", "import", str(archive))
        run("import_status", "db", "status")
        if sha(root / "import-cache/1/xeol.db") != expected:
            raise ValueError("stock import installed unexpected database bytes")
        report = json.loads(
            run(
                "scan_and_eol_exit",
                f"sbom:{fixture}",
                "-l",
                "0d",
                "-o",
                "json",
                "--fail-on-eol-found",
                exit_code=1,
            )
        )
        found = [finding["artifact"]["purl"] for finding in report["matches"]]
        if found != [django["purl"]]:
            raise ValueError(f"unexpected stock SBOM findings: {found}")

        feed = root / "feed"
        feed.mkdir()
        (feed / archive.name).symlink_to(archive)
        with serve(feed) as url:
            index = listing(release, f"{url}/{archive.name}")
            (feed / "listing.json").write_text(json.dumps(index))
            env.update(
                XEOL_DB_CACHE_DIR=str(root / "update-cache"),
                XEOL_DB_UPDATE_URL=f"{url}/listing.json",
            )
            rows = json.loads(run("list", "db", "list", "-o", "json"))
            if rows != index["available"]["1"]:
                raise ValueError("stock client returned unexpected listing entries")
            run("check_before_update", "db", "check", exit_code=100)
            run("update", "db", "update")
            run("update_status", "db", "status")
            run("check_after_update", "db", "check")

            cache = root / "update-cache/1"
            installed = {
                name: sha(cache / name) for name in ("xeol.db", "metadata.json")
            }
            if installed["xeol.db"] != expected:
                raise ValueError("stock update installed unexpected database bytes")

            entry = index["available"]["1"][0]
            entry["built"] = (
                datetime.fromisoformat(entry["built"]) + timedelta(seconds=1)
            ).isoformat()
            entry["checksum"] = "sha256:" + "0" * 64
            (feed / "listing.json").write_text(json.dumps(index))
            run("check_bad_update_available", "db", "check", exit_code=100)
            run(
                "reject_bad_update_checksum",
                "db",
                "update",
                exit_code=1,
                stderr_contains="Checksums did not match",
            )
            if any(sha(cache / name) != digest for name, digest in installed.items()):
                raise ValueError("rejected update changed the installed cache")
            run("status_after_rejected_update", "db", "status")
        return {
            "version": version.strip(),
            "binary_sha256": sha(binary),
            "database_sha256": expected,
            "checks": checks,
            "sbom_findings": found,
            "cache_hashes_preserved_after_rejected_update": installed,
        }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--release", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(check(args.binary, args.release), indent=2))
