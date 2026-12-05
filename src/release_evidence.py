"""Retain exact code, runtime, base and raw inputs needed to restore a release."""

import datetime
import gzip
import json
import pathlib
import platform
import shutil
import os
import sqlite3
import subprocess
import sys
import tarfile

from core import sha


PYTHON_AUDIT_MAX_AGE = datetime.timedelta(days=7)


def audit_reference_time(release):
    """Anchor audit age to the source snapshot so restore replays stay
    deterministic; fall back to the current time before a summary exists."""
    summary = pathlib.Path(release) / "summary.json"
    if summary.is_file():
        value = json.loads(summary.read_text()).get("source_generated_at")
        if value:
            moment = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
            if moment.tzinfo is not None:
                return moment
    return datetime.datetime.now(datetime.timezone.utc)


def check_python_audit(result, manifest_sha256, reference, now=None):
    if result.get("vendor_manifest_sha256") != manifest_sha256 or result.get(
        "findings"
    ):
        raise ValueError(
            "Python parser audit is stale for this vendor manifest or reports findings"
        )
    try:
        checked = datetime.datetime.fromisoformat(
            str(result.get("checked_at")).replace("Z", "+00:00")
        )
    except ValueError:
        checked = None
    if checked is None or checked.tzinfo is None:
        raise ValueError("Python parser audit needs a time-zone-aware checked_at")
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if checked > now + datetime.timedelta(minutes=5):
        raise ValueError("Python parser audit checked_at is in the future")
    if checked < reference - PYTHON_AUDIT_MAX_AGE:
        raise ValueError(
            "Python parser audit is older than 7 days before the release sources; rerun scripts/audit-python-vendor.py"
        )
    return checked


def git(root, *args):
    return subprocess.check_output(
        ["git", "-C", str(root), *args], text=True, stderr=subprocess.DEVNULL
    ).strip()


def archive(destination, entries):
    with destination.open("wb") as raw, gzip.GzipFile(
        filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6
    ) as compressed, tarfile.open(fileobj=compressed, mode="w") as output:
        for label, path in sorted(entries):
            if (
                path.is_symlink()
                or pathlib.PurePosixPath(label).is_absolute()
                or ".." in pathlib.PurePosixPath(label).parts
            ):
                raise ValueError(
                    "evidence entry must be a regular file at a relative archive path"
                )
            info = tarfile.TarInfo(label)
            info.size = path.stat().st_size
            info.mode = 0o755 if path.stat().st_mode & 0o111 else 0o644
            info.mtime = 0
            with path.open("rb") as stream:
                output.addfile(info, stream)


def retain(root, sources, release, scanner=None):
    root, sources, release = map(
        lambda p: pathlib.Path(p).resolve(), (root, sources, release)
    )
    revision = None
    if (root / ".git").exists():
        revision = git(root, "rev-parse", "HEAD")
        if git(root, "status", "--porcelain", "--untracked-files=normal"):
            raise ValueError(
                "Commit code changes before creating a release evidence bundle"
            )
        files = [
            root / name
            for name in git(root, "ls-files", "--", ".", ":(exclude)database").splitlines()
        ]
    else:
        files = [
            p
            for p in root.iterdir()
            if p.is_file()
            and p.name
            in [
                "LICENSE",
                "NOTICE.txt",
                "README.md",
                "CONTRIBUTING.md",
                "scanner.patch",
                "historical-target.json",
                ".gitignore",
                ".gitattributes",
            ]
        ]
        for directory in [
            "src",
            "scripts",
            "tests",
            "examples",
            "docs",
            "licenses",
            ".github",
        ]:
            files.extend(
                p
                for p in (root / directory).rglob("*")
                if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc"
            )
    code = release / "source-code.tar.gz"
    archive(code, [("xeol-maintained/" + str(p.relative_to(root)), p) for p in files])
    baseline = root / "data/base/baseline.tar.gz"
    expected = json.loads((root / "historical-target.json").read_text())[
        "actual_foundation"
    ]["archive_sha256"]
    if sha(baseline) != expected:
        raise ValueError("retained original base archive is missing or has changed")
    inputs = [("data/base/baseline.tar.gz", baseline)]
    inputs.extend(
        ("data/sources/" + sources.name + "/" + str(p.relative_to(sources)), p)
        for p in sources.rglob("*")
        if p.is_file()
    )
    inputs.append(("source-code.tar.gz", code))
    if scanner:
        inputs.append(("bin/xeol", pathlib.Path(scanner).resolve()))
    python_audit = root / "artifacts/python-dependency-audit.json"
    audit_status = {}
    if python_audit.is_file():
        check_python_audit(
            json.loads(python_audit.read_text()),
            sha(root / "src/_vendor/VENDOR.json"),
            audit_reference_time(release),
        )
        inputs.append(("artifacts/python-dependency-audit.json", python_audit))
        audit_status["python_dependency_audit"] = "retained"
    else:
        audit_status["python_dependency_audit"] = (
            "absent: scripts/audit-python-vendor.py was not run for this release"
        )
    audit = root / "artifacts/scanner-audit-context.json"
    if scanner and not audit.is_file():
        raise ValueError(
            "bin/xeol is retained but artifacts/scanner-audit-context.json is missing; "
            "run scripts/audit-scanner.sh or build with --data-only"
        )
    if scanner:
        details = json.loads(audit.read_text())
        bindings = details["files"]
        if bindings["bin/xeol"] != sha(scanner) or bindings["scanner.patch"] != sha(
            root / "scanner.patch"
        ):
            raise ValueError(
                "scanner audit context differs from release binary or patch"
            )
        inputs.append(("artifacts/scanner-audit-context.json", audit))
        for label in [
            "artifacts/scanner-source-audit.json",
            "artifacts/scanner-binary-audit.json",
        ]:
            path = root / label
            if not path.is_file() or sha(path) != bindings[label]:
                raise ValueError("scanner audit report missing or hash mismatch: " + label)
            inputs.append((label, path))
        audit_status["scanner_audit"] = "retained"
    else:
        audit_status["scanner_audit"] = "not applicable: no scanner binary retained"
    stock = release / "validation/stock-xeol-v0.10.8.json"
    if stock.is_file():
        inputs.append(("validation/stock-xeol-v0.10.8.json", stock))
        audit_status["stock_xeol_check"] = "retained"
    else:
        audit_status["stock_xeol_check"] = "not run"
    context = {
        "recorded_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_revision": revision,
        "source_code_sha256": sha(code),
        "python": sys.version,
        "sqlite": sqlite3.sqlite_version,
        "platform": platform.platform(),
        "scanner_upstream_commit": "ff0412908debe70980a59dd89faf86c9d403b6c8",
        "scanner_patch_sha256": sha(root / "scanner.patch"),
        "scanner_binary_sha256": sha(scanner) if scanner else None,
        "audits": audit_status,
        "source_snapshot": sources.name,
        "code_files": {str(p.relative_to(root)): sha(p) for p in files},
        "input_files": {
            label: {"sha256": sha(p), "bytes": p.stat().st_size}
            for label, p in sorted(inputs)
        },
        "note": "Hashes record exact retained bytes, not publisher signatures. Rebuilding with a different runtime can change output bytes.",
    }
    compiler = os.environ.get("GO_BIN") or (
        str(root / "toolchain/go1.27.4/go/bin/go")
        if (root / "toolchain/go1.27.4/go/bin/go").exists()
        else shutil.which("go")
    )
    if scanner and compiler:
        try:
            context["scanner_go_build_info"] = subprocess.check_output(
                [compiler, "version", "-m", str(scanner)],
                text=True,
                stderr=subprocess.STDOUT,
            )
        except (OSError, subprocess.CalledProcessError) as error:
            context["scanner_go_build_info_unavailable"] = str(error)
    context_path = release / "build-context.json"
    context_path.write_text(json.dumps(context, indent=2) + "\n")
    inputs.append(("build-context.json", context_path))
    recipe = release / "RESTORE.txt"
    recipe.write_text(
        "Before extracting, check this archive's SHA-256 against a hash from outside it:\n"
        "the release's latest.json release_evidence_sha256 or the published SHA256SUMS.\n"
        "src/restore.py does this with --pointer or --expected-evidence-sha256.\n"
        "Extract this evidence archive into an empty directory.\n"
        "Extract source-code.tar.gz with --strip-components=1 into that directory.\n"
        "Verify every build-context.json input_files and code_files hash before use.\n"
        "Restore data/base/xeol.db from the retained verified baseline.tar.gz using\n"
        "docs/OPERATIONS.md. No remote source download is needed.\n"
        "The optional bin/xeol is a Linux amd64 convenience build; rebuild for other platforms.\n"
        "Run Python 3.12 with the recorded SQLite runtime for byte comparison:\n"
        "  python src/refresh.py --sources data/sources/"
        + sources.name
        + ' --out "$PWD/releases/restored"\n'
        "Use --data-only if intentionally omitting the scanner; validation records the skip.\n"
        "Original compressed databases, summaries and validation are distributed alongside\n"
        "this evidence archive. Compare their hashes after restoring.\n"
    )
    inputs.append(("RESTORE.txt", recipe))
    destination = release / "release-evidence.tar.gz"
    archive(destination, inputs)
    return {
        "file": destination.name,
        "sha256": sha(destination),
        "bytes": destination.stat().st_size,
        "build_context_sha256": sha(context_path),
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parents[1]
    )
    parser.add_argument("--sources", type=pathlib.Path, required=True)
    parser.add_argument("--release", type=pathlib.Path, required=True)
    parser.add_argument("--scanner", type=pathlib.Path)
    args = parser.parse_args()
    result = retain(args.root, args.sources, args.release, args.scanner)
    (args.release / "evidence-manifest.json").write_text(
        json.dumps(result, indent=2) + "\n"
    )
    print(json.dumps(result, indent=2))
