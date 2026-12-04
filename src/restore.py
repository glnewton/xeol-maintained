"""Restore retained release inputs, rebuild, and optionally compare output hashes."""

import argparse
import gzip
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tarfile

from core import sha

OUTPUTS = ["knowledge.db", "1/xeol.db", "knowledge.db.gz", "xeol-db.tar.gz"]
SUPPLEMENT_OUTPUTS = (
    "package-evidence.db",
    "package-evidence-inputs.tar.gz",
    "mapping-evidence.db",
    "mapping-evidence.json",
)


def reference_sha(release, name):
    """Compare original decoded bytes even when only compressed handoffs exist."""
    release = pathlib.Path(release)
    if name not in [*OUTPUTS, *SUPPLEMENT_OUTPUTS]:
        raise ValueError("unknown release output")
    path = release / name
    if path.is_file():
        digest = sha(path)
    elif name == "knowledge.db":
        with gzip.open(release / "knowledge.db.gz", "rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
    elif name == "1/xeol.db":
        with tarfile.open(release / "xeol-db.tar.gz") as archive:
            matches = [
                m for m in archive if pathlib.PurePosixPath(m.name).name == "xeol.db"
            ]
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError(
                    "reference scanner archive has ambiguous or invalid database"
                )
            with archive.extractfile(matches[0]) as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
    else:
        raise FileNotFoundError(path)
    summary = release / "summary.json"
    if summary.is_file():
        keys = {
            "knowledge.db": "knowledge_database_sha256",
            "1/xeol.db": "database_sha256",
            "knowledge.db.gz": "knowledge_compressed_sha256",
            "xeol-db.tar.gz": "archive_sha256",
            "package-evidence.db": "package_evidence_sha256",
            "package-evidence-inputs.tar.gz": "package_evidence_inputs_sha256",
            "mapping-evidence.db": "mapping_evidence_sha256",
            "mapping-evidence.json": "mapping_input_sha256",
        }
        expected = json.loads(summary.read_text()).get(keys[name])
        if expected and digest != expected:
            raise ValueError("reference output differs from release summary: " + name)
    return digest


def relative_path(name):
    path = pathlib.PurePosixPath(name)
    if path.is_absolute() or ".." in path.parts or not path.parts:
        raise ValueError("unsafe retained path: " + name)
    return pathlib.Path(*path.parts)


HEX64 = frozenset("0123456789abcdef")
# Files written into the evidence archive after build-context.json is recorded.
EVIDENCE_EXTRAS = frozenset({"build-context.json", "RESTORE.txt"})
# Explicit, minimal environment for the rebuild child. PYTHON* variables are
# ignored by -I; proxies point at a closed port so accidental HTTP fails.
CHILD_ENV_PASSTHROUGH = ("PATH", "LANG", "LC_ALL", "TZ", "TMPDIR", "SOURCE_DATE_EPOCH")
CHILD_LAUNCHER = (
    "import runpy, sys; src = sys.argv[1]; sys.path.insert(0, src); "
    "sys.argv = sys.argv[2:]; runpy.run_path(sys.argv[0], run_name='__main__')"
)


def checksum_value(value, label):
    if (
        not isinstance(value, str)
        or len(value) != 64
        or not set(value.lower()) <= HEX64
    ):
        raise ValueError(label + " must be a 64-character hexadecimal SHA-256")
    return value.lower()


def trust_anchor(evidence, expected_sha256=None, pointer=None, insecure=False):
    """Resolve an expected bundle hash from outside the bundle and verify it.

    The bundle's own build-context.json can only prove internal consistency, so
    an externally supplied hash (directly or via latest.json) is mandatory
    unless the caller explicitly opts into an unverified local experiment.
    """
    anchors = {}
    if expected_sha256 is not None:
        anchors["expected_evidence_sha256"] = checksum_value(
            expected_sha256, "--expected-evidence-sha256"
        )
    if pointer is not None:
        data = json.loads(pathlib.Path(pointer).read_text())
        if not isinstance(data, dict) or "release_evidence_sha256" not in data:
            raise ValueError("pointer has no release_evidence_sha256")
        anchors["pointer_release_evidence_sha256"] = checksum_value(
            data["release_evidence_sha256"], "pointer release_evidence_sha256"
        )
    if len(set(anchors.values())) > 1:
        raise ValueError("supplied trust anchors disagree about the evidence hash")
    actual = sha(evidence)
    if not anchors:
        if not insecure:
            raise ValueError(
                "refusing to restore an unauthenticated bundle: pass "
                "--expected-evidence-sha256 or --pointer (or --insecure-unverified "
                "for a local experiment)"
            )
        return {
            "mode": "insecure-unverified",
            "evidence_sha256": actual,
            "note": "No external trust anchor was supplied; bundle hashes only prove internal consistency.",
        }
    expected = next(iter(anchors.values()))
    if actual != expected:
        raise ValueError(
            "evidence archive hash differs from the trusted anchor; nothing was extracted"
        )
    return {
        "mode": "pointer" if pointer is not None else "expected-sha256",
        "evidence_sha256": actual,
        "expected_evidence_sha256": expected,
        "pointer": str(pathlib.Path(pointer).resolve()) if pointer is not None else None,
    }


def read_member(source, name, limit=64 * 1024**2):
    """Read one unique regular member without extracting anything."""
    with tarfile.open(source) as archive:
        matches = [m for m in archive if m.name == name]
        if len(matches) != 1 or not matches[0].isfile() or matches[0].size > limit:
            raise ValueError("evidence archive needs exactly one regular " + name)
        with archive.extractfile(matches[0]) as stream:
            return stream.read()


def extract(source, destination, prefix=None, allowed=None):
    """Extract regular files into a fresh tree; reject links, duplicates and
    (when ``allowed`` is given) any file not listed in the trusted context."""
    seen, total = set(), 0
    with tarfile.open(source) as archive:
        for member in archive:
            name = member.name
            relative_path(name)
            if prefix:
                if not name.startswith(prefix):
                    raise ValueError("unexpected source archive prefix")
                name = name[len(prefix) :]
            path = destination / relative_path(name)
            if not member.isfile() or name in seen:
                raise ValueError("retained archive requires unique regular files")
            if allowed is not None and name not in allowed:
                raise ValueError("retained archive contains an unlisted file: " + name)
            seen.add(name)
            total += member.size
            if member.size < 0 or member.size > 5 * 1024**3 or total > 12 * 1024**3:
                raise ValueError("retained archive exceeds extraction bound")
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as stream, path.open("xb") as output:
                while chunk := stream.read(1024 * 1024):
                    output.write(chunk)
            path.chmod(0o755 if member.mode & 0o111 else 0o644)
    return seen


def verify_listed(destination, listed, label):
    for name, checksum in listed.items():
        path = destination / relative_path(name)
        if not path.is_file():
            raise ValueError("retained " + label + " missing: " + name)
        if sha(path) != checksum:
            raise ValueError("retained " + label + " hash mismatch: " + name)


def child_environment():
    environment = {k: os.environ[k] for k in CHILD_ENV_PASSTHROUGH if k in os.environ}
    environment.setdefault("PATH", os.defpath)
    environment["HOME"] = os.devnull
    for key in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "all_proxy",
    ]:
        environment[key] = "http://127.0.0.1:9"
    environment.update(NO_PROXY="", no_proxy="")
    return environment


def rebuild_command(destination, source, release):
    """Run the retained builder isolated from user site, PYTHON* variables and
    the working directory. -I drops the script directory from sys.path, so the
    launcher puts exactly the verified src/ tree first."""
    command = [
        sys.executable,
        "-I",
        "-c",
        CHILD_LAUNCHER,
        str(destination / "src"),
        str(destination / "src/refresh.py"),
        "--sources",
        str(source),
        "--out",
        str(release),
    ]
    if not (destination / "bin/xeol").is_file():
        command.append("--data-only")
    return command


def restore(
    evidence,
    destination,
    compare_to=None,
    expected_sha256=None,
    pointer=None,
    insecure=False,
):
    evidence, destination = map(
        lambda p: pathlib.Path(p).resolve(), (evidence, destination)
    )
    trust = trust_anchor(evidence, expected_sha256, pointer, insecure)
    context = json.loads(read_member(evidence, "build-context.json"))
    input_files = {
        name: detail["sha256"] for name, detail in context["input_files"].items()
    }
    code_files = dict(context["code_files"])
    destination.mkdir(parents=True, exist_ok=False)
    extract(evidence, destination, allowed=set(input_files) | EVIDENCE_EXTRAS)
    if json.loads((destination / "build-context.json").read_text()) != context:
        raise ValueError("extracted build context differs from the inspected copy")
    verify_listed(destination, input_files, "input")
    extracted_code = extract(
        destination / "source-code.tar.gz",
        destination,
        "xeol-maintained/",
        allowed=set(code_files),
    )
    if extracted_code != set(code_files):
        raise ValueError("retained source archive differs from recorded code files")
    verify_listed(destination, code_files, "code")
    target = json.loads((destination / "historical-target.json").read_text())[
        "actual_foundation"
    ]
    baseline = destination / "data/base/baseline.tar.gz"
    if sha(baseline) != target["archive_sha256"]:
        raise ValueError("base archive hash mismatch")
    with tarfile.open(baseline) as archive:
        for name in ["xeol.db", "metadata.json"]:
            matches = [
                m
                for m in archive.getmembers()
                if pathlib.PurePosixPath(m.name).name == name
            ]
            if len(matches) != 1 or not matches[0].isfile():
                raise ValueError("base archive has ambiguous or invalid members")
            with archive.extractfile(matches[0]) as stream, (
                baseline.parent / name
            ).open("xb") as output:
                while chunk := stream.read(1024 * 1024):
                    output.write(chunk)
    if sha(baseline.parent / "xeol.db") != target["database_sha256"]:
        raise ValueError("restored base database hash mismatch")
    source = destination / "data/sources" / relative_path(context["source_snapshot"])
    release = destination / "releases/restored"
    subprocess.run(
        rebuild_command(destination, source, release),
        cwd=destination,
        env=child_environment(),
        check=True,
    )
    outputs = {}
    names = list(OUTPUTS)
    for name in SUPPLEMENT_OUTPUTS:
        if (release / name).exists() or (
            compare_to and (pathlib.Path(compare_to) / name).exists()
        ):
            names.append(name)
    for name in names:
        path = release / name
        entry = {"sha256": sha(path) if path.is_file() else None}
        if entry["sha256"] is None:
            entry["missing"] = True
        if compare_to:
            entry["expected_sha256"] = reference_sha(compare_to, name)
            entry["identical"] = entry["sha256"] == entry["expected_sha256"]
        outputs[name] = entry
    proof = {
        "evidence_sha256": trust["evidence_sha256"],
        "trust": trust,
        "retained_source_revision": context.get("source_revision"),
        "verified_code_files": len(code_files),
        "verified_input_files": len(input_files),
        "restored_release": str(release),
        "outputs": outputs,
        "all_compared_outputs_identical": (
            all(v.get("identical", False) for v in outputs.values())
            if compare_to
            else None
        ),
        "network_note": "Retained inputs used; proxy-aware HTTP blocked. This is not OS-level network isolation.",
        "runtime_note": "Rebuild ran with python -I and a minimal environment; only the verified src/ tree is on sys.path.",
    }
    (destination / "restore-proof.json").write_text(json.dumps(proof, indent=2) + "\n")
    if compare_to and not proof["all_compared_outputs_identical"]:
        raise ValueError(
            "restored output bytes differ; inspect restore-proof.json and runtime versions"
        )
    return proof


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", required=True, type=pathlib.Path)
    parser.add_argument(
        "--out", required=True, type=pathlib.Path, help="new, absent directory"
    )
    parser.add_argument(
        "--compare-to", type=pathlib.Path, help="original release directory"
    )
    parser.add_argument(
        "--expected-evidence-sha256",
        metavar="HEX",
        help="trusted SHA-256 of the evidence archive, obtained outside the bundle",
    )
    parser.add_argument(
        "--pointer",
        type=pathlib.Path,
        help="trusted latest.json whose release_evidence_sha256 anchors the bundle",
    )
    parser.add_argument(
        "--insecure-unverified",
        action="store_true",
        help="local experiment only: restore without an external trust anchor (recorded in restore-proof.json)",
    )
    args = parser.parse_args()
    print(
        json.dumps(
            restore(
                args.evidence,
                args.out,
                args.compare_to,
                args.expected_evidence_sha256,
                args.pointer,
                args.insecure_unverified,
            ),
            indent=2,
        )
    )
