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


def reference_sha(release, name):
    """Compare original decoded bytes even when only compressed handoffs exist."""
    release = pathlib.Path(release)
    if name not in [
        *OUTPUTS,
        "package-evidence.db",
        "mapping-evidence.db",
        "mapping-evidence.json",
    ]:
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


def extract(source, destination, prefix=None):
    """Extract regular files into a fresh tree; reject links and duplicates."""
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
            seen.add(name)
            total += member.size
            if member.size < 0 or member.size > 5 * 1024**3 or total > 12 * 1024**3:
                raise ValueError("retained archive exceeds extraction bound")
            path.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as stream, path.open("xb") as output:
                while chunk := stream.read(1024 * 1024):
                    output.write(chunk)
            path.chmod(0o755 if member.mode & 0o111 else 0o644)


def restore(evidence, destination, compare_to=None):
    evidence, destination = map(
        lambda p: pathlib.Path(p).resolve(), (evidence, destination)
    )
    destination.mkdir(parents=True, exist_ok=False)
    extract(evidence, destination)
    context = json.loads((destination / "build-context.json").read_text())
    for name, detail in context["input_files"].items():
        if sha(destination / relative_path(name)) != detail["sha256"]:
            raise ValueError("retained input hash mismatch: " + name)
    extract(destination / "source-code.tar.gz", destination, "xeol-maintained/")
    for name, checksum in context["code_files"].items():
        if sha(destination / relative_path(name)) != checksum:
            raise ValueError("retained code hash mismatch: " + name)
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
    command = [
        sys.executable,
        str(destination / "src/refresh.py"),
        "--sources",
        str(source),
        "--out",
        str(release),
    ]
    if not (destination / "bin/xeol").is_file():
        command.append("--data-only")
    environment = dict(os.environ)
    # No source download is needed. Make accidental proxy-aware HTTP access fail.
    for key in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "all_proxy",
    ]:
        environment[key] = "http://127.0.0.1:9"
    environment.update(NO_PROXY="", no_proxy="", PYTHONHASHSEED="91")
    subprocess.run(command, cwd=destination, env=environment, check=True)
    outputs = {}
    names = list(OUTPUTS)
    for name in ("package-evidence.db", "mapping-evidence.db", "mapping-evidence.json"):
        if (release / name).exists() or (
            compare_to and (pathlib.Path(compare_to) / name).exists()
        ):
            names.append(name)
    for name in names:
        checksum = sha(release / name)
        entry = {"sha256": checksum}
        if compare_to:
            entry["expected_sha256"] = reference_sha(compare_to, name)
            entry["identical"] = checksum == entry["expected_sha256"]
        outputs[name] = entry
    proof = {
        "evidence_sha256": sha(evidence),
        "retained_source_revision": context.get("source_revision"),
        "verified_code_files": len(context["code_files"]),
        "verified_input_files": len(context["input_files"]),
        "restored_release": str(release),
        "outputs": outputs,
        "all_compared_outputs_identical": (
            all(v.get("identical", False) for v in outputs.values())
            if compare_to
            else None
        ),
        "network_note": "Retained inputs used; proxy-aware HTTP blocked. This is not OS-level network isolation.",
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
    args = parser.parse_args()
    print(json.dumps(restore(args.evidence, args.out, args.compare_to), indent=2))
