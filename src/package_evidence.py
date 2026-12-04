"""Collect and query deps.dev package versions and OpenSSF Scorecard repository scans."""

import argparse
import collections
import contextlib
import datetime
import json
import os
import pathlib
import re
import sqlite3
import tempfile
from urllib.parse import quote, unquote

from collect import Collector
from core import parse_purl, sha
from freshness import evaluate
from registry import selected_identities


SYSTEMS = {
    "cargo": "CARGO",
    "gem": "RUBYGEMS",
    "golang": "GO",
    "maven": "MAVEN",
    "npm": "NPM",
    "nuget": "NUGET",
    "pypi": "PYPI",
}
PROVIDERS = ("depsdev", "scorecard")
PREFIXES = (*PROVIDERS, "scorecard-repositories", "scorecard-canonical")
SCORECARD_API = "https://api.scorecard.dev/projects/github.com/"
GITHUB_API = "https://api.github.com/repos/"


def coordinate(package):
    name = package["path"]
    return name.replace("/", ":", 1) if package["type"] == "maven" else name


def request_for(identity):
    p = parse_purl(identity)
    if p["identity"] != p["bare"] or p["version"]:
        return None
    kind = p["type"]
    if kind == "github":
        if not re.fullmatch(r"[a-z0-9_.-]+/[a-z0-9_.-]+", p["path"]) or any(
            part in {".", ".."} for part in p["path"].split("/")
        ):
            return None
        provider = "scorecard"
        spelling = unquote(identity.split("/", 1)[1].split("?", 1)[0].split("#", 1)[0])
        url = SCORECARD_API + spelling
    elif kind in SYSTEMS:
        provider = "depsdev"
        url = f"https://api.deps.dev/v3/systems/{SYSTEMS[kind]}/packages/" + quote(
            coordinate(p), safe=""
        )
    else:
        return None
    return f"{provider}/{quote(p['bare'], safe='')}.json", url


def requests_for(products):
    requests = {}
    for identity in sorted(selected_identities(products)):
        target = request_for(identity)
        if target:
            # A GitHub PURL is case-insensitive, but the Scorecard REST path is not.
            name, url = target
            requests.setdefault(name, url)
    return sorted(requests.items())


def verify_body(snapshot, row):
    if row.get("error") or row.get("status") != 200:
        if row.get("file") or row.get("sha256"):
            raise ValueError("failed request claims retained response: " + row["name"])
        return
    name = row["name"]
    path = (snapshot / name).resolve()
    if (
        not path.is_relative_to(snapshot.resolve())
        or row.get("file") != name
        or sha(path) != row.get("sha256")
    ):
        raise ValueError("source hash or path mismatch: " + name)


def canonical_repo(metadata, expected):
    full_name = metadata.get("full_name") if isinstance(metadata, dict) else None
    if isinstance(full_name, str) and full_name.lower() == expected:
        return full_name
    return None


def collect(collector, products):
    jobs = requests_for(products)
    collector.parallel([(name, url, False, 32 * 1024 * 1024) for name, url in jobs])
    missing = [
        (name.split("/", 1)[1], url.removeprefix(SCORECARD_API))
        for name, url in jobs
        if name.startswith("scorecard/")
        and collector.records[name].get("status") == 404
    ]
    collector.parallel(
        [
            ("scorecard-repositories/" + filename, GITHUB_API + repo)
            for filename, repo in missing
        ]
    )
    retries = []
    for filename, repo in missing:
        metadata = collector.records["scorecard-repositories/" + filename]
        if not metadata.get("sha256"):
            continue
        verify_body(collector.path, metadata)
        try:
            canonical = canonical_repo(
                json.loads((collector.path / metadata["file"]).read_bytes()),
                repo.lower(),
            )
        except ValueError:
            continue
        if canonical and canonical != repo:
            retries.append(
                ("scorecard-canonical/" + filename, SCORECARD_API + canonical)
            )
    collector.parallel(retries)
    collector.save()


def evidence_records(records):
    return sorted(
        (r for r in records if r["name"].partition("/")[0] in PREFIXES),
        key=lambda r: r["name"],
    )


SCHEMA = """
CREATE TABLE package_evidence_requests (
    id INTEGER PRIMARY KEY, identity TEXT NOT NULL UNIQUE, provider TEXT NOT NULL,
    source TEXT NOT NULL, url TEXT NOT NULL, retrieved_at TEXT NOT NULL,
    http_status INTEGER, sha256 TEXT, outcome TEXT NOT NULL, error TEXT
);
CREATE TABLE depsdev_versions (
    request_id INTEGER NOT NULL REFERENCES package_evidence_requests(id),
    version TEXT NOT NULL, published_at TEXT, is_default INTEGER, is_deprecated INTEGER,
    deprecated_reason TEXT, PRIMARY KEY(request_id, version)
) WITHOUT ROWID;
CREATE UNIQUE INDEX depsdev_default_version ON depsdev_versions(request_id) WHERE is_default=1;
CREATE TABLE scorecard_reports (
    request_id INTEGER PRIMARY KEY REFERENCES package_evidence_requests(id),
    scan_date TEXT NOT NULL, repo_commit TEXT NOT NULL, tool_version TEXT NOT NULL,
    tool_commit TEXT, score REAL, checks TEXT NOT NULL
);
"""
TABLES = ("package_evidence_requests", "depsdev_versions", "scorecard_reports")


def depsdev_versions(data, package):
    expected = {"system": SYSTEMS[package["type"]], "name": coordinate(package)}
    if data["packageKey"] != expected or not isinstance(data["versions"], list):
        raise ValueError("deps.dev package key or versions list differs from request")
    versions = {}
    defaults = 0
    for item in data["versions"]:
        key = item["versionKey"]
        version = key["version"]
        if not isinstance(version, str) or not version or version in versions:
            raise ValueError("missing or duplicate deps.dev version")
        if (
            key.get("system") != expected["system"]
            or key.get("name") != expected["name"]
        ):
            raise ValueError("deps.dev version belongs to a different package")
        default, deprecated = item.get("isDefault"), item.get("isDeprecated")
        if any(
            value is not None and type(value) is not bool
            for value in (default, deprecated)
        ):
            raise ValueError("invalid deps.dev version flags")
        published, reason = item.get("publishedAt"), item.get("deprecatedReason")
        if (
            published is not None
            and datetime.datetime.fromisoformat(published).tzinfo is None
        ):
            raise ValueError("deps.dev publication time lacks a time zone")
        if reason is not None and not isinstance(reason, str):
            raise ValueError("invalid deps.dev deprecation reason")
        defaults += default is True
        versions[version] = (version, published, default, deprecated, reason or None)
    if defaults > 1:
        raise ValueError("ambiguous deps.dev default version")
    return versions.values()


def score_value(value):
    if type(value) not in (int, float) or not (value == -1 or 0 <= value <= 10):
        raise ValueError("Scorecard score outside documented scale")
    return None if value == -1 else value


def scorecard_report(data, package):
    repo, tool = data["repo"], data["scorecard"]
    if repo["name"].lower() != "github.com/" + package["path"]:
        raise ValueError("Scorecard report belongs to a different repository")
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", repo["commit"]):
        raise ValueError("Scorecard report lacks a repository commit")
    if not isinstance(tool["version"], str) or not tool["version"]:
        raise ValueError("Scorecard report lacks a tool version")
    if tool.get("commit") is not None and not isinstance(tool["commit"], str):
        raise ValueError("invalid Scorecard tool commit")
    date = data["date"]
    if len(date) == 10:
        datetime.date.fromisoformat(date)
    elif datetime.datetime.fromisoformat(date).tzinfo is None:
        raise ValueError("Scorecard scan time lacks a time zone")
    if not isinstance(data["checks"], list) or not data["checks"]:
        raise ValueError("Scorecard report lacks checks")
    checks = {}
    for check in data["checks"]:
        name = check["name"]
        if not isinstance(name, str) or not name or name in checks:
            raise ValueError("missing or duplicate Scorecard check")
        checks[name] = score_value(check["score"])
    return (
        date,
        repo["commit"],
        tool["version"],
        tool.get("commit"),
        score_value(data["score"]),
        json.dumps(checks, sort_keys=True),
    )


def resolve_request(snapshot, row, records, package):
    name = row["name"]
    provider, filename = name.split("/", 1)
    expected = request_for(package["identity"])
    if not expected or name != expected[0]:
        raise ValueError("unexpected package evidence filename: " + name)
    if provider == "depsdev":
        if row["url"] != expected[1]:
            raise ValueError("unexpected deps.dev request URL")
        return row
    repo = row["url"].removeprefix(SCORECARD_API)
    if row["url"] != SCORECARD_API + repo or repo.lower() != package["path"]:
        raise ValueError("unexpected Scorecard request URL")
    retry = records.get("scorecard-canonical/" + filename)
    if retry is None:
        return row
    metadata = records.get("scorecard-repositories/" + filename)
    if (
        row.get("status") != 404
        or metadata is None
        or metadata["url"] != GITHUB_API + repo
    ):
        raise ValueError("canonical Scorecard retry lacks a GitHub lookup for this 404")
    if not metadata.get("sha256") or metadata.get("error"):
        raise ValueError("canonical Scorecard retry lacks retained GitHub metadata")
    canonical = canonical_repo(
        json.loads((snapshot / metadata["file"]).read_bytes()), package["path"]
    )
    if not canonical or retry["url"] != SCORECARD_API + canonical:
        raise ValueError("canonical Scorecard retry lacks a matching repository name")
    return retry


def write_database(snapshot, output, records):
    """Build an independently usable SQLite file from a frozen request manifest."""
    rows = evidence_records(records)
    by_name = {row["name"]: row for row in rows}
    if len(by_name) != len(rows):
        raise ValueError("duplicate package evidence request")
    for row in rows:
        provider, filename = row["name"].split("/", 1)
        if provider not in PROVIDERS and "scorecard/" + filename not in by_name:
            raise ValueError("Scorecard repository lookup has no primary request")
        verify_body(snapshot, row)
    with tempfile.TemporaryDirectory(dir=output.parent) as work:
        candidate = pathlib.Path(work) / "evidence.db"
        with contextlib.closing(sqlite3.connect(candidate)) as db, db:
            db.executescript(SCHEMA)
            db.execute("PRAGMA foreign_keys = ON")
            counts = {provider: collections.Counter() for provider in PROVIDERS}
            for name, initial in by_name.items():
                provider, filename = name.split("/", 1)
                if provider not in PROVIDERS:
                    continue
                package = parse_purl(unquote(filename.removesuffix(".json")))
                row = resolve_request(snapshot, initial, by_name, package)
                outcome, error = "unavailable", row.get("error")
                versions, report = (), None
                if row.get("status") == 200 and not error:
                    try:
                        data = json.loads((snapshot / row["file"]).read_bytes())
                        if provider == "depsdev":
                            versions = depsdev_versions(data, package)
                        else:
                            report = scorecard_report(data, package)
                        outcome = "observed"
                    except (KeyError, TypeError, AttributeError, ValueError) as exc:
                        outcome, error = "invalid_response", str(exc)
                request_id = db.execute(
                    "INSERT INTO package_evidence_requests "
                    "(identity,provider,source,url,retrieved_at,http_status,sha256,outcome,error) "
                    "VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        package["identity"],
                        provider,
                        row["name"],
                        row["url"],
                        row["retrieved_at"],
                        row.get("status"),
                        row.get("sha256"),
                        outcome,
                        error,
                    ),
                ).lastrowid
                db.executemany(
                    "INSERT INTO depsdev_versions VALUES (?,?,?,?,?,?)",
                    ((request_id, *version) for version in versions),
                )
                if report is not None:
                    db.execute(
                        "INSERT INTO scorecard_reports VALUES (?,?,?,?,?,?,?)",
                        (request_id, *report),
                    )
                counts[provider][outcome] += 1
            counts["version_rows"] = db.execute(
                "SELECT count(*) FROM depsdev_versions"
            ).fetchone()[0]
        os.link(candidate, output)
    return counts


def import_database(db, path):
    db.executescript(SCHEMA)
    with contextlib.closing(sqlite3.connect(path)) as source:
        for table in TABLES:
            rows = source.execute(f"SELECT * FROM {table}")
            placeholders = ",".join("?" for _ in rows.description)
            db.executemany(f"INSERT INTO {table} VALUES ({placeholders})", rows)


def archive_inputs(snapshot, release, records):
    from release_evidence import archive

    manifest = release / "package-evidence-sources.json"
    manifest.write_text(json.dumps(records, indent=2) + "\n")
    entries = [
        (row["file"], snapshot / row["file"]) for row in records if row.get("sha256")
    ]
    archive(
        release / "package-evidence-inputs.tar.gz",
        [("manifest.json", manifest), *entries],
    )


def lookup(db, package, now=None):
    """Return only observations bound to the exact public package or repository identity."""
    if (
        package["identity"] != package["bare"]
        or not db.execute(
            "SELECT 1 FROM sqlite_schema WHERE name='package_evidence_requests'"
        ).fetchone()
    ):
        return {}
    request = db.execute(
        "SELECT * FROM package_evidence_requests WHERE identity=?",
        (package["identity"],),
    ).fetchone()
    if request is None:
        return {}
    provider = request["provider"]
    result = {
        k: request[k]
        for k in ("url", "retrieved_at", "http_status", "sha256", "outcome")
    }
    result["retrieval_freshness"] = evaluate(request["retrieved_at"], now)
    version = package["version"]
    if request["outcome"] != "observed":
        result["error"] = request["error"]
    elif provider == "depsdev":
        default = db.execute(
            "SELECT version FROM depsdev_versions WHERE request_id=? AND is_default=1",
            (request["id"],),
        ).fetchone()
        result["default_version"] = default[0] if default else None
        if version:
            row = db.execute(
                "SELECT published_at,is_deprecated,deprecated_reason FROM depsdev_versions "
                "WHERE request_id=? AND version=?",
                (request["id"], version),
            ).fetchone()
            result["version_observed"] = row is not None
            if row:
                result.update(
                    version=version,
                    published_at=row[0],
                    is_deprecated=None if row[1] is None else bool(row[1]),
                    deprecated_reason=row[2],
                )
    else:
        row = db.execute(
            "SELECT * FROM scorecard_reports WHERE request_id=?", (request["id"],)
        ).fetchone()
        result.update(
            {
                k: row[k]
                for k in (
                    "scan_date",
                    "repo_commit",
                    "tool_version",
                    "tool_commit",
                    "score",
                )
            }
        )
        result["checks"] = json.loads(row["checks"])
        date = row["scan_date"]
        result["scan_freshness"] = evaluate(
            date + "T00:00:00Z" if len(date) == 10 else date, now
        )
        result["scope"] = "repository commit"
        result["requested_commit_matches"] = (
            version.lower() == row["repo_commit"]
            if version and re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", version)
            else None
        )
    return {
        "deps_dev_evidence" if provider == "depsdev" else "scorecard_evidence": result
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True, dest="command")
    fetch = commands.add_parser(
        "collect", help="Collect these sources for a lifecycle catalog."
    )
    fetch.add_argument("--catalog", type=pathlib.Path, required=True)
    fetch.add_argument("--out", type=pathlib.Path, required=True)
    build = commands.add_parser(
        "build", help="Replay a retained source manifest offline."
    )
    build.add_argument("--sources", type=pathlib.Path, required=True)
    build.add_argument("--out", type=pathlib.Path, required=True)
    query = commands.add_parser(
        "query", help="Look up a package or repository PURL offline."
    )
    query.add_argument("--db", type=pathlib.Path, required=True)
    query.add_argument("purl")
    args = parser.parse_args()
    if args.command == "collect":
        args.out.mkdir(parents=True, exist_ok=False)
        collect(Collector(args.out), json.loads(args.catalog.read_bytes())["result"])
    elif args.command == "build":
        records = json.loads((args.sources / "manifest.json").read_bytes())
        if not evidence_records(records):
            parser.error("source manifest contains no deps.dev or Scorecard requests")
        print(json.dumps(write_database(args.sources, args.out, records), indent=2))
    else:
        with contextlib.closing(
            sqlite3.connect(args.db.resolve().as_uri() + "?mode=ro", uri=True)
        ) as db:
            db.row_factory = sqlite3.Row
            result = lookup(db, parse_purl(args.purl))
            print(
                json.dumps(
                    {"purl": args.purl, **(result or {"coverage": "outside_snapshot"})},
                    indent=2,
                )
            )


if __name__ == "__main__":
    main()
