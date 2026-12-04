"""Fetch current resources, validate a July-base candidate, and advance a local release pointer."""

import argparse, datetime, hashlib, json, pathlib, re, tarfile, urllib.parse, urllib.request
from core import sha
from collect import Collector, collect
from build import build
import aws_comparison
import csv
import os
import mapping_evidence
import registry
import subversion
import package_evidence

ROOT = pathlib.Path(__file__).resolve().parents[1]


def extras(c):
    c.parallel(
        [
            (
                "microsoft/export.body",
                "https://learn.microsoft.com/en-us/lifecycle/products/export",
            ),
            (
                "adobe/eol.html",
                "https://www.adobe.com/support/products/enterprise/eol/eol_matrix.html",
            ),
            (
                "broadcom/all-product-dates.html",
                "https://ftpdocs.broadcom.com/WebInterface/phpdocs/0/MSPSaccount/COMPAT/AllProdDates.HTML",
            ),
            (
                "broadcom/dlp.html",
                "https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/ProductAdvisories/End-of-Service-dates-for-Symantec-Data-Loss-Prevention/16164",
            ),
            (
                "debian/source-api.json",
                "https://sources.debian.org/api/src/debian-security-support/",
            ),
            (
                "redhat/appstreams.html",
                "https://access.redhat.com/support/policy/updates/rhel-app-streams-life-cycle",
            ),
            (
                "grails/grails-core.xml",
                "https://repo.maven.apache.org/maven2/org/apache/grails/grails-core/maven-metadata.xml",
            ),
            (
                "grails/grails-core-7.pom",
                "https://repo.maven.apache.org/maven2/org/apache/grails/grails-core/7.0.0/grails-core-7.0.0.pom",
            ),
            (
                "ubuntu/jammy-oval.xml.bz2",
                "https://security-metadata.canonical.com/oval/com.ubuntu.jammy.cve.oval.xml.bz2",
                False,
                40 * 1024 * 1024,
            ),
            (
                "ubuntu/noble-oval.xml.bz2",
                "https://security-metadata.canonical.com/oval/com.ubuntu.noble.cve.oval.xml.bz2",
                False,
                40 * 1024 * 1024,
            ),
        ]
    )
    text = (c.path / "microsoft/export.body").read_text()
    url = re.search(r'https://download.microsoft.com/[^" ]+xlsx', text)
    if not url:
        raise ValueError("Microsoft export download link changed")
    requests = [("microsoft/lifecycle.xlsx", url[0])]
    for suite in ["bookworm", "trixie"]:
        requests.extend(
            [
                (
                    "debian/" + suite + "-packages.xz",
                    "https://deb.debian.org/debian/dists/"
                    + suite
                    + "/main/binary-amd64/Packages.xz",
                    False,
                    30 * 1024 * 1024,
                ),
                (
                    "debian/" + suite + "-security-packages.xz",
                    "https://security.debian.org/debian-security/dists/"
                    + suite
                    + "-security/main/binary-amd64/Packages.xz",
                    False,
                    10 * 1024 * 1024,
                ),
            ]
        )
    versions = json.loads((c.path / "debian/source-api.json").read_text())["versions"]
    bookworm = next(r["version"] for r in versions if "bookworm" in r["suites"])
    prefix = (
        "https://sources.debian.org/data/main/d/debian-security-support/"
        + urllib.parse.quote(bookworm, safe="")
        + "/"
    )
    requests.extend(
        [
            (
                "debian/security-support-ended.bookworm",
                prefix + "security-support-ended.deb12",
            ),
            (
                "debian/security-support-limited.bookworm",
                prefix + "security-support-limited",
            ),
        ]
    )
    trixie = next(r["version"] for r in versions if "trixie" in r["suites"])
    requests.append(
        (
            "debian/security-support.trixie",
            "https://sources.debian.org/data/main/d/debian-security-support/"
            + urllib.parse.quote(trixie, safe="")
            + "/security-support.deb13",
            True,
        )
    )
    requests.append(
        (
            "debian/security-support-checker.trixie",
            "https://sources.debian.org/data/main/d/debian-security-support/"
            + urllib.parse.quote(trixie, safe="")
            + "/check-support-status.in",
        )
    )
    c.parallel(requests)
    c.save()


def osv(c):
    names = [
        "PyPI",
        "npm",
        "Maven",
        "Go",
        "crates.io",
        "NuGet",
        "RubyGems",
        "Packagist",
    ]
    jobs = [
        (
            "osv/" + n + ".zip",
            "https://storage.googleapis.com/osv-vulnerabilities/" + n + "/all.zip",
            True,
            400 * 1024 * 1024,
        )
        for n in names
    ]
    # Collector's ordinary bounded reads are acceptable here; save OSV coverage separately.
    c.parallel(jobs)
    rows = []
    for n in names:
        r = c.records["osv/" + n + ".zip"]
        rows.append(dict(r, ecosystem=n, last_modified=r.get("last_modified")))
    (c.path / "osv-manifest.json").write_text(json.dumps(rows, indent=2))
    c.save()


def baseline(root):
    path = root / "data/base/xeol.db"
    if path.exists():
        from build import BASE_HASH

        if sha(path) != BASE_HASH:
            raise ValueError("base changed")
        return path
    c = Collector(path.parent)
    r = c.get(
        "baseline.tar.gz",
        "https://hellonico.github.io/xeol-open-db/xeol-db_v1_2026-07-23_025249.tar.gz",
        True,
    )
    if (
        r.get("sha256")
        != "0d2459c42e021d90560f00ef3dfe07f6d72d17d979b944a26690ef14a45cdae1"
    ):
        raise ValueError("base archive changed")
    with tarfile.open(path.parent / "baseline.tar.gz") as archive:
        for name in ["xeol.db", "metadata.json"]:
            item = next(
                x
                for x in archive.getmembers()
                if pathlib.PurePosixPath(x.name).name == name
            )
            (path.parent / name).write_bytes(archive.extractfile(item).read())
    return path


def run(root, source=None, release=None, require_scanner=True):
    root = pathlib.Path(root).resolve()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    release = pathlib.Path(release).resolve() if release else root / "releases" / stamp
    if not release.is_relative_to(root) or release == root:
        raise ValueError("release output must be inside the project root")
    if release.exists():
        raise ValueError("release already exists")
    scanner = root / "bin/xeol"
    if require_scanner and not scanner.is_file():
        raise ValueError(
            "Build bin/xeol first, or explicitly select --data-only validation"
        )
    base = baseline(root)
    live_collection = source is None
    if source:
        source = pathlib.Path(source)
    else:
        source = root / "data/sources" / stamp
        c = collect(source)
        extras(c)
        subversion.collect(c)
        osv(c)
        registry.collect(source)
        c.records = {
            r["name"]: r for r in json.loads((source / "manifest.json").read_text())
        }
        c.parallel(
            [
                (
                    "registry/npm/" + n + "-latest.json",
                    "https://registry.npmjs.org/" + n + "/latest",
                )
                for n in ["next", "renovate"]
            ]
        )
        c.save()
    products = json.loads((source / "products-full.json").read_bytes())["result"]
    if live_collection:
        package_evidence.collect(c, products)
        from july_cycle_review import register_snapshot

        register_snapshot(root, c)
    summary = build(base, source, release)
    mapping_snapshot = source / "mapping-evidence"
    if live_collection:
        with (release / "mapping-workqueue.csv").open() as queue:
            slugs = {row["slug"] for row in csv.DictReader(queue)}
        mapping_evidence.collect(
            mapping_snapshot,
            products,
            slugs,
            os.getenv("XEOL_AWS_REGION"),
            os.getenv("XEOL_CISCO_EOX_TOKEN"),
        )
    evidence = (
        mapping_evidence.materialize(mapping_snapshot, release)
        if mapping_snapshot.is_dir()
        else []
    )
    aws_comparison.write(
        release / "mapping-aws-comparison.csv",
        products,
        aws_comparison.include_legacy_calendars(source, evidence),
    )
    from package_release import package

    summary = package(release)
    if mapping_snapshot.is_dir():
        import sqlite3
        from contextlib import closing

        with closing(sqlite3.connect(release / "knowledge.db")) as conn:
            matches = mapping_evidence.debian_matches(conn)
            with (release / "mapping-debian-matches.csv").open("w") as output:
                writer = csv.writer(output)
                writer.writerow(
                    (
                        "policy",
                        "repology_source",
                        "suite",
                        "source_package",
                        "source_version",
                        "debian_index",
                    )
                )
                writer.writerows(matches)
    from verify import validate

    validation = validate(
        release,
        base,
        source,
        scanner if scanner.exists() else None,
        require_scanner=require_scanner,
    )
    from backlog import analyze

    analyze(base, source, release)
    from release_evidence import retain

    evidence = retain(root, source, release, scanner if scanner.exists() else None)
    (release / "evidence-manifest.json").write_text(json.dumps(evidence, indent=2))
    if not validation["passed"]:
        raise RuntimeError(
            "candidate validation failed; latest pointer was not changed"
        )
    pointer = {
        "release": str(release.relative_to(root)),
        "database_sha256": summary["database_sha256"],
        "source_generated_at": summary["source_generated_at"],
        "archive_sha256": sha(release / "xeol-db.tar.gz"),
        "validated": True,
        "validation_level": validation["validation_level"],
        "release_evidence_sha256": evidence["sha256"],
    }
    root.mkdir(exist_ok=True)
    temp = root / "latest.json.tmp"
    temp.write_text(json.dumps(pointer, indent=2))
    temp.replace(root / "latest.json")
    return pointer


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--root", type=pathlib.Path, default=ROOT)
    a.add_argument("--sources", type=pathlib.Path)
    a.add_argument("--out", type=pathlib.Path)
    a.add_argument(
        "--data-only",
        action="store_true",
        help="Explicitly allow skipping scanner validation",
    )
    v = a.parse_args()
    print(json.dumps(run(v.root, v.sources, v.out, not v.data_only), indent=2))
