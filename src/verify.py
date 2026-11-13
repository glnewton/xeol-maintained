"""Release gates for preservation, parsed evidence, scoped queries and the scanner."""

import collections, hashlib, json, os, pathlib, sqlite3, subprocess
from core import sha
from query import Database

ROOT = pathlib.Path(__file__).resolve().parents[1]


def validate(release, base, sources, scanner=None):
    release, base, sources = map(pathlib.Path, (release, base, sources))
    checks = {}
    dbpath = release / "1/xeol.db"
    db = sqlite3.connect(
        release / "knowledge.db" if (release / "knowledge.db").exists() else dbpath
    )
    db.execute("attach database ? as baseline", (str(base),))
    for t in ["products", "cycles", "vulns"]:
        checks["all_base_" + t + "_rows_retained"] = (
            db.execute(
                "select count(*) from (select * from baseline."
                + t
                + " except select * from main."
                + t
                + ")"
            ).fetchone()[0]
            == 0
        )
    archived = [
        json.loads(r[0]) for r in db.execute("select original_row from quarantine")
    ]
    active = {r[0] for r in db.execute("select purl from purls")}
    all_ids = active | {r["purl"] for r in archived}
    checks["all_historical_purl_strings_preserved"] = all(
        r[0] in all_ids for r in db.execute("select purl from baseline.purls")
    )
    checks["quarantined_rows_reversible"] = all(
        db.execute(
            "select purl,product_id from baseline.purls where id=?", (r["id"],)
        ).fetchone()
        == (r["purl"], r["product_id"])
        for r in archived
    )
    checks["active_rows_have_provenance"] = all(
        db.execute(
            "select count(*) from "
            + t
            + " x left join row_provenance r on r.table_name=? and r.row_id=x.id where r.row_id is null",
            (t,),
        ).fetchone()[0]
        == 0
        for t in ["products", "cycles", "purls", "cpes", "vulns"]
    )
    checks["integrity"] = db.execute("pragma integrity_check").fetchone()[0] == "ok"
    checks["logical_relationships"] = all(
        db.execute(
            "select count(*) from "
            + t
            + " x left join products p on p.id=x.product_id where p.id is null"
        ).fetchone()[0]
        == 0
        for t in ["cycles", "purls", "cpes", "vulns"]
    )
    checks["all_eight_advisory_feeds"] = (
        db.execute("select count(*) from feed_coverage").fetchone()[0] == 8
    )
    checks["vendor_export_not_empty"] = (
        db.execute("select count(*) from vendor_lifecycle").fetchone()[0] > 4000
    )
    checks["ubuntu_criteria_have_package_links"] = (
        db.execute("select count(*) from ubuntu_oval_packages").fetchone()[0] > 1000
    )
    checks["debian_binary_source_index"] = (
        db.execute("select count(*) from distro_packages").fetchone()[0] > 100000
    )
    checks["published_current_cycles_match_evidence"] = True
    # Authoritative .NET metadata is an explicit override; all other current cycles mirror the retained API record.
    for raw, eol, flag in db.execute(
        "select e.payload,c.eol,c.eol_bool from lifecycle_evidence e join cycles c on e.product_id=c.product_id and e.cycle=c.release_cycle join row_provenance p on p.table_name='cycles' and p.row_id=c.id where p.source='endoflife.date'"
    ):
        r = json.loads(raw)
        expected = (r.get("eolFrom"), None if r.get("eolFrom") else r.get("isEol"))
        if (eol, flag) != expected:
            checks["published_current_cycles_match_evidence"] = False
    meta = json.loads((release / "1/metadata.json").read_text())
    checks["inner_checksum"] = meta["checksum"] == "sha256:" + sha(dbpath)
    checks["historical_freshness_not_reset"] = meta["built"].startswith("2026-07-23")
    db.close()
    q = Database(
        release / "knowledge.db" if (release / "knowledge.db").exists() else dbpath
    )
    results = {}
    tests = [
        (
            "Django current lifecycle",
            lambda: q.package("pkg:pypi/django@4.2.0")["status"] == "eol",
        ),
        (
            "Caddy undated supported",
            lambda: q.package("pkg:golang/github.com/caddyserver/caddy/v2@2.8.4")[
                "status"
            ]
            == "supported",
        ),
        (
            "ZIO contamination withheld",
            lambda: q.package("pkg:maven/dev.zio/zio-schema-json_2.13@7.2")["coverage"]
            == "withheld",
        ),
        (
            "Laravel dependency not guessed",
            lambda: q.package("pkg:composer/laravel/laravel@6.0.0")["status"]
            == "unknown",
        ),
        (
            "request deprecation remains a separate signal",
            lambda: any(
                r["kind"] == "deprecated"
                for r in q.package("pkg:npm/request@2.88.2")["registry_evidence"][
                    "signals"
                ]
            ),
        ),
        (
            "Microsoft export retains extended phase",
            lambda: any(
                r.get("extended_end") == "2020-10-13"
                for r in q.vendor("Access 2010")["rows"]
            ),
        ),
        (
            "DLP companion dates not mixed",
            lambda: any(
                r.get("service_end") == "2022-12-30"
                for r in q.vendor(
                    "Data Loss Prevention Endpoint Discover", release="15.7"
                )["rows"]
            ),
        ),
        (
            "Debian package maps to actual source",
            lambda: q.package(
                "pkg:deb/debian/mariadb-server@1:10.11.6-0+deb12u1",
                distro="debian:bookworm",
            )["distro_evidence"]["source_package"]
            == "mariadb",
        ),
        (
            "Debian support exception applies",
            lambda: q.package(
                "pkg:deb/debian/libwpewebkit-1.1-0@2.38.6-1", distro="debian:bookworm"
            )["status"]
            == "eol",
        ),
        (
            "Conflicting distro context rejected",
            lambda: "conflicts"
            in q.package("pkg:deb/ubuntu/python3.10@3.10.12", distro="debian:bookworm")[
                "distro_evidence"
            ]["reason"],
        ),
        (
            "Ubuntu OVAL criteria linked to package",
            lambda: len(
                q.package("pkg:deb/ubuntu/python3.10@3.10.12", distro="ubuntu:jammy")[
                    "distro_evidence"
                ]["advisory_candidates"]
            )
            > 0,
        ),
    ]
    for name, fn in tests:
        try:
            results[name] = bool(fn())
        except Exception as e:
            results[name] = {"error": str(e)}
    checks["scoped_query_cases"] = all(v is True for v in results.values())
    q.close()
    if scanner:
        scanner = pathlib.Path(scanner)
        testdir = release / "validation"
        testdir.mkdir(exist_ok=True)
        env = os.environ.copy()
        env.update(
            XEOL_DB_CACHE_DIR=str(testdir / "import-cache"),
            XEOL_DB_AUTO_UPDATE="false",
            XEOL_DB_VALIDATE_AGE="false",
            XEOL_DB_VALIDATE_BY_HASH_ON_START="true",
            XEOL_CHECK_FOR_APP_UPDATE="false",
            XEOL_API_KEY="",
        )

        def command(args, label):
            r = subprocess.run(
                [str(scanner)] + list(map(str, args)),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            (testdir / (label + ".stdout")).write_text(r.stdout)
            (testdir / (label + ".stderr")).write_text(r.stderr)
            if r.returncode:
                raise RuntimeError(label + ": " + r.stderr)
            return r

        command(["db", "import", release / "xeol-db.tar.gz"], "import")
        command(["db", "status"], "status")
        fixture = json.loads(
            (
                ROOT / "scanner/xeol/pkg/test-fixtures/syft-multiple-ecosystems.json"
            ).read_text()
        )
        cases = [
            ("Django", "2.2.0", "pkg:pypi/django", True),
            ("Caddy", "2.8.4", "pkg:golang/github.com/caddyserver/caddy/v2", False),
            ("Angular", "16.2.0", "pkg:npm/@angular/core", True),
            ("Vuetify", "1.5.24", "pkg:npm/vuetify", True),
            ("Terraform", "1.9.0", "pkg:terraform/hashicorp/terraform", True),
            ("Consul", "1.8.0", "pkg:brew/consul", True),
            ("ZIO", "7.2", "pkg:maven/dev.zio/zio-schema-json_2.13", False),
            ("Unverified AWS provider", "4.0.0", "pkg:terraform/hashicorp/aws", False),
            ("Laravel skeleton", "6.0.0", "pkg:composer/laravel/laravel", False),
            ("Distro context", "3.8.0", "pkg:deb/debian/python3.8", False),
            (
                "JDBC",
                "2.7.18",
                "pkg:maven/org.springframework.boot/spring-boot-starter-jdbc",
                True,
            ),
            (
                "Spring Boot",
                "2.7.18",
                "pkg:maven/org.springframework.boot/spring-boot",
                True,
            ),
            (
                "Grails coordinate",
                "7.0.0",
                "pkg:maven/org.apache.grails/grails-core",
                False,
            ),
        ]
        fixture.update(
            artifacts=[
                dict(
                    id=str(i),
                    name=n,
                    version=v,
                    type="binary",
                    purl=p + "@" + v,
                    foundBy="validation",
                    locations=[],
                    licenses=[],
                    cpes=[],
                )
                for i, (n, v, p, w) in enumerate(cases)
            ],
            artifactRelationships=[],
            source={"type": "directory", "target": "/validation"},
            distro={},
        )
        path = testdir / "cases.sbom.json"
        path.write_text(json.dumps(fixture))
        r = command(["sbom:" + str(path), "-o", "json", "-q", "-l", "0d"], "scan")
        found = {x["artifact"]["purl"] for x in json.loads(r.stdout)["matches"]}
        checks["scanner_cases"] = all(
            (p + "@" + v in found) == w for n, v, p, w in cases
        )
        (testdir / "scanner-cases.json").write_text(
            json.dumps(
                [
                    {
                        "name": n,
                        "purl": p + "@" + v,
                        "expected": w,
                        "found": p + "@" + v in found,
                    }
                    for n, v, p, w in cases
                ],
                indent=2,
            )
        )
    result = {
        "passed": all(v is True for v in checks.values()),
        "checks": checks,
        "scoped_query_cases": results,
        "checked_at": __import__("core").now(),
    }
    (release / "validation.json").write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--release", required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--sources", required=True)
    p.add_argument("--scanner")
    a = p.parse_args()
    r = validate(a.release, a.base, a.sources, a.scanner)
    print(json.dumps(r, indent=2))
    raise SystemExit(0 if r["passed"] else 1)
