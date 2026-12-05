"""Release gates for preservation, parsed evidence, scoped queries and the scanner."""

import collections, contextlib, datetime, hashlib, json, os, pathlib, sqlite3, subprocess, tarfile
from core import sha, parse_purl
from package_release import sqlite_schema
from query import Database

ROOT = pathlib.Path(__file__).resolve().parents[1]


def ro_uri(path):
    """A read-only SQLite URI; opening it never creates or modifies the file."""
    return pathlib.Path(path).resolve().as_uri() + "?mode=ro"


def connect_ro(path):
    path = pathlib.Path(path)
    if not path.is_file():
        raise FileNotFoundError("required database is missing: " + str(path))
    return sqlite3.connect(ro_uri(path), uri=True)


def attach_ro(db, path, schema):
    """ATTACH read-only. The connection must have been opened with uri=True."""
    path = pathlib.Path(path)
    if not path.is_file():
        raise FileNotFoundError("required database is missing: " + str(path))
    db.execute(f"ATTACH DATABASE ? AS {schema}", (ro_uri(path),))


def _quote(name):
    return '"' + name.replace('"', '""') + '"'


def same_rows(db, left, right, table):
    """Multiset equality: identical columns, row counts and per-row multiplicity.

    Plain EXCEPT compares sets, so duplicated rows on one side would pass.
    Grouping by every column with count(*) compares multiplicities exactly.
    """
    columns = [
        [r[1] for r in db.execute(f"PRAGMA {schema}.table_info({_quote(table)})")]
        for schema in (left, right)
    ]
    if not columns[0] or columns[0] != columns[1]:
        return False
    listed = ",".join(_quote(c) for c in columns[0])
    counts = [
        db.execute(f"SELECT count(*) FROM {s}.{_quote(table)}").fetchone()[0]
        for s in (left, right)
    ]
    if counts[0] != counts[1]:
        return False
    grouped = lambda s: (
        f"SELECT {listed}, count(*) FROM {s}.{_quote(table)} GROUP BY {listed}"
    )
    return not any(
        db.execute(
            f"SELECT 1 FROM ({grouped(a)} EXCEPT {grouped(b)}) LIMIT 1"
        ).fetchone()
        for a, b in [(left, right), (right, left)]
    )


REQUIRED_RELEASE_FILES = (
    "knowledge.db",
    "1/xeol.db",
    "1/metadata.json",
    "summary.json",
    "xeol-db.tar.gz",
)
REQUIRED_SOURCE_FILES = ("manifest.json", "products-full.json")


def missing_inputs(release, base, sources):
    missing = [str(release / n) for n in REQUIRED_RELEASE_FILES if not (release / n).is_file()]
    if not base.is_file():
        missing.append(str(base))
    missing += [str(sources / n) for n in REQUIRED_SOURCE_FILES if not (sources / n).is_file()]
    return missing


def export_checks(release, base):
    export = release / "1/xeol.db"
    metadata_path = release / "1/metadata.json"
    metadata = json.loads(metadata_path.read_text())
    summary = json.loads((release / "summary.json").read_text())
    archive = release / "xeol-db.tar.gz"
    expected_built = datetime.datetime.fromisoformat(summary["source_generated_at"])
    checks = {"inner_checksum": metadata["checksum"] == "sha256:" + sha(export)}
    with (
        contextlib.closing(connect_ro(base)) as original,
        contextlib.closing(connect_ro(export)) as scanner,
        contextlib.closing(connect_ro(release / "knowledge.db")) as knowledge,
    ):
        original_id = original.execute("SELECT * FROM id").fetchall()
        checks["xeol_v1_schema_matches_foundation"] = sqlite_schema(
            scanner
        ) == sqlite_schema(original)
        checks["xeol_export_metadata_matches_id_and_source"] = (
            set(metadata) == {"built", "checksum", "version"}
            and metadata["version"] == 1
            and scanner.execute("SELECT * FROM id").fetchall()
            == [(metadata["built"], 1)]
            and datetime.datetime.fromisoformat(metadata["built"]) == expected_built
        )
        checks["historical_base_timestamp_preserved_in_knowledge"] = knowledge.execute(
            "SELECT * FROM id"
        ).fetchall() == original_id and summary["historical_base_built_at"].startswith(
            "2026-07-23"
        )
        checks["xeol_undated_non_eol_encoding"] = (
            scanner.execute(
                "SELECT count(*) FROM cycles WHERE eol IS NULL AND eol_bool = 0"
            ).fetchone()[0]
            == 0
            and scanner.execute(
                "SELECT count(*) FROM cycles WHERE eol = '9999-12-31' AND eol_bool = 0"
            ).fetchone()[0]
            == knowledge.execute(
                "SELECT count(*) FROM cycles WHERE (eol IS NULL OR eol = '9999-12-31') AND eol_bool = 0"
            ).fetchone()[0]
        )
    with tarfile.open(archive, "r:gz") as tar:
        members = tar.getmembers()
        checks["xeol_archive_layout_and_checksums"] = (
            len(members) == 2
            and {m.name for m in members} == {"xeol.db", "metadata.json"}
            and all(m.isfile() for m in members)
            and sha(archive) == summary["archive_sha256"]
            and tar.extractfile("metadata.json").read() == metadata_path.read_bytes()
            and "sha256:"
            + hashlib.file_digest(tar.extractfile("xeol.db"), "sha256").hexdigest()
            == metadata["checksum"]
        )
    return checks


def run_query_cases(q, reviewed, results):
    """Scoped query regressions against the packaged knowledge database."""

    def trixie_source_support(package):
        record = q.db.execute(
            "select source_version from distro_packages where suite='trixie' and source_package=? limit 1",
            (package,),
        ).fetchone()
        if not record:
            return None
        return q.package(
            "pkg:deb/debian/" + package + "@" + record[0] + "?arch=source",
            distro="debian:trixie",
        )["distro_evidence"]["support_status"]

    def indexed_debian_source():
        record = q.db.execute(
            "select version,architecture from distro_packages where suite='bookworm' and package='mariadb-server' limit 1"
        ).fetchone()
        if not record:
            return False
        evidence = q.package(
            "pkg:deb/debian/mariadb-server@"
            + record["version"]
            + "?arch="
            + record["architecture"],
            distro="debian:bookworm",
        )["distro_evidence"]
        return (
            evidence["relationship_verified"]
            and evidence["source_package"] == "mariadb"
        )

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
            "Microsoft selected edition/release/phase is ended",
            lambda: q.vendor(
                "Access 2010",
                edition="Standard",
                release="Original Release",
                phase="extended",
                entitlement="active",
            )["status"]
            == "eol",
        ),
        (
            "Vendor edition is required before a phase verdict",
            lambda: q.vendor("Access 2010", phase="extended", entitlement="active")[
                "status"
            ]
            == "unknown",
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
            indexed_debian_source,
        ),
        (
            "Unindexed Debian binary does not inherit current source metadata",
            lambda: not q.package(
                "pkg:deb/debian/mariadb-server@0.0.0?arch=amd64",
                distro="debian:bookworm",
            )["distro_evidence"]["relationship_verified"],
        ),
        (
            "Debian support exception applies",
            lambda: q.package(
                "pkg:deb/debian/wpewebkit@2.38.6-1?arch=source",
                distro="debian:bookworm",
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
        (
            "Ubuntu OVAL graph evaluates known vulnerable package",
            lambda: q.package(
                "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1", distro="ubuntu:jammy"
            )["distro_evidence"]["oval_evaluation"]["summary"].get("affected", 0)
            > 0,
        ),
        (
            "Exact CPE resolves a policy without inventing a PURL",
            lambda: q.cpe("cpe:2.3:a:apache:lucene:8.11.0:*:*:*:*:*:*:*")["status"]
            == "eol",
        ),
        (
            "CPE version conflict rejected",
            lambda: q.cpe("cpe:/a:apache:lucene:8.11.0", "9.0.0")["status"]
            == "unknown",
        ),
        (
            "CPE edition constraints not discarded",
            lambda: q.cpe("cpe:2.3:a:apache:lucene:8.11.0:*:enterprise:*:*:*:*:*")[
                "status"
            ]
            == "unknown",
        ),
    ]
    for rule in reviewed:
        for version in [rule["version"]] + [
            r["version"] for r in rule.get("additional_releases", [])
        ]:

            def check_rule(rule=rule, version=version):
                observed = q.package(rule["purl"] + "@" + version, advisories=False)
                expected = q.product(rule["slug"], version)
                return (
                    observed["status"] != "unknown"
                    and observed["status"] == expected["status"]
                    and observed.get("cycle") == expected.get("cycle")
                )

            tests.append(
                (
                    "Published artifact maps to " + rule["purl"] + "@" + version,
                    check_rule,
                )
            )
    tests.extend(
        [
            (
                "GitHub repository names accept retained case",
                lambda: q.package(
                    "pkg:github/PowerDNS/Weakforced@v3.2.0", advisories=False
                )["status"]
                == q.product("weakforced", "v3.2.0")["status"]
                != "unknown",
            ),
            (
                "GitHub commits do not guess a release version",
                lambda: q.package(
                    "pkg:github/powerdns/weakforced@" + "a" * 40, advisories=False
                )["status"]
                == "unknown",
            ),
        ]
    )
    tests.extend(
        [
            (
                "Temurin five-part numeric build selects its published cycle",
                lambda: q.cpe("cpe:2.3:a:eclipse:temurin:27.0.1.0.2+1:*:*:*:*:*:*:*")[
                    "status"
                ]
                == q.product("eclipse-temurin", "27.0.1.0.2+1")["status"]
                != "unknown",
            ),
            (
                "NVIDIA identity does not infer platform-specific branch",
                lambda: q.cpe(
                    "cpe:2.3:a:nvidia:gpu_display_driver:620.70.06:*:*:*:*:*:*:*"
                )["status"]
                == "unknown",
            ),
        ]
    )
    tests.extend(
        [
            (
                "Escaped Erlang CPE is literal",
                lambda: q.cpe(r"cpe:2.3:a:erlang:erlang\/otp:29.1.2:*:*:*:*:*:*:*")[
                    "status"
                ]
                == q.product("erlang", "29.1.2")["status"]
                != "unknown",
            ),
            (
                "Escaped Joomla CPE is literal",
                lambda: q.cpe(r"cpe:2.3:a:joomla:joomla\!:6.2.0:*:*:*:*:*:*:*")[
                    "status"
                ]
                == q.product("joomla", "6.2.0")["status"]
                != "unknown",
            ),
        ]
    )
    tests.extend(
        [
            (
                "Trixie combined ended policy evaluated",
                lambda: q.package(
                    "pkg:deb/debian/wpewebkit@2.38.6-1?arch=source",
                    distro="debian:trixie",
                )["distro_evidence"]["support_status"]
                == "ended",
            ),
            (
                "Trixie broad limited policy retains supported exception",
                lambda: trixie_source_support("rust-sequoia-sqv") == "supported",
            ),
            (
                "Trixie wildcard limited policy evaluated",
                lambda: trixie_source_support("rust-anyhow") == "limited",
            ),
        ]
    )
    for name, fn in tests:
        try:
            results[name] = bool(fn())
        except Exception as e:
            results[name] = {"error": str(e)}


def finish(release, checks, results, reasons, scanner):
    passed = bool(checks) and all(v is True for v in checks.values())
    result = {
        "passed": passed,
        "checks": checks,
        "failure_reasons": reasons,
        "scoped_query_cases": results,
        # Binds this result to the exact outputs it judged (report.py checks it).
        "release_hashes": {
            name: sha(release / name)
            for name in ("1/xeol.db", "knowledge.db", "xeol-db.tar.gz")
            if (release / name).is_file()
        },
        "checked_at": __import__("core").now(),
        "validation_level": "data-and-scanner" if scanner else "data-only",
        "scanner_validation": {
            "status": (
                "passed" if scanner and passed else ("failed" if scanner else "skipped")
            ),
            "reason": (
                None
                if scanner
                else "No scanner executable was supplied; no CLI checks ran."
            ),
        },
    }
    if release.is_dir():
        (release / "validation.json").write_text(json.dumps(result, indent=2))
    return result


def validate(release, base, sources, scanner=None, require_scanner=False):
    release, base, sources = map(pathlib.Path, (release, base, sources))
    checks, reasons, results = {}, {}, {}
    if require_scanner:
        checks["scanner_required"] = scanner is not None
    missing = missing_inputs(release, base, sources)
    checks["required_inputs_present"] = not missing
    if missing:
        # knowledge.db is required: the compact xeol.db can never satisfy the
        # evidence checks, and opening an absent path must not create it.
        reasons["required_inputs_present"] = "missing: " + ", ".join(missing)
        return finish(release, checks, results, reasons, scanner)
    knowledge_path = release / "knowledge.db"
    with contextlib.closing(connect_ro(knowledge_path)) as db:
        attach_ro(db, base, "baseline")
        for t in ["products", "cycles", "vulns"]:
            base_rows = db.execute(f"select count(*) from baseline.{t}").fetchone()[0]
            checks["all_base_" + t + "_rows_retained"] = (
                base_rows > 0
                and db.execute(
                    "select count(*) from (select * from baseline."
                    + t
                    + " except select * from main."
                    + t
                    + ")"
                ).fetchone()[0]
                == 0
            )
            if base_rows == 0:
                reasons["all_base_" + t + "_rows_retained"] = "base table is empty"
        archived = [
            json.loads(r[0]) for r in db.execute("select original_row from quarantine")
        ]
        active = {r[0] for r in db.execute("select purl from purls")}
        all_ids = active | {r["purl"] for r in archived}
        historical = [r[0] for r in db.execute("select purl from baseline.purls")]
        checks["all_historical_purl_strings_preserved"] = bool(historical) and all(
            purl in all_ids for purl in historical
        )
        if not historical:
            reasons["all_historical_purl_strings_preserved"] = "base has no PURL rows"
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
            db.execute("select count(*) from ubuntu_oval_packages").fetchone()[0]
            > 1000
        )
        graph_coverage = db.execute(
            "select suite,missing_references,unsupported_kinds from ubuntu_oval_graph_coverage"
        ).fetchall()
        checks["ubuntu_oval_graph_references_complete"] = {
            r[0] for r in graph_coverage
        } == {"jammy", "noble"} and all(not json.loads(r[1]) for r in graph_coverage)
        checks["ubuntu_oval_node_kinds_supported"] = all(
            not json.loads(r[2]) for r in graph_coverage
        )
        checks["debian_binary_source_index"] = (
            db.execute("select count(*) from distro_packages").fetchone()[0] > 100000
        )
        # Authoritative .NET metadata is an explicit override; all other current cycles mirror the retained API record.
        compared = mismatched = 0
        for raw, eol, flag in db.execute(
            "select e.payload,c.eol,c.eol_bool from lifecycle_evidence e join cycles c on e.product_id=c.product_id and e.cycle=c.release_cycle join row_provenance p on p.table_name='cycles' and p.row_id=c.id where p.source='endoflife.date'"
        ):
            compared += 1
            r = json.loads(raw)
            expected = (r.get("eolFrom"), None if r.get("eolFrom") else r.get("isEol"))
            if (eol, flag) != expected:
                mismatched += 1
        checks["published_current_cycles_match_evidence"] = (
            compared > 0 and mismatched == 0
        )
        if not compared:
            reasons["published_current_cycles_match_evidence"] = (
                "no endoflife.date cycles were compared"
            )
        elif mismatched:
            reasons["published_current_cycles_match_evidence"] = (
                f"{mismatched} of {compared} cycles differ from retained evidence"
            )
    checks.update(export_checks(release, base))
    summary = json.loads((release / "summary.json").read_bytes())
    if (sources / "mapping-evidence").is_dir():
        from mapping_evidence import TABLES, transform

        facts = release / "mapping-evidence.json"
        sidecar = release / "mapping-evidence.db"
        absent = [str(p) for p in (facts, sidecar) if not p.is_file()]
        if absent:
            for name in [
                "mapping_inputs_replay",
                "mapping_output_hashes",
                "mapping_tables_match",
            ]:
                checks[name] = False
                reasons[name] = "missing: " + ", ".join(absent)
        else:
            checks["mapping_inputs_replay"] = json.loads(
                facts.read_bytes()
            ) == transform(sources / "mapping-evidence")
            checks["mapping_output_hashes"] = sha(sidecar) == summary.get(
                "mapping_evidence_sha256"
            ) and sha(facts) == summary.get("mapping_input_sha256")
            with contextlib.closing(connect_ro(knowledge_path)) as evidence:
                attach_ro(evidence, sidecar, "standalone")
                checks["mapping_tables_match"] = all(
                    same_rows(evidence, "main", "standalone", table) for table in TABLES
                )
    from identity_rules import verified

    source_records = {
        r["name"]: r for r in json.loads((sources / "manifest.json").read_text())
    }
    from package_evidence import TABLES as evidence_tables, evidence_records

    reviewed = verified(
        sources,
        json.loads((sources / "products-full.json").read_text())["result"],
        source_records,
    )
    with contextlib.closing(Database(knowledge_path)) as q:
        if evidence_records(source_records.values()):
            sidecar = release / "package-evidence.db"
            raw_inputs = release / "package-evidence-inputs.tar.gz"
            checks["package_evidence_checksum"] = (
                sidecar.is_file()
                and sha(sidecar) == summary.get("package_evidence_sha256")
                and raw_inputs.is_file()
                and sha(raw_inputs) == summary.get("package_evidence_inputs_sha256")
            )
            if not checks["package_evidence_checksum"]:
                reasons["package_evidence_checksum"] = (
                    "package evidence sidecar or inputs missing or differ from summary"
                )
            else:
                attach_ro(q.db, sidecar, "evidence")
                checks["package_evidence_matches_knowledge"] = all(
                    same_rows(q.db, "main", "evidence", table)
                    for table in evidence_tables
                )
                q.db.execute("DETACH DATABASE evidence")
                checks["package_evidence_has_source_records"] = not q.db.execute(
                    "SELECT 1 FROM package_evidence_requests q LEFT JOIN resources r ON r.name=q.source "
                    "WHERE r.name IS NULL OR q.url IS NOT r.url OR q.sha256 IS NOT r.sha256 LIMIT 1"
                ).fetchone()
        if "subversion/release-notes.html" in source_records:
            review = summary.get("subversion_review")
            checks["subversion_review_recorded"] = isinstance(review, dict)
            if not checks["subversion_review_recorded"]:
                reasons["subversion_review_recorded"] = (
                    "summary.json lacks subversion_review although its source was collected"
                )
            elif not review["mapping"].startswith("withheld"):
                anchors = review.get("nvd_anchors") or []
                checks["subversion_cpe_anchors_present"] = bool(anchors)
                for version in anchors:
                    cycle = version.rsplit(".", 1)[0]
                    result = q.cpe(f"{review['cpe']}:{version}:*:*:*:*:*:*:*")
                    project = q.product("apache-subversion", version)
                    phase = review["release_line_phases"][cycle]
                    expected = "eol" if phase == "No longer supported" else "supported"
                    checks["subversion_cpe_" + version] = (
                        result.get("coverage") == "current_cpe_mapping"
                        and result["status"] == project["status"] == expected
                    )
            checks["subversion_debian_scope"] = all(
                q.package(
                    f"pkg:deb/debian/subversion@{version}?arch=source", distro=suite
                ).get("source")
                != "Apache Subversion"
                for version, suite in [
                    ("1.14.2-4+deb12u1", "debian:bookworm"),
                    ("1.14.5-3", "debian:trixie"),
                ]
            )
        checks["reviewed_artifact_identities_have_publisher_evidence"] = bool(
            reviewed
        ) and all(
            dbrow is not None
            and dbrow[0] in ["reviewed-publisher-identity", "endoflife.date"]
            and dbrow[1] == rule["slug"]
            for rule in reviewed
            for dbrow in [
                q.db.execute(
                    "select i.source,c.slug from identity_map i join current_products c on c.product_id=i.product_id where i.identity=? and i.scope='upstream'",
                    (rule["purl"],),
                ).fetchone()
            ]
        )
        if not reviewed:
            reasons["reviewed_artifact_identities_have_publisher_evidence"] = (
                "no reviewed artifact identities were verified"
            )
        run_query_cases(q, reviewed, results)
    checks["scoped_query_cases"] = bool(results) and all(
        v is True for v in results.values()
    )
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
        empty_config = testdir / "empty-config.yaml"
        empty_config.write_text("{}\n")

        def command(args, label, expected_exit=0):
            prefix = [str(scanner), "--config", str(empty_config)]
            if args[0] not in ["db", "assess"]:
                prefix += ["--api-key", ""]
            r = subprocess.run(
                prefix + list(map(str, args)),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            (testdir / (label + ".stdout")).write_text(r.stdout)
            (testdir / (label + ".stderr")).write_text(r.stderr)
            if r.returncode != expected_exit:
                raise RuntimeError(label + ": " + r.stderr)
            return r

        command(["db", "import", release / "xeol-db.tar.gz"], "import")
        command(["db", "status"], "status")
        fixture = json.loads((ROOT / "examples/inventory.syft.json").read_text())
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
        purls = testdir / "cases.purl"
        purls.write_text("\n".join(p + "@" + v for n, v, p, w in cases) + "\n")

        def identities(output):
            return {
                (p["identity"], p["version"])
                for match in json.loads(output)["matches"]
                for p in [parse_purl(match["artifact"]["purl"])]
            }

        expected = {
            (parsed["identity"], parsed["version"])
            for n, v, p, wanted in cases
            if wanted
            for parsed in [parse_purl(p + "@" + v)]
        }
        purl_result = command(
            ["purl:" + str(purls), "-o", "json", "-q", "-l", "0d"], "purl-scan"
        )
        checks["purl_scanner_cases"] = identities(purl_result.stdout) == expected
        fail_result = command(
            [
                "purl:" + str(purls),
                "-o",
                "json",
                "-q",
                "-l",
                "0d",
                "--fail-on-eol-found",
            ],
            "purl-eol-policy",
            expected_exit=1,
        )
        checks["purl_eol_exit_policy"] = identities(fail_result.stdout) == expected
        clear = testdir / "no-finding.purl"
        clear.write_text("pkg:golang/github.com/caddyserver/caddy/v2@2.8.4\n")
        clear_result = command(
            [
                "purl:" + str(clear),
                "-o",
                "json",
                "-q",
                "-l",
                "0d",
                "--fail-on-eol-found",
            ],
            "purl-no-finding",
        )
        checks["purl_no_finding_exit_policy"] = not identities(clear_result.stdout)
        for label, text in [("empty", ""), ("invalid", "this is not a PURL\n")]:
            bad = testdir / (label + ".purl")
            bad.write_text(text)
            error = command(
                ["purl:" + str(bad), "-o", "json"],
                "purl-" + label,
                expected_exit=1,
            )
            checks["purl_" + label + "_error"] = "panic" not in error.stderr and bool(
                error.stderr
            )
        upload = command(
            ["purl:" + str(purls), "--api-key", "blocked-no-network-test"],
            "purl-upload-rejected",
            expected_exit=1,
        )
        checks["purl_upload_rejected"] = (
            "PURL-only scans cannot be uploaded" in upload.stderr
            and "panic" not in upload.stderr
        )
        assessment_args = ["assess", "--database", release / "knowledge.db"]
        assessed = command(assessment_args + ["--file", purls], "explicit-assessment")
        observed = {
            r["purl"]: r["status"] for r in json.loads(assessed.stdout)["packages"]
        }
        reference = Database(release / "knowledge.db")
        try:
            expected_states = {
                raw: reference.package(raw, advisories=False)["status"]
                for raw in observed
            }
            aliases = list(
                dict.fromkeys(
                    r["purl"] + "@" + version
                    for r in reviewed
                    for version in [r["version"]]
                    + [p["version"] for p in r.get("additional_releases", [])]
                )
            )
            aliases.append("pkg:github/PowerDNS/Weakforced@v3.2.0")
            alias_result = command(
                assessment_args + aliases, "reviewed-artifact-assessment"
            )
            alias_states = {
                r["purl"]: r["status"]
                for r in json.loads(alias_result.stdout)["packages"]
            }
            checks["go_python_reviewed_artifact_assessment_states"] = (
                len(alias_states) == len(aliases)
                and alias_states
                == {
                    raw: reference.package(raw, advisories=False)["status"]
                    for raw in aliases
                }
                and all(s != "unknown" for s in alias_states.values())
            )
        finally:
            reference.close()
        checks["go_python_explicit_assessment_states"] = (
            len(observed) == len(cases) and observed == expected_states
        )
        command(
            assessment_args + ["--file", purls, "--strict-unknown", "--fail-on-eol"],
            "assessment-unknown-precedence",
            expected_exit=2,
        )
        command(
            assessment_args + ["pkg:pypi/django@2.2.0", "--fail-on-eol"],
            "assessment-eol-exit",
            expected_exit=1,
        )
        command(
            assessment_args
            + [
                "pkg:golang/github.com/caddyserver/caddy/v2@2.8.4",
                "--strict-unknown",
                "--fail-on-eol",
            ],
            "assessment-supported-exit",
        )
        command(assessment_args, "assessment-input-error", expected_exit=3)
        checks["explicit_assessment_policy_and_error_exits"] = True
    return finish(release, checks, results, reasons, scanner)


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--release", required=True)
    p.add_argument("--base", required=True)
    p.add_argument("--sources", required=True)
    p.add_argument("--scanner")
    p.add_argument("--require-scanner", action="store_true")
    a = p.parse_args()
    r = validate(a.release, a.base, a.sources, a.scanner, a.require_scanner)
    print(json.dumps(r, indent=2))
    raise SystemExit(0 if r["passed"] else 1)
