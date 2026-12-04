"""Compare a historical Xeol database with a maintained release, without editing either."""

import argparse
import collections
import csv
import datetime
import json
import os
import pathlib
import shutil
import sqlite3
import subprocess
import tempfile

from core import sha

ROOT = pathlib.Path(__file__).resolve().parents[1]
LEGACY = ("products", "cycles", "purls", "cpes", "vulns")
EVIDENCE = (
    "vendor_lifecycle",
    "advisories",
    "advisory_packages",
    "distro_packages",
    "distro_security",
    "distro_support",
    "ubuntu_oval",
    "ubuntu_oval_packages",
    "registry_resources",
    "quarantine",
)


def uri(path):
    return pathlib.Path(path).resolve().as_uri() + "?mode=ro"


def scalar(db, sql):
    return db.execute(sql).fetchone()[0]


def coverage(db, schema):
    return {
        "products_with_purls_and_cycles": scalar(
            db,
            f"""
            select count(*) from {schema}.products p
            where exists(select 1 from {schema}.purls u where u.product_id=p.id)
            and exists(select 1 from {schema}.cycles c where c.product_id=p.id)
        """,
        ),
        "distinct_purl_strings_with_cycles": scalar(
            db,
            f"""
            select count(distinct p.purl) from {schema}.purls p
            where exists(select 1 from {schema}.cycles c where c.product_id=p.product_id)
        """,
        ),
    }


def policy_key(date, flag):
    date = date[:10] if date and not date.startswith("0001-") else None
    return (
        ("explicit_eol", date)
        if flag == 1
        else (
            ("dated", date)
            if date
            else ("explicit_not_eol", None) if flag == 0 else ("unknown", None)
        )
    )


def policy_delta(db, pairs):
    """Compare exact cycle labels only for actually redirected historical identities."""
    changes = []
    matched = equal = ambiguous = 0
    for old_id, new_id in pairs:
        policies = []
        for schema, product_id in [("base", old_id), ("main", new_id)]:
            records = collections.defaultdict(set)
            for cycle, date, flag in db.execute(
                f"select release_cycle,eol,eol_bool from {schema}.cycles where product_id=?",
                (product_id,),
            ):
                records[cycle].add(policy_key(date, flag))
            policies.append(records)
        before, after = policies
        for cycle in sorted(before.keys() & after.keys()):
            matched += 1
            if len(before[cycle]) != 1 or len(after[cycle]) != 1:
                ambiguous += 1
                continue
            old, new = next(iter(before[cycle])), next(iter(after[cycle]))
            if old == new:
                equal += 1
                continue
            changes.append(
                {
                    "legacy_product_id": old_id,
                    "legacy_product": db.execute(
                        "select name from base.products where id=?", (old_id,)
                    ).fetchone()[0],
                    "current_product_id": new_id,
                    "current_product": db.execute(
                        "select name from main.products where id=?", (new_id,)
                    ).fetchone()[0],
                    "cycle": cycle,
                    "before_state": old[0],
                    "before_date": old[1],
                    "after_state": new[0],
                    "after_date": new[1],
                }
            )
    return {
        "redirected_product_pairs": len(pairs),
        "shared_exact_cycle_labels": matched,
        "equal_eol_policy": equal,
        "changed_eol_policy": len(changes),
        "distinct_current_product_cycles_with_changes": len(
            {(r["current_product_id"], r["cycle"]) for r in changes}
        ),
        "distinct_current_projects_with_changes": len(
            {r["current_product_id"] for r in changes}
        ),
        "ambiguous_cycle_pairs_excluded": ambiguous,
        "note": "Only exact labels on redirected identity pairs are compared. Multiple old aliases can refer to one current policy; these are not counts of unique projects or scanner verdict changes.",
        "changes": changes,
    }


def scanner_comparison(base, release, scanner, cases_path, out):
    cases = json.loads(cases_path.read_text())
    fixture = {
        "artifacts": [
            dict(
                id=str(i),
                name=c["name"],
                purl=c["purl"],
                version=c["purl"].rsplit("@", 1)[1],
                type="binary",
                foundBy="snapshot-comparison",
                locations=[],
                licenses=[],
                cpes=[],
            )
            for i, c in enumerate(cases)
        ],
        "artifactRelationships": [],
        "source": {"type": "directory", "target": "/public-comparison"},
        "distro": {},
        "descriptor": {"name": "syft", "version": "comparison-fixture"},
        "schema": {
            "version": "1.0.0",
            "url": "https://raw.githubusercontent.com/anchore/syft/main/schema/json/schema-1.0.0.json",
        },
    }
    (out / "cases.sbom.json").write_text(json.dumps(fixture, indent=2))
    config = out / "empty-config.yaml"
    config.write_text("{}\n")
    found = {}
    for label, database, metadata in [
        ("base", base, base.parent / "metadata.json"),
        ("maintained", release / "1/xeol.db", release / "1/metadata.json"),
    ]:
        cache = out / "cache" / label / "1"
        cache.mkdir(parents=True)
        shutil.copyfile(database, cache / "xeol.db")
        meta = json.loads(metadata.read_text())
        # The July mirror's original metadata has an empty checksum. Normalize
        # only test-cache metadata, with the exact unchanged database bytes.
        meta["checksum"] = "sha256:" + sha(database)
        (cache / "metadata.json").write_text(json.dumps(meta, indent=2))
        if sha(cache / "xeol.db") != sha(database):
            raise ValueError("scanner test cache copy differs from " + label + " database")
        env = os.environ.copy()
        env.update(
            XEOL_DB_CACHE_DIR=str(cache.parent),
            XEOL_DB_AUTO_UPDATE="false",
            XEOL_DB_VALIDATE_AGE="false",
            XEOL_DB_VALIDATE_BY_HASH_ON_START="true",
            XEOL_CHECK_FOR_APP_UPDATE="false",
            XEOL_API_KEY="",
        )
        result = subprocess.run(
            [
                str(scanner),
                "--config",
                str(config),
                "--api-key",
                "",
                "sbom:" + str(out / "cases.sbom.json"),
                "-o",
                "json",
                "-q",
                "-l",
                "0d",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=180,
        )
        (out / (label + ".stdout.json")).write_text(result.stdout)
        (out / (label + ".stderr.txt")).write_text(result.stderr)
        if result.returncode:
            raise RuntimeError(
                f"{label} scanner failed with exit {result.returncode}: {result.stderr}"
            )
        found[label] = {
            m["artifact"]["purl"] for m in json.loads(result.stdout)["matches"]
        }
    results = [
        dict(
            name=c["name"],
            purl=c["purl"],
            baseline_eol_finding=c["purl"] in found["base"],
            maintained_eol_finding=c["purl"] in found["maintained"],
            expected_maintained_finding=c["expected"],
        )
        for c in cases
    ]
    return {
        "scanner_sha256": sha(scanner),
        "cases_sha256": sha(cases_path),
        "method": "Same maintained scanner binary and Syft fixture for both databases, lookahead 0d, isolated caches, empty config/API key, network updates and age gate disabled, database hashes validated. Only cache metadata checksum is filled; original databases are unchanged.",
        "limitation": "Curated diagnostic cases reuse maintained validation expectations, not independent random ground truth. No finding is not a support verdict. This isolates database changes, not scanner-code changes.",
        "cases": results,
        "changed_findings": sum(
            r["baseline_eol_finding"] != r["maintained_eol_finding"] for r in results
        ),
        "maintained_matches_stored_expectations": all(
            r["maintained_eol_finding"] == r["expected_maintained_finding"]
            for r in results
        ),
    }


def compare(base, release, out, scanner=None, cases=None):
    base, release, out = (pathlib.Path(p).resolve() for p in (base, release, out))
    if out.exists():
        raise ValueError("comparison output already exists; choose a new directory")
    db = sqlite3.connect(uri(release / "knowledge.db"), uri=True)
    try:
        db.execute("attach database ? as base", (uri(base),))
        db.execute("attach database ? as scan", (uri(release / "1/xeol.db"),))
        tables = {}
        for table in LEGACY:
            columns = [r[1] for r in db.execute(f"pragma base.table_info({table})")]
            equal = " and ".join(f'b."{c}" is p."{c}"' for c in columns)
            before = scalar(db, f"select count(*) from base.{table}")
            after = scalar(db, f"select count(*) from main.{table}")
            unchanged = scalar(
                db,
                f"select count(*) from base.{table} b join main.{table} p on b.id=p.id where {equal}",
            )
            missing = scalar(
                db,
                f"select count(*) from base.{table} b where not exists(select 1 from main.{table} p where p.id=b.id)",
            )
            tables[table] = dict(
                before=before,
                after=after,
                net=after - before,
                unchanged_original_rows=unchanged,
                missing_original_ids=missing,
                modified_original_rows=before - unchanged - missing,
                added_ids=after - before + missing,
            )
            export_columns = ",".join(
                f'"{r[1]}"' for r in db.execute(f"pragma main.table_info({table})")
            )
            tables[table]["full_and_compact_rows_equal"] = not any(
                scalar(
                    db,
                    f"select count(*) from (select {export_columns} from {left}.{table} "
                    f"except select {export_columns} from {right}.{table})",
                )
                for left, right in [("main", "scan"), ("scan", "main")]
            )
        quarantined = {}
        for table, row_id, original in db.execute(
            "select table_name,row_id,original_row from quarantine"
        ):
            if table != "purls":
                raise ValueError("comparison expects PURL quarantine rows")
            columns = [r[1] for r in db.execute("pragma base.table_info(purls)")]
            row = db.execute(
                "select * from base.purls where id=?", (row_id,)
            ).fetchone()
            if row is None or dict(zip(columns, row)) != json.loads(original):
                raise ValueError(
                    "quarantined row does not reverse to the base row: " + str(row_id)
                )
            quarantined[row_id] = json.loads(original)
        purl_loss = scalar(
            db,
            """select count(*) from base.purls b where
            not exists(select 1 from main.purls p where p.id=b.id)
            and not exists(select 1 from quarantine q where q.table_name='purls' and q.row_id=b.id)""",
        )
        redirects = [
            dict(zip(["row_id", "purl", "legacy_id", "current_id"], row))
            for row in db.execute(
                """
            select b.id,b.purl,b.product_id,p.product_id from base.purls b
            join main.purls p on b.id=p.id where b.product_id!=p.product_id order by b.id
        """
            )
        ]
        pairs = sorted({(r["legacy_id"], r["current_id"]) for r in redirects})
        result = {
            "compared_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "base_sha256": sha(base),
            "maintained_scan_sha256": sha(release / "1/xeol.db"),
            "maintained_knowledge_sha256": sha(release / "knowledge.db"),
            "source_generated_at": json.loads((release / "summary.json").read_text())[
                "source_generated_at"
            ],
            "tables": tables,
            "coverage": {
                "base": coverage(db, "base"),
                "maintained": coverage(db, "main"),
            },
            "current_policies": scalar(db, "select count(*) from current_products"),
            "current_mapped_identities": scalar(
                db,
                "select count(distinct identity) from identity_map where source!='july-mirror'",
            ),
            "current_policies_with_identity_map": scalar(
                db,
                "select count(distinct product_id) from identity_map where source!='july-mirror'",
            ),
            "purl_redirects": len(redirects),
            "changed_original_purl_strings": scalar(
                db,
                "select count(*) from base.purls b join main.purls p on b.id=p.id where b.purl is not p.purl",
            ),
            "quarantined_original_rows_verified": len(quarantined),
            "unpreserved_original_purl_ids": purl_loss,
            "quarantine_reasons": dict(
                db.execute("select reason,count(*) from quarantine group by reason")
            ),
            "additional_evidence_tables": {
                t: scalar(db, "select count(*) from " + t) for t in EVIDENCE
            },
            "cycle_policy_comparison": policy_delta(db, pairs),
        }
    finally:
        db.close()
    # Build in a sibling temporary directory and publish by rename, so a
    # failure (e.g. a scanner error) never leaves a partial output directory.
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = pathlib.Path(tempfile.mkdtemp(prefix="." + out.name + ".", dir=out.parent))
    try:
        with (staging / "purl-redirects.csv").open("w", newline="") as stream:
            writer = csv.DictWriter(
                stream, fieldnames=["row_id", "purl", "legacy_id", "current_id"]
            )
            writer.writeheader()
            writer.writerows(redirects)
        if scanner:
            result["scanner_comparison"] = scanner_comparison(
                base, release, pathlib.Path(scanner).resolve(), cases, staging
            )
        (staging / "comparison.json").write_text(json.dumps(result, indent=2) + "\n")
        if out.exists():
            raise ValueError("comparison output appeared while comparing; not replaced")
        staging.chmod(0o755)
        staging.rename(out)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=pathlib.Path, required=True)
    parser.add_argument("--release", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--scanner", type=pathlib.Path)
    parser.add_argument(
        "--cases",
        type=pathlib.Path,
        default=ROOT / "docs/evidence/2026-11-13/scanner-cases.json",
    )
    args = parser.parse_args()
    result = compare(args.base, args.release, args.out, args.scanner, args.cases)
    print(
        json.dumps(
            {
                k: v
                for k, v in result.items()
                if k in ("tables", "coverage", "purl_redirects", "scanner_comparison")
            },
            indent=2,
        )
    )
