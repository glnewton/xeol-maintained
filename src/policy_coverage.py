"""Measure policy and artifact coverage separately, retaining every denominator."""

import collections
import csv
import json
import pathlib

from core import parse_cpe


def measure(db):
    purls = collections.defaultdict(set)
    for pid, raw in db.execute("select product_id,purl from purls"):
        purls[pid].add(raw)
    cycles = dict(
        db.execute("select product_id,count(*) from cycles group by product_id")
    )
    cpes = collections.defaultdict(set)
    rejected = collections.defaultdict(list)
    owners = collections.defaultdict(set)
    for pid, raw in db.execute("select product_id,cpe from cpes"):
        try:
            identity = parse_cpe(raw)["identities"][0]
            cpes[pid].add(identity)
            owners[identity].add(pid)
        except ValueError as error:
            rejected[pid].append({"cpe": raw, "reason": str(error)})
    rows = []
    for slug, pid in db.execute(
        "select slug,product_id from current_products order by slug"
    ):
        usable = sorted(c for c in cpes[pid] if len(owners[c]) == 1)
        haspurl = bool(purls[pid] and cycles.get(pid))
        hascpe = bool(usable and cycles.get(pid))
        rows.append(
            {
                "slug": slug,
                "scanner_purls": sorted(purls[pid]),
                "usable_cpes": usable,
                "cycle_rows": cycles.get(pid, 0),
                "project_query_available": bool(cycles.get(pid)),
                "artifact_coverage": (
                    "purl+cpe"
                    if haspurl and hascpe
                    else (
                        "purl" if haspurl else "cpe" if hascpe else "project_query_only"
                    )
                ),
                "unassessed_cpes": rejected[pid],
                "ambiguous_cpes": sorted(c for c in cpes[pid] if len(owners[c]) > 1),
            }
        )
    return {
        "policy_resources": len(rows),
        "scanner_purl_policy_products": sum(
            r["artifact_coverage"] in ["purl", "purl+cpe"] for r in rows
        ),
        "unambiguous_literal_cpe_policy_products": sum(
            r["artifact_coverage"] in ["cpe", "purl+cpe"] for r in rows
        ),
        "purl_cpe_union_policy_products": sum(
            r["artifact_coverage"] != "project_query_only" for r in rows
        ),
        "project_query_policy_products": sum(
            r["project_query_available"] for r in rows
        ),
        "project_query_only_policy_products": sum(
            r["artifact_coverage"] == "project_query_only" for r in rows
        ),
        "note": "Structural mapping coverage; it does not count installed, supported or affected packages. A project query requires an explicitly named project/version and does not infer artifact identity or contract eligibility.",
        "policies": rows,
    }


def write(db, release):
    release = pathlib.Path(release)
    result = measure(db)
    (release / "policy-coverage.json").write_text(json.dumps(result, indent=2) + "\n")
    with (release / "policy-coverage.csv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(result["policies"][0]))
        writer.writeheader()
        for row in result["policies"]:
            writer.writerow(
                {k: json.dumps(v) if isinstance(v, list) else v for k, v in row.items()}
            )
    return {k: v for k, v in result.items() if k != "policies"}
