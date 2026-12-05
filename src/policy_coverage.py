"""Measure policy and artifact coverage separately, retaining every denominator."""

import collections
import csv
import json
import pathlib

from core import parse_cpe, parse_purl, choose_cycle


def measure(db):
    purls = collections.defaultdict(set)
    for pid, raw in db.execute("select product_id,purl from purls"):
        purls[pid].add(raw)
    cycles = dict(
        db.execute("select product_id,count(*) from cycles group by product_id")
    )
    probes = collections.defaultdict(list)
    if db.execute(
        "select 1 from sqlite_master where name='lifecycle_evidence'"
    ).fetchone():
        choices = collections.defaultdict(list)
        for pid, label in db.execute(
            "select c.product_id,c.release_cycle from cycles c join current_products p on p.product_id=c.product_id"
        ):
            choices[pid].append({"release_cycle": label})
        for pid, label, payload in db.execute(
            "select product_id,cycle,payload from lifecycle_evidence"
        ):
            version = (json.loads(payload).get("latest") or {}).get("name")
            if not version:
                continue
            selected = choose_cycle(version, choices[pid])
            probes[pid].append(
                {
                    "reported_version": version,
                    "expected_cycle": label,
                    "selected_cycle": selected["release_cycle"] if selected else None,
                    "matches": bool(selected and selected["release_cycle"] == label),
                }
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
    purl_types = collections.defaultdict(set)
    rejected_purls = collections.defaultdict(list)
    for pid, raws in purls.items():
        for raw in raws:
            try:
                purl_types[pid].add(parse_purl(raw)["type"])
            except (ValueError, TypeError, AttributeError) as error:
                rejected_purls[pid].append({"purl": raw, "reason": str(error)})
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
                "purl_types": sorted(purl_types[pid]),
                "usable_cpes": usable,
                "cycle_rows": cycles.get(pid, 0),
                "project_query_available": bool(cycles.get(pid)),
                "reported_version_cycle_probe": {
                    "tested": len(probes[pid]),
                    "matched": sum(p["matches"] for p in probes[pid]),
                    "unresolved_examples": [p for p in probes[pid] if not p["matches"]][
                        :5
                    ],
                },
                "artifact_coverage": (
                    "purl+cpe"
                    if haspurl and hascpe
                    else (
                        "purl" if haspurl else "cpe" if hascpe else "project_query_only"
                    )
                ),
                "unassessed_cpes": rejected[pid],
                "unparsed_purls": rejected_purls[pid],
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
        "package_manager_purl_policy_products": sum(
            bool(
                set(r["purl_types"])
                & {
                    "pypi",
                    "npm",
                    "maven",
                    "golang",
                    "cargo",
                    "nuget",
                    "gem",
                    "composer",
                    "brew",
                    "hex",
                    "pub",
                    "conan",
                }
            )
            for r in rows
        ),
        "container_purl_policy_products": sum(
            "docker" in r["purl_types"] for r in rows
        ),
        "repository_purl_policy_products": sum(
            bool(set(r["purl_types"]) & {"github", "gitlab", "bitbucket"}) for r in rows
        ),
        "artifact_mapped_policies_with_a_matching_latest_version": sum(
            r["artifact_coverage"] != "project_query_only"
            and r["reported_version_cycle_probe"]["matched"] > 0
            for r in rows
        ),
        "artifact_mapped_policies_needing_version_or_context_rules": sum(
            r["artifact_coverage"] != "project_query_only"
            and r["reported_version_cycle_probe"]["tested"] > 0
            and r["reported_version_cycle_probe"]["matched"] == 0
            for r in rows
        ),
        "note": "Structural mapping coverage; it does not count installed, supported or affected packages. A project query requires an explicitly named project/version and does not infer artifact identity or contract eligibility.",
        "policies": rows,
    }


def workqueue(products, coverage):
    """Route research by publisher category without assigning identities or dates."""
    projects = {p["name"]: p for p in products}
    next_evidence = {
        "service": "provider resource ID, deployed engine/version and service policy",
        "device": "exact device model, firmware and publisher support policy",
        "os": "distribution, edition/build, architecture and binary/source relationship",
        "standard": "implementation product and version; a standard is not a software artifact",
    }
    rows = []
    context = []
    for policy in coverage["policies"]:
        project = projects[policy["slug"]]
        if policy["artifact_coverage"] == "project_query_only":
            category = project.get("category", "unclassified")
            rows.append(
                {
                    "slug": policy["slug"],
                    "category": category,
                    "next_evidence": next_evidence.get(
                        category,
                        "publisher artifact coordinates and release-version relationship",
                    ),
                    "policy_reference": project.get("links", {}).get("releasePolicy"),
                    "catalogue_reference": project.get("links", {}).get("html"),
                }
            )
        elif (
            policy["reported_version_cycle_probe"]["tested"]
            and not policy["reported_version_cycle_probe"]["matched"]
        ):
            context.append(
                {
                    "slug": policy["slug"],
                    "category": project.get("category"),
                    "examples": policy["reported_version_cycle_probe"][
                        "unresolved_examples"
                    ],
                }
            )
    return {
        "unmapped_policies": len(rows),
        "unmapped_by_category": dict(
            sorted(collections.Counter(r["category"] for r in rows).items())
        ),
        "unmapped_by_next_evidence": dict(
            sorted(collections.Counter(r["next_evidence"] for r in rows).items())
        ),
        "unmapped": rows,
        "mapped_policies_needing_version_or_context_rules": context,
        "note": "Research routing is not a lifecycle verdict or proof that a policy has a package identifier. Version probes use source-reported latest strings; passing one is not validation of every release or installed artifact.",
    }


def write(db, release, products=None):
    release = pathlib.Path(release)
    result = measure(db)
    (release / "policy-coverage.json").write_text(json.dumps(result, indent=2) + "\n")
    if not result["policies"]:
        raise ValueError("no current policies to measure; refusing to write empty coverage")
    with (release / "policy-coverage.csv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(result["policies"][0]))
        writer.writeheader()
        for row in result["policies"]:
            writer.writerow(
                {
                    k: json.dumps(v) if isinstance(v, (list, dict)) else v
                    for k, v in row.items()
                }
            )
    if products is not None:
        queue = workqueue(products, result)
        (release / "mapping-workqueue.json").write_text(
            json.dumps(queue, indent=2) + "\n"
        )
        with (release / "mapping-workqueue.csv").open("w") as stream:
            writer = csv.DictWriter(
                stream,
                fieldnames=[
                    "slug",
                    "category",
                    "next_evidence",
                    "policy_reference",
                    "catalogue_reference",
                ],
            )
            writer.writeheader()
            writer.writerows(queue["unmapped"])
    return {k: v for k, v in result.items() if k != "policies"}


def compare(previous, current, upstream_products=None):
    """Compare the shared policy cohort; additions/removals are reported separately."""

    def policies(snapshot):
        rows = snapshot["policies"]
        mapping = {r["slug"]: r for r in rows}
        if len(mapping) != len(rows) or snapshot["policy_resources"] != len(rows):
            raise ValueError("coverage policy count or duplicate slug mismatch")
        return mapping

    before, after = policies(previous), policies(current)
    shared = set(before) & set(after)
    mapped = lambda row: row["artifact_coverage"] != "project_query_only"
    gains = sorted(
        slug for slug in shared if not mapped(before[slug]) and mapped(after[slug])
    )
    losses = sorted(
        slug for slug in shared if mapped(before[slug]) and not mapped(after[slug])
    )
    upstream = set()
    cpe_owners = collections.defaultdict(set)
    if upstream_products is not None:
        for product in upstream_products:
            for identity in product["identifiers"]:
                try:
                    if identity["type"] == "purl" and parse_purl(identity["id"])[
                        "type"
                    ] not in {"deb", "rpm", "apk"}:
                        upstream.add(product["name"])
                    if identity["type"] == "cpe":
                        cpe_owners[parse_cpe(identity["id"])["identities"][0]].add(
                            product["name"]
                        )
                except ValueError:
                    continue
        for owners in cpe_owners.values():
            if len(owners) == 1:
                upstream.update(owners)
    return {
        "previous_policy_count": len(before),
        "current_policy_count": len(after),
        "shared_policy_cohort": len(shared),
        "previous_mapped_in_shared_cohort": sum(mapped(before[s]) for s in shared),
        "current_mapped_in_shared_cohort": sum(mapped(after[s]) for s in shared),
        "gained_artifact_mappings": gains,
        "lost_artifact_mappings": losses,
        "new_policy_slugs": sorted(set(after) - set(before)),
        "removed_policy_slugs": sorted(set(before) - set(after)),
        "gain_attribution": (
            {
                s: (
                    "upstream identifiers"
                    if s in upstream
                    else "reviewed mapping or reader change"
                )
                for s in gains
            }
            if upstream_products is not None
            else None
        ),
        "gains_with_matching_latest_version": [
            s
            for s in gains
            if after[s].get("reported_version_cycle_probe", {}).get("matched", 0) > 0
        ],
        "gains_needing_context_or_version_rules": [
            s
            for s in gains
            if after[s].get("reported_version_cycle_probe", {}).get("tested", 0) > 0
            and after[s]["reported_version_cycle_probe"]["matched"] == 0
        ],
        "note": "Matched policy slugs define the common denominator. Source additions/removals are separate from mapping gains; repository, container and package-manager PURLs describe different artifact scopes and may overlap.",
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(
        description="Compare policy mapping coverage on a fixed cohort"
    )
    parser.add_argument("--previous", required=True, type=pathlib.Path)
    parser.add_argument("--current", required=True, type=pathlib.Path)
    parser.add_argument("--upstream", type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    args = parser.parse_args()
    result = compare(
        json.loads(args.previous.read_text()),
        json.loads(args.current.read_text()),
        json.loads(args.upstream.read_text())["result"] if args.upstream else None,
    )
    args.out.write_text(json.dumps(result, indent=2) + "\n")
