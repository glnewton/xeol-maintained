"""Distinguish absent sources from unresolved artifact identity using current resources."""

import collections, contextlib, csv, json, pathlib, sqlite3
from core import name_key

FIELDS = [
    "legacy_id",
    "name",
    "historical_purls",
    "historical_cycle_rows",
    "work",
    "current_project_candidates",
    "official_vendor_candidates",
    "historical_reference",
]


def connect_ro(path):
    path = pathlib.Path(path)
    if not path.is_file():
        raise FileNotFoundError("required database is missing: " + str(path))
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)


def analyze(base, source, release):
    base, source, release = map(pathlib.Path, (base, source, release))
    d = json.loads((source / "products-full.json").read_text())
    names = collections.defaultdict(set)
    for p in d["result"]:
        for name in [p["name"], p["label"]] + p.get("aliases", []):
            names[name_key(name)].add(p["name"])
    with contextlib.closing(
        connect_ro(release / "knowledge.db")
    ) as db, contextlib.closing(connect_ro(base)) as b:
        return _analyze(db, b, names, release)


def _analyze(db, b, names, release):
    vendor = collections.defaultdict(set)
    for v, p in db.execute("select distinct vendor,product from vendor_lifecycle"):
        vendor[name_key(p)].add((v, p))
    purls = collections.Counter(
        {
            r[0]: r[1]
            for r in b.execute(
                "select product_id,count(*) from purls group by product_id"
            )
        }
    )
    cycles = collections.defaultdict(list)
    for pid, cycle, date, flag in b.execute(
        "select product_id,release_cycle,eol,eol_bool from cycles"
    ):
        cycles[pid].append((cycle, date, flag))
    bridges = {
        r[0] for r in db.execute("select distinct legacy_id from identity_bridges")
    }
    vendorlinks = {
        r[0] for r in db.execute("select distinct legacy_id from vendor_bridges")
    }
    rows = []
    for pid, name, url in b.execute("select id,name,permalink from products"):
        if not cycles[pid] and not purls[pid]:
            continue
        current = sorted(names.get(name_key(name), set()))
        vendor_matches = sorted(vendor.get(name_key(name), set()))
        hascycles = bool(cycles[pid])
        if pid in bridges:
            work = "current identity bridge recorded"
        elif pid in vendorlinks:
            work = "official vendor resource linked; edition/version context required"
        elif current:
            work = "current project source found; artifact mapping still requires verification"
        elif vendor_matches:
            work = "official vendor resource found; context verification required"
        elif hascycles:
            work = "historical lifecycle source needs recovery or authoritative replacement"
        else:
            work = "no lifecycle policy established; registry/advisory evidence is separate"
        rows.append(
            {
                "legacy_id": pid,
                "name": name,
                "historical_purls": purls[pid],
                "historical_cycle_rows": len(cycles[pid]),
                "work": work,
                "current_project_candidates": " | ".join(current),
                "official_vendor_candidates": " | ".join(
                    v + ": " + p for v, p in vendor_matches
                ),
                "historical_reference": url,
            }
        )
    rows.sort(
        key=lambda r: (
            0 if r["historical_cycle_rows"] and r["historical_purls"] else 1,
            -r["historical_cycle_rows"],
            r["name"],
        )
    )
    with (release / "resource-backlog.csv").open("w") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    result = {
        "rows": len(rows),
        "classification": dict(collections.Counter(r["work"] for r in rows)),
        "historical_products_with_lifecycle": sum(bool(v) for v in cycles.values()),
        "note": "A matching product label locates a resource; it does not approve an artifact-to-policy mapping.",
    }
    (release / "resource-backlog-summary.json").write_text(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    import argparse

    a = argparse.ArgumentParser()
    a.add_argument("--base", required=True)
    a.add_argument("--source", required=True)
    a.add_argument("--release", required=True)
    v = a.parse_args()
    print(json.dumps(analyze(v.base, v.source, v.release), indent=2))
