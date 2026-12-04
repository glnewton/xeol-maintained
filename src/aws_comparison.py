"""Compare AWS service support calendars with a retained endoflife.date catalog."""

import argparse
import csv
import datetime
import json
from pathlib import Path
import re

from core import sha
from mapping_evidence import AWS, decode, observations


# The RDS calendar also publishes community EOL and pricing milestones.
# Only these service support-end columns correspond to the two catalog phases.
CALENDARS = {
    "amazon-eks": (
        "Kubernetes version",
        "End of standard support",
        "End of extended support",
    ),
    "amazon-rds-postgresql": (
        "PostgreSQL major version",
        "RDS end of standard support date",
        "RDS end of Extended Support date",
    ),
}
PHASES = (("standard", "eolFrom"), ("extended", "eoesFrom"))
FIELDS = (
    "policy",
    "cycle",
    "phase",
    "publisher_value",
    "catalog_value",
    "assessment",
    "source",
)


def date_value(value):
    """Return the ISO day or month, retaining the precision of the source."""
    for fmt in ("%Y-%m-%d", "%B %d, %Y", "%d %B %Y", "%B %Y", "%Y-%m"):
        try:
            parsed = datetime.datetime.strptime(value.strip(), fmt).date()
        except ValueError:
            continue
        if fmt in ("%B %Y", "%Y-%m"):
            return parsed.isoformat()[:7]
        return parsed.isoformat()
    return None


def assess(publisher, catalog):
    if publisher.strip().upper() == "N/A":
        return (
            "publisher_not_applicable_catalog_dated"
            if catalog
            else "publisher_not_applicable_catalog_undated"
        )
    if not publisher.strip():
        return "publisher_date_unavailable"
    published = date_value(publisher)
    if published is None:
        return "publisher_date_unrecognized"
    if not catalog:
        return "catalog_undated"
    recorded = date_value(catalog)
    if recorded is None:
        return "catalog_date_unrecognized"
    if len(published) == 7 or len(recorded) == 7:
        return (
            "month_matches_day_unverified"
            if published[:7] == recorded[:7]
            else "month_differs"
        )
    return "day_matches" if published == recorded else "day_differs"


def compare(catalog, evidence):
    """Yield one row per support phase for the union of service versions."""
    projects = {p["name"]: p for p in catalog}
    for slug, (version_column, *columns) in CALENDARS.items():
        name = slug + ".html"
        sources = [r for r in evidence if r["name"] == name]
        if len(sources) > 1:
            raise ValueError("duplicate AWS calendar in source evidence: " + name)
        source = sources[0] if sources else {}
        if source and (source["url"] != AWS[slug] or source["policies"] != [slug]):
            raise ValueError("AWS calendar source binding differs: " + name)
        outcome = source.get("outcome", "not_collected")
        published = {}
        for row in source.get("observations", []):
            label = row.get(version_column, "").strip()
            cycle = label
            if slug == "amazon-rds-postgresql":
                match = re.fullmatch(
                    r"PostgreSQL (\d+(?:\.\d+)*)(?: Deprecated)?", label
                )
                cycle = match[1] if match else label
            published.setdefault(cycle, []).append(row)
        recorded = {}
        for release in projects.get(slug, {}).get("releases", []):
            cycle = release["name"]
            if cycle in recorded:
                raise ValueError(f"duplicate catalog cycle: {slug} {cycle}")
            recorded[cycle] = release

        def order(cycle):
            if re.fullmatch(r"\d+(?:\.\d+)*", cycle):
                return (1, tuple(int(part) for part in cycle.split(".")), cycle)
            return (0, (), cycle)

        for cycle in sorted(
            set(recorded) | set(published) or {""}, key=order, reverse=True
        ):
            rows = published.get(cycle, [])
            release = recorded.get(cycle)
            for (phase, field), column in zip(PHASES, columns, strict=True):
                # Preserve conflicting publisher values for review.
                publisher = " | ".join(row.get(column, "") for row in rows)
                catalog_value = release.get(field) if release else None
                if outcome != "observed":
                    assessment = "publisher_calendar_" + outcome
                elif not rows:
                    assessment = "publisher_cycle_missing"
                elif len(rows) > 1:
                    assessment = "publisher_cycle_ambiguous"
                elif not re.fullmatch(r"\d+(?:\.\d+)*", cycle):
                    assessment = "publisher_cycle_unrecognized"
                elif release is None:
                    assessment = "catalog_cycle_missing"
                else:
                    assessment = assess(publisher, catalog_value)
                yield (
                    slug,
                    cycle,
                    phase,
                    publisher,
                    catalog_value or "",
                    assessment,
                    AWS[slug],
                )


def include_legacy_calendars(snapshot, evidence):
    """Recover exact AWS URLs from snapshots collected before mapping evidence."""
    result = list(evidence)
    present = {row["name"] for row in result}
    if all(slug + ".html" in present for slug in CALENDARS):
        return result
    records = {
        r["name"]: r for r in json.loads((snapshot / "manifest.json").read_bytes())
    }
    for slug in CALENDARS:
        name = slug + ".html"
        path = f"policies/{slug}.body"
        r = records.get(path, {})
        if name in present or r.get("url") != AWS[slug]:
            continue
        values = []
        outcome = "unavailable"
        if "error" not in r and r.get("status") == 200:
            if r.get("file") != path or sha(snapshot / path) != r.get("sha256"):
                raise ValueError("legacy AWS calendar path or hash mismatch: " + path)
            try:
                values = list(
                    observations(name, decode((snapshot / path).read_bytes()), [slug])
                )
                outcome = "observed" if values else "no_records"
            except (KeyError, TypeError, ValueError):
                outcome = "invalid_response"
        result.append(
            dict(
                name=name,
                url=AWS[slug],
                policies=[slug],
                outcome=outcome,
                observations=values,
            )
        )
    return result


def write(output, catalog, evidence):
    rows = list(compare(catalog, evidence))
    with output.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(FIELDS)
        writer.writerows(rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    write(
        args.out,
        json.loads(args.catalog.read_bytes())["result"],
        json.loads(args.evidence.read_bytes()),
    )
