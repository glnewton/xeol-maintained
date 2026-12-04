"""Apply dated, publisher-reviewed corrections to current upstream cycle rows."""

import csv
from datetime import date, datetime
import json
from pathlib import Path
import re

from core import sha

REVIEW_DIR = Path("docs/evidence/2026-12-04-july")
RESOURCE = "reviews/scanner-corrections.csv"
REFERENCE = (REVIEW_DIR / "scanner-corrections.csv").as_posix()
ROOT = Path(__file__).resolve().parents[1]
ALLOWED = {
    "nodejs": {"11"},
    "ruby": {"2.5", "2.6", "3.1", "3.2"},
    "kubernetes": {"1.25"},
}
PROOF_FIELDS = ("publisher_end", "phase", "source_url", "source_sha256", "retrieved_at")


def register_snapshot(root, collector):
    """Freeze the local review as a derived input. No new publisher fetch occurred."""
    source = Path(root) / REFERENCE
    target = collector.path / RESOURCE
    target.parent.mkdir(exist_ok=True)
    temp = target.with_suffix(".pending")
    temp.write_bytes(source.read_bytes())
    temp.replace(target)
    collector.records[RESOURCE] = {
        "name": RESOURCE,
        "url": REFERENCE,
        "file": RESOURCE,
        "kind": "reviewed-local-input",
        "status": "derived",
        "bytes": target.stat().st_size,
        "sha256": sha(target),
    }
    collector.save()


def day(value):
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", value):
        raise ValueError(f"expected an exact calendar date: {value}")
    return date.fromisoformat(value)


def apply(db, sources, resources, as_of, root=ROOT):
    """Old snapshots lack the review marker and replay without an overlay."""
    if RESOURCE not in resources:
        return None
    proof = resources[RESOURCE]
    frozen = Path(sources) / RESOURCE
    if (
        proof.get("url") != REFERENCE
        or proof.get("file") != RESOURCE
        or proof.get("sha256") != sha(frozen)
        or sha(frozen) != sha(Path(root) / REFERENCE)
    ):
        raise ValueError("snapshot scanner corrections differ from the reviewed input")

    with (Path(root) / REVIEW_DIR / "dispositions.csv").open(newline="") as stream:
        accepted = {
            (r["project"], r["july_release_cycle"], *(r[k] for k in PROOF_FIELDS))
            for r in csv.DictReader(stream)
            if r["decision"] in {"refined_day", "revised_date"}
            and r["precision"] == "day"
            and r["resolved_end"] == r["publisher_end"]
        }
    results = []
    seen = set()
    with frozen.open(newline="") as stream:
        for review in csv.DictReader(stream):
            slug, cycle = review["slug"], review["cycle"]
            key = (slug, cycle)
            before, after = day(review["catalog_end"]), day(review["publisher_end"])
            fetched = datetime.fromisoformat(review["retrieved_at"])
            if (
                cycle not in ALLOWED.get(slug, set())
                or key in seen
                or before == after
                or fetched.utcoffset() is None
                or max(before, after)
                >= min(fetched.date(), datetime.fromisoformat(as_of).date())
                or not re.fullmatch(r"[0-9a-f]{64}", review["source_sha256"])
                or (*key, *(review[k] for k in PROOF_FIELDS)) not in accepted
            ):
                raise ValueError(f"unverified scanner correction for {slug} {cycle}")
            seen.add(key)
            rows = db.execute(
                "SELECT c.id,c.eol,c.eol_bool,p.source,e.payload FROM current_products u JOIN cycles c ON c.product_id=u.product_id "
                "JOIN lifecycle_evidence e ON e.product_id=c.product_id AND e.cycle=c.release_cycle "
                "LEFT JOIN row_provenance p ON p.table_name='cycles' AND p.row_id=c.id "
                "WHERE u.slug=? AND c.release_cycle=?",
                key,
            ).fetchall()
            if (
                len(rows) != 1
                or rows[0][3] != "endoflife.date"
                or rows[0][2] is not None
            ):
                outcome = "no_unique_current_catalog_cycle"
            elif (
                json.loads(rows[0][4]).get("isEol") is not True
                or json.loads(rows[0][4]).get("isMaintained") is not False
            ):
                outcome = "catalog_terminal_status_needs_review"
            elif rows[0][1] == review["publisher_end"]:
                outcome = "already_matches_publisher"
            elif rows[0][1] != review["catalog_end"]:
                outcome = "catalog_changed_needs_review"
            else:
                row_id = rows[0][0]
                db.execute(
                    "UPDATE cycles SET eol=? WHERE id=?",
                    (review["publisher_end"], row_id),
                )
                db.execute(
                    "UPDATE row_provenance SET source=?,as_of=?,reason=? WHERE table_name='cycles' AND row_id=?",
                    (
                        RESOURCE,
                        review["retrieved_at"],
                        json.dumps(review, sort_keys=True),
                        row_id,
                    ),
                )
                outcome = "applied"
            results.append({**review, "outcome": outcome})
    return results
