"""Check the published July lifecycle dispositions against their original SQLite rows."""

import argparse
from collections import Counter
from contextlib import ExitStack, closing
import csv
from datetime import date, timedelta
import hashlib
import json
from pathlib import Path
import re
import sqlite3
from urllib.parse import urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
PUBLISHED = ROOT / "docs/evidence/2026-12-04-july/dispositions.csv"
BASELINE = ROOT / "data/base/xeol.db"
FIELDS = {
    "row_id",
    "july_product_id",
    "july_release_cycle",
    "july_eol",
    "publisher_end",
    "decision",
    "resolved_end",
    "precision",
    "phase",
    "source_url",
    "source_sha256",
}


def parse_day(value):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValueError(f"invalid calendar date {value!r}")
    return date.fromisoformat(value)


def require_https(value):
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname:
        raise ValueError(f"expected publisher HTTPS URL, found {value!r}")
    return url


def check_decision(row):
    decision, end = row["decision"], row["publisher_end"]
    url = require_https(row["source_url"])
    if not row["phase"].strip():
        raise ValueError("missing support phase")
    if decision == "conflicting_sources":
        if not row.get("other_source_url") or not row.get("other_source_sha256"):
            raise ValueError("conflicting sources requires opposing evidence")
        if row["precision"] != "unresolved" or row["resolved_end"]:
            raise ValueError("conflicting sources must leave the resolved end open")
        return

    is_month = bool(re.fullmatch(r"[0-9]{4}-[0-9]{2}", end))
    publisher = parse_day(end + "-01" if is_month else end)
    try:
        july = parse_day(row["july_eol"])
    except ValueError:
        july = None

    if decision in {"boundary_convention", "boundary_unverified"}:
        if (
            url.hostname != "learn.microsoft.com"
            or "/lifecycle/products/" not in url.path
            or not july
            or is_month
            or july - publisher != timedelta(days=1)
        ):
            raise ValueError(
                "expected Microsoft publisher day immediately before the July date"
            )
        precision, resolved = (
            ("day", row["july_eol"])
            if decision == "boundary_convention"
            else ("unresolved", "")
        )
        if (row["precision"], row["resolved_end"]) != (precision, resolved):
            raise ValueError(f"invalid precision or resolved_end for {decision}")
        return
    if row["resolved_end"] != end:
        raise ValueError("resolved_end differs from publisher_end")
    if row["precision"] != ("month" if is_month else "day"):
        raise ValueError("precision differs from publisher_end")
    if july is None or july == date.min:
        expected = "established_date"
    elif is_month:
        expected = "confirmed_month" if end == july.isoformat()[:7] else "revised_date"
    elif publisher == july:
        expected = "confirmed_day"
    elif (publisher.year, publisher.month) == (july.year, july.month):
        expected = "refined_day"
    else:
        expected = "revised_date"
    if decision != expected:
        raise ValueError(f"expected decision {expected!r}, found {decision!r}")


def verify_proofs(path, digests):
    with zipfile.ZipFile(path) as archive:
        members = Counter(archive.namelist())
        for digest in sorted(digests):
            name = "proofs/" + digest
            if members[name] != 1:
                raise ValueError(
                    f"expected one ZIP member {name}, found {members[name]}"
                )
            with archive.open(name) as proof:
                actual = hashlib.file_digest(proof, "sha256").hexdigest()
            if actual != digest:
                raise ValueError(f"proof checksum mismatch for {name}")


def lookup_unreviewed(db, row_id):
    if db is None:
        return "july_membership_unverified", {
            "row_id": row_id,
            "publisher_reference": None,
            "explanation": "No published disposition. Supply the July database to check whether it contains this ID.",
        }
    cursor = db.execute(
        """SELECT c.id AS row_id, c.product_id AS july_product_id,
                  p.name AS july_product, c.release_cycle AS july_release_cycle,
                  c.eol AS july_eol, c.product_permalink AS july_cycle_product_permalink,
                  p.permalink AS july_parent_product_permalink
           FROM cycles c LEFT JOIN products p ON p.id = c.product_id
           WHERE c.id = ?""",
        (row_id,),
    )
    original = cursor.fetchone()
    if original is None:
        raise ValueError(f"cycle row {row_id} is absent from the July database")
    row = dict(zip((column[0] for column in cursor.description), original))
    # Historical permalinks identify products and do not establish publisher support dates.
    row["publisher_reference"] = None
    return "unreviewed", row


def review(path, db, row_id=None, proof_zip=None):
    seen, products, proofs = set(), set(), set()
    decisions = Counter()
    selected = None
    with path.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream)
        headers = reader.fieldnames or []
        if not FIELDS.issubset(headers) or len(set(headers)) != len(headers):
            raise ValueError("missing required CSV columns or duplicate header")
        for row in reader:
            try:
                if None in row or None in row.values():
                    raise ValueError("wrong number of CSV fields")
                rid = int(row["row_id"])
                pid = int(row["july_product_id"])
                if rid in seen:
                    raise ValueError(f"duplicate cycle row ID {rid}")
                if not re.fullmatch(r"[0-9a-f]{64}", row["source_sha256"]):
                    raise ValueError("invalid source_sha256")
                other_url = row.get("other_source_url") or ""
                other_digest = row.get("other_source_sha256") or ""
                if other_url or other_digest:
                    require_https(other_url)
                    if not re.fullmatch(r"[0-9a-f]{64}", other_digest):
                        raise ValueError("invalid other_source_sha256")
                    proofs.add(other_digest)
                check_decision(row)
                if db is not None:
                    original = db.execute(
                        "SELECT c.product_id, c.release_cycle, coalesce(c.eol,''), p.name "
                        "FROM cycles c JOIN products p ON p.id=c.product_id WHERE c.id=?",
                        (rid,),
                    ).fetchone()
                    if original is None or original[:3] != (
                        pid,
                        row["july_release_cycle"],
                        row["july_eol"],
                    ):
                        raise ValueError(
                            f"cycle row {rid} differs from the July baseline or is absent"
                        )
                    if "july_product" in row and row["july_product"] != original[3]:
                        raise ValueError(
                            f"product name for row {rid} differs from the July baseline"
                        )
                seen.add(rid)
                products.add(pid)
                proofs.add(row["source_sha256"])
                decisions[row["decision"]] += 1
                if row_id == rid:
                    selected = row
            except ValueError as error:
                raise ValueError(
                    f"{path.name} line {reader.line_num}: {error}"
                ) from error
    result = {
        "audited_count": len(seen),
        "unique_product_ids": len(products),
        "decisions": dict(sorted(decisions.items())),
    }
    if path.resolve() == PUBLISHED:
        summary = json.loads(path.with_name("summary.json").read_text())
        for key, value in result.items():
            if summary.get(key) != value:
                raise ValueError(f"{key} differs from published summary.json")
        if db is not None:
            july_count = db.execute("SELECT count(*) FROM cycles").fetchone()[0]
            if summary.get("july_cycle_rows") != july_count:
                raise ValueError("july_cycle_rows differs from the July database")
            if summary.get("outside_this_review") != july_count - len(seen):
                raise ValueError("outside_this_review differs from the July database")
    result["baseline_rows_verified"] = len(seen) if db is not None else None
    result["proof_blobs_verified"] = None
    if proof_zip is not None:
        verify_proofs(proof_zip, proofs)
        result["proof_blobs_verified"] = len(proofs)
    if row_id is not None:
        status = "reviewed"
        if selected is None:
            status, selected = lookup_unreviewed(db, row_id)
        result["lookup_status"] = status
        result["row"] = selected
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--csv",
        type=Path,
        default=PUBLISHED,
        help="dispositions CSV (default: published review)",
    )
    parser.add_argument(
        "--baseline",
        type=Path,
        help="verified July xeol.db (default: data/base/xeol.db)",
    )
    parser.add_argument(
        "--row-id",
        type=int,
        help="look up a reviewed or unreviewed July cycle (CSV-only lookup if the default database is absent)",
    )
    parser.add_argument(
        "--proof-zip",
        type=Path,
        help="verify each referenced proofs/<sha256> ZIP member",
    )
    args = parser.parse_args()
    baseline = args.baseline or BASELINE
    try:
        with ExitStack() as stack:
            db = None
            if args.baseline is not None or baseline.exists() or args.row_id is None:
                if not baseline.is_file():
                    raise ValueError(
                        f"missing July database at {baseline}; supply --baseline or use --row-id for a CSV lookup"
                    )
                expected = json.loads((ROOT / "historical-target.json").read_text())[
                    "actual_foundation"
                ]["database_sha256"]
                with baseline.open("rb") as stream:
                    if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                        raise ValueError(
                            "baseline SHA-256 differs from the pinned July database"
                        )
                db = stack.enter_context(
                    closing(
                        sqlite3.connect(
                            baseline.resolve().as_uri() + "?mode=ro", uri=True
                        )
                    )
                )
            result = review(args.csv, db, args.row_id, args.proof_zip)
        print(json.dumps(result, indent=2, ensure_ascii=False))
    except (OSError, ValueError, sqlite3.Error, csv.Error, zipfile.BadZipFile) as error:
        parser.exit(1, f"July lifecycle review failed: {error}\n")


if __name__ == "__main__":
    main()
