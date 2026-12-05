"""Report component coverage for SBOM JSON files against a local Xeol database."""

import argparse
import json
from pathlib import Path
import sqlite3
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from sbom_coverage import inspect_files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "inputs", nargs="+", help="SBOM files or directories of JSON files"
    )
    parser.add_argument("--db", type=Path, default=ROOT / "database/xeol.db")
    parser.add_argument(
        "--json", action="store_true", help="emit component details and counts as JSON"
    )
    parser.add_argument(
        "--fail-on-gaps",
        action="store_true",
        help="return exit 1 if any component lacks coverage",
    )
    args = parser.parse_args()
    try:
        report = inspect_files(args.db, args.inputs)
    except (OSError, ValueError, sqlite3.Error) as exc:
        parser.exit(2, f"Coverage check failed: {exc}\n")
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Database: {report['database']} (built {report['database_built']})")
        for doc in report["documents"]:
            stats = doc["summary"]
            print(f"{doc['file']}  {stats['covered']}/{stats['total']} covered")
            for row in doc["components"]:
                if row["coverage"] != "covered":
                    name = row.get("name") or row.get("ref") or "(unnamed)"
                    print(f"  {name} {row.get('version') or ''}  {row['coverage']}")
        stats = report["summary"]
        percent = f" ({stats['covered_percent']}%)" if stats["total"] else ""
        print(
            f"Total: {stats['covered']}/{stats['total']} component occurrences covered{percent}"
        )
        if report["skipped_json"]:
            print(f"Skipped {len(report['skipped_json'])} unrelated JSON files.")
        for error in report["errors"]:
            print(f"{error.get('file', 'Input')}: {error['error']}", file=sys.stderr)
    if report["errors"]:
        return 2
    stats = report["summary"]
    return int(args.fail_on_gaps and stats["covered"] < stats["total"])


if __name__ == "__main__":
    sys.exit(main())
