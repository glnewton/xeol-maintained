"""Replay the public mapping build and compare the SQLite schema and table contents."""

import argparse
from contextlib import closing
from itertools import zip_longest
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from package_release import quote_identifier, sqlite_schema


def compare(published, rebuilt):
    schema = sqlite_schema(published)
    if schema != sqlite_schema(rebuilt):
        raise ValueError("Mapping database schema differs from the public replay")
    for kind, name, _, _ in schema:
        if kind != "table":
            continue
        table = quote_identifier(name)
        columns = published.execute(f"SELECT * FROM {table} LIMIT 0").description
        positions = ", ".join(str(n) for n in range(1, len(columns) + 1))
        query = f"SELECT * FROM {table} ORDER BY {positions}"
        for expected, actual in zip_longest(
            published.execute(query), rebuilt.execute(query)
        ):
            if expected != actual:
                raise ValueError(f"Mapping table {name} differs from the public replay")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input", type=Path, default=ROOT / "database/inputs/mapping-evidence.json"
    )
    parser.add_argument(
        "--database", type=Path, default=ROOT / "database/mapping-evidence.db"
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        candidate = Path(directory) / "rebuilt.db"
        subprocess.run(
            [
                sys.executable,
                str(ROOT / "src/mapping_evidence.py"),
                "build",
                "--input",
                str(args.input),
                "--out",
                str(candidate),
            ],
            check=True,
        )
        with closing(
            sqlite3.connect(args.database.resolve().as_uri() + "?mode=ro", uri=True)
        ) as published, closing(
            sqlite3.connect(candidate.resolve().as_uri() + "?mode=ro", uri=True)
        ) as rebuilt:
            try:
                compare(published, rebuilt)
            except ValueError as error:
                raise SystemExit(str(error)) from error
    print("Mapping evidence replay matched the published schema and all rows.")


if __name__ == "__main__":
    main()
