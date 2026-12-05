#!/usr/bin/env python3
"""Write coverage-delta.json for the release selected by latest.json."""

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from policy_coverage import compare  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=ROOT)
    parser.add_argument(
        "--baseline",
        type=pathlib.Path,
        default=ROOT / "docs/evidence/2026-11-15-r2/policy-coverage.json",
        help="Recorded policy coverage to compare against",
    )
    args = parser.parse_args()
    root = args.root.resolve()
    pointer = json.loads((root / "latest.json").read_text())
    release = (root / pointer["release"]).resolve()
    if not release.is_relative_to(root):
        raise SystemExit("latest.json release is outside the project root")
    snapshot = json.loads((release / "build-context.json").read_text())["source_snapshot"]
    if pathlib.PurePath(snapshot).name != snapshot:
        raise SystemExit("build-context.json names an unsafe source snapshot")
    previous = json.loads(args.baseline.read_text())
    current = json.loads((release / "policy-coverage.json").read_text())
    upstream = json.loads(
        (root / "data/sources" / snapshot / "products-full.json").read_text()
    )["result"]
    output = release / "coverage-delta.json"
    output.write_text(json.dumps(compare(previous, current, upstream), indent=2) + "\n")
    print(output.relative_to(root))


if __name__ == "__main__":
    main()
