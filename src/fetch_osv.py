"""Refresh OSV bulk inputs within an existing source snapshot directory."""

import json
import pathlib
import sys
from collect import Collector
from refresh import osv

if __name__ == "__main__":
    path = pathlib.Path(sys.argv[1])
    collector = Collector(path)
    collector.records = {
        row["name"]: row for row in json.loads((path / "manifest.json").read_text())
    }
    osv(collector)
