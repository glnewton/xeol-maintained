"""Verify retained parser hashes and query OSV for their pinned PyPI releases."""

import datetime
import hashlib
import json
import pathlib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def audit():
    vendor = ROOT / "src/_vendor"
    manifest = json.loads((vendor / "VENDOR.json").read_text())
    for package in manifest.values():
        for name, hashes in package["files"].items():
            if digest(vendor / name) != hashes["retained_sha256"]:
                raise ValueError("retained parser file changed: " + name)
    query = {
        "queries": [
            {
                "package": {"ecosystem": "PyPI", "name": name},
                "version": manifest[name]["version"],
            }
            for name in ["packaging", "univers", "semver"]
        ]
    }
    request = urllib.request.Request(
        "https://api.osv.dev/v1/querybatch",
        data=json.dumps(query).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=35) as response:
        result = json.load(response)
    if len(result.get("results", [])) != len(query["queries"]):
        raise ValueError("OSV returned incomplete audit results")
    findings = [v for r in result["results"] for v in r.get("vulns", [])]
    evidence = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "vendor_manifest_sha256": digest(vendor / "VENDOR.json"),
        "request": query,
        "response": result,
        "findings": findings,
        "scope": "Known advisories for three pinned PyPI packages. The pinned Google OSV comparator excerpt is source-retained, not a PyPI release queried here. Not a complete security certification.",
    }
    output = ROOT / "artifacts/python-dependency-audit.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps({"packages": len(query["queries"]), "findings": len(findings)}))
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(audit())
