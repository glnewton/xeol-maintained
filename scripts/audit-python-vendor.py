"""Verify retained parser hashes and query OSV for their pinned PyPI releases."""

import ast
import datetime
import hashlib
import json
import pathlib
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parents[1]


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


# Locally authored files that are not upstream parser bytes and so are not
# listed in VENDOR.json. Package markers must contain only a docstring.
LOCAL_METADATA = frozenset({"README.md", "VENDOR.json"})
LOCAL_PACKAGE_MARKERS = frozenset({"__init__.py", "osv/__init__.py"})
MARKER_MAX_BYTES = 1024


def docstring_only(path):
    if path.stat().st_size > MARKER_MAX_BYTES:
        return False
    try:
        body = ast.parse(path.read_text()).body
    except (SyntaxError, UnicodeDecodeError):
        return False
    return all(
        isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Constant)
        and isinstance(node.value.value, str)
        for node in body
    ) and len(body) <= 1


def check_files(vendor, manifest):
    """Verify listed hashes and reject any file the manifest does not explain."""
    listed = set()
    for package in manifest.values():
        for name, hashes in package["files"].items():
            listed.add(name)
            if not (vendor / name).is_file():
                raise ValueError("retained parser file missing: " + name)
            if digest(vendor / name) != hashes["retained_sha256"]:
                raise ValueError("retained parser file changed: " + name)
    present = {
        path.relative_to(vendor).as_posix()
        for path in vendor.rglob("*")
        if "__pycache__" not in path.relative_to(vendor).parts
        and (path.is_file() or path.is_symlink())
    }
    allowlisted = sorted((present - listed) & (LOCAL_METADATA | LOCAL_PACKAGE_MARKERS))
    for name in allowlisted:
        path = vendor / name
        if path.is_symlink() or (
            name in LOCAL_PACKAGE_MARKERS and not docstring_only(path)
        ):
            raise ValueError("allowlisted local vendor file is not a plain marker: " + name)
    unlisted = sorted(present - listed - set(allowlisted))
    if unlisted:
        raise ValueError(
            "files in src/_vendor are not listed in VENDOR.json: " + ", ".join(unlisted)
        )
    return {"listed_files": len(listed), "local_unlisted_allowlisted": allowlisted}


def audit():
    vendor = ROOT / "src/_vendor"
    manifest = json.loads((vendor / "VENDOR.json").read_text())
    inventory = check_files(vendor, manifest)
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
    findings = [
        dict(package=q["package"]["name"], version=q["version"], **v)
        for q, r in zip(query["queries"], result["results"], strict=True)
        for v in r.get("vulns", [])
    ]
    evidence = {
        "checked_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "vendor_manifest_sha256": digest(vendor / "VENDOR.json"),
        "request": query,
        "response": result,
        "findings": findings,
        "file_inventory": inventory,
        "scope": "Known advisories for three pinned PyPI packages. The pinned Google OSV comparator excerpt is source-retained, not a PyPI release queried here. Not a complete security certification.",
    }
    output = ROOT / "artifacts/python-dependency-audit.json"
    output.parent.mkdir(exist_ok=True)
    output.write_text(json.dumps(evidence, indent=2) + "\n")
    print(
        json.dumps(
            {
                "packages": len(query["queries"]),
                "findings": [
                    f"{f['package']} {f['version']}: {f.get('id', '?')}" for f in findings
                ],
                "local_unlisted_allowlisted": inventory["local_unlisted_allowlisted"],
            }
        )
    )
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(audit())
