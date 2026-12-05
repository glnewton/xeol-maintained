"""Collect registry evidence for current lifecycle identities and reviewed gaps."""

import json, pathlib, re, urllib.parse, xml.etree.ElementTree as ET
from core import parse_purl
from collect import Collector


def selected_identities(products):
    identities = {
        i["id"] for p in products for i in p["identifiers"] if i["type"] == "purl"
    }
    identities.update(
        [
            "pkg:npm/request",
            "pkg:maven/dev.zio/zio-schema-json_2.13",
            "pkg:composer/laravel/laravel",
        ]
    )
    from identity_rules import load

    identities.update(r["purl"] for r in load())
    return identities


def segments(parts):
    """Percent-encode each URL path segment so names cannot add segments or queries."""
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError("unsafe registry path segment")
    return "/".join(urllib.parse.quote(part, safe="") for part in parts)


def jobs(source):
    data = json.loads((pathlib.Path(source) / "products-full.json").read_text())
    result = []
    details = {}
    for raw in sorted(selected_identities(data["result"])):
        p = parse_purl(raw)
        kind, name = p["type"], p["path"]
        url = None
        try:
            url = registry_url(kind, name)
        except ValueError:
            continue
        if not url:
            continue
        file = "registry/" + kind + "/" + urllib.parse.quote(name, safe="") + ".body"
        details[file] = {"identity": p["identity"], "type": kind, "name": name}
        result.append((file, url, False, 30 * 1024 * 1024))
    return result, details


def registry_url(kind, name):
    url = None
    if kind == "npm":
        url = "https://registry.npmjs.org/" + urllib.parse.quote(name, safe="")
    elif kind == "pypi":
        url = "https://pypi.org/pypi/" + urllib.parse.quote(name, safe="") + "/json"
    elif kind == "maven" and "/" in name:
        group, artifact = name.rsplit("/", 1)
        url = (
            "https://repo.maven.apache.org/maven2/"
            + segments(group.split("."))
            + "/"
            + segments([artifact])
            + "/maven-metadata.xml"
        )
    elif kind == "nuget":
        url = (
            "https://api.nuget.org/v3-flatcontainer/"
            + segments([name.lower()])
            + "/index.json"
        )
    elif kind == "composer":
        url = "https://repo.packagist.org/p2/" + segments(name.split("/")) + ".json"
    elif kind == "cargo":
        url = "https://crates.io/api/v1/crates/" + segments([name])
    elif kind == "gem":
        url = "https://rubygems.org/api/v1/gems/" + segments([name]) + ".json"
    elif kind == "golang":
        escaped = "".join("!" + c.lower() if c.isupper() else c for c in name)
        url = "https://proxy.golang.org/" + escaped + "/@v/list"
    return url


def collect(source):
    p = pathlib.Path(source)
    c = Collector(p)
    c.records = {r["name"]: r for r in json.loads((p / "manifest.json").read_text())}
    requests, details = jobs(p)
    c.parallel(requests)
    c.save()
    (p / "registry-identities.json").write_text(json.dumps(details, indent=2))


def observation(path, details):
    kind = details["type"]
    body = pathlib.Path(path).read_text()
    latest = None
    signals = []
    if kind == "maven":
        root = ET.fromstring(body)
        latest = root.findtext("versioning/release") or root.findtext(
            "versioning/latest"
        )
    elif kind == "golang":
        latest = None
    else:
        data = json.loads(body)
        if kind == "npm":
            latest = data.get("dist-tags", {}).get("latest")
            signals = [
                {"version": v, "kind": "deprecated", "value": r["deprecated"]}
                for v, r in data.get("versions", {}).items()
                if r.get("deprecated")
            ]
        elif kind == "pypi":
            latest = data.get("info", {}).get("version")
            signals = [
                {
                    "version": v,
                    "kind": "yanked_distribution",
                    "reason": r.get("yanked_reason"),
                }
                for v, files in data.get("releases", {}).items()
                for r in files
                if r.get("yanked")
            ]
            if "Development Status :: 7 - Inactive" in data.get("info", {}).get(
                "classifiers", []
            ):
                signals.append({"kind": "inactive_classifier"})
        elif kind == "nuget":
            latest = data.get("versions", [])[-1] if data.get("versions") else None
        elif kind == "composer":
            versions = data.get("packages", {}).get(details["name"], [])
            latest = versions[0].get("version") if versions else None
            signals = [
                {
                    "version": r.get("version"),
                    "kind": "abandoned",
                    "replacement": r["abandoned"],
                }
                for r in versions
                if r.get("abandoned")
            ]
        elif kind == "cargo":
            latest = data.get("crate", {}).get("max_stable_version")
            signals = [
                {"version": r.get("num"), "kind": "yanked_version"}
                for r in data.get("versions", [])
                if r.get("yanked")
            ]
        elif kind == "gem":
            latest = data.get("version")
    return {
        "latest_published_version": latest,
        "signals": signals,
        "note": "Registry metadata, deprecation and yanking are distinct from lifecycle EOL.",
    }


if __name__ == "__main__":
    import sys

    collect(sys.argv[1])
