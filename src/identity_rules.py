"""Reviewable artifact-to-policy links, validated from retained publisher evidence.

Rules add identities, not dates or vendor entitlements. Missing, changed or
contradictory evidence fails the candidate build instead of silently enabling it.
"""

import datetime
import json
import pathlib
import re
import tomllib
import urllib.parse
import xml.etree.ElementTree as ET

from core import choose_cycle, parse_purl, sha

RULES = pathlib.Path(__file__).with_name("identity_rules.json")


def load():
    rules = json.loads(RULES.read_text())
    identities = [parse_purl(r["purl"])["identity"] for r in rules]
    if len(set(identities)) != len(identities):
        raise ValueError("duplicate reviewed artifact identity")
    return rules


def jobs():
    requests = {}
    for rule in load():
        for evidence in rule["evidence"]:
            name = "identity-evidence/" + evidence["name"]
            url = evidence["url"]
            if name in requests and requests[name] != url:
                raise ValueError("conflicting reviewed evidence URL")
            requests[name] = url
    return [(name, url, True) for name, url in sorted(requests.items())]


def repository(url):
    return url.removesuffix("/").removesuffix(".git")


def verified(sources, products, resources, rules=None):
    sources = pathlib.Path(sources)
    policies = {p["name"]: p for p in products}
    output = []
    for rule in load() if rules is None else rules:

        def require(condition, message):
            if not condition:
                raise ValueError("reviewed identity " + rule["purl"] + ": " + message)

        parsed = parse_purl(rule["purl"])
        require(
            parsed["version"] is None
            and not parsed["qualifiers"]
            and not parsed["subpath"],
            "expected a bare artifact coordinate",
        )
        policy = policies.get(rule["slug"])
        require(policy is not None, "policy missing")
        require(
            choose_cycle(
                rule["version"],
                [{"release_cycle": r["name"]} for r in policy["releases"]],
            )
            is not None,
            "published anchor has no policy cycle",
        )
        retained, timestamps, proofs = {}, [], []
        for item in rule["evidence"]:
            label = "identity-evidence/" + item["name"]
            record = resources.get(label, {})
            require(
                record.get("status") == 200 and record.get("url") == item["url"],
                "evidence missing or URL changed: " + label,
            )
            path = sources / label
            require(
                path.is_file() and sha(path) == record.get("sha256"),
                "evidence hash mismatch: " + label,
            )
            stamp = datetime.datetime.fromisoformat(
                record["retrieved_at"].replace("Z", "+00:00")
            )
            require(stamp.tzinfo is not None, "evidence timestamp lacks timezone")
            timestamps.append(stamp)
            retained[item["name"]] = path.read_text()
            proofs.append(
                {
                    "file": label,
                    "url": item["url"],
                    "sha256": record["sha256"],
                    "retrieved_at": record["retrieved_at"],
                }
            )
        latest_link = (policy["releases"][0].get("latest") or {}).get("link") or ""
        repo = rule.get("repository")
        if repo:
            if rule.get("policy_source"):
                require(
                    repo + ".git" in retained[rule["policy_source"]],
                    "curator project repository changed",
                )
            else:
                require(
                    latest_link.startswith(repo + "/"),
                    "latest policy links to a different project; review migration",
                )
        else:
            require(
                latest_link.startswith(rule["publisher"] + "/"),
                "policy publisher changed",
            )
        kind, version, name = rule["kind"], rule["version"], parsed["path"]
        require(
            parsed["type"]
            == {
                "composer": "composer",
                "pypi": "pypi",
                "golang": "golang",
                "maven": "maven",
            }.get(kind),
            "artifact ecosystem differs",
        )
        if kind == "golang":
            mod = next(v for k, v in retained.items() if k.endswith(".mod"))
            match = re.search(r'^module\s+(?:"([^"\n]+)"|([^\s]+))\s*$', mod, re.M)
            require(
                match is not None and (match[1] or match[2]) == name,
                "Go module declaration differs",
            )
            info = json.loads(
                next(v for k, v in retained.items() if k.endswith(".info"))
            )
            origin = info.get("Origin", {})
            require(
                info.get("Version") == version
                and origin.get("VCS") == "git"
                and repository(origin.get("URL", "")) == repo
                and origin.get("Ref") == "refs/tags/" + version
                and bool(re.fullmatch("[0-9a-f]{40}", origin.get("Hash", ""))),
                "published Go version/origin differs",
            )
            parse_purl(rule["purl"] + "@" + version)
        elif kind == "pypi":
            data = json.loads(
                next(v for k, v in retained.items() if k.endswith(".json"))
            )
            project = tomllib.loads(
                next(v for k, v in retained.items() if k.endswith(".toml"))
            )["project"]
            require(
                parse_purl("pkg:pypi/" + data["info"]["name"])["bare"] == rule["purl"]
                and data["info"]["version"] == version
                and bool(data.get("urls")),
                "published Python artifact differs",
            )
            publisher_prefix = (
                "https://raw.githubusercontent.com/"
                + urllib.parse.urlsplit(repo).path.lstrip("/")
                + "/"
                + version
                + "/"
            )
            manifest_url = next(
                e["url"] for e in rule["evidence"] if e["name"].endswith(".toml")
            )
            require(
                project.get("name") == name
                and (
                    manifest_url.startswith(publisher_prefix)
                    or any(
                        repository(u) == repo for u in project.get("urls", {}).values()
                    )
                ),
                "publisher Python project identity differs",
            )
        elif kind == "composer":
            data = json.loads(next(iter(retained.values())))
            require(
                any(
                    r.get("version", "").removeprefix("v") == version
                    and repository(r.get("source", {}).get("url", "")) == repo
                    for r in data.get("packages", {}).get(name, [])
                ),
                "published Composer version/source differs",
            )
        elif kind == "maven":
            ns = {"m": "http://maven.apache.org/POM/4.0.0"}
            roots = {
                k: ET.fromstring(v) for k, v in retained.items() if k.endswith(".pom")
            }
            root = roots[rule["evidence"][0]["name"]]

            def value(node, key):
                return node.findtext("m:" + key, namespaces=ns)

            group = value(root, "groupId") or value(root, "parent/m:groupId")
            published = value(root, "version") or value(root, "parent/m:version")
            require(
                group + "/" + value(root, "artifactId") == name
                and published == version,
                "published Maven coordinate differs",
            )
            if repo:
                require(
                    repository(value(root, "scm/m:url") or "") == repo,
                    "Maven SCM differs",
                )
            else:
                parent = roots[rule["evidence"][1]["name"]]
                require(
                    all(
                        value(root, "parent/m:" + k) == value(parent, k)
                        for k in ["groupId", "artifactId", "version"]
                    )
                    and (value(parent, "url") or "").rstrip("/") == rule["publisher"],
                    "Maven parent/publisher differs",
                )
        else:
            require(False, "unsupported evidence parser")
        output.append(
            {
                **rule,
                "proofs": proofs,
                "oldest_evidence_at": min(timestamps).isoformat(),
            }
        )
    return output
