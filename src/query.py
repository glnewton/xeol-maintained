"""Offline lifecycle and advisory lookup with explicit scope, age and unknown states."""

import argparse, collections, datetime, json, pathlib, re, sqlite3, subprocess
from core import parse_purl, parse_cpe, choose_cycle, name_key
from freshness import evaluate as freshness
from osv_ranges import assess


class Database:
    def __init__(self, path, now=None):
        self.now = now or datetime.datetime.now(datetime.timezone.utc)
        self.db = sqlite3.connect(
            "file:" + str(pathlib.Path(path).resolve()) + "?mode=ro", uri=True
        )
        self.db.row_factory = sqlite3.Row
        if (
            self.db.execute(
                "select 1 from sqlite_master where name='dataset_metadata'"
            ).fetchone()
            and self.db.execute(
                "select value from dataset_metadata where key='kind'"
            ).fetchone()[0]
            != "knowledge"
        ):
            raise ValueError(
                "Use knowledge.db for resource queries; xeol.db is the compact scanner export"
            )
        self.blocked = collections.defaultdict(list)
        for raw, reason in self.db.execute(
            "select original_row,reason from quarantine where table_name='purls'"
        ):
            original = json.loads(raw)
            try:
                self.blocked[parse_purl(original["purl"])["identity"]].append(reason)
            except ValueError:
                pass

    def age(self, timestamp):
        return freshness(timestamp, self.now)

    def resource_age(self, name):
        row = self.db.execute(
            "select as_of from resources where name=?", (name,)
        ).fetchone()
        return self.age(row[0] if row else None)

    def cpe(self, raw, version=None):
        result = {
            "cpe": raw,
            "status": "unknown",
            "scope": "explicitly declared CPE product; support contract not inferred",
        }
        if (
            not isinstance(raw, str)
            or version is not None
            and not isinstance(version, str)
        ):
            result.update(
                coverage="invalid_identifier", reason="CPE and version must be strings"
            )
            return result
        try:
            parsed = parse_cpe(raw)
        except ValueError as error:
            result.update(coverage="unsupported_cpe_context", reason=str(error))
            return result
        if version and parsed["version"] and version != parsed["version"]:
            result.update(
                coverage="conflicting_version",
                reason="CPE and component versions disagree",
            )
            return result
        version = version or parsed["version"]
        owners = self.db.execute(
            "select distinct p.slug from cpes c join current_products p on p.product_id=c.product_id where c.cpe in (?,?)",
            parsed["identities"],
        ).fetchall()
        if len(owners) != 1 or not version:
            result.update(
                coverage="ambiguous" if len(owners) > 1 else "unmapped_or_unversioned",
                reason="a unique current policy and explicit version are required",
            )
            return result
        result.update(
            self.product(owners[0][0], version),
            coverage="current_cpe_mapping",
            cpe=raw,
            scope="explicitly declared CPE product; support contract not inferred",
        )
        return result

    def advisories(self, identity, version):
        rows = self.db.execute(
            "select a.id,a.modified,a.withdrawn,a.payload,a.source from advisory_packages p join advisories a on a.id=p.advisory_id where p.identity=?",
            (identity,),
        ).fetchall()
        exact = []
        candidate = []
        range_matches = []
        not_affected = []
        for row in rows:
            if row["withdrawn"]:
                continue
            data = json.loads(row["payload"])
            outcomes = []
            for a in data.get("affected", []):
                name = a.get("package", {}).get("name", "")
                eco = a.get("package", {}).get("ecosystem")
                kind = {
                    "PyPI": "pypi",
                    "npm": "npm",
                    "Maven": "maven",
                    "Go": "golang",
                    "crates.io": "cargo",
                    "NuGet": "nuget",
                    "RubyGems": "gem",
                    "Packagist": "composer",
                }.get(eco)
                if not kind:
                    continue
                if kind == "maven":
                    name = name.replace(":", "/", 1)
                try:
                    k = parse_purl("pkg:" + kind + "/" + name)["identity"]
                except ValueError:
                    continue
                if k == identity:
                    outcomes.append(assess(version, a, eco))
            record = {
                "id": row["id"],
                "modified": row["modified"],
                "aliases": data.get("aliases", []),
                "freshness": self.resource_age(row["source"]),
            }
            states = {state for state, _ in outcomes}
            if not record["freshness"]["usable"]:
                record["assessment_reason"] = (
                    "source is stale, missing, or future-dated"
                )
                candidate.append(record)
            elif "explicit" in states:
                exact.append(record)
            elif "affected" in states:
                range_matches.append(record)
            elif states == {"not_affected"}:
                not_affected.append(record)
            else:
                record["assessment_reason"] = "; ".join(
                    sorted({reason for _, reason in outcomes})
                )
                candidate.append(record)
        return {
            "explicit_version_matches": exact,
            "package_advisories_requiring_range_evaluation": candidate,
            "semver_range_matches": range_matches,
            "outside_evaluated_ranges": not_affected,
            "note": "Explicit versions and declared SEMVER ranges are evaluated with source-age checks. ECOSYSTEM, GIT, unsupported limits and invalid versions remain candidates. Applicability is not exploitability or EOL; withdrawn advisories are excluded.",
        }

    def package(self, purl, scope="default", distro=None, advisories=True):
        p = parse_purl(purl)
        identity = p["identity"]
        result = {
            "purl": purl,
            "identity": identity,
            "version": p["version"],
            "scope": scope,
            "status": "unknown",
        }
        if advisories and p["type"] in [
            "pypi",
            "npm",
            "maven",
            "golang",
            "cargo",
            "nuget",
            "gem",
            "composer",
        ]:
            result["advisory_evidence"] = self.advisories(p["bare"], p["version"])
        if self.db.execute(
            "select 1 from sqlite_master where name='registry_resources'"
        ).fetchone():
            registry = self.db.execute(
                "select payload,source,as_of from registry_resources where identity=?",
                (p["bare"],),
            ).fetchone()
            if registry:
                result["registry_evidence"] = dict(
                    json.loads(registry["payload"]),
                    source=registry["source"],
                    retrieved_at=registry["as_of"],
                    freshness=self.age(registry["as_of"]),
                )
        if not distro and p["qualifiers"].get("distro"):
            context = p["qualifiers"]["distro"]
            family, sep, suite = context.partition("-")
            if sep:
                distro = family + ":" + suite
        if p["type"] in ["deb", "rpm", "apk"] and scope != "upstream":
            result.update(
                reason="downstream support requires explicit distribution context"
            )
            if distro:
                result["distro_evidence"] = self.distro(p, distro)
            if result.get("distro_evidence", {}).get("support_status") == "ended":
                result["status"] = "eol"
            return result
        if self.db.execute(
            "select 1 from sqlite_master where name='identity_warnings'"
        ).fetchone():
            warning = self.db.execute(
                "select reason from identity_warnings where identity=?", (identity,)
            ).fetchone()
            if warning:
                result.update(
                    coverage="unverified_identifier", reason=warning["reason"]
                )
                return result
        reasons = self.blocked.get(identity, [])
        if reasons and not (
            scope == "upstream" and all("downstream support" in x for x in reasons)
        ):
            result.update(coverage="withheld", reason="; ".join(sorted(set(reasons))))
            return result
        maps = [
            dict(r)
            for r in self.db.execute(
                "select * from identity_map where identity=?", (identity,)
            )
        ]
        if not maps and p["qualifiers"] and scope == "upstream" and not p["subpath"]:
            maps = [
                dict(r)
                for r in self.db.execute(
                    "select * from identity_map where identity=?", (p["bare"],)
                )
            ]
            result["identity_context"] = (
                "explicit upstream lookup ignores distribution qualifiers"
            )
        current = [r for r in maps if r["source"] != "july-mirror"]
        maps = current or maps
        if not maps:
            result.update(coverage="unmapped", reason="no lifecycle mapping")
        elif not current:
            result.update(
                coverage="historical_only",
                reason="historical policy has not been refreshed",
                historical_mapping_count=len(maps),
            )
        elif len({r["product_id"] for r in maps}) != 1:
            result.update(coverage="ambiguous", reason="multiple current policy owners")
        else:
            m = maps[0]
            pid = m["product_id"]
            result.update(
                coverage="current_mapping", source=m["source"], source_as_of=m["as_of"]
            )
            result["freshness"] = self.age(m["as_of"])
            if not result["freshness"]["usable"]:
                result["reason"] = result["freshness"].get("reason")
            elif not p["version"]:
                result["reason"] = "version is required"
            else:
                cycles = [
                    dict(r)
                    for r in self.db.execute(
                        "select * from cycles where product_id=?", (pid,)
                    )
                ]
                cycle = choose_cycle(p["version"], cycles)
                if cycle is None:
                    result["reason"] = "no verified matching lifecycle cycle"
                else:
                    date = cycle["eol"]
                    flag = cycle["eol_bool"]
                    result.update(
                        product=self.db.execute(
                            "select name from products where id=?", (pid,)
                        ).fetchone()[0],
                        cycle=cycle["release_cycle"],
                        eol_date=date,
                    )
                    if flag == 1:
                        result["status"] = "eol"
                    elif date and not date.startswith("0001-01-01"):
                        result["status"] = (
                            "eol"
                            if datetime.date.fromisoformat(date[:10])
                            <= datetime.datetime.now(datetime.timezone.utc).date()
                            else "supported"
                        )
                    elif flag == 0:
                        result["status"] = "supported"
                        result["reason"] = (
                            "source explicitly reports not EOL; no deadline published"
                        )
                    else:
                        result["reason"] = "cycle lacks support evidence"
                    ev = self.db.execute(
                        "select payload from lifecycle_evidence where product_id=? and cycle=?",
                        (pid, cycle["release_cycle"]),
                    ).fetchone()
                    if ev:
                        facts = json.loads(ev[0])
                        result["support_phases"] = {
                            k: facts.get(k)
                            for k in ["eoasFrom", "eolFrom", "eoesFrom", "isMaintained"]
                        }
        return result

    def product(self, product, version):
        rows = [
            dict(r)
            for r in self.db.execute(
                "select c.*,p.name from current_products c join products p on p.id=c.product_id"
            )
            if name_key(r["slug"]) == name_key(product)
            or name_key(r["name"]) == name_key(product)
        ]
        if len(rows) != 1:
            return {
                "product": product,
                "version": version,
                "status": "unknown",
                "reason": "no unique current project source; use a published slug",
            }
        r = rows[0]
        cycles = [
            dict(x)
            for x in self.db.execute(
                "select * from cycles where product_id=?", (r["product_id"],)
            )
        ]
        cycle = choose_cycle(version, cycles)
        result = {
            "product": r["name"],
            "slug": r["slug"],
            "version": version,
            "source": r["source"],
            "source_as_of": r["as_of"],
            "status": "unknown",
            "scope": "explicitly named project; package identity is not inferred",
        }
        if not cycle:
            result["reason"] = "no verified cycle for this version"
            return result
        result.update(cycle=cycle["release_cycle"], eol_date=cycle["eol"])
        result["freshness"] = self.age(r["as_of"])
        if not result["freshness"]["usable"]:
            result["reason"] = result["freshness"].get("reason")
            return result
        if cycle["eol_bool"] == 1:
            result["status"] = "eol"
        elif cycle["eol"] and not cycle["eol"].startswith("0001-01-01"):
            result["status"] = (
                "eol"
                if cycle["eol"][:10]
                <= datetime.datetime.now(datetime.timezone.utc).date().isoformat()
                else "supported"
            )
        elif cycle["eol_bool"] == 0:
            result["status"] = "supported"
            result["reason"] = (
                "source explicitly reports not EOL; no deadline published"
            )
        return result

    def vendor(self, product, edition=None, release=None):
        rows = [
            dict(r)
            for r in self.db.execute(
                "select * from vendor_lifecycle where product=? collate nocase",
                (product,),
            )
        ]
        if not rows:
            rows = [
                dict(r)
                for r in self.db.execute("select * from vendor_lifecycle")
                if name_key(r["product"]) == name_key(product)
            ]
        if not rows:
            rows = [
                dict(r)
                for r in self.db.execute(
                    "select v.* from vendor_lifecycle v join vendor_bridges b on b.vendor=v.vendor and b.product=v.product join products p on p.id=b.legacy_id where p.name=? collate nocase",
                    (product,),
                )
            ]
        if edition:
            rows = [
                r for r in rows if (r["edition"] or "").casefold() == edition.casefold()
            ]
        if release:
            rows = [
                r for r in rows if (r["release"] or "").casefold() == release.casefold()
            ]
        return {
            "product": product,
            "rows": [
                dict(
                    json.loads(r["payload"]),
                    source=r["source"],
                    source_retrieved_at=r["as_of"],
                    freshness=self.age(r["as_of"]),
                )
                for r in rows
            ],
            "coverage": (
                (
                    "official_resource"
                    if all(self.age(r["as_of"])["usable"] for r in rows)
                    else "stale_or_undated_resource"
                )
                if rows
                else "unknown"
            ),
            "note": "Edition, service-pack and support-phase conditions remain explicit. Blank dates do not imply support.",
        }

    def distro(self, p, distro):
        family, _, suite = distro.partition(":")
        suite = {"12": "bookworm", "13": "trixie"}.get(suite, suite)
        if family != p["path"].split("/")[0]:
            return {
                "support_status": "unknown",
                "reason": "distribution context conflicts with package namespace",
            }
        if family == "ubuntu":
            suite = {"22.04": "jammy", "24.04": "noble"}.get(suite, suite)
            package = p["path"].split("/")[-1]
            rows = self.db.execute(
                "select o.id,o.title,o.cves,o.source,o.as_of from ubuntu_oval o join ubuntu_oval_packages p on o.id=p.id and o.suite=p.suite where p.package=? and o.suite=?",
                (package, suite),
            ).fetchall()
            return {
                "suite": suite,
                "support_status": "unknown",
                "reason": "OVAL criteria and Ubuntu support eligibility require full evaluation; advisory candidates are not EOL evidence",
                "advisory_candidates": [dict(r) for r in rows],
                "freshness": {
                    "source": self.resource_age("ubuntu/" + suite + "-oval.xml.bz2")
                },
            }
        if family != "debian" or suite not in ["bookworm", "trixie"]:
            return {
                "support_status": "unknown",
                "reason": "context adapter available for Debian bookworm and trixie; other resources are retained for further adapters",
            }
        package = p["path"].split("/")[-1]
        rows = self.db.execute(
            "select distinct source_package from distro_packages where suite=? and package=?",
            (suite, package),
        ).fetchall()
        sources = {r[0] for r in rows}
        if len(sources) != 1:
            return {
                "support_status": "unknown",
                "reason": "package-to-source relationship not verified for this release",
            }
        source = next(iter(sources))
        result = {
            "suite": suite,
            "binary_package": package,
            "source_package": source,
            "support_status": "unknown",
            "support_evidence": [],
            "freshness": {
                "package_index": self.resource_age("debian/" + suite + "-packages.xz"),
                "security_index": self.resource_age(
                    "debian/" + suite + "-security-packages.xz"
                ),
            },
        }
        for r in self.db.execute(
            "select * from distro_support where suite=?", (suite,)
        ):
            if re.fullmatch(r["package_pattern"], source):
                result["support_evidence"].append(dict(r))
                if not self.age(r["as_of"])["usable"] or not all(
                    v["usable"] for v in result["freshness"].values()
                ):
                    continue
                if r["status"] == "ended" and p["version"]:
                    cmp = subprocess.run(
                        [
                            "dpkg",
                            "--compare-versions",
                            p["version"],
                            "le",
                            r["version"],
                        ],
                        capture_output=True,
                        timeout=5,
                    )
                    if (
                        cmp.returncode == 0
                        and r["end_date"]
                        <= datetime.datetime.now(datetime.timezone.utc)
                        .date()
                        .isoformat()
                    ):
                        result["support_status"] = "ended"
                elif r["status"] == "limited":
                    result["support_status"] = "limited"
        if not result["support_evidence"]:
            result["reason"] = (
                "no package-specific support exception found; distribution support is not a blanket package guarantee"
            )
        row = self.db.execute(
            "select payload,as_of from distro_security where package=?", (source,)
        ).fetchone()
        cves = []
        if row:
            for cve, record in json.loads(row["payload"]).items():
                r = record.get("releases", {}).get(suite)
                if not r:
                    continue
                status = "unassessed"
                fixed = r.get("fixed_version")
                if r.get("status") == "open":
                    status = "open"
                elif r.get("status") == "resolved" and fixed == "0":
                    status = "not_affected"
                elif r.get("status") == "resolved" and fixed and p["version"]:
                    cmp = subprocess.run(
                        ["dpkg", "--compare-versions", p["version"], "lt", fixed],
                        capture_output=True,
                        timeout=5,
                    )
                    status = (
                        "affected_before_fix"
                        if cmp.returncode == 0
                        else (
                            "at_or_after_fix"
                            if cmp.returncode == 1
                            else "invalid_version"
                        )
                    )
                cves.append(
                    {
                        "id": cve,
                        "state": status,
                        "fixed_version": fixed,
                        "repository_status": r.get("status"),
                        "urgency": r.get("urgency"),
                    }
                )
            result["security_tracker_as_of"] = row["as_of"]
            result["security_tracker_freshness"] = self.age(row["as_of"])
            if not self.age(row["as_of"])["usable"]:
                for advisory in cves:
                    advisory["state"] = "unassessed_stale_source"
            result["advisories"] = cves
        return result

    def sbom(self, data, scope="default", distro=None):
        if not isinstance(data, dict):
            raise ValueError("SBOM root must be an object")
        components = data.get(
            "artifacts", data.get("components", data.get("packages", []))
        )
        packages = []

        def unknown(component, reason, coverage="invalid_component"):
            packages.append(
                {
                    "name": component.get("name"),
                    "status": "unknown",
                    "coverage": coverage,
                    "reason": reason,
                }
            )

        def walk(components):
            if not isinstance(components, list):
                unknown({}, "SBOM component collection must be an array")
                return
            for c in components:
                if not isinstance(c, dict):
                    unknown({}, "SBOM component must be an object")
                    continue
                raw = c.get("purl")
                refs = c.get("externalRefs") or []
                references = (
                    [r for r in refs if isinstance(r, dict)]
                    if isinstance(refs, list)
                    else []
                )
                if not raw:
                    raw = next(
                        (
                            r.get("referenceLocator")
                            for r in references
                            if r.get("referenceType") == "purl"
                        ),
                        None,
                    )
                if raw:
                    version = c.get("version", c.get("versionInfo"))
                    try:
                        if (
                            not isinstance(raw, str)
                            or version is not None
                            and not isinstance(version, str)
                        ):
                            raise ValueError(
                                "PURL and component version must be strings"
                            )
                        parsed = parse_purl(raw)
                        if (
                            version
                            and parsed["version"]
                            and version != parsed["version"]
                        ):
                            unknown(
                                c,
                                "PURL and component versions disagree",
                                "conflicting_version",
                            )
                        else:
                            if version and not parsed["version"]:
                                body, hashsep, fragment = raw.partition("#")
                                body, sep, query = body.partition("?")
                                raw = (
                                    body
                                    + "@"
                                    + version
                                    + (sep + query if sep else "")
                                    + (hashsep + fragment if hashsep else "")
                                )
                            packages.append(self.package(raw, scope, distro))
                    except (ValueError, TypeError) as error:
                        unknown(c, str(error), "invalid_identifier")
                elif (
                    c.get("cpe")
                    or c.get("cpes")
                    or any(
                        r.get("referenceType") in ["cpe23Type", "cpe22Type"]
                        for r in references
                    )
                ):
                    candidates = (
                        [c["cpe"]]
                        if c.get("cpe")
                        else c.get("cpes")
                        or [
                            r.get("referenceLocator")
                            for r in references
                            if r.get("referenceType") in ["cpe23Type", "cpe22Type"]
                        ]
                    )
                    candidates = [
                        raw.get("cpe") if isinstance(raw, dict) else raw
                        for raw in candidates
                    ]
                    results = [
                        (
                            self.cpe(raw, c.get("version", c.get("versionInfo")))
                            if isinstance(raw, str)
                            else {
                                "status": "unknown",
                                "reason": "CPE identifier must be a string",
                            }
                        )
                        for raw in candidates
                    ]
                    known = [r for r in results if r["status"] != "unknown"]
                    if (
                        known
                        and len({(r.get("slug"), r["status"]) for r in known}) == 1
                        and all(r["status"] != "unknown" for r in results)
                    ):
                        packages.append(known[0])
                    else:
                        packages.append(
                            {
                                "name": c.get("name"),
                                "status": "unknown",
                                "coverage": "cpe_context_requires_review",
                                "cpe_evidence": results,
                            }
                        )
                else:
                    unknown(
                        c,
                        "no package or CPE identity was supplied",
                        "missing_identifier",
                    )
                walk(c.get("components", []))

        walk(components)
        result = {
            "packages": packages,
            "summary": dict(collections.Counter(r["status"] for r in packages)),
            "inventory_status": "provided" if packages else "empty",
        }
        return result

    def close(self):
        self.db.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    p.add_argument("--fail-on-eol", action="store_true")
    p.add_argument("--strict-unknown", action="store_true")
    sub = p.add_subparsers(dest="command", required=True)
    q = sub.add_parser("package")
    q.add_argument("purl")
    q.add_argument("--scope", choices=["default", "upstream"], default="default")
    q.add_argument("--distro")
    q.add_argument("--no-advisories", action="store_true")
    q = sub.add_parser("product")
    q.add_argument("name")
    q.add_argument("version")
    q = sub.add_parser("cpe")
    q.add_argument("identifier")
    q.add_argument("--version")
    q = sub.add_parser("vendor")
    q.add_argument("product")
    q.add_argument("--edition")
    q.add_argument("--release")
    q = sub.add_parser("sbom")
    q.add_argument("file")
    q.add_argument("--scope", choices=["default", "upstream"], default="default")
    q.add_argument("--distro")
    for command in sub.choices.values():
        command.add_argument(
            "--strict-unknown", action="store_true", default=argparse.SUPPRESS
        )
        command.add_argument(
            "--fail-on-eol", action="store_true", default=argparse.SUPPRESS
        )
    args = p.parse_args()
    db = Database(args.db)
    if args.command == "package":
        result = db.package(args.purl, args.scope, args.distro, not args.no_advisories)
    elif args.command == "product":
        result = db.product(args.name, args.version)
    elif args.command == "cpe":
        result = db.cpe(args.identifier, args.version)
    elif args.command == "vendor":
        result = db.vendor(args.product, args.edition, args.release)
    else:
        result = db.sbom(
            json.loads(pathlib.Path(args.file).read_text()), args.scope, args.distro
        )
    print(json.dumps(result, indent=2))
    db.close()
    statuses = [r.get("status", "unknown") for r in result.get("packages", [result])]
    if args.strict_unknown and ("unknown" in statuses or not statuses):
        raise SystemExit(2)
    if args.fail_on_eol and "eol" in statuses:
        raise SystemExit(1)
