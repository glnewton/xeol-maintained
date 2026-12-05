"""Offline lifecycle and advisory lookup with explicit scope, age and unknown states."""

import argparse, collections, datetime, json, pathlib, re, sqlite3, urllib.parse
from core import parse_purl, parse_cpe, choose_cycle, name_key
from package_evidence import lookup as package_evidence_lookup
from freshness import evaluate as freshness
from osv_ranges import assess
from vendor_policy import evaluate as evaluate_vendor
from ubuntu_oval import Evaluator as UbuntuEvaluator, debian_compare


def distribution_key(value):
    if not isinstance(value, str):
        return None
    family, separator, suite = value.partition(":" if ":" in value else "-")
    aliases = {
        "debian": {"12": "bookworm", "13": "trixie"},
        "ubuntu": {"22.04": "jammy", "24.04": "noble"},
    }
    return (
        family + ":" + aliases.get(family, {}).get(suite, suite) if separator else value
    )


# PURL-spec default qualifier values. A component that spells out a default
# (CycloneDX Maven emits ``?type=jar``) names the same package as one that
# omits it, so lookup also tries the identity without it. Stored identities
# are not rewritten; non-default qualifiers always remain part of identity.
SPEC_DEFAULT_QUALIFIERS = {"maven": {"type": "jar"}}

MAX_SBOM_BYTES = 256 * 1024 * 1024
MAX_SBOM_DEPTH = 64
MAX_SBOM_COMPONENTS = 100_000


def without_default_qualifiers(parsed):
    """Return the identity with PURL-spec default qualifier values removed."""
    defaults = SPEC_DEFAULT_QUALIFIERS.get(parsed["type"], {})
    identity = parsed["identity"]
    if not defaults or "?" not in identity:
        return identity
    query = identity.partition("?")[2].partition("#")[0]
    params = urllib.parse.parse_qsl(query, keep_blank_values=True)
    kept = [(k, v) for k, v in params if defaults.get(k) != v]
    if len(kept) == len(params):
        return identity
    q = urllib.parse.urlencode(kept)
    return (
        parsed["bare"]
        + ("?" + q if q else "")
        + ("#" + parsed["subpath"] if parsed["subpath"] else "")
    )


def eol_verdict(eol, eol_bool, today):
    """Classify one stored cycle; endoflife.date ``eol`` dates are EOL on that day.

    Returns ``(status, reason)``. A malformed stored date yields ``unknown``.
    """
    if eol_bool == 1:
        return "eol", None
    if eol is not None and eol != "" and not (
        isinstance(eol, str) and eol.startswith("0001-01-01")
    ):
        try:
            if not isinstance(eol, str) or not re.fullmatch(
                r"\d{4}-\d{2}-\d{2}", eol[:10]
            ):
                raise ValueError
            date = datetime.date.fromisoformat(eol[:10])
        except ValueError:
            return "unknown", "stored EOL date is malformed"
        return ("eol" if date <= today else "supported"), None
    if eol_bool == 0:
        return "supported", "source explicitly reports not EOL; no deadline published"
    return "unknown", "cycle lacks support evidence"


def load_sbom(path, limit=None):
    """Read and decode an SBOM file, refusing input larger than ``limit`` bytes."""
    limit = MAX_SBOM_BYTES if limit is None else limit
    with open(path, "rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError("SBOM exceeds the %d byte input limit" % limit)
    return json.loads(data)


def sbom_format(data):
    """Return the SBOM format named by its marker, or None when unrecognised."""
    markers = []
    if data.get("bomFormat") == "CycloneDX":
        markers.append("cyclonedx")
    if isinstance(data.get("spdxVersion"), str) and data["spdxVersion"].startswith(
        "SPDX-"
    ):
        markers.append("spdx")
    if "artifacts" in data and ("schema" in data or "descriptor" in data):
        markers.append("syft")
    if len(markers) > 1:
        raise ValueError("SBOM carries conflicting format markers: " + ", ".join(markers))
    return markers[0] if markers else None


class Database:
    def __init__(self, path, now=None, host_context=None):
        if host_context is not None and not isinstance(host_context, dict):
            raise ValueError("host context must be an object")
        self.now = now or datetime.datetime.now(datetime.timezone.utc)
        self.host_context = host_context
        self.oval_engines = {}
        self.db = sqlite3.connect(
            "file:"
            + urllib.parse.quote(str(pathlib.Path(path).resolve()), safe="/:")
            + "?mode=ro",
            uri=True,
        )
        try:
            self._load()
        except BaseException:
            self.db.close()
            raise

    def _load(self):
        self.db.row_factory = sqlite3.Row
        if not self.db.execute(
            "select 1 from sqlite_schema where type='table' and name='quarantine'"
        ).fetchone() or (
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
        self.has_cycle_provenance = self.db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='row_provenance'"
        ).fetchone() is not None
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

    def identity_mappings(self, identity):
        # Older snapshots retained GitHub spelling. Case folding applies only
        # to bare GitHub repository names, never Go paths or qualifier values.
        compare = (
            " COLLATE NOCASE"
            if identity.startswith("pkg:github/")
            and "?" not in identity
            and "#" not in identity
            else ""
        )
        return [
            dict(r)
            for r in self.db.execute(
                "select * from identity_map where identity=?" + compare, (identity,)
            )
        ]

    def apply_reviewed_date_source(self, result, cycle):
        if not self.has_cycle_provenance:
            return
        row = self.db.execute(
            "SELECT as_of, reason FROM row_provenance WHERE table_name='cycles' "
            "AND row_id=? AND source='reviews/scanner-corrections.csv'",
            (cycle["id"],),
        ).fetchone()
        if row:
            review = json.loads(row["reason"])
            result.update(
                source="reviewed publisher date",
                source_url=review["source_url"],
                source_as_of=row["as_of"],
                source_sha256=review["source_sha256"],
                support_phase=review["phase"],
                catalog_eol_date=review["catalog_end"],
                freshness=self.age(row["as_of"]),
            )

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
        git_context = None
        contexts = (self.host_context or {}).get("git", [])
        if not isinstance(contexts, list):
            raise ValueError(
                "Git context must be a list of explicit PURL/repository/commit associations"
            )
        for context in contexts:
            if not isinstance(context, dict):
                raise ValueError("each Git context must be an object")
            declared = parse_purl(context.get("purl", ""))
            if declared["bare"] == identity and declared["version"] == version:
                if git_context is not None:
                    raise ValueError(
                        "ambiguous Git contexts for installed package/version"
                    )
                git_context = context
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
                    outcomes.append(assess(version, a, eco, git_context))
            record = {
                "id": row["id"],
                "modified": row["modified"],
                "aliases": data.get("aliases", []),
                "freshness": self.resource_age(row["source"]),
                "assessment_reasons": sorted({reason for _, reason in outcomes}),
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
            "evaluated_range_matches": range_matches,
            "semver_range_matches": [
                r
                for r in range_matches
                if any("OSV SEMVER" in reason for reason in r["assessment_reasons"])
            ],
            "outside_evaluated_ranges": not_affected,
            "note": "Explicit versions, SEMVER and supported native ECOSYSTEM orderings are evaluated with finite-limit and source-age checks. Missing Git ancestry, unsupported version forms and malformed ranges remain candidates. Applicability is not exploitability or EOL; withdrawn advisories are excluded.",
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
        lookup_identity = without_default_qualifiers(p)
        identities = [identity]
        if lookup_identity != identity:
            identities.append(lookup_identity)
            result["lookup_identity"] = lookup_identity
            result["qualifier_normalization"] = (
                "PURL-spec default qualifier values do not change package identity"
            )
        result.update(
            package_evidence_lookup(self.db, dict(p, identity=lookup_identity), self.now)
        )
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
                qualifier = p["qualifiers"].get("distro")
                if qualifier and distribution_key(qualifier) != distribution_key(
                    distro
                ):
                    result["distro_evidence"] = {
                        "support_status": "unknown",
                        "reason": "explicit distribution conflicts with PURL qualifier",
                    }
                else:
                    result["distro_evidence"] = self.distro(p, distro)
            if result.get("distro_evidence", {}).get("support_status") == "ended":
                result["status"] = "eol"
            return result
        if self.db.execute(
            "select 1 from sqlite_master where name='identity_warnings'"
        ).fetchone():
            warning = next(
                (
                    row
                    for candidate in identities
                    for row in [
                        self.db.execute(
                            "select reason from identity_warnings where identity=?",
                            (candidate,),
                        ).fetchone()
                    ]
                    if row
                ),
                None,
            )
            if warning:
                result.update(
                    coverage="unverified_identifier", reason=warning["reason"]
                )
                return result
        reasons = [x for candidate in identities for x in self.blocked.get(candidate, [])]
        if reasons and not (
            scope == "upstream" and all("downstream support" in x for x in reasons)
        ):
            result.update(coverage="withheld", reason="; ".join(sorted(set(reasons))))
            return result
        maps = next(
            (m for m in map(self.identity_mappings, identities) if m), []
        )
        if not maps and p["qualifiers"] and scope == "upstream" and not p["subpath"]:
            maps = self.identity_mappings(p["bare"])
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
                    status, reason = eol_verdict(date, flag, self.now.date())
                    result["status"] = status
                    if reason:
                        result["reason"] = reason
                    self.apply_reviewed_date_source(result, cycle)
                    if not result["freshness"]["usable"]:
                        result["status"] = "unknown"
                        result["reason"] = result["freshness"]["reason"]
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
                        if "catalog_eol_date" in result:
                            result["catalog_support_phases"] = result.pop("support_phases")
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
        if r["slug"] == "apache-subversion":
            from subversion import POLICY

            publisher = self.db.execute(
                "SELECT p.as_of,p.reason,s.url FROM row_provenance p JOIN resources s ON s.name=p.source "
                "WHERE p.table_name='cycles' AND p.row_id=? AND p.source=?",
                (cycle["id"], POLICY),
            ).fetchone()
            if publisher:
                result.update(
                    source="Apache Subversion",
                    source_as_of=publisher["as_of"],
                    source_url=publisher["url"],
                    support_phase=publisher["reason"],
                )
        self.apply_reviewed_date_source(result, cycle)
        result["freshness"] = self.age(result["source_as_of"])
        if not result["freshness"]["usable"]:
            result["reason"] = result["freshness"].get("reason")
            return result
        status, reason = eol_verdict(cycle["eol"], cycle["eol_bool"], self.now.date())
        result["status"] = status
        if reason:
            result["reason"] = reason
        return result

    def vendor(
        self,
        product,
        edition=None,
        release=None,
        phase=None,
        entitlement=None,
        publisher=None,
    ):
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
        if publisher:
            rows = [r for r in rows if r["vendor"].casefold() == publisher.casefold()]
        selection = [dict(r, facts=json.loads(r["payload"])) for r in rows]
        return {
            **evaluate_vendor(
                selection,
                phase,
                entitlement,
                self.now.date(),
                self.age,
                edition=edition,
                release=release,
            ),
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
            "note": "The verdict applies only to the selected publisher/edition/release/phase and declared entitlement, not every support contract. Blank dates do not imply support.",
        }

    def distro(self, p, distro):
        family, _, suite = distribution_key(distro).partition(":")
        if (
            self.host_context
            and self.host_context.get("distribution")
            and distribution_key(self.host_context["distribution"])
            != distribution_key(distro)
        ):
            return {
                "support_status": "unknown",
                "reason": "host inventory distribution conflicts with query context",
            }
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
            result = {
                "suite": suite,
                "support_status": "unknown",
                "reason": "OVAL vulnerability conditions and Ubuntu support eligibility are separate; advisory applicability is not EOL evidence",
                "advisory_candidates": [dict(r) for r in rows],
                "freshness": {
                    "source": self.resource_age("ubuntu/" + suite + "-oval.xml.bz2")
                },
            }
            exists = self.db.execute(
                "select 1 from sqlite_master where name='ubuntu_oval_nodes'"
            ).fetchone()
            if not exists:
                result["oval_evaluation"] = {
                    "status": "unknown",
                    "reason": "retained database lacks the complete test graph; rebuild with the current builder",
                }
                return result
            if not result["freshness"]["source"]["usable"]:
                result["oval_evaluation"] = {
                    "status": "unknown",
                    "reason": "OVAL source is stale or undated",
                }
                return result
            context = (
                self.host_context
                if self.host_context is not None
                else {
                    "distribution": "ubuntu:" + suite,
                    "packages": [
                        {
                            "name": package,
                            "version": p["version"],
                            "architecture": p["qualifiers"].get("arch"),
                        }
                    ],
                    "complete_inventory": False,
                }
            )
            try:
                # Shared host inventories reuse resolved graph nodes and comparisons.
                key = json.dumps(context, sort_keys=True)
                if key not in self.oval_engines:
                    self.oval_engines[key] = UbuntuEvaluator(self.db, suite, context)
                engine = self.oval_engines[key]
                declared = engine.packages.get(package, [])
                if not any(
                    item["version"] == p["version"]
                    and (
                        not p["qualifiers"].get("arch")
                        or item.get("architecture") == p["qualifiers"]["arch"]
                    )
                    for item in declared
                ):
                    raise ValueError(
                        "queried package/version is absent or conflicts with host inventory"
                    )
                assessed = []
                for row in rows:
                    record = engine.assess(row["id"])
                    record.update(
                        cves=json.loads(row["cves"]),
                        source=row["source"],
                        source_as_of=row["as_of"],
                    )
                    assessed.append(record)
                result["oval_evaluation"] = {
                    "complete_inventory_declared": engine.complete,
                    "summary": dict(collections.Counter(r["status"] for r in assessed)),
                    "definitions": assessed,
                    "scope": "declared Ubuntu inventory; kernel facts required for kernel predicates",
                }
            except (ValueError, TypeError) as error:
                result["oval_evaluation"] = {"status": "unknown", "reason": str(error)}
            return result
        if family != "debian" or suite not in ["bookworm", "trixie"]:
            return {
                "support_status": "unknown",
                "reason": "context adapter available for Debian bookworm and trixie; other resources are retained for further adapters",
            }
        package = p["path"].split("/")[-1]
        source_query = p["qualifiers"].get("arch") == "source"
        rows = self.db.execute(
            "select distinct source_package from distro_packages where suite=? and package=?",
            (suite, package),
        ).fetchall()
        sources = {r[0] for r in rows}
        if (
            source_query
            and self.db.execute(
                "select 1 from distro_security where package=? union all select 1 from distro_packages where suite=? and source_package=? limit 1",
                (package, suite, package),
            ).fetchone()
        ):
            sources = {package}
        if len(sources) != 1:
            return {
                "support_status": "unknown",
                "reason": "package-to-source relationship not verified for this release",
            }
        source = next(iter(sources))
        relationship_verified, source_version = False, None
        relationship_evidence = []
        if source_query:
            relationship_verified, source_version = True, p["version"]
        elif "architecture" in {
            r[1] for r in self.db.execute("pragma table_info(distro_packages)")
        }:
            records = [
                dict(r)
                for r in self.db.execute(
                    "select source_package,source_version,architecture,source from distro_packages where suite=? and package=? and version=?",
                    (suite, package, p["version"]),
                )
            ]
            requested_arch = p["qualifiers"].get("arch")
            host_arch = (self.host_context or {}).get("architecture")
            records = [
                r
                for r in records
                if (requested_arch and requested_arch == r["architecture"])
                or (
                    not requested_arch
                    and host_arch == "amd64"
                    and r["architecture"] in ["amd64", "all"]
                )
            ]
            if (
                records
                and len({(r["source_package"], r["source_version"]) for r in records})
                == 1
            ):
                relationship_verified, source_version = (
                    True,
                    records[0]["source_version"],
                )
                relationship_evidence = records
        result = {
            "suite": suite,
            "binary_package": package,
            "source_package": source,
            "source_version": source_version,
            "relationship_verified": relationship_verified,
            "relationship_evidence": relationship_evidence,
            "archive_scope": "Debian bookworm/trixie main and security, amd64 and architecture-all index entries; older unindexed binaries need version-specific source evidence",
            "support_status": "unknown",
            "support_evidence": [],
            "freshness": {
                "package_index": self.resource_age("debian/" + suite + "-packages.xz"),
                "security_index": self.resource_age(
                    "debian/" + suite + "-security-packages.xz"
                ),
            },
        }
        if not relationship_verified:
            result["reason"] = (
                "current name correspondence is only a candidate; exact binary version and architecture must establish its source relationship"
            )
        relationship_current = relationship_verified and all(
            v["usable"] for v in result["freshness"].values()
        )
        result["relationship_currently_usable"] = relationship_current
        matching_support = [
            r
            for r in self.db.execute(
                "select * from distro_support where suite=?", (suite,)
            )
            if re.fullmatch(r["package_pattern"], source)
        ]
        result["support_scope"] = (
            "package-specific security support; distribution lifecycle and eligibility remain separate"
        )
        supported_override = any(r["status"] == "supported" for r in matching_support)
        if supported_override:
            result["supported_exception_override"] = True
        outcomes = set()
        for r in matching_support:
            result["support_evidence"].append(dict(r))
            if not relationship_current or not self.age(r["as_of"])["usable"]:
                continue
            if supported_override and r["status"] != "supported":
                continue
            if r["status"] == "supported":
                outcomes.add("supported")
            elif r["status"] == "ended" and source_version:
                comparison = debian_compare(
                    source_version, "less than or equal", r["version"]
                )
                if comparison is True and r["end_date"] <= self.now.date().isoformat():
                    outcomes.add("ended")
            elif r["status"] == "limited":
                outcomes.add("limited")
        if outcomes:
            result["support_status"] = (
                "supported"
                if "supported" in outcomes
                else "ended" if "ended" in outcomes else "limited"
            )
        if not result["support_evidence"]:
            result.setdefault(
                "reason",
                (
                    "no package-specific support exception found; distribution support is not a blanket package guarantee"
                ),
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
                elif r.get("status") == "resolved" and fixed and source_version:
                    comparison = debian_compare(source_version, "less than", fixed)
                    status = (
                        "affected_before_fix"
                        if comparison is True
                        else (
                            "at_or_after_fix"
                            if comparison is False
                            else "unassessed_version_ordering"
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
            elif not relationship_current:
                for advisory in cves:
                    advisory["state"] = "unassessed_source_relationship"
            result["advisories"] = cves
        return result

    def oval(self, suite, context=None, definition=None, max_details=200):
        suite = {"22.04": "jammy", "24.04": "noble"}.get(suite, suite)
        result = {
            "suite": suite,
            "status": "unknown",
            "scope": "Ubuntu OVAL vulnerability conditions; not lifecycle, entitlement or exploitability",
        }
        if suite not in ["jammy", "noble"]:
            return dict(result, reason="supported OVAL suites are jammy and noble")
        if not isinstance(max_details, int) or not 0 <= max_details <= 10000:
            raise ValueError("max-details must be between 0 and 10000")
        if not self.db.execute(
            "select 1 from sqlite_master where name='ubuntu_oval_nodes'"
        ).fetchone():
            return dict(
                result, reason="database lacks the complete OVAL test graph; rebuild it"
            )
        result["freshness"] = self.resource_age("ubuntu/" + suite + "-oval.xml.bz2")
        if not result["freshness"]["usable"]:
            return dict(result, reason="OVAL source is stale, missing or future-dated")
        context = context if context is not None else self.host_context
        if context is None:
            return dict(
                result,
                reason="provide explicit host context; missing packages are not presumed absent",
            )
        engine = UbuntuEvaluator(self.db, suite, context)
        query = "select id,title,cves,source,as_of from ubuntu_oval where suite=? and cves!='[]'"
        parameters = [suite]
        if definition:
            query += " and id=?"
            parameters.append(definition)
        counts = collections.Counter()
        details = {"affected": [], "unknown": []}
        for row in self.db.execute(query + " order by id", parameters):
            record = engine.assess(row["id"])
            counts[record["status"]] += 1
            if (
                record["status"] in details
                and len(details[record["status"]]) < max_details
            ):
                record.update(
                    title=row["title"],
                    cves=json.loads(row["cves"]),
                    source=row["source"],
                    source_as_of=row["as_of"],
                )
                details[record["status"]].append(record)
        return dict(
            result,
            status="assessed" if counts else "unknown",
            complete_inventory_declared=engine.complete,
            summary=dict(counts),
            evaluated_definitions=sum(counts.values()),
            affected_definitions=details["affected"],
            unknown_definitions=details["unknown"],
            omitted_details={
                key: counts[key] - len(values) for key, values in details.items()
            },
        )

    def sbom(self, data, scope="default", distro=None, strict=False):
        """Assess an SBOM's inventory.

        The format marker selects the inventory: CycloneDX (``bomFormat``:
        ``metadata.component`` and ``components``), SPDX 2.x (``spdxVersion``:
        ``packages``) or Syft (``artifacts`` with ``schema``/``descriptor``).
        With ``strict`` (the CLI), an unrecognised format or an empty inventory
        is invalid input. Without it, a document lacking a marker may carry
        exactly one of those collections. Malformed fields make only their
        component unknown; exceeding the nesting or component caps is invalid.
        """
        if not isinstance(data, dict):
            raise ValueError("SBOM root must be an object")
        fmt = sbom_format(data)
        if fmt is None:
            if strict:
                raise ValueError(
                    "unrecognised SBOM format: expected CycloneDX JSON (bomFormat), "
                    "SPDX 2.x JSON (spdxVersion) or Syft JSON (artifacts with "
                    "schema or descriptor)"
                )
            present = [k for k in ("components", "packages", "artifacts") if k in data]
            if len(present) > 1:
                raise ValueError(
                    "SBOM without a format marker declares several component collections"
                )
            fmt = {"components": "cyclonedx", "packages": "spdx"}.get(
                present[0] if present else "", "syft"
            )
        key = {"cyclonedx": "components", "spdx": "packages", "syft": "artifacts"}[fmt]
        components = data.get(key, [])
        if not isinstance(components, list):
            raise ValueError("SBOM %s collection must be an array" % key)
        roots = list(components)
        if fmt == "cyclonedx" and isinstance(data.get("metadata"), dict):
            if data["metadata"].get("component") is not None:
                roots.insert(0, data["metadata"]["component"])
        packages = []

        def unknown(component, reason, coverage="invalid_component"):
            name = component.get("name") if isinstance(component, dict) else None
            packages.append(
                {
                    "name": name,
                    "status": "unknown",
                    "coverage": coverage,
                    "reason": reason,
                }
            )

        # Iterative pre-order walk: hostile nesting cannot exhaust the stack.
        stack = [(iter(roots), 1)]
        seen = 0
        while stack:
            iterator, depth = stack[-1]
            c = next(iterator, StopIteration)
            if c is StopIteration:
                stack.pop()
                continue
            seen += 1
            if seen > MAX_SBOM_COMPONENTS:
                raise ValueError(
                    "SBOM exceeds the %d component limit" % MAX_SBOM_COMPONENTS
                )
            if not isinstance(c, dict):
                unknown({}, "SBOM component must be an object")
                continue
            try:
                self._sbom_component(c, scope, distro, packages, unknown)
            except (ValueError, TypeError) as error:
                unknown(c, str(error), "invalid_identifier")
            children = c.get("components", [])
            if not isinstance(children, list):
                unknown({}, "SBOM component collection must be an array")
            elif children:
                if depth >= MAX_SBOM_DEPTH:
                    raise ValueError(
                        "SBOM nesting exceeds the %d level limit" % MAX_SBOM_DEPTH
                    )
                stack.append((iter(children), depth + 1))
        if strict and not packages:
            raise ValueError(
                "SBOM inventory is empty: no components to assess, so absence of "
                "EOL findings cannot be established"
            )
        result = {
            "format": fmt,
            "packages": packages,
            "summary": dict(collections.Counter(r["status"] for r in packages)),
            "inventory_status": "provided" if packages else "empty",
        }
        return result

    def _sbom_component(self, c, scope, distro, packages, unknown):
        raw = c.get("purl")
        refs = c.get("externalRefs") or []
        references = (
            [r for r in refs if isinstance(r, dict)] if isinstance(refs, list) else []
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
        version = c.get("version", c.get("versionInfo"))
        if raw:
            if not isinstance(raw, str) or version is not None and not isinstance(
                version, str
            ):
                raise ValueError("PURL and component version must be strings")
            parsed = parse_purl(raw)
            if version and parsed["version"] and version != parsed["version"]:
                unknown(
                    c, "PURL and component versions disagree", "conflicting_version"
                )
                return
            if version and not parsed["version"]:
                # Percent-encode so ?, # or @ in a version cannot become
                # qualifiers, a subpath or a second version separator.
                body, hashsep, fragment = raw.partition("#")
                body, sep, query = body.partition("?")
                raw = (
                    body
                    + "@"
                    + urllib.parse.quote(version, safe="")
                    + (sep + query if sep else "")
                    + (hashsep + fragment if hashsep else "")
                )
            packages.append(self.package(raw, scope, distro))
            return
        cpe_refs = [
            r.get("referenceLocator")
            for r in references
            if r.get("referenceType") in ["cpe23Type", "cpe22Type"]
        ]
        if c.get("cpe"):
            candidates = [c["cpe"]]
        elif c.get("cpes"):
            if not isinstance(c["cpes"], list):
                raise ValueError("cpes must be an array of CPE strings or objects")
            candidates = c["cpes"]
        elif cpe_refs:
            candidates = cpe_refs
        else:
            unknown(c, "no package or CPE identity was supplied", "missing_identifier")
            return
        candidates = [
            raw.get("cpe") if isinstance(raw, dict) else raw for raw in candidates
        ]
        results = [
            (
                self.cpe(raw, version)
                if isinstance(raw, str)
                else {"status": "unknown", "reason": "CPE identifier must be a string"}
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

    def close(self):
        self.db.close()


class QueryArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(__import__("sys").stderr)
        self.exit(3, "invalid arguments: " + message + "\n")


def main():
    p = QueryArgumentParser()
    p.add_argument("--db", required=True)
    p.add_argument("--fail-on-eol", action="store_true")
    p.add_argument("--strict-unknown", action="store_true")
    p.add_argument(
        "--context",
        type=pathlib.Path,
        help="explicit host inventory JSON for Ubuntu OVAL applicability",
    )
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
    q.add_argument("--publisher")
    q.add_argument(
        "--phase",
        choices=[
            "mainstream",
            "extended",
            "retirement",
            "release",
            "core",
            "service",
            "product-eol",
        ],
    )
    q.add_argument("--entitlement", choices=["active", "inactive", "unknown"])
    q = sub.add_parser("sbom")
    q.add_argument("file")
    q.add_argument("--scope", choices=["default", "upstream"], default="default")
    q.add_argument("--distro")
    q = sub.add_parser("oval")
    q.add_argument("--suite", required=True)
    q.add_argument("--definition")
    q.add_argument("--max-details", type=int, default=200)
    q.add_argument("--fail-on-affected", action="store_true")
    for command in sub.choices.values():
        command.add_argument("--context", type=pathlib.Path, default=argparse.SUPPRESS)
        command.add_argument(
            "--strict-unknown", action="store_true", default=argparse.SUPPRESS
        )
        command.add_argument(
            "--fail-on-eol", action="store_true", default=argparse.SUPPRESS
        )
    args = p.parse_args()
    try:
        db = Database(
            args.db,
            host_context=json.loads(args.context.read_text()) if args.context else None,
        )
        try:
            if args.command == "package":
                result = db.package(
                    args.purl, args.scope, args.distro, not args.no_advisories
                )
            elif args.command == "product":
                result = db.product(args.name, args.version)
            elif args.command == "cpe":
                result = db.cpe(args.identifier, args.version)
            elif args.command == "vendor":
                result = db.vendor(
                    args.product,
                    args.edition,
                    args.release,
                    args.phase,
                    args.entitlement,
                    args.publisher,
                )
            elif args.command == "oval":
                result = db.oval(
                    args.suite, definition=args.definition, max_details=args.max_details
                )
            else:
                result = db.sbom(
                    load_sbom(args.file), args.scope, args.distro, strict=True
                )
        finally:
            db.close()
    except Exception as error:
        # Any failure, including RecursionError or MemoryError while decoding
        # hostile input, is an execution error (3), never a policy result (1/2).
        print(
            json.dumps(
                {"status": "error", "error": str(error) or type(error).__name__}
            ),
            file=__import__("sys").stderr,
        )
        return 3
    print(json.dumps(result, indent=2))
    statuses = [r.get("status", "unknown") for r in result.get("packages", [result])]
    if args.command == "oval" and result.get("summary", {}).get("unknown", 0):
        statuses.append("unknown")
    if args.strict_unknown and ("unknown" in statuses or not statuses):
        return 2
    if args.fail_on_eol and "eol" in statuses:
        return 1
    if (
        args.command == "oval"
        and args.fail_on_affected
        and result.get("summary", {}).get("affected", 0)
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
