"""Reproducible July-base build with current, scoped lifecycle and advisory evidence."""

import argparse, collections, csv, datetime, hashlib, json, lzma, os, pathlib, re, shutil, sqlite3, tarfile, tempfile, urllib.parse, zipfile
from core import parse_purl, name_key, sha, now
import package_evidence
from adapters import (
    microsoft,
    broadcom,
    adobe,
    redhat,
    dlp,
    import_ubuntu_oval,
    debian_source,
    debian_support,
)

TABLES = ["products", "cycles", "purls", "cpes", "vulns"]
BASE_HASH = "39d5aa84d295c9b029f4ef5ee5debabe96d7f2b726ea61cfd7461583dd7d0d6a"
ECO = {
    "PyPI": "pypi",
    "npm": "npm",
    "Maven": "maven",
    "Go": "golang",
    "crates.io": "cargo",
    "NuGet": "nuget",
    "RubyGems": "gem",
    "Packagist": "composer",
}


def write_csv(path, rows):
    if not rows:
        path.write_text("")
        return
    with path.open("w") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def scanner_spelling(raw):
    """Spell a bare PURL the way Syft's packageurl-go writes it before '@version'.

    Stock Xeol looks up the text before the first '@' verbatim, so scoped npm
    names need %40 and Go module paths need literal slashes. The source's own
    letter case is kept because Syft emits publisher spelling. Qualified,
    versioned or subpath identities cannot be matched that way and get none.
    """
    parsed = parse_purl(raw)
    if parsed["identity"] != parsed["bare"] or parsed["version"]:
        return None
    scheme, _, rest = raw.partition(":")
    kind, _, path = rest.lstrip("/").partition("/")
    if scheme.lower() != "pkg" or not path or any(c in path for c in "?#"):
        return None
    escaped = [
        urllib.parse.quote(urllib.parse.unquote(s), safe="$&=:").replace("+", "%2B")
        for s in urllib.parse.unquote(path).split("/")
    ]
    return "pkg:" + kind.lower() + "/" + "/".join(escaped)


LEGACY_REGISTRIES = {
    "pypi.org": "pypi",
    "www.npmjs.com": "npm",
    "central.sonatype.com": "maven",
    "crates.io": "cargo",
    "www.nuget.org": "nuget",
    "rubygems.org": "gem",
}


def legacy_ecosystem(product):
    """Return the PURL type a legacy product's registry permalink establishes."""
    link = urllib.parse.urlsplit(product["permalink"] or "")
    if link.scheme == "https" and link.netloc in LEGACY_REGISTRIES:
        return LEGACY_REGISTRIES[link.netloc]
    if (product["permalink"] or "").startswith("pkg.xeol.io/") and re.fullmatch(
        r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[^/\s]+)+", product["name"] or ""
    ):
        return "golang"
    return None


def source_coordinate_candidates(product, exact, github):
    """Match a legacy product only to a coordinate in its own ecosystem.

    A bare name such as npm `redis` and the Redis server share no identity, so
    registry products match only coordinates of their own registry type.
    Component names shaped `owner/repository` keep the case-insensitive GitHub
    research bridge; other names without an ecosystem get no coordinate link.
    """
    name = product["name"] or ""
    kind = legacy_ecosystem(product)
    if kind == "maven":
        name = name.replace(":", "/", 1)
    if kind is not None:
        return exact.get((kind, name), set()), kind
    if re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", name):
        return github.get(name.lower(), set()), "github"
    return set(), None


def build(base, sources, out, verify_base=True):
    base, sources, out = map(pathlib.Path, (base, sources, out))
    if out.exists():
        raise ValueError("release already exists")
    if verify_base and sha(base) != BASE_HASH:
        raise ValueError("unexpected base database hash")
    resources = json.loads((sources / "manifest.json").read_text())
    resource = {r["name"]: r for r in resources}
    for r in resources:
        if r.get("sha256") and sha(sources / r["file"]) != r["sha256"]:
            raise ValueError("source hash mismatch: " + r["name"])
    required = [
        "products-full.json",
        "microsoft/lifecycle.xlsx",
        "broadcom/all-product-dates.html",
        "adobe/eol.html",
        "redhat/appstreams.html",
        "dotnet/releases-index.json",
        "debian/security-tracker.json",
        "debian/security-support-ended.bookworm",
        "debian/security-support-limited.bookworm",
        "debian/security-support.trixie",
        "vuetify/lts.md",
    ]
    required += [
        "debian/" + suite + suffix
        for suite in ["bookworm", "trixie"]
        for suffix in ["-packages.xz", "-security-packages.xz"]
    ]
    for name in required:
        if resource.get(name, {}).get("status") != 200:
            raise ValueError("required source unavailable: " + name)
    data = json.loads((sources / "products-full.json").read_text())
    products = data["result"]
    asof = data["generated_at"]
    datetime.datetime.fromisoformat(asof.replace("Z", "+00:00"))
    from identity_rules import verified

    reviewed_identities = verified(sources, products, resource)
    if len(products) < 100 or not data["schema_version"].startswith("1."):
        raise ValueError("source schema/count change")
    owners = collections.defaultdict(set)
    for p in products:
        seen = set()
        for r in p["releases"]:
            if r["name"] in seen:
                raise ValueError("duplicate cycle")
            seen.add(r["name"])
            for f in ["releaseDate", "eolFrom"]:
                if r.get(f):
                    datetime.date.fromisoformat(r[f])
        for i in p["identifiers"]:
            if i["type"] == "purl":
                key = parse_purl(i["id"])["identity"]
                owners[key].add(p["name"])
    conflicts = {key: sorted(slugs) for key, slugs in owners.items() if len(slugs) > 1}
    if any(rule["purl"] in conflicts for rule in reviewed_identities):
        raise ValueError("reviewed identity has conflicting source owners")
    out.parent.mkdir(parents=True, exist_ok=True)
    temp = pathlib.Path(tempfile.mkdtemp(prefix=".build-", dir=out.parent))
    try:
        (temp / "1").mkdir()
        dbpath = temp / "1/xeol.db"
        shutil.copy2(base, dbpath)
        db = sqlite3.connect(dbpath)
        db.row_factory = sqlite3.Row
        before = {
            t: db.execute("select count(*) from " + t).fetchone()[0] for t in TABLES
        }
        basetime = db.execute("select build_timestamp from id").fetchone()[0]
        db.executescript(
            """
CREATE TABLE resources(name TEXT PRIMARY KEY,url TEXT,status TEXT,as_of TEXT,sha256 TEXT,details TEXT);
CREATE TABLE row_provenance(table_name TEXT,row_id INTEGER,source TEXT,as_of TEXT,reason TEXT,PRIMARY KEY(table_name,row_id));
CREATE TABLE current_products(slug TEXT PRIMARY KEY,product_id INTEGER,source TEXT,as_of TEXT);
CREATE TABLE lifecycle_evidence(product_id INTEGER,cycle TEXT,payload TEXT,source TEXT,as_of TEXT,PRIMARY KEY(product_id,cycle));
CREATE TABLE identity_warnings(identity TEXT PRIMARY KEY,reason TEXT,source TEXT);
CREATE TABLE identity_map(identity TEXT,product_id INTEGER,scope TEXT,source TEXT,as_of TEXT,reason TEXT,PRIMARY KEY(identity,product_id,scope));
CREATE INDEX identity_casefold ON identity_map(identity COLLATE NOCASE);
CREATE INDEX purl_casefold ON purls(purl COLLATE NOCASE);
CREATE TABLE quarantine(table_name TEXT,row_id INTEGER,original_row TEXT,reason TEXT,source_evidence TEXT,PRIMARY KEY(table_name,row_id));
CREATE TABLE identity_bridges(legacy_id INTEGER,current_id INTEGER,method TEXT,evidence TEXT,PRIMARY KEY(legacy_id,current_id,method));
CREATE TABLE advisory_links(purl TEXT,legacy_product_id INTEGER,current_product_id INTEGER,reason TEXT);
CREATE TABLE vendor_lifecycle(id INTEGER PRIMARY KEY,vendor TEXT,product TEXT,edition TEXT,release TEXT,payload TEXT,source TEXT,as_of TEXT);
CREATE INDEX vendor_names ON vendor_lifecycle(product);
CREATE TABLE vendor_bridges(legacy_id INTEGER,vendor TEXT,product TEXT,method TEXT);
CREATE TABLE distro_security(package TEXT PRIMARY KEY,payload TEXT,source TEXT,as_of TEXT);
CREATE TABLE distro_support(suite TEXT,package_pattern TEXT,status TEXT,version TEXT,end_date TEXT,reason TEXT,source TEXT,as_of TEXT);
CREATE TABLE distro_packages(suite TEXT,package TEXT,version TEXT,source_package TEXT,source_version TEXT,architecture TEXT,source TEXT,PRIMARY KEY(suite,package,version));
CREATE INDEX distro_source ON distro_packages(suite,source_package);
CREATE TABLE registry_resources(identity TEXT PRIMARY KEY,latest_version TEXT,payload TEXT,source TEXT,as_of TEXT);
CREATE TABLE ubuntu_oval(suite TEXT,id TEXT,title TEXT,cves TEXT,criteria_xml TEXT,source TEXT,as_of TEXT,PRIMARY KEY(suite,id));
CREATE TABLE ubuntu_oval_packages(suite TEXT,id TEXT,package TEXT,PRIMARY KEY(suite,id,package));
CREATE INDEX oval_package ON ubuntu_oval_packages(package,suite);
CREATE TABLE advisories(id TEXT PRIMARY KEY,modified TEXT,withdrawn TEXT,payload TEXT,source TEXT);
CREATE TABLE advisory_packages(advisory_id TEXT,identity TEXT,affected TEXT,PRIMARY KEY(advisory_id,identity));
CREATE INDEX adv_identity ON advisory_packages(identity);
CREATE TABLE feed_coverage(ecosystem TEXT PRIMARY KEY,records INTEGER,matched_records INTEGER,as_of TEXT,source TEXT);
"""
        )
        for t in TABLES:
            db.execute(
                f"insert into row_provenance select ?,id,'july-mirror',?,'historical; underlying source age unknown' from {t}",
                (t, basetime),
            )
        for r in resources:
            db.execute(
                "insert into resources values (?,?,?,?,?,?)",
                (
                    r["name"],
                    r["url"],
                    str(r.get("status", "failed")),
                    r.get("retrieved_at"),
                    r.get("sha256"),
                    json.dumps(r, sort_keys=True),
                ),
            )
        oldproducts = {r["id"]: dict(r) for r in db.execute("select * from products")}
        oldpurls = [dict(r) for r in db.execute("select * from purls")]
        legacy_cpes = collections.defaultdict(set)
        for r in db.execute("select product_id, cpe from cpes"):
            legacy_cpes[r[0]].add(r[1])
        oldcycleids = {
            r[0] for r in db.execute("select distinct product_id from cycles")
        }
        historical_vuln_ids = {
            r[0] for r in db.execute("select distinct product_id from vulns")
        }

        def insert(t, values, source, when, reason="current source"):
            fields = list(values)
            r = db.execute(
                "insert into "
                + t
                + "("
                + ",".join(fields)
                + ") values ("
                + ",".join("?" for _ in fields)
                + ")",
                list(values.values()),
            )
            db.execute(
                "insert into row_provenance values (?,?,?,?,?)",
                (t, r.lastrowid, source, when, reason),
            )
            return r.lastrowid

        def insert_scanner_spelling(raw, key, pid, source, when):
            spelling = scanner_spelling(raw)
            if spelling and spelling != key:
                insert(
                    "purls",
                    {"purl": spelling, "product_id": pid},
                    source,
                    when,
                    "stock Xeol lookup spelling of " + key,
                )

        db.executemany(
            "insert into identity_warnings values (?,?,?)",
            [
                (
                    key,
                    "conflicting lifecycle policies: " + ", ".join(slugs),
                    "products-full.json",
                )
                for key, slugs in sorted(conflicts.items())
            ],
        )
        pids = {}
        current_keys = {}
        cpe_targets = collections.defaultdict(set)
        metadata_targets = collections.defaultdict(set)
        github_targets = collections.defaultdict(set)
        for p in products:
            pid = insert(
                "products",
                {
                    "name": p["label"],
                    "permalink": "https://endoflife.date/" + p["name"],
                },
                "endoflife.date",
                asof,
            )
            pids[p["name"]] = pid
            db.execute(
                "insert into current_products values (?,?,?,?)",
                (p["name"], pid, "endoflife.date", asof),
            )
            for r in p["releases"]:
                db.execute(
                    "insert into lifecycle_evidence values (?,?,?,?,?)",
                    (
                        pid,
                        r["name"],
                        json.dumps(r, sort_keys=True),
                        "products-full.json",
                        asof,
                    ),
                )
                if r.get("eolFrom") is None and r.get("isEol") is None:
                    continue
                latest = r.get("latest") or {}
                insert(
                    "cycles",
                    {
                        "product_id": pid,
                        "release_cycle": r["name"],
                        "eol": r.get("eolFrom"),
                        "eol_bool": None if r.get("eolFrom") else r.get("isEol"),
                        "lts": r.get("isLts"),
                        "release_date": r.get("releaseDate"),
                        "latest_release": latest.get("name"),
                        "latest_release_date": latest.get("date"),
                        "support": r.get("isMaintained"),
                    },
                    "endoflife.date",
                    asof,
                )
            for i in p["identifiers"]:
                if i["type"] == "purl":
                    parsed = parse_purl(i["id"])
                    key = parsed["identity"]
                    if key in conflicts:
                        continue
                    if key == "pkg:maven/org.apache.grails/grails":
                        db.execute(
                            "insert into identity_warnings values (?,?,?)",
                            (
                                key,
                                "source coordinate unverified; published Grails core coordinate is established by POM",
                                "grails/grails-core-7.pom",
                            ),
                        )
                        continue
                    current_keys[key] = pid
                    scope = "upstream"
                    db.execute(
                        "insert or ignore into identity_map values (?,?,?,?,?,?)",
                        (
                            key,
                            pid,
                            scope,
                            "endoflife.date",
                            asof,
                            "publisher-supplied product identity; downstream support is separate",
                        ),
                    )
                    if parsed["type"] not in ["deb", "rpm", "apk"]:
                        insert(
                            "purls",
                            {"purl": key, "product_id": pid},
                            "endoflife.date",
                            asof,
                        )
                        insert_scanner_spelling(i["id"], key, pid, "endoflife.date", asof)
                    metadata_targets[(parsed["type"], parsed["path"])].add(pid)
                    if parsed["type"] == "github":
                        github_targets[parsed["path"].lower()].add(pid)
                if i["type"] == "cpe":
                    insert(
                        "cpes",
                        {"cpe": i["id"], "product_id": pid},
                        "endoflife.date",
                        asof,
                    )
                    cpe_targets[i["id"]].add(pid)
        from subversion import apply as apply_subversion

        from july_cycle_review import apply as apply_july_cycle_review

        july_review = apply_july_cycle_review(db, sources, resource, asof)
        subversion_review = apply_subversion(db, sources, resource, products, pids, insert)
        # Reviewed coordinates are admitted only after publisher evidence checks.
        for rule in reviewed_identities:
            key, target = rule["purl"], pids[rule["slug"]]
            if key in current_keys and current_keys[key] != target:
                raise ValueError("reviewed identity policy collision")
            if key in current_keys:
                continue
            current_keys[key] = target
            when = min(
                datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
                for s in [asof, rule["oldest_evidence_at"]]
            ).isoformat()
            evidence = json.dumps(rule["proofs"], sort_keys=True)
            db.execute(
                "insert or ignore into identity_map values (?,?,?,?,?,?)",
                (
                    key,
                    target,
                    "upstream",
                    "reviewed-publisher-identity",
                    when,
                    evidence,
                ),
            )
            insert(
                "purls",
                {"purl": key, "product_id": target},
                "reviewed-publisher-identity",
                when,
                evidence,
            )
            insert_scanner_spelling(key, key, target, "reviewed-publisher-identity", when)
            parsed = parse_purl(key)
            metadata_targets[(parsed["type"], parsed["path"])].add(target)
            if parsed["type"] == "github":
                github_targets[parsed["path"].lower()].add(target)
        # Explicit legacy ecosystem aliases supported by retrieved source evidence.
        aliases = {
            "pkg:brew/consul": ("consul", "homebrew/consul.rb"),
            "pkg:terraform/hashicorp/terraform": ("terraform", "products-full.json"),
        }
        for identity, (slug, evidence) in aliases.items():
            if identity in conflicts:
                raise ValueError(
                    "reviewed alias has conflicting source owners: " + identity
                )
            if not (sources / evidence).exists():
                raise ValueError("missing alias evidence")
            current_keys[identity] = pids[slug]
            db.execute(
                "insert or ignore into identity_map values (?,?,?,?,?,?)",
                (identity, pids[slug], "upstream", "reviewed-alias", asof, evidence),
            )
            insert(
                "purls",
                {"purl": identity, "product_id": pids[slug]},
                "reviewed-alias",
                asof,
                evidence,
            )
            insert_scanner_spelling(identity, identity, pids[slug], "reviewed-alias", asof)
        # The aggregator's Grails coordinate is unresolvable; a published POM establishes grails-core.
        import xml.etree.ElementTree as ET

        pom = ET.parse(sources / "grails/grails-core-7.pom").getroot()
        ns = {"m": "http://maven.apache.org/POM/4.0.0"}
        if not (
            pom.findtext("m:groupId", namespaces=ns) == "org.apache.grails"
            and pom.findtext("m:artifactId", namespaces=ns) == "grails-core"
            and pom.findtext("m:version", namespaces=ns) == "7.0.0"
        ):
            raise ValueError("retained Grails POM no longer establishes grails-core 7.0.0")
        grails = "pkg:maven/org.apache.grails/grails-core"
        current_keys[grails] = pids["grails"]
        db.execute(
            "insert or ignore into identity_map values (?,?,?,?,?,?)",
            (
                grails,
                pids["grails"],
                "upstream",
                "reviewed-POM",
                asof,
                "grails/grails-core-7.pom establishes project and release coordinate",
            ),
        )
        insert(
            "purls",
            {"purl": grails, "product_id": pids["grails"]},
            "reviewed-POM",
            asof,
            "verified published Grails core coordinate",
        )
        old_signature = lambda pid: set(
            tuple(r)
            for r in db.execute(
                "select distinct release_cycle,eol,eol_bool from cycles where product_id=?",
                (pid,),
            )
        )
        # Cross-product contamination was independently checked against Maven and baseline signatures.
        if old_signature(-531837381) != old_signature(-13170362):
            raise ValueError("ZIO contamination review requires re-evaluation")
        reviewed = []
        blocked = collections.Counter()
        updates = 0
        for row in oldpurls:
            raw = row["purl"]
            reason = None
            parsed = None
            try:
                parsed = parse_purl(raw)
            except ValueError:
                reason = "malformed or ambiguous historical PURL"
            if parsed:
                key = parsed["identity"]
                typ = parsed["type"]
                if key in conflicts:
                    reason = "conflicting lifecycle policies: " + ", ".join(conflicts[key])
                reason = (
                    "downstream support requires distro release, revision and source-package policy"
                    if typ in ["deb", "rpm", "apk"]
                    else reason
                )
                if raw == "pkg:maven/dev.zio/zio-schema-json_2.13":
                    reason = "ZIO historical lifecycle exactly duplicates PowerShell; no independent ZIO support date"
                if raw == "pkg:composer/laravel/laravel":
                    reason = "application skeleton; resolve the installed laravel/framework dependency"
                if raw.endswith("spring-boot-starter-jbdc"):
                    reason = "misspelled JDBC artifact; correct package already has current mapping"
                if raw in [
                    "pkg:docker/bitnami/wordpress-intel",
                    "pkg:docker/rapidfort/wordpress",
                    "pkg:docker/bitnami/drupal-nginx",
                ]:
                    reason = "image tag/digest-to-software-version and maintenance contract not established"
                if raw == "pkg:terraform/hashicorp/aws":
                    reason = "mirror provider EOL dates lack an authoritative policy; registry verifies releases only"
                if raw == "pkg:nuget/Microsoft.NETCore.App.Runtime.linux-bionic-arm":
                    reason = "legacy runtime package publication is unverified; do not transfer related package policy"
            if reason:
                db.execute(
                    "insert into quarantine values (?,?,?,?,?)",
                    (
                        "purls",
                        row["id"],
                        json.dumps(row, sort_keys=True),
                        reason,
                        "retained source snapshots and reviewed rules",
                    ),
                )
                db.execute("delete from purls where id=?", (row["id"],))
                db.execute(
                    "delete from row_provenance where table_name='purls' and row_id=?",
                    (row["id"],),
                )
                blocked[reason] += 1
                reviewed.append({"purl": raw, "action": "withheld", "reason": reason})
                continue
            key = parsed["identity"]
            if key in current_keys:
                target = current_keys[key]
                db.execute(
                    "update purls set product_id=? where id=?", (target, row["id"])
                )
                db.execute(
                    "update row_provenance set source='current-identity-overlay',as_of=?,reason=? where table_name='purls' and row_id=?",
                    (asof, "exact canonical identity to current policy", row["id"]),
                )
                db.execute(
                    "insert or ignore into identity_bridges values (?,?,?,?)",
                    (row["product_id"], target, "PURL", raw),
                )
                updates += 1
                if row["product_id"] in historical_vuln_ids:
                    db.execute(
                        "insert into advisory_links values (?,?,?,?)",
                        (
                            raw,
                            row["product_id"],
                            target,
                            "historical advisories preserved; use current OSV for fresh version-specific evidence",
                        ),
                    )
            else:
                db.execute(
                    "insert or ignore into identity_map values (?,?,?,?,?,?)",
                    (
                        key,
                        row["product_id"],
                        "historical",
                        "july-mirror",
                        basetime,
                        "unrefreshed historical identity",
                    ),
                )
        for oid, p in oldproducts.items():
            # Exact CPE or ecosystem coordinate establishes identity, unlike lifecycle-signature equality.
            targets = set().union(
                *(cpe_targets.get(c, set()) for c in legacy_cpes.get(oid, ()))
            )
            method = "CPE"
            if not targets:
                targets, kind = source_coordinate_candidates(
                    p, metadata_targets, github_targets
                )
                method = (
                    "case-insensitive GitHub source coordinate"
                    if kind == "github"
                    else "exact " + str(kind) + " source coordinate"
                )
            if len(targets) == 1:
                db.execute(
                    "insert or ignore into identity_bridges values (?,?,?,?)",
                    (oid, next(iter(targets)), method, p["name"]),
                )
        # Microsoft .NET publishes authoritative channel dates independently of the aggregator.
        dotnet = json.loads((sources / "dotnet/releases-index.json").read_text())
        dotnet_deltas = []
        for r in dotnet["releases-index"]:
            date = r.get("eol-date")
            channel = r["channel-version"]
            pid = pids["dotnet"]
            # The aggregator names .NET 5+ channels "8" but .NET Core 1-3 "3.0".
            prior = None
            for cycle in dict.fromkeys([channel.removesuffix(".0"), channel]):
                prior = db.execute(
                    "select eol from cycles where product_id=? and release_cycle=?",
                    (pid, cycle),
                ).fetchone()
                if prior:
                    break
            if prior and date:
                datetime.date.fromisoformat(date)
                if prior["eol"] != date:
                    dotnet_deltas.append(
                        {
                            "cycle": cycle,
                            "aggregator_date": prior["eol"],
                            "vendor_date": date,
                        }
                    )
                db.execute(
                    "update cycles set eol=?,eol_bool=null where product_id=? and release_cycle=?",
                    (date, pid, cycle),
                )
                db.execute(
                    "update row_provenance set source='Microsoft .NET channel metadata',as_of=?,reason='vendor channel support end' where table_name='cycles' and row_id in (select id from cycles where product_id=? and release_cycle=?)",
                    (
                        resource["dotnet/releases-index.json"]["retrieved_at"],
                        pid,
                        cycle,
                    ),
                )
        # Independently confirm the retained historical Vuetify subcycle.
        lts = (sources / "vuetify/lts.md").read_text()
        if "July 31st, 2020" not in lts:
            raise ValueError("Vuetify LTS page no longer confirms the 1.5 EOL date")
        db.execute(
            "update row_provenance set source='Vuetify official LTS',as_of=?,reason='vendor confirms 1.5 EOL' where table_name='cycles' and row_id in (select id from cycles where product_id=316510655 and release_cycle='1.5' and eol='2020-07-31')",
            (resource["vuetify/lts.md"]["retrieved_at"],),
        )
        vendor_rows = []
        for fname, adapter in [
            ("microsoft/lifecycle.xlsx", microsoft),
            ("broadcom/all-product-dates.html", broadcom),
            ("broadcom/dlp.html", dlp),
            ("adobe/eol.html", adobe),
            ("redhat/appstreams.html", redhat),
        ]:
            rows = adapter(sources / fname)
            for r in rows:
                db.execute(
                    "insert into vendor_lifecycle(vendor,product,edition,release,payload,source,as_of) values (?,?,?,?,?,?,?)",
                    (
                        r["vendor"],
                        r["product"],
                        r.get("edition"),
                        r.get("release"),
                        json.dumps(r, sort_keys=True),
                        fname,
                        resource[fname]["retrieved_at"],
                    ),
                )
                vendor_rows.append(r)
        vendor_names = collections.defaultdict(set)
        for r in vendor_rows:
            vendor_names[name_key(r["product"])].add((r["vendor"], r["product"]))
        for oid, p in oldproducts.items():
            candidates = vendor_names.get(name_key(p["name"]), set())
            method = "exact product label"
            if not candidates and p["name"].startswith(("Microsoft ", "Adobe ", "CA ")):
                short = re.sub(r"^(Microsoft |Adobe |CA )", "", p["name"])
                candidates = vendor_names.get(name_key(short), set())
                method = "explicit publisher prefix"
            if len(candidates) == 1:
                vendor, name = next(iter(candidates))
                db.execute(
                    "insert into vendor_bridges values (?,?,?,?)",
                    (oid, vendor, name, method),
                )
        # Distro support is a separate scoped policy; CVEs are not transformed into EOL.
        tracker = json.loads((sources / "debian/security-tracker.json").read_text())
        for package, payload in tracker.items():
            db.execute(
                "insert into distro_security values (?,?,?,?)",
                (
                    package,
                    json.dumps(payload, separators=(",", ":")),
                    "debian/security-tracker.json",
                    resource["debian/security-tracker.json"]["retrieved_at"],
                ),
            )
        fname = "debian/security-support.trixie"
        for record in debian_support((sources / fname).read_text()):
            db.execute(
                "insert into distro_support values (?,?,?,?,?,?,?,?)",
                (
                    "trixie",
                    record["package_pattern"],
                    record["status"],
                    record["version"],
                    record["end_date"],
                    record["reason"],
                    fname,
                    resource[fname]["retrieved_at"],
                ),
            )
        for fname, suite, status in [
            ("debian/security-support-ended.bookworm", "bookworm", "ended"),
            ("debian/security-support-limited.bookworm", "bookworm", "limited"),
        ]:
            for line in (sources / fname).read_text().splitlines():
                if not line.strip() or line.lstrip().startswith("#"):
                    continue
                parts = line.split(None, 3)
                if status == "ended" and len(parts) >= 3:
                    package, version, date = parts[:3]
                    datetime.date.fromisoformat(date)
                    reason = parts[3] if len(parts) > 3 else ""
                else:
                    package = parts[0]
                    version = date = None
                    reason = " ".join(parts[1:])
                db.execute(
                    "insert into distro_support values (?,?,?,?,?,?,?,?)",
                    (
                        suite,
                        # Bookworm lists literal names; package_pattern is a regex
                        # column shared with trixie, so `libstdc++6` must be escaped.
                        re.escape(package),
                        status,
                        version,
                        date,
                        reason,
                        fname,
                        resource[fname]["retrieved_at"],
                    ),
                )
        # Index published binary-to-source relationships for every package in both release indexes.
        for suite in ["bookworm", "trixie"]:
            for suffix in ["-packages.xz", "-security-packages.xz"]:
                fname = "debian/" + suite + suffix
                fields = {}
                with lzma.open(sources / fname, "rt", errors="replace") as inp:
                    for line in inp:
                        if line == "\n":
                            if fields.get("Package"):
                                src, source_version = debian_source(fields)
                                db.execute(
                                    "insert or replace into distro_packages values (?,?,?,?,?,?,?)",
                                    (
                                        suite,
                                        fields["Package"],
                                        fields["Version"],
                                        src,
                                        source_version,
                                        fields["Architecture"],
                                        fname,
                                    ),
                                )
                            fields = {}
                        elif line and not line[0].isspace():
                            k, sep, v = line.partition(":")
                            if k in ["Package", "Version", "Source", "Architecture"]:
                                fields[k] = v.strip()
        oval_counts = {}
        for suite in ["jammy", "noble"]:
            fname = "ubuntu/" + suite + "-oval.xml.bz2"
            oval_counts[suite] = import_ubuntu_oval(
                db, sources / fname, suite, fname, resource[fname]["retrieved_at"]
            )
        from registry import observation

        registry_errors = []
        for fname, details in json.loads(
            (sources / "registry-identities.json").read_text()
        ).items():
            r = resource.get(fname, {})
            if r.get("status") != 200:
                continue
            try:
                obs = observation(sources / fname, details)
                db.execute(
                    "insert or replace into registry_resources values (?,?,?,?,?)",
                    (
                        details["identity"],
                        obs["latest_published_version"],
                        json.dumps(obs, sort_keys=True),
                        fname,
                        r["retrieved_at"],
                    ),
                )
            except Exception as error:
                registry_errors.append({"source": fname, "error": str(error)})
        # Latest-only registry fallbacks preserve availability without claiming full version coverage.
        for name in ["next", "renovate"]:
            fname = "registry/npm/" + name + "-latest.json"
            r = resource.get(fname, {})
            if r.get("status") == 200:
                meta = json.loads((sources / fname).read_text())
                obs = {
                    "latest_published_version": meta["version"],
                    "signals": (
                        [
                            {
                                "kind": "deprecated",
                                "version": meta["version"],
                                "value": meta["deprecated"],
                            }
                        ]
                        if meta.get("deprecated")
                        else []
                    ),
                    "scope": "latest version only; full registry metadata exceeded size limit",
                }
                db.execute(
                    "insert or replace into registry_resources values (?,?,?,?,?)",
                    (
                        "pkg:npm/" + name,
                        meta["version"],
                        json.dumps(obs, sort_keys=True),
                        fname,
                        r["retrieved_at"],
                    ),
                )
        # Bulk advisory feeds cover every package in their published ecosystem; retain matched evidence.
        known = {r[0] for r in db.execute("select distinct identity from identity_map")}
        for row in oldpurls:
            try:
                known.add(parse_purl(row["purl"])["bare"])
            except ValueError:
                pass
        osv_manifest = json.loads((sources / "osv-manifest.json").read_text())
        advstats = {}
        if {r["ecosystem"] for r in osv_manifest} != set(ECO):
            raise ValueError("incomplete advisory ecosystem coverage")
        for feed in osv_manifest:
            if feed.get("error") or sha(sources / feed["file"]) != feed["sha256"]:
                raise ValueError("OSV feed missing/corrupt")
            total = matched = 0
            eco = feed["ecosystem"]
            kind = ECO[eco]
            with zipfile.ZipFile(sources / feed["file"]) as archive:
                for item in archive.infolist():
                    if not item.filename.endswith(".json"):
                        continue
                    if item.file_size > 20 * 1024 * 1024:
                        raise ValueError("unexpected oversized advisory")
                    advisory = json.loads(archive.read(item))
                    total += 1
                    affected = []
                    for a in advisory.get("affected", []):
                        package = a.get("package", {})
                        name = package.get("name")
                        if package.get("ecosystem") != eco or not name:
                            continue
                        if kind == "maven":
                            name = name.replace(":", "/", 1)
                        try:
                            identity = parse_purl("pkg:" + kind + "/" + name)[
                                "identity"
                            ]
                        except ValueError:
                            continue
                        if identity in known:
                            affected.append((identity, a))
                    if not affected:
                        continue
                    matched += 1
                    db.execute(
                        "insert or replace into advisories values (?,?,?,?,?)",
                        (
                            advisory["id"],
                            advisory.get("modified"),
                            advisory.get("withdrawn"),
                            json.dumps(advisory, separators=(",", ":")),
                            feed["file"],
                        ),
                    )
                    for identity, a in affected:
                        db.execute(
                            "insert or replace into advisory_packages values (?,?,?)",
                            (
                                advisory["id"],
                                identity,
                                json.dumps(a, separators=(",", ":")),
                            ),
                        )
            db.execute(
                "insert into feed_coverage values (?,?,?,?,?)",
                (eco, total, matched, feed.get("last_modified"), feed["file"]),
            )
            advstats[eco] = {"feed_records": total, "matched_records": matched}
            print("OSV " + eco + ": " + str(advstats[eco]), flush=True)
        # Backlog includes scope/identity blockers and source coverage; no false refresh label.
        bridges = {
            r[0] for r in db.execute("select distinct legacy_id from identity_bridges")
        }
        vendorbridges = {
            r[0] for r in db.execute("select distinct legacy_id from vendor_bridges")
        }
        backlog = []
        activeids = {r[0] for r in db.execute("select distinct product_id from purls")}
        quarantined_ids = {
            json.loads(r[0])["product_id"]
            for r in db.execute("select original_row from quarantine")
        }
        for oid, p in oldproducts.items():
            if oid in bridges:
                status = "linked_to_current_project"
            elif oid in vendorbridges:
                status = "linked_to_official_vendor_resource"
            elif oid in quarantined_ids:
                status = "withheld_requires_context_or_policy"
            elif oid in oldcycleids:
                status = "historical_lifecycle_needs_identity_or_source"
            elif oid in activeids:
                status = "identity_without_lifecycle"
            else:
                status = "historical_unmapped_identity"
            backlog.append(
                {
                    "legacy_id": oid,
                    "name": p["name"],
                    "status": status,
                    "permalink": p["permalink"],
                }
            )
        # One scanner row per (spelling, product): repeats produce duplicate findings.
        duplicate_ids = [
            r[0]
            for r in db.execute(
                "select id from purls where id not in "
                "(select min(id) from purls group by purl, product_id)"
            )
        ]
        for row_id in duplicate_ids:
            db.execute("delete from purls where id=?", (row_id,))
            db.execute(
                "delete from row_provenance where table_name='purls' and row_id=?",
                (row_id,),
            )
        counts = {
            t: db.execute("select count(*) from " + t).fetchone()[0]
            for t in TABLES
            + [
                "vendor_lifecycle",
                "vendor_bridges",
                "identity_bridges",
                "quarantine",
                "advisories",
                "advisory_packages",
                "distro_security",
                "distro_support",
                "distro_packages",
                "registry_resources",
                "ubuntu_oval",
                "ubuntu_oval_packages",
                "ubuntu_oval_nodes",
                "ubuntu_oval_graph_coverage",
            ]
        }
        for t in ["products", "cycles", "vulns"]:
            if counts[t] < before[t]:
                raise ValueError(t + " lost historical rows")
        for t in ["purls", "cycles", "cpes", "vulns"]:
            if db.execute(
                "select count(*) from "
                + t
                + " x left join products p on p.id=x.product_id where p.id is null"
            ).fetchone()[0]:
                raise ValueError(t + " rows reference missing products")
        db.commit()
        if db.execute("pragma integrity_check").fetchone()[0] != "ok":
            raise ValueError("knowledge database failed integrity_check")
        from policy_coverage import write as write_coverage

        coverage = write_coverage(db, temp, products)
        db.close()
        metadata = {
            "built": basetime,
            "version": 1,
            "checksum": "sha256:" + sha(dbpath),
        }
        (temp / "1/metadata.json").write_text(json.dumps(metadata, indent=2))
        summary = {
            "base_sha256": sha(base),
            "source_generated_at": asof,
            "source_snapshot_sha256": sha(sources / "products-full.json"),
            "packaged_at": now(),
            "mixed_freshness": True,
            "before": before,
            "counts": counts,
            "current_products": len(products),
            "policy_coverage": coverage,
            "current_mapping_rows_refreshed": updates,
            "reviewed_artifact_mappings": reviewed_identities,
            "conflicting_source_purls": conflicts,
            "blocked_reasons": dict(blocked),
            "backlog": dict(collections.Counter(r["status"] for r in backlog)),
            "advisory_feeds": advstats,
            "ubuntu_oval_counts": oval_counts,
            "registry_parse_errors": registry_errors,
            "dotnet_vendor_date_differences": dotnet_deltas,
            "resources": {
                "total": len(resources),
                "retrieved": sum(r.get("status") == 200 for r in resources),
                "failed": sum("error" in r for r in resources),
                "failed_with_publisher_alternative": sum(
                    bool(r.get("error") and r.get("alternative_evidence"))
                    for r in resources
                ),
            },
            "database_sha256": sha(dbpath),
            "source_product_ids": pids,
            "scope": "upstream project lifecycle; explicit distro context required for downstream support; historical records are not current evidence",
        }
        if july_review is not None:
            summary["reviewed_cycle_corrections"] = july_review
        if subversion_review:
            summary["subversion_review"] = subversion_review
        observations = package_evidence.evidence_records(resources)
        if observations:
            planned = set(package_evidence.requests_for(products))
            attempted = {
                (r["name"], r["url"])
                for r in observations
                if r["name"].partition("/")[0] in package_evidence.PROVIDERS
            }
            if planned != attempted:
                raise ValueError(
                    "incomplete or unexpected package evidence request inventory"
                )
            evidence_db = temp / "package-evidence.db"
            summary["package_evidence"] = package_evidence.write_database(
                sources, evidence_db, observations
            )
            summary["package_evidence_sha256"] = sha(evidence_db)
            package_evidence.archive_inputs(sources, temp, observations)
            summary["package_evidence_inputs_sha256"] = sha(temp / "package-evidence-inputs.tar.gz")
        (temp / "summary.json").write_text(json.dumps(summary, indent=2))
        write_csv(temp / "backlog.csv", backlog)
        write_csv(temp / "review-actions.csv", reviewed)
        (temp / "sources-manifest.json").write_text(json.dumps(resources, indent=2))
        shutil.copy2(sources / "osv-manifest.json", temp / "osv-manifest.json")
        import gzip, io

        with (temp / "xeol-db.tar.gz").open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=0, compresslevel=6
        ) as compressed, tarfile.open(fileobj=compressed, mode="w") as archive:
            for n in ["xeol.db", "metadata.json"]:
                body = (temp / "1" / n).read_bytes()
                info = tarfile.TarInfo(n)
                info.size = len(body)
                info.mode = 0o644
                info.mtime = 0
                archive.addfile(info, io.BytesIO(body))
        os.replace(temp, out)
        return summary
    finally:
        if temp.exists():
            shutil.rmtree(temp)


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--base", required=True)
    a.add_argument("--sources", required=True)
    a.add_argument("--out", required=True)
    v = a.parse_args()
    r = build(v.base, v.sources, v.out)
    print(
        json.dumps({k: x for k, x in r.items() if k != "source_product_ids"}, indent=2)
    )
