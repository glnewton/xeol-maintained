"""Collect and replay scoped evidence for policies in the mapping queue."""

import argparse
import csv
import datetime
import gzip
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler

from adapters import Tables
from collect import Collector
from core import sha

AWS = {
    "amazon-eks": "https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html",
    "amazon-rds-postgresql": "https://docs.aws.amazon.com/AmazonRDS/latest/PostgreSQLReleaseNotes/postgresql-release-calendar.html",
}
CISCO = "https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-17-9-x-eol.html"
APPLE = "https://support.apple.com/en-us/102772"
CPE = {
    "apache-subversion": "apache:subversion",
    "cockroachdb": "cockroachlabs:cockroachdb",
    "ghc": "haskell:ghc",
}
NVD_PAGE_SIZE = 2000
NVD_MAX_PAGES = 50


class AppleModels(HTMLParser):
    """Read list items only in the named worldwide hardware-service sections."""

    def __init__(self):
        super().__init__()
        self.section = self.field = None
        self.rows = []
        self.parts = []
        self.depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("h1", "h2", "h3", "h4"):
            self.section = None
            self.field, self.parts, self.depth = tag, [], 0
        elif tag == "li" and self.section:
            if self.field == "li":
                # A nested item belongs to the enclosing model entry.
                self.depth += 1
                self.parts.append(" ")
            else:
                self.field, self.parts, self.depth = tag, [], 1

    def handle_data(self, data):
        if self.field:
            self.parts.append(data)

    def handle_endtag(self, tag):
        if tag != self.field:
            return
        if tag == "li":
            self.depth -= 1
            if self.depth > 0:
                self.parts.append(" ")
                return
        value = " ".join("".join(self.parts).split())
        if tag == "li":
            if value:
                self.rows.append((*self.section, value))
        else:
            m = re.fullmatch(
                r"(iPhone|iPad|Apple Watch) products (vintage|obsolete) worldwide",
                value,
            )
            if m:
                self.section = (m[1].lower().replace(" ", "-"), m[2])
        self.field = None


def targets(catalog, slugs):
    selected = {}
    for slug, url in AWS.items():
        if slug in slugs:
            selected[slug + ".html"] = (url, [slug])
    for name, url, policies in (
        ("apple.html", APPLE, ["iphone", "ipad", "apple-watch"]),
        ("cisco-17.9.html", CISCO, ["cisco-ios-xe"]),
    ):
        if active := sorted(slugs.intersection(policies)):
            selected[name] = (url, active)
    for product in catalog:
        slug = product["name"]
        if slug not in slugs:
            continue
        for ident in product["identifiers"]:
            if ident["type"] == "repology":
                name = quote(ident["id"], safe="")
                selected.setdefault(
                    "repology-" + name + ".json",
                    ("https://repology.org/api/v1/project/" + name, []),
                )[1].append(slug)
        if slug in CPE:
            params = urlencode(
                {
                    "cpeMatchString": "cpe:2.3:a:" + CPE[slug],
                    "resultsPerPage": NVD_PAGE_SIZE,
                }
            )
            selected[nvd_name(slug, 1)] = (
                "https://services.nvd.nist.gov/rest/json/cpes/2.0?" + params,
                [slug],
            )
    return selected


def nvd_name(slug, page):
    """Page 1 keeps the original single-request name; later pages are numbered."""
    return "nvd-" + slug + (".json" if page == 1 else "-" + str(page) + ".json")


def nvd_page(name):
    """(slug, page) for an NVD CPE source name, or None."""
    for slug in CPE:
        if name == nvd_name(slug, 1):
            return slug, 1
    for slug in CPE:
        m = re.fullmatch("nvd-" + re.escape(slug) + r"-([1-9][0-9]*)\.json", name)
        if m and int(m[1]) > 1:
            return slug, int(m[1])
    return None


def nvd_window(data):
    """(startIndex, totalResults, product count) after per-page consistency checks."""
    start, total, products = data["startIndex"], data["totalResults"], data["products"]
    if (
        not isinstance(start, int)
        or not isinstance(total, int)
        or not isinstance(products, list)
        or start < 0
        or start + len(products) > total
        or (start < total and not products)
        or data.get("resultsPerPage", len(products)) != len(products)
    ):
        raise ValueError("incomplete CPE result set")
    return start, total, len(products)


def decode(body):
    return gzip.decompress(body) if body.startswith(b"\x1f\x8b") else body


def observations(name, body, policies):
    if name.startswith("repology-"):
        for row in json.loads(body):
            if not isinstance(row.get("repo"), str) or not isinstance(
                row.get("version"), str
            ):
                raise ValueError("missing Repology repository or version")
            yield {
                k: row[k]
                for k in (
                    "repo",
                    "subrepo",
                    "srcname",
                    "visiblename",
                    "version",
                    "origversion",
                    "status",
                )
                if k in row
            }
    elif name.startswith("nvd-"):
        data = json.loads(body)
        nvd_window(data)
        prefix = "cpe:2.3:a:" + CPE[policies[0]] + ":"
        for item in data["products"]:
            cpe = item["cpe"]
            if not cpe["cpeName"].startswith(prefix):
                raise ValueError("unexpected CPE vendor or product")
            yield {
                k: cpe[k]
                for k in ("cpeName", "cpeNameId", "deprecated", "deprecatedBy")
                if k in cpe
            }
    elif name == "apple.html":
        parser = AppleModels()
        parser.feed(body.decode())
        for slug, state, model in parser.rows:
            if slug in policies:
                yield {
                    "policy": slug,
                    "model": model,
                    "worldwide_hardware_service": state,
                }
    elif name == "amazon-eks-api.json":
        for row in json.loads(body)["clusterVersions"]:
            if not row.get("clusterVersion") or not row.get("endOfStandardSupportDate"):
                raise ValueError("missing EKS version or support date")
            yield {
                k: row[k]
                for k in (
                    "clusterVersion",
                    "releaseDate",
                    "endOfStandardSupportDate",
                    "endOfExtendedSupportDate",
                    "versionStatus",
                )
                if k in row
            }
    elif name == "amazon-rds-postgresql-api.json":
        for row in json.loads(body)["DBMajorEngineVersions"]:
            if row["Engine"] == "postgres":
                yield {
                    "engine": "postgres",
                    "major_version": row["MajorEngineVersion"],
                    "phases": row["SupportedEngineLifecycles"],
                }
    elif name.startswith("cisco-api-"):
        for row in json.loads(body)["EOXRecord"]:
            yield {
                k: v
                for k, v in row.items()
                if k
                in (
                    "EOLProductID",
                    "ProductBulletinNumber",
                    "EOXExternalAnnouncementDate",
                    "EndOfSaleDate",
                    "EndOfSWMaintenanceReleases",
                    "EndOfSecurityVulSupportDate",
                    "LastDateOfSupport",
                    "EOXInputValue",
                )
            }
    else:
        page = body.decode()
        if name == "cisco-17.9.html" and not re.search(
            r"<title[^>]*>[^<]*Cisco IOS XE 17\.9\.x(?: - Cisco)?</title>", page, re.I
        ):
            raise ValueError("Cisco bulletin does not identify IOS XE 17.9.x")
        parser = Tables()
        parser.feed(page)
        for table in parser.tables:
            if not table:
                continue
            header = table[0]
            if name == "cisco-17.9.html":
                if header != ["Milestone", "Definition", "Date"]:
                    continue
                for milestone, _, date in table[1:]:
                    yield {"release": "17.9.x", "milestone": milestone, "date": date}
            elif (
                name == "amazon-eks.html"
                and "End of standard support" in header
                or name == "amazon-rds-postgresql.html"
                and header[0] == "PostgreSQL major version"
                and "RDS end of standard support date" in header
            ):
                for row in table[1:]:
                    yield dict(zip(header, row, strict=True))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def write_atomic(path, body):
    fd, temporary = tempfile.mkstemp(
        dir=path.parent, prefix=path.name + ".", suffix=".download"
    )
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(body)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def nvd_pages(c, snapshot, plan):
    """Fetch further NVD pages sequentially; the collector keeps the 6.1 s pacing."""
    for slug in sorted(CPE):
        name = nvd_name(slug, 1)
        if name not in plan:
            continue
        url = plan[name][0]
        for page in range(2, NVD_MAX_PAGES + 1):
            if not c.records.get(name, {}).get("sha256"):
                break
            try:
                start, total, count = nvd_window(
                    json.loads(decode((snapshot / name).read_bytes()))
                )
            except (KeyError, TypeError, ValueError):
                break
            if start + count >= total:
                break
            name = nvd_name(slug, page)
            plan[name] = (url + "&" + urlencode({"startIndex": start + count}), [slug])
            c.get(name, plan[name][0])


def complete_nvd(results, windows):
    """Mark every page of an NVD query invalid unless the pages cover it exactly."""
    groups = {}
    for result in results:
        key = nvd_page(result["name"])
        if key:
            groups.setdefault(key[0], []).append((key[1], result))
    for slug, pages in groups.items():
        pages.sort(key=lambda item: item[0])
        complete = [n for n, _ in pages] == list(range(1, len(pages) + 1))
        position, total = 0, None
        for _, result in pages:
            window = windows.get(result["name"])
            if not complete or window is None:
                complete = False
                break
            start, page_total, count = window
            if start != position or total not in (None, page_total):
                complete = False
                break
            position, total = start + count, page_total
        complete = complete and position == total
        if complete:
            continue
        for _, result in pages:
            if result["outcome"] in ("observed", "no_records"):
                result.update(
                    outcome="invalid_response",
                    error="incomplete CPE result set",
                    observations=[],
                )


def collect(snapshot, catalog, slugs, aws_region=None, cisco_token=None):
    snapshot.mkdir(parents=True, exist_ok=False)
    plan = targets(catalog, slugs)
    c = Collector(
        snapshot, host_intervals={"repology.org": 1.1, "services.nvd.nist.gov": 6.1}
    )
    c.parallel([(name, url) for name, (url, _) in sorted(plan.items())])
    nvd_pages(c, snapshot, plan)

    def api(name, url, slug, fetch):
        plan[name] = (url, [slug])
        record = {
            "name": name,
            "url": url,
            "retrieved_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        try:
            body = fetch()
            write_atomic(snapshot / name, body)
            record.update(file=name, sha256=sha(snapshot / name), bytes=len(body))
        except (OSError, subprocess.SubprocessError) as exc:
            record.update(error=type(exc).__name__, status=getattr(exc, "code", None))
        c.records[name] = record
        return record

    if aws_region:
        for slug, service, operation, params in [
            ("amazon-eks", "eks", "describe-cluster-versions", ["--include-all"]),
            (
                "amazon-rds-postgresql",
                "rds",
                "describe-db-major-engine-versions",
                ["--engine", "postgres"],
            ),
        ]:
            if slug in slugs:
                args = [
                    "aws",
                    service,
                    operation,
                    *params,
                    "--region",
                    aws_region,
                    "--output",
                    "json",
                    "--no-cli-pager",
                ]
                api(
                    slug + "-api.json",
                    f"aws://{aws_region}/{service}/{operation}",
                    slug,
                    lambda: subprocess.check_output(
                        args, stderr=subprocess.DEVNULL, timeout=120
                    ),
                )
    if cisco_token and "cisco-ios-xe" in slugs:
        for page in range(1, 101):
            url = (
                f"https://apix.cisco.com/supporttools/eox/rest/5/EOXBySWReleaseString/{page}?"
                + urlencode({"responseencoding": "json", "input1": "17.9.1,IOS XE"})
            )

            def fetch():
                req = Request(
                    url,
                    headers={
                        "Authorization": "Bearer " + cisco_token,
                        "Accept": "application/json",
                    },
                )
                with build_opener(NoRedirect).open(req, timeout=30) as r:
                    body = r.read(8 * 1024**2 + 1)
                    if len(body) > 8 * 1024**2:
                        raise OSError("response too large")
                    return body

            record = api(f"cisco-api-{page}.json", url, "cisco-ios-xe", fetch)
            if "error" in record:
                break
            try:
                pagination = json.loads((snapshot / record["file"]).read_bytes())[
                    "PaginationResponseRecord"
                ]
                if int(pagination["PageIndex"]) != page:
                    raise ValueError("unexpected Cisco API page")
                last_page = int(pagination["LastIndex"])
            except (ValueError, TypeError, KeyError) as exc:
                record["error"] = "invalid Cisco pagination: " + str(exc)
                break
            if page >= last_page:
                break
        else:
            raise ValueError("Cisco API page limit exceeded")
    for name, (_, policies) in plan.items():
        c.records[name]["policies"] = sorted(set(policies))
    c.save()


def transform(snapshot):
    results = []
    windows = {}
    for row in json.loads((snapshot / "manifest.json").read_bytes()):
        name = row["name"]
        result = {
            k: row[k]
            for k in (
                "name",
                "url",
                "retrieved_at",
                "policies",
                "sha256",
                "status",
                "error",
            )
            if k in row
        }
        result["observations"] = []
        if "error" not in row:
            if (
                Path(name).name != name
                or row.get("file") != name
                or sha(snapshot / name) != row["sha256"]
            ):
                raise ValueError("input path or hash mismatch: " + name)
            try:
                body = decode((snapshot / name).read_bytes())
                values = list(observations(name, body, row["policies"]))
                if nvd_page(name):
                    windows[name] = nvd_window(json.loads(body))
                if not values:
                    result["outcome"] = "no_records"
                else:
                    result.update(outcome="observed", observations=values)
            except (KeyError, TypeError, ValueError) as exc:
                result.update(outcome="invalid_response", error=str(exc))
        else:
            result["outcome"] = "unavailable"
        results.append(result)
    complete_nvd(results, windows)
    return results


SCHEMA = """
            CREATE TABLE mapping_sources(name TEXT PRIMARY KEY,url TEXT,retrieved_at TEXT,sha256 TEXT,outcome TEXT,error TEXT);
            CREATE TABLE mapping_policies(source TEXT,slug TEXT,PRIMARY KEY(source,slug));
            CREATE TABLE mapping_observations(source TEXT,position INTEGER,payload TEXT,PRIMARY KEY(source,position));
            CREATE INDEX mapping_policy_slug ON mapping_policies(slug);
            CREATE VIEW mapping_policy_observations AS
            SELECT p.slug,o.source,o.payload FROM mapping_policies p
            JOIN mapping_observations o ON p.source=o.source
            WHERE json_extract(o.payload,'$.policy') IS NULL OR json_extract(o.payload,'$.policy')=p.slug;
            """
TABLES = ("mapping_sources", "mapping_policies", "mapping_observations")


def import_database(db, path):
    from contextlib import closing

    db.executescript(SCHEMA)
    with closing(sqlite3.connect(path)) as src:
        for table in TABLES:
            rows = src.execute(f"SELECT * FROM {table}")
            placeholders = ",".join("?" for _ in rows.description)
            db.executemany(f"INSERT INTO {table} VALUES ({placeholders})", rows)


def database(evidence, path):
    if path.exists():
        raise FileExistsError(path)
    import tempfile
    from contextlib import closing

    with tempfile.TemporaryDirectory(dir=path.parent) as work:
        candidate = Path(work) / "mapping.db"
        with closing(sqlite3.connect(candidate)) as db, db:
            db.executescript(SCHEMA)
            for r in evidence:
                db.execute(
                    "insert into mapping_sources values(?,?,?,?,?,?)",
                    tuple(
                        r.get(k)
                        for k in (
                            "name",
                            "url",
                            "retrieved_at",
                            "sha256",
                            "outcome",
                            "error",
                        )
                    ),
                )
                db.executemany(
                    "insert into mapping_policies values(?,?)",
                    ((r["name"], s) for s in r["policies"]),
                )
                db.executemany(
                    "insert into mapping_observations values(?,?,?)",
                    (
                        (
                            r["name"],
                            i,
                            json.dumps(x, sort_keys=True, ensure_ascii=False),
                        )
                        for i, x in enumerate(r["observations"])
                    ),
                )
        os.link(candidate, path)


def debian_matches(connection):
    return connection.execute(
        """
        SELECT DISTINCT p.slug,p.source,d.suite,d.source_package,d.source_version,d.source
        FROM mapping_policy_observations p JOIN distro_packages d
          ON d.source_package=json_extract(p.payload,'$.srcname')
         AND d.source_version=json_extract(p.payload,'$.origversion')
         AND d.suite=CASE json_extract(p.payload,'$.repo')
                WHEN 'debian_12' THEN 'bookworm' WHEN 'debian_13' THEN 'trixie' END
        WHERE p.source LIKE 'repology-%' AND json_extract(p.payload,'$.subrepo')=d.suite||'/main'
        ORDER BY p.slug,p.source,d.suite,d.source_package,d.source_version,d.source
    """
    )


def materialize(snapshot, release):
    data = transform(snapshot)
    (release / "mapping-evidence.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    )
    database(data, release / "mapping-evidence.db")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="action", required=True)
    a = sub.add_parser("collect")
    a.add_argument("--catalog", type=Path, required=True)
    a.add_argument("--queue", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    a.add_argument("--aws-region")
    a = sub.add_parser("transform")
    a.add_argument("--sources", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    a = sub.add_parser("build")
    a.add_argument("--input", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    if args.action == "collect":
        with args.queue.open() as f:
            collect(
                args.out,
                json.loads(args.catalog.read_bytes())["result"],
                {r["slug"] for r in csv.DictReader(f)},
                args.aws_region,
                os.getenv("XEOL_CISCO_EOX_TOKEN"),
            )
    elif args.action == "transform":
        args.out.mkdir(parents=True, exist_ok=False)
        materialize(args.sources, args.out)
    else:
        database(json.loads(args.input.read_bytes()), args.out)
