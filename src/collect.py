"""Retain public-source snapshots with hashes, bounded downloads, and explicit failures."""

import argparse, concurrent.futures, datetime, email.utils, hashlib, json, pathlib, threading, time, urllib.request, urllib.error, urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]

# Publisher-controlled alternatives retain policy context when an old URL fails.
# They do not authorize replacing release dates or equating distinct policies.
POLICY_ALTERNATIVES = {
    "ionic": (
        "https://raw.githubusercontent.com/ionic-team/ionic-docs/main/docs/reference/support.mdx",
        "Publisher source for the support documentation",
    ),
    "joomla": (
        "https://developer.joomla.org/roadmap.html",
        "Publisher roadmap; security and bugfix phases must remain distinct",
    ),
    "wordpress": (
        "https://wordpress.org/documentation/article/supported-versions/",
        "Publisher supported-version policy; courtesy backports are not guaranteed support",
    ),
    "opensuse": (
        "https://news.opensuse.org/2025/09/03/leap-16-doubles-support/",
        "Publisher Leap 16 policy announcement; does not cover every openSUSE release",
    ),
    "kindle": (
        "https://digprjsurvey.amazon.com/csad/help/node/GF3LDHSB5YM9BYF7",
        "Publisher help page; model and purchase-date conditions still apply",
    ),
    "neo4j": (
        "https://assets.neo4j.com/Official-Materials/Neo4j%20Customer%20Support%20-%20Reference%20Guide.pdf",
        "Publisher customer-support reference guide; contract terminology only, not a complete dated lifecycle schedule",
    ),
}


def collect_policy_alternatives(c):
    jobs = []
    for slug, (url, _) in POLICY_ALTERNATIVES.items():
        original = "policies/" + slug + ".body"
        if c.records.get(original, {}).get("error"):
            jobs.append(("policy-alternatives/" + slug + ".body", url))
    c.parallel(jobs)
    for slug, (_, scope) in POLICY_ALTERNATIVES.items():
        original = "policies/" + slug + ".body"
        alternate = "policy-alternatives/" + slug + ".body"
        if alternate in c.records:
            c.records[alternate].update(alternative_for=original, evidence_scope=scope)
            if c.records[alternate].get("sha256"):
                c.records[original]["alternative_evidence"] = alternate
    c.save()


class Collector:
    def __init__(self, path, max_attempts=3, host_intervals=None):
        self.path = pathlib.Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self.records = {}
        self.lock = threading.Lock()
        self.hosts = {}
        self.retry_at = {}
        self.host_intervals = host_intervals or {}
        self.max_attempts = max_attempts

    def get(self, name, url, required=False, limit=20 * 1024 * 1024):
        host = urllib.parse.urlsplit(url).netloc
        with self.lock:
            sem = self.hosts.setdefault(
                host, threading.Semaphore(1 if host in self.host_intervals else 2)
            )
        record = {
            "name": name,
            "url": url,
            "required": required,
            "retrieved_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        target = (self.path / name).resolve()
        if self.path.resolve() not in target.parents:
            raise ValueError("source filename escapes snapshot directory")
        target.parent.mkdir(parents=True, exist_ok=True)
        record["attempts"] = []
        for attempt in range(1, self.max_attempts + 1):
            try:
                with sem:
                    with self.lock:
                        pause = self.retry_at.get(host, 0) - time.monotonic()
                    if pause > 0:
                        time.sleep(pause)
                    if host in self.host_intervals:
                        with self.lock:
                            self.retry_at[host] = (
                                time.monotonic() + self.host_intervals[host]
                            )
                    req = urllib.request.Request(
                        url,
                        headers={
                            "User-Agent": "xeol-maintained/1.0 (+https://github.com/glnewton/xeol-maintained)",
                            "Accept": "*/*",
                        },
                    )
                    with urllib.request.urlopen(req, timeout=35) as response:
                        body = response.read(limit + 1)
                        if len(body) > limit:
                            raise ValueError("source exceeds size limit")
                        record.update(
                            status=response.status,
                            final_url=response.url,
                            content_type=response.headers.get("content-type"),
                            last_modified=response.headers.get("last-modified"),
                        )
                temporary = target.with_name(target.name + ".download")
                temporary.write_bytes(body)
                temporary.replace(target)
                record.update(
                    bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), file=name
                )
                record["attempts"].append(
                    {"number": attempt, "status": record["status"]}
                )
                break
            except Exception as e:
                status = getattr(e, "code", None)
                detail = {"number": attempt, "error": str(e), "status": status}
                record["attempts"].append(detail)
                retryable = status in [408, 429, 500, 502, 503, 504] or (
                    status is None
                    and isinstance(
                        e, (urllib.error.URLError, TimeoutError, ConnectionError)
                    )
                )
                delay = 2 ** (attempt - 1)
                header = (
                    e.headers.get("Retry-After")
                    if isinstance(e, urllib.error.HTTPError)
                    else None
                )
                if header:
                    try:
                        delay = max(0, float(header))
                    except ValueError:
                        try:
                            delay = max(
                                0,
                                (
                                    email.utils.parsedate_to_datetime(header)
                                    - datetime.datetime.now(datetime.timezone.utc)
                                ).total_seconds(),
                            )
                        except (ValueError, TypeError):
                            pass
                if status is not None:
                    record["status"] = status
                if not retryable or attempt == self.max_attempts or delay > 30:
                    record["error"] = str(e)
                    if delay > 30 and retryable:
                        record["retry_after_seconds"] = delay
                    break
                detail["retry_delay_seconds"] = delay
                with self.lock:
                    self.retry_at[host] = max(
                        self.retry_at.get(host, 0), time.monotonic() + delay
                    )
        with self.lock:
            self.records[name] = record
        return record

    def save(self):
        with self.lock:
            records = sorted(self.records.values(), key=lambda r: r["name"])
        temporary = self.path / "manifest.json.pending"
        temporary.write_text(json.dumps(records, indent=2))
        temporary.replace(self.path / "manifest.json")

    def parallel(self, jobs):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for result in pool.map(lambda args: self.get(*args), jobs):
                print(
                    json.dumps(
                        {
                            k: result[k]
                            for k in ["name", "status", "error", "bytes"]
                            if k in result
                        }
                    ),
                    flush=True,
                )
                self.save()


def collect(out, policies=True):
    c = Collector(out)
    r = c.get(
        "products-full.json", "https://endoflife.date/api/v1/products/full/", True
    )
    c.save()
    if "error" in r:
        raise RuntimeError(r["error"])
    data = json.loads((c.path / "products-full.json").read_text())
    if not data.get("result") or not data.get("generated_at"):
        raise ValueError("incomplete endoflife.date payload")
    jobs = [
        (
            "debian/security-tracker.json",
            "https://security-tracker.debian.org/tracker/data/json",
            False,
            100 * 1024 * 1024,
        ),
        ("debian/security-faq.html", "https://www.debian.org/security/faq"),
        ("ubuntu/esm.html", "https://ubuntu.com/security/esm"),
        (
            "homebrew/consul.rb",
            "https://raw.githubusercontent.com/hashicorp/homebrew-tap/main/Formula/consul.rb",
        ),
        (
            "homebrew/mariadb.rb",
            "https://raw.githubusercontent.com/Homebrew/homebrew-core/main/Formula/m/mariadb.rb",
        ),
        (
            "laravel/composer.json",
            "https://raw.githubusercontent.com/laravel/laravel/13.x/composer.json",
        ),
        (
            "zio/maven-metadata.xml",
            "https://repo.maven.apache.org/maven2/dev/zio/zio-schema-json_2.13/maven-metadata.xml",
        ),
        (
            "zio/project.pom",
            "https://repo.maven.apache.org/maven2/dev/zio/zio-schema-json_2.13/1.7.5/zio-schema-json_2.13-1.7.5.pom",
        ),
        (
            "spring/jdbc.pom",
            "https://repo.maven.apache.org/maven2/org/springframework/boot/spring-boot-starter-jdbc/2.7.18/spring-boot-starter-jdbc-2.7.18.pom",
        ),
        (
            "vuetify/lts.md",
            "https://raw.githubusercontent.com/vuetifyjs/vuetify/master/packages/docs/src/pages/en/introduction/long-term-support.md",
        ),
        (
            "terraform/aws-registry.json",
            "https://registry.terraform.io/v1/providers/hashicorp/aws",
        ),
        (
            "terraform/aws-readme.md",
            "https://raw.githubusercontent.com/hashicorp/terraform-provider-aws/main/README.md",
        ),
        (
            "terraform/provider-versioning.html",
            "https://developer.hashicorp.com/terraform/tutorials/configuration-language/provider-versioning",
        ),
        (
            "dotnet/releases-index.json",
            "https://builds.dotnet.microsoft.com/dotnet/release-metadata/releases-index.json",
        ),
        ("python/versions.html", "https://devguide.python.org/versions/"),
        (
            "bitnami/drupal.json",
            "https://hub.docker.com/v2/repositories/bitnami/drupal-nginx/",
        ),
        (
            "bitnami/wordpress.json",
            "https://hub.docker.com/v2/repositories/bitnami/wordpress-intel/",
        ),
        (
            "rapidfort/wordpress.json",
            "https://hub.docker.com/v2/repositories/rapidfort/wordpress/",
        ),
    ]
    if policies:
        unique = {}
        for p in data["result"]:
            url = p.get("links", {}).get("releasePolicy")
            if url and url.startswith("https://"):
                unique.setdefault(url, p["name"])
        jobs += [("policies/" + slug + ".body", url) for url, slug in unique.items()]
    c.parallel(jobs)
    collect_policy_alternatives(c)
    from identity_rules import jobs as identity_jobs

    c.parallel(identity_jobs())
    c.save()
    return c


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--out", required=True)
    a.add_argument("--no-policies", action="store_true")
    v = a.parse_args()
    collect(v.out, not v.no_policies)
