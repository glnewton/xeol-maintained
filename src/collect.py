"""Retain public-source snapshots with hashes, bounded downloads, and explicit failures."""

import argparse, concurrent.futures, datetime, hashlib, json, pathlib, threading, time, urllib.request, urllib.error, urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]


class Collector:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self.records = {}
        self.lock = threading.Lock()
        self.hosts = {}

    def get(self, name, url, required=False, limit=20 * 1024 * 1024):
        host = urllib.parse.urlsplit(url).netloc
        with self.lock:
            sem = self.hosts.setdefault(host, threading.Semaphore(2))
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
        try:
            with sem:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": "xeol-maintained-research/0.1 (public lifecycle evidence)",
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
            target.write_bytes(body)
            record.update(
                bytes=len(body), sha256=hashlib.sha256(body).hexdigest(), file=name
            )
        except Exception as e:
            record["error"] = str(e)
        with self.lock:
            self.records[name] = record
        return record

    def save(self):
        (self.path / "manifest.json").write_text(
            json.dumps(sorted(self.records.values(), key=lambda r: r["name"]), indent=2)
        )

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
    c.save()
    return c


if __name__ == "__main__":
    a = argparse.ArgumentParser()
    a.add_argument("--out", required=True)
    a.add_argument("--no-policies", action="store_true")
    v = a.parse_args()
    collect(v.out, not v.no_policies)
