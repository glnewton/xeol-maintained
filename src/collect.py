"""Retain public-source snapshots with hashes, bounded downloads, and explicit failures."""

import argparse, concurrent.futures, datetime, email.utils, hashlib, http.client, ipaddress, json, os, pathlib, re, socket, tempfile, threading, time, urllib.request, urllib.error, urllib.parse

ROOT = pathlib.Path(__file__).resolve().parents[1]
USER_AGENT = "xeol-maintained/1.0 (+https://github.com/glnewton/xeol-maintained)"
# A GitHub token is attached only to this exact host and never follows a redirect.
GITHUB_API_HOST = "api.github.com"
GITHUB_API_VERSION = "2022-11-28"
TOKEN_VARIABLES = ("GITHUB_TOKEN", "GH_TOKEN")
DEFAULT_DEADLINE = 300
RATE_LIMIT_WAIT_CAP = 120
RETRY_AFTER_CAP = 30
CHUNK = 64 * 1024
POLICY_SLUG = re.compile(r"[a-z0-9][a-z0-9._-]*")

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


class UnsafeSource(ValueError):
    """A request, redirect or filename that must not be fetched or written."""


class DeadlineExceeded(Exception):
    """The per-request wall-clock budget ran out (not retried)."""


def github_token():
    for variable in TOKEN_VARIABLES:
        value = os.environ.get(variable, "").strip()
        if value:
            return value
    return None


def is_github_api(url):
    parts = urllib.parse.urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        return False
    return (
        parts.scheme.lower() == "https"
        and parts.hostname == GITHUB_API_HOST
        and port in (None, 443)
        and parts.username is None
    )


def redact(text, token):
    return text.replace(token, "[redacted]") if token else text


def header(headers, name):
    if not headers:
        return None
    for key, value in headers.items():
        if key.lower() == name:
            return value
    return None


def require_https(url):
    if urllib.parse.urlsplit(url).scheme.lower() != "https":
        raise UnsafeSource("refusing non-HTTPS URL: " + url)


def check_public_host(url):
    """Reject remote-supplied URLs naming local, private or literal-address hosts."""
    require_https(url)
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise UnsafeSource("URL has no host")
    if host == "localhost" or host.endswith(".localhost"):
        raise UnsafeSource("refusing localhost URL")
    literal = None
    try:
        literal = ipaddress.ip_address(host.split("%")[0])
    except ValueError:
        pass
    last = host.rsplit(".", 1)[-1]
    if literal is not None or last.isdigit() or last.startswith("0x"):
        raise UnsafeSource("refusing IP-literal host")
    try:
        port = parts.port or 443
        addresses = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, ValueError):
        # Behind a forward proxy the proxy resolves names; local DNS may be absent.
        if urllib.request.getproxies().get("https"):
            return
        raise UnsafeSource("cannot resolve host " + host)
    for info in addresses:
        if not public_address(info[4][0]):
            raise UnsafeSource("host resolves to a non-public address: " + host)


class SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow only HTTPS redirects; never carry credentials to another host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            require_https(newurl)
            if getattr(req, "public_only", False):
                check_public_host(newurl)
        except UnsafeSource:
            fp.close()
            raise
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            new.public_only = getattr(req, "public_only", False)
            if not is_github_api(new.full_url):
                for key in list(new.headers):
                    if key.lower() in ("authorization", "x-github-api-version"):
                        del new.headers[key]
                for key in list(new.unredirected_hdrs):
                    if key.lower() in ("authorization", "x-github-api-version"):
                        del new.unredirected_hdrs[key]
        return new


def public_address(raw):
    address = ipaddress.ip_address(str(raw).split("%")[0])
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return address.is_global and not address.is_multicast


class PublicPeerHTTPSConnection(http.client.HTTPSConnection):
    """Check the address actually connected to, so DNS rebinding between the
    pre-flight lookup and the connection cannot reach a private service."""

    def connect(self):
        super().connect()
        # Through a CONNECT tunnel the peer is the proxy, which resolves the name.
        if self._tunnel_host:
            return
        if not public_address(self.sock.getpeername()[0]):
            self.sock.close()
            raise UnsafeSource("connected peer is a non-public address: " + self.host)


class PublicPeerHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        if getattr(req, "public_only", False):
            return self.do_open(
                PublicPeerHTTPSConnection, req, context=self._context
            )
        return super().https_open(req)


def safe_opener():
    return urllib.request.build_opener(SafeRedirectHandler, PublicPeerHTTPSHandler)


class Collector:
    def __init__(
        self,
        path,
        max_attempts=3,
        host_intervals=None,
        opener=None,
        rate_limit_wait_cap=RATE_LIMIT_WAIT_CAP,
    ):
        self.path = pathlib.Path(path)
        self.path.mkdir(parents=True, exist_ok=True)
        self.records = {}
        self.lock = threading.Lock()
        self.hosts = {}
        self.retry_at = {}
        self.host_intervals = host_intervals or {}
        self.max_attempts = max_attempts
        self.opener = opener or safe_opener()
        self.rate_limit_wait_cap = rate_limit_wait_cap

    def target(self, name):
        if not isinstance(name, str) or not name or "\x00" in name:
            raise UnsafeSource("invalid source filename")
        target = (self.path / name).resolve()
        if self.path.resolve() not in target.parents:
            raise UnsafeSource("source filename escapes snapshot directory")
        return target

    def stream(self, response, target, limit, expires):
        """Write the body to a unique temp file with an incremental hash and size cap."""
        fd, temporary = tempfile.mkstemp(
            dir=target.parent, prefix=target.name + ".", suffix=".download"
        )
        digest, size = hashlib.sha256(), 0
        try:
            with os.fdopen(fd, "wb") as output:
                os.fchmod(output.fileno(), 0o644)
                while True:
                    if time.monotonic() > expires:
                        raise DeadlineExceeded("download exceeded its deadline")
                    chunk = response.read(min(CHUNK, limit + 1 - size))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > limit:
                        raise ValueError("source exceeds size limit")
                    digest.update(chunk)
                    output.write(chunk)
        except BaseException:
            pathlib.Path(temporary).unlink(missing_ok=True)
            raise
        return temporary, digest.hexdigest(), size

    def get(
        self,
        name,
        url,
        required=False,
        limit=20 * 1024 * 1024,
        deadline=DEFAULT_DEADLINE,
        public_only=False,
    ):
        expires = time.monotonic() + deadline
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
        record["attempts"] = []
        token = github_token()
        try:
            target = self.target(name)
            if public_only:
                check_public_host(url)
            else:
                require_https(url)
            target.parent.mkdir(parents=True, exist_ok=True)
        except (UnsafeSource, OSError) as e:
            record["error"] = str(e)
            with self.lock:
                self.records[name] = record
            return record
        for attempt in range(1, self.max_attempts + 1):
            temporary = None
            try:
                with sem:
                    with self.lock:
                        pause = self.retry_at.get(host, 0) - time.monotonic()
                    if pause > 0:
                        if time.monotonic() + pause > expires:
                            raise DeadlineExceeded("request deadline reached while waiting")
                        time.sleep(pause)
                    if host in self.host_intervals:
                        with self.lock:
                            self.retry_at[host] = (
                                time.monotonic() + self.host_intervals[host]
                            )
                    req = urllib.request.Request(
                        url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"}
                    )
                    req.public_only = public_only
                    if token and is_github_api(url):
                        req.add_unredirected_header("Authorization", "Bearer " + token)
                        req.add_unredirected_header(
                            "X-GitHub-Api-Version", GITHUB_API_VERSION
                        )
                    remaining = expires - time.monotonic()
                    if remaining <= 0:
                        raise DeadlineExceeded("request deadline reached")
                    with self.opener.open(req, timeout=min(35, remaining)) as response:
                        final_url = getattr(response, "url", None) or response.geturl()
                        require_https(final_url)
                        meta = dict(
                            status=response.status,
                            final_url=final_url,
                            content_type=response.headers.get("content-type"),
                            last_modified=response.headers.get("last-modified"),
                        )
                        temporary, digest, size = self.stream(
                            response, target, limit, expires
                        )
                os.replace(temporary, target)
                temporary = None
                # Success is recorded only after the payload is in place.
                record.update(meta)
                record.update(bytes=size, sha256=digest, file=name)
                record["attempts"].append({"number": attempt, "status": meta["status"]})
                break
            except Exception as e:
                if temporary:
                    pathlib.Path(temporary).unlink(missing_ok=True)
                status = getattr(e, "code", None)
                if not isinstance(status, int):
                    status = None
                message = redact(str(e), token)
                detail = {"number": attempt, "error": message, "status": status}
                record["attempts"].append(detail)
                retryable = status in [408, 429, 500, 502, 503, 504] or (
                    status is None
                    and isinstance(
                        e, (urllib.error.URLError, TimeoutError, ConnectionError)
                    )
                )
                delay = 2 ** (attempt - 1)
                cap = RETRY_AFTER_CAP
                headers = e.headers if isinstance(e, urllib.error.HTTPError) else None
                retry_after = header(headers, "retry-after")
                if retry_after:
                    try:
                        delay = max(0, float(retry_after))
                    except ValueError:
                        try:
                            delay = max(
                                0,
                                (
                                    email.utils.parsedate_to_datetime(retry_after)
                                    - datetime.datetime.now(datetime.timezone.utc)
                                ).total_seconds(),
                            )
                        except (ValueError, TypeError):
                            pass
                rate_limited = (
                    status in (403, 429)
                    and str(header(headers, "x-ratelimit-remaining")).strip() == "0"
                )
                if rate_limited:
                    retryable, cap = True, self.rate_limit_wait_cap
                    try:
                        delay = max(
                            delay,
                            float(header(headers, "x-ratelimit-reset")) - time.time() + 1,
                        )
                    except (TypeError, ValueError):
                        delay = max(delay, 60)
                    detail["rate_limited"] = True
                if status is not None:
                    record["status"] = status
                out_of_time = time.monotonic() + delay > expires
                if not retryable or attempt == self.max_attempts or delay > cap or out_of_time:
                    record["error"] = message
                    if retryable and (delay > cap or out_of_time):
                        record["retry_after_seconds"] = delay
                    if rate_limited and delay > cap:
                        record["error"] = (
                            "rate limit exhausted (x-ratelimit-remaining: 0); reset in "
                            + str(round(delay))
                            + "s exceeds the "
                            + str(cap)
                            + "s wait cap: "
                            + message
                        )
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
            records = sorted(self.records.values(), key=lambda r: str(r["name"]))
        temporary = self.path / "manifest.json.pending"
        temporary.write_text(json.dumps(records, indent=2))
        temporary.replace(self.path / "manifest.json")

    def run(self, job):
        """Run one job; a bad job becomes an error record instead of aborting the batch."""
        args = list(job)
        kwargs = args.pop() if args and isinstance(args[-1], dict) else {}
        try:
            return self.get(*args, **kwargs)
        except Exception as e:
            name = args[0] if args else None
            record = {
                "name": str(name),
                "url": args[1] if len(args) > 1 else None,
                "error": redact(str(e), github_token()),
                "attempts": [],
            }
            with self.lock:
                self.records[record["name"]] = record
            return record

    def parallel(self, jobs):
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            for result in pool.map(self.run, jobs):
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


def policy_slug(name):
    """A filesystem-safe policy slug, or None when nothing safe remains."""
    slug = re.sub(r"[^a-z0-9._-]+", "-", str(name).lower()).strip("-.")
    return slug if POLICY_SLUG.fullmatch(slug) else None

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
        unique, names = {}, set()
        for p in data["result"]:
            url = p.get("links", {}).get("releasePolicy")
            slug = policy_slug(p.get("name", ""))
            if isinstance(url, str) and url.startswith("https://") and slug:
                if url not in unique and slug not in names:
                    unique[url] = slug
                    names.add(slug)
        # Remote-supplied URLs: only public hosts, checked again on every redirect.
        jobs += [
            ("policies/" + slug + ".body", url, False, 20 * 1024 * 1024, {"public_only": True})
            for url, slug in unique.items()
        ]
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
