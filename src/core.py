import datetime, hashlib, json, re, urllib.parse

UTC = datetime.timezone.utc


def now():
    return datetime.datetime.now(UTC).isoformat()


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def parse_purl(raw):
    if not raw.startswith("pkg:") or any(c.isspace() for c in raw):
        raise ValueError("invalid PURL")
    body, _, fragment = raw.partition("#")
    body, _, query = body.partition("?")
    typ, sep, path = body[4:].partition("/")
    if not sep or not path:
        raise ValueError("invalid PURL")
    typ = {
        "go": "golang",
        "rubygems": "gem",
        "homebrew": "brew",
        "binary": "generic",
    }.get(typ.lower(), typ.lower())
    version = None
    if "@" in path.rsplit("/", 1)[-1]:
        path, version = path.rsplit("@", 1)
    path = urllib.parse.unquote(path)
    if typ == "pypi":
        path = re.sub("[-_.]+", "-", path.lower())
    if typ in ["nuget", "npm", "composer", "cargo"]:
        path = path.lower()
    if not path:
        raise ValueError("empty package name")
    if typ == "docker" and len(path.split("/")) > 2:
        raise ValueError("ambiguous Docker namespace")
    encoded = urllib.parse.quote(path, safe="/._-~:@")
    params = urllib.parse.parse_qsl(query, keep_blank_values=True)
    q = urllib.parse.urlencode(sorted(params))
    identity = (
        "pkg:"
        + typ
        + "/"
        + encoded
        + ("?" + q if q else "")
        + ("#" + fragment if fragment else "")
    )
    return {
        "identity": identity,
        "type": typ,
        "path": path,
        "version": urllib.parse.unquote(version) if version else None,
        "qualifiers": dict(params),
        "subpath": fragment,
        "bare": "pkg:" + typ + "/" + encoded,
    }


def name_key(name):
    return re.sub(r"[^a-z0-9]", "", name.lower().replace("®", "").replace("™", ""))


def parse_cpe(raw):
    """Accept exact simple product identities; reject unsupported CPE constraints."""
    if raw.startswith("cpe:2.3:"):
        fields = raw[8:].split(":")
        maximum = 11
    elif raw.startswith("cpe:/"):
        fields = raw[5:].split(":")
        maximum = 7
    else:
        raise ValueError("CPE must use cpe:2.3: or cpe:/ form")
    if not 3 <= len(fields) <= maximum or fields[0] not in ["a", "o", "h"]:
        raise ValueError("invalid CPE product identity")
    if any(not re.fullmatch(r"[a-zA-Z0-9._-]+", s) for s in fields[1:3]):
        raise ValueError(
            "wildcard, encoded, or escaped vendor/product CPE forms require further evaluation"
        )
    if any(s not in ["", "*"] for s in fields[4:]):
        raise ValueError(
            "CPE update, edition, language, or target constraints require explicit policy evaluation"
        )
    version = fields[3] if len(fields) > 3 else None
    if version in ["", "*", "-"]:
        version = None
    if version and (
        "\\" in version or "%" in version or any(c.isspace() for c in version)
    ):
        raise ValueError("encoded or escaped CPE versions require further evaluation")
    product = ":".join(fields[:3])
    return {"identities": ["cpe:2.3:" + product, "cpe:/" + product], "version": version}


def choose_cycle(version, cycles):
    exact = [r for r in cycles if r["release_cycle"] == version]
    if exact:
        return exact[0]
    m = re.fullmatch(r"v?(\d+(?:\.\d+){0,3})(?:p\d+|\.RELEASE)?", version)
    if not m:
        return None
    numbers = m[1].split(".")
    matches = []
    for r in cycles:
        label = r["release_cycle"].lstrip("~")
        if re.fullmatch(r"\d+(?:\.\d+){0,3}", label) and numbers[
            : len(label.split("."))
        ] == label.split("."):
            matches.append(r)
    return (
        max(matches, key=lambda r: len(r["release_cycle"].split(".")))
        if matches
        else None
    )
