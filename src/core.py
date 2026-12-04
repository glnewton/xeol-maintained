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
    # The PURL spec makes the scheme and type case-insensitive and qualifier
    # keys lowercase. Canonical input produces the same identity as before.
    if (
        not isinstance(raw, str)
        or raw[:4].lower() != "pkg:"
        or any(c.isspace() for c in raw)
    ):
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
    if typ == "golang" and version:
        major_path = re.search(r"/v([2-9][0-9]*|1[0-9]+)$", path)
        major_version = re.match(r"v?([0-9]+)(?:\.|$)", urllib.parse.unquote(version))
        if major_path and major_version and major_path[1] != major_version[1]:
            raise ValueError("Go module path major differs from package version")
    if typ == "pypi":
        path = re.sub("[-_.]+", "-", path.lower())
    if typ in ["nuget", "npm", "composer", "cargo", "github"]:
        path = path.lower()
    if not path:
        raise ValueError("empty package name")
    if typ == "docker" and len(path.split("/")) > 2:
        raise ValueError("ambiguous Docker namespace")
    encoded = urllib.parse.quote(path, safe="/._-~:@")
    params = [
        (key.lower(), value)
        for key, value in urllib.parse.parse_qsl(query, keep_blank_values=True)
    ]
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
    """Accept exact products, including escaped literal punctuation in CPE 2.3.

    Pattern matching, URI percent bindings, and edition/target constraints still
    need explicit support. An escaped wildcard is not silently made a pattern.
    """
    if raw.startswith("cpe:2.3:"):
        fields, current, escaped = [], "", False
        for char in raw[8:]:
            if escaped:
                if not 33 <= ord(char) <= 126 or char.isalnum() or char in "*?":
                    raise ValueError("unsupported CPE escape")
                current += "\\" + char
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == ":":
                fields.append(current)
                current = ""
            else:
                current += char
        if escaped:
            raise ValueError("unterminated CPE escape")
        fields.append(current)
        maximum = 11
    elif raw.startswith("cpe:/"):
        if "\\" in raw:
            raise ValueError("URI CPE escaping requires further evaluation")
        fields = raw[5:].split(":")
        maximum = 7
    else:
        raise ValueError("CPE must use cpe:2.3: or cpe:/ form")
    if not 3 <= len(fields) <= maximum or fields[0] not in ["a", "o", "h"]:
        raise ValueError("invalid CPE product identity")
    if any(
        not re.fullmatch(r"(?:[a-zA-Z0-9._-]|\\[^a-zA-Z0-9\s*?])+", s)
        for s in fields[1:3]
    ):
        raise ValueError(
            "wildcard or encoded vendor/product CPE forms require further evaluation"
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
    uri_fields = [
        re.sub(r"\\(.)", lambda m: urllib.parse.quote(m[1], safe=""), s)
        for s in fields[:3]
    ]
    return {
        "identities": ["cpe:2.3:" + product, "cpe:/" + ":".join(uri_fields)],
        "version": version,
    }


def choose_cycle(version, cycles):
    exact = [r for r in cycles if r["release_cycle"] == version]
    if exact:
        return exact[0]
    m = re.fullmatch(r"v?(\d+(?:\.\d+){0,4})(?:p\d+|\.RELEASE)?(?:\+\d+)?", version)
    if not m:
        return None
    numbers = m[1].split(".")
    matches = []
    for r in cycles:
        label = r["release_cycle"].lstrip("~")
        if re.fullmatch(r"\d+(?:\.\d+){0,4}", label) and numbers[
            : len(label.split("."))
        ] == label.split("."):
            matches.append(r)
    return (
        max(matches, key=lambda r: len(r["release_cycle"].split(".")))
        if matches
        else None
    )
