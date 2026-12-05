"""OSV events with native ecosystem ordering and explicit unsupported cases.

Semantics: https://ossf.github.io/osv-schema/ and https://semver.org/
Version parsers are retained with their upstream licenses under _vendor/.
GIT ancestry requires repository/commit evidence and is not inferred from tags.
"""

import functools
import re

from _vendor.packaging.version import Version as PythonVersion
from _vendor.univers.maven import Version as MavenVersion
from _vendor.univers.gem import GemVersion
from _vendor.univers.nuget import Version as NuGetVersion, InvalidNuGetVersion
from _vendor.osv.packagist import PackagistVersion
from git_ranges import evaluate as evaluate_git


def packagist_version(raw):
    # Branch aliases/wildcards are not concrete installed release versions.
    if not re.fullmatch(r"v?\d[0-9A-Za-z._+-]*", raw) or re.search(
        r"(?:^|[.])(?:x|X)(?:[.\-]|$)", raw
    ):
        raise ValueError("Packagist requires a concrete numeric release")
    return PackagistVersion(raw)


@functools.total_ordering
class SemVer:
    def __init__(self, value):
        match = re.fullmatch(
            r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
            r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
            r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?",
            value,
        )
        if not match:
            raise ValueError("not a strict SemVer version")
        self.core = tuple(int(v) for v in match.group(1, 2, 3))
        self.pre = match[4].split(".") if match[4] else []
        if any(v.isdigit() and len(v) > 1 and v.startswith("0") for v in self.pre):
            raise ValueError("numeric prerelease identifiers cannot have leading zeros")

    def __eq__(self, other):
        return self.core == other.core and self.pre == other.pre

    def __lt__(self, other):
        if self.core != other.core:
            return self.core < other.core
        if not self.pre or not other.pre:
            return bool(self.pre) and not other.pre
        for left, right in zip(self.pre, other.pre):
            if left == right:
                continue
            if left.isdigit() and right.isdigit():
                return int(left) < int(right)
            if left.isdigit() != right.isdigit():
                return left.isdigit()
            return left < right
        return len(self.pre) < len(other.pre)


def parser_for(record, ecosystem=None):
    kind = record.get("type")
    if kind == "SEMVER":
        return SemVer, "SEMVER"
    if kind != "ECOSYSTEM":
        raise ValueError(
            "GIT ancestry or unknown range ordering requires additional evidence"
        )
    native = {
        "PyPI": PythonVersion,
        "Maven": MavenVersion,
        "NuGet": NuGetVersion.from_string,
        "RubyGems": GemVersion,
        "Go": SemVer,
        "npm": SemVer,
        "crates.io": SemVer,
        "Packagist": packagist_version,
    }
    if ecosystem not in native:
        raise ValueError("unsupported ECOSYSTEM ordering: " + str(ecosystem))
    return native[ecosystem], ecosystem


def evaluate_range(version, record, ecosystem=None, git_context=None):
    if isinstance(record, dict) and record.get("type") == "GIT":
        return evaluate_git(record, git_context)
    try:
        parser, ordering = parser_for(record, ecosystem)

        def parse(raw):
            if (
                not isinstance(raw, str)
                or not raw
                or len(raw) > 512
                or re.search(r"\s", raw)
            ):
                raise ValueError("invalid or oversized version")
            if ecosystem == "Go" or (
                ecosystem == "Packagist" and record.get("type") == "ECOSYSTEM"
            ):
                raw = raw.removeprefix("v")
            return parser(raw)

        version = parse(version)
        events = []
        limits = []
        declared = record.get("events", [])
        if not isinstance(declared, list) or len(declared) > 10000:
            raise ValueError("invalid or oversized event list")
        for event in declared:
            if not isinstance(event, dict) or len(event) != 1:
                raise ValueError("each event requires one boundary")
            kind, raw = next(iter(event.items()))
            if kind == "limit":
                limits.append(None if raw == "*" else parse(raw))
                continue
            if kind not in ["introduced", "fixed", "last_affected"]:
                raise ValueError("unsupported event")
            boundary = None if kind == "introduced" and raw == "0" else parse(raw)
            events.append((boundary, kind))
        if not events:
            raise ValueError("no evaluable events")
        if not any(kind == "introduced" for _, kind in events):
            raise ValueError("range has no introduced event")
        if {kind for _, kind in events} >= {"fixed", "last_affected"}:
            raise ValueError("fixed and last_affected cannot be mixed in one range")
        events.sort(key=lambda e: (e[0] is not None, e[0], e[1] != "introduced"))
        active = False
        for boundary, kind in events:
            if kind == "introduced" and (boundary is None or version >= boundary):
                active = True
            elif kind == "fixed" and version >= boundary:
                active = False
            elif kind == "last_affected" and version > boundary:
                active = False
        # OSV BeforeLimits is existential: before ANY limit, not every limit.
        before_limits = not limits or any(
            limit is None or version < limit for limit in limits
        )
        return (
            active and before_limits,
            f"evaluated OSV {record['type']} events using {ordering}",
        )
    except (
        TypeError,
        ValueError,
        InvalidNuGetVersion,
        AttributeError,
        RecursionError,
    ) as error:
        return None, str(error)


def listed_equivalent(version, listed, ecosystem):
    """True when a listed version is equal under the ecosystem's ordering (1.0 == 1.0.0)."""
    if not isinstance(listed, list) or not listed or len(listed) > 100000:
        return False
    try:
        parser, _ = parser_for({"type": "ECOSYSTEM"}, ecosystem)
    except ValueError:
        return False

    def parse(raw):
        if not isinstance(raw, str) or not raw or len(raw) > 512:
            raise ValueError("invalid version")
        if ecosystem in ("Go", "Packagist"):
            raw = raw.removeprefix("v")
        return parser(raw)

    try:
        installed = parse(version)
    except (TypeError, ValueError, InvalidNuGetVersion, AttributeError):
        return False
    for raw in listed:
        try:
            if parse(raw) == installed:
                return True
        except (TypeError, ValueError, InvalidNuGetVersion, AttributeError):
            continue
    return False


def assess(version, affected, ecosystem=None, git_context=None):
    if not version:
        return "unknown", "installed version is required"
    listed = affected.get("versions", [])
    if version in listed:
        return "explicit", "version is explicitly listed"
    if listed_equivalent(version, listed, ecosystem):
        return "explicit", "version equals a listed version under native ordering"
    outcomes = [
        evaluate_range(version, r, ecosystem, git_context)
        for r in affected.get("ranges", [])
    ]
    if any(value is True for value, _ in outcomes):
        reasons = sorted({reason for value, reason in outcomes if value is True})
        return "affected", "matches " + "; ".join(reasons)
    if outcomes and all(value is False for value, _ in outcomes):
        return "not_affected", "outside all evaluated ranges for this affected entry"
    return (
        "unknown",
        "; ".join(sorted({reason for value, reason in outcomes if value is None}))
        or "version list absence does not establish unaffected status",
    )
