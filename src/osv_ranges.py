"""Conservative OSV SEMVER event evaluation; other orderings remain unassessed.

Semantics: https://ossf.github.io/osv-schema/ and https://semver.org/
No conversion of ECOSYSTEM or GIT ordering to SemVer is assumed.
"""

import functools
import re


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


def evaluate_range(version, record):
    if record.get("type") != "SEMVER":
        return None, "range ordering is not SEMVER"
    try:
        version = SemVer(version)
        events = []
        for event in record.get("events", []):
            if len(event) != 1:
                raise ValueError("each event requires one boundary")
            kind, raw = next(iter(event.items()))
            if kind == "limit":
                if raw == "*":
                    continue
                return None, "finite limit constraints require further evaluation"
            if kind not in ["introduced", "fixed", "last_affected"]:
                raise ValueError("unsupported event")
            boundary = None if kind == "introduced" and raw == "0" else SemVer(raw)
            events.append((boundary, kind))
        if not events:
            raise ValueError("no evaluable events")
        if {kind for _, kind in events} >= {"fixed", "last_affected"}:
            raise ValueError("fixed and last_affected cannot be mixed in one range")
        events.sort(key=lambda e: (e[0] is not None, e[0], e[1] != "introduced"))
        active = False
        lower = None
        affected = False
        for boundary, kind in events:
            if kind == "introduced":
                if active:
                    raise ValueError("overlapping introduced events")
                active, lower = True, boundary
            else:
                if not active:
                    raise ValueError("closing event without introduced event")
                if (lower is None or version >= lower) and (
                    version < boundary
                    or kind == "last_affected"
                    and version == boundary
                ):
                    affected = True
                active = False
        if active and (lower is None or version >= lower):
            affected = True
        return affected, "evaluated OSV SEMVER events"
    except (TypeError, ValueError) as error:
        return None, str(error)


def assess(version, affected, ecosystem=None):
    if not version:
        return "unknown", "installed version is required"
    if version in affected.get("versions", []):
        return "explicit", "version is explicitly listed"
    if ecosystem == "Go" and version.startswith("v"):
        version = version[1:]
    outcomes = [evaluate_range(version, r) for r in affected.get("ranges", [])]
    if any(value is True for value, _ in outcomes):
        return "affected", "matches a declared SEMVER range"
    if outcomes and all(value is False for value, _ in outcomes):
        return "not_affected", "outside all evaluated ranges for this affected entry"
    return (
        "unknown",
        "; ".join(sorted({reason for value, reason in outcomes if value is None}))
        or "version list absence does not establish unaffected status",
    )
