"""Evaluate an explicitly selected vendor support phase and declared entitlement."""

import calendar
import datetime
import re


PHASES = {
    "Microsoft": {
        "mainstream": "mainstream_end",
        "extended": "extended_end",
        "retirement": "retirement",
        "release": "release_end",
    },
    "Adobe": {"core": "core_end", "extended": "extended_end"},
    "Broadcom": {"service": "service_end", "product-eol": "product_eol"},
    "Red Hat": {"retirement": "retirement_month"},
}


def date_interval(raw):
    """Retain source precision rather than inventing a published day."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("phase date is absent")
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw):
        value = datetime.date.fromisoformat(raw)
        return value, value, "day"
    for pattern in ["%B %Y", "%b %Y", "%Y-%m"]:
        try:
            value = (
                datetime.datetime.strptime(raw.strip(), pattern).date().replace(day=1)
            )
            return (
                value,
                value.replace(day=calendar.monthrange(value.year, value.month)[1]),
                "month",
            )
        except ValueError:
            pass
    raise ValueError("unsupported phase date precision")


def evaluate(rows, phase, entitlement, today, age, edition=None, release=None):
    result = {
        "status": "unknown",
        "phase": phase,
        "entitlement": entitlement or "unknown",
        "entitlement_evidence": "caller declaration; not publisher verification",
    }
    if not rows:
        return dict(result, reason="no matching vendor record")
    if not phase:
        return dict(result, reason="select an explicit support phase to evaluate dates")
    for field, selected in [("edition", edition), ("release", release)]:
        values = {r.get(field) or "" for r in rows}
        if any(values) and not selected:
            return dict(
                result,
                reason="declare the installed " + field,
                required_context=field,
                choices=sorted(values),
            )
        if selected:
            rows = [
                r
                for r in rows
                if (r.get(field) or "").casefold() == selected.casefold()
            ]
    if not rows:
        return dict(
            result, reason="no vendor record matches the declared edition/release"
        )
    if entitlement not in [None, "unknown", "active", "inactive"]:
        return dict(result, reason="invalid entitlement declaration")
    vendors = {r["vendor"] for r in rows}
    if len(vendors) != 1:
        return dict(result, reason="publisher selection is ambiguous")
    vendor = next(iter(vendors))
    fields = PHASES.get(vendor, {})
    if phase not in fields:
        return dict(
            result,
            reason="unsupported phase for this publisher",
            available_phases=sorted(fields),
        )
    # Even identical dates do not establish which edition/release is installed.
    for name in ["edition", "release"]:
        values = {r.get(name) or "" for r in rows}
        if len(values) > 1:
            return dict(
                result,
                reason="select an exact " + name,
                required_context=name,
                choices=sorted(values),
            )
    if not all(age(r["as_of"])["usable"] for r in rows):
        return dict(result, reason="vendor evidence is stale, missing or future-dated")
    endpoints, starts = [], []
    for row in rows:
        payload = row["facts"]
        try:
            low, high, precision = date_interval(payload.get(fields[phase]))
            # A selected Microsoft servicing release can expire before its parent.
            if (
                vendor == "Microsoft"
                and phase != "release"
                and payload.get("release_end")
            ):
                release_low, release_high, release_precision = date_interval(
                    payload["release_end"]
                )
                if release_high < high:
                    low, high, precision = release_low, release_high, release_precision
            endpoints.append((low, high, precision))
            start = (
                payload.get("release_start")
                or payload.get("start")
                or payload.get("release_month")
            )
            starts.append(date_interval(start) if start else None)
        except ValueError as error:
            return dict(result, reason=str(error))
    if len(set(endpoints)) != 1 or len(set(starts)) != 1:
        return dict(result, reason="selected vendor records disagree on phase dates")
    low, high, precision = endpoints[0]
    result.update(
        publisher=vendor,
        end_precision=precision,
        published_end=rows[0]["facts"].get(fields[phase]),
        inclusive_end=True,
        effective_end_interval={
            "earliest": low.isoformat(),
            "latest": high.isoformat(),
            "precision": precision,
        },
    )
    if today > high:
        return dict(
            result,
            status="eol",
            phase_status="ended",
            reason="selected phase ended for this declared edition/release",
        )
    if low <= today <= high and precision == "month":
        return dict(
            result,
            phase_status="unknown_within_published_month",
            reason="publisher supplies month precision; exact day is unknown",
        )
    start = starts[0]
    if start and today < start[0]:
        return dict(
            result,
            phase_status="not_started",
            reason="selected release has not started",
        )
    if start and start[2] == "month" and start[0] <= today <= start[1]:
        return dict(
            result,
            phase_status="unknown_within_start_month",
            reason="release start has month precision",
        )
    if not start:
        return dict(result, phase_status="unknown", reason="release start is absent")
    # Extended phases do not start until their preceding phase ends.
    predecessor = {
        ("Microsoft", "extended"): "mainstream_end",
        ("Adobe", "extended"): "core_end",
    }.get((vendor, phase))
    if predecessor:
        try:
            previous = {date_interval(r["facts"].get(predecessor)) for r in rows}
            if len(previous) != 1:
                raise ValueError("preceding phase dates disagree")
            previous_start, previous_end, previous_precision = previous.pop()
            if previous_precision == "month" and previous_start <= today <= previous_end:
                return dict(
                    result,
                    phase_status="unknown_within_preceding_month",
                    reason="preceding phase ends in a month-precision period; exact day is unknown",
                )
            if today <= previous_end:
                return dict(
                    result,
                    phase_status="not_started",
                    reason="preceding support phase has not ended",
                )
        except ValueError as error:
            return dict(result, phase_status="unknown", reason=str(error))
    result["phase_status"] = "active"
    if entitlement != "active":
        return dict(
            result,
            reason="active support dates do not establish entitlement; declare applicable active entitlement",
        )
    return dict(
        result,
        status="supported",
        reason="selected phase is active under caller-declared entitlement",
    )
