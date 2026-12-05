"""A shared age policy for all evidence families, independent of publication dates."""

import datetime

UTC = datetime.timezone.utc


def evaluate(as_of, now=None, max_days=5):
    now = now or datetime.datetime.now(UTC)
    result = {
        "as_of": as_of,
        "max_age_days": max_days,
        "status": "unknown",
        "usable": False,
    }
    try:
        stamp = datetime.datetime.fromisoformat(as_of.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            raise ValueError("timezone required")
        age = (now - stamp).total_seconds()
        result["age_seconds"] = round(age, 3)
        if age < -300:
            result.update(status="future", reason="source timestamp is in the future")
        elif age > max_days * 86400:
            result.update(
                status="stale",
                reason="source exceeds " + format(max_days, "g") + "-day freshness limit",
            )
        else:
            result.update(status="current", usable=True)
    except (AttributeError, TypeError, ValueError):
        result["reason"] = "missing or invalid timezone-aware source timestamp"
    return result
