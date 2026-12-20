"""Sample events ("fixtures") that rules are tested against.

The built-in set is the 105 alerts from the Garrison triage drill, plus four
multi-event samples (seed/sequences.json). Each one is a flat set of fields,
or several such events in time order, plus an analyst verdict, which is what
makes it useful as a test case:

  true_positive         a real attack: a rule for its technique should fire
  false_positive        the original alert was wrong: a good rule stays quiet
  benign_true_positive  the behaviour is real but authorised: a rule may fire,
                        and the analyst closes it from context
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any

from .attack import SEED_FILE, TECHNIQUE_RE

SEQUENCE_FILE = Path(__file__).resolve().parent / "seed" / "sequences.json"

VERDICTS = ("true_positive", "false_positive", "benign_true_positive")
CATEGORIES = ("endpoint", "network", "identity", "email", "cloud", "other")

MAX_FIELDS = 80
MAX_FIELD_NAME = 120
MAX_FIELD_VALUE = 8_000
MAX_EVENTS = 200
MAX_SEQUENCE_BYTES = 200_000
MAX_SEQUENCE_SPAN_SECONDS = 31 * 86400
OFFSET_KEY = "_offset"
TIME_FIELDS = ("@timestamp", "timestamp", "UtcTime", "TimeCreated", "EventTime", "TimeGenerated", "time")


class FixtureError(ValueError):
    pass


@lru_cache(maxsize=1)
def _seed() -> dict:
    with SEED_FILE.open(encoding="utf-8") as fh:
        return json.load(fh)


@lru_cache(maxsize=1)
def builtin() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for f in _seed()["fixtures"]:
        out[f["id"]] = {
            "id": f["id"], "title": f["title"], "source": f["source"],
            "category": f["category"], "fields": dict(f["fields"]),
            "context": list(f.get("context") or []), "verdict": f["verdict"],
            "severity": f.get("severity", ""), "technique": f["technique"],
            "also_techniques": list(f.get("also_techniques") or []),
            "summary": f.get("summary", ""), "builtin": True,
        }
    with SEQUENCE_FILE.open(encoding="utf-8") as fh:
        for f in json.load(fh)["fixtures"]:
            out[f["id"]] = {**f, "fields": dict(f["events"][0]["fields"]), "builtin": True}
    return out


def _event_time(raw: dict) -> float | None:
    """Seconds for one event: an explicit _offset, or a timestamp field."""
    if OFFSET_KEY in raw:
        value = raw[OFFSET_KEY]
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value or value < 0:
            raise FixtureError(f"{OFFSET_KEY} must be a number of seconds, zero or more")
        return float(value)
    lowered = {k.lower(): v for k, v in raw.items() if isinstance(k, str)}
    for name in TIME_FIELDS:
        value = lowered.get(name.lower())
        if isinstance(value, str) and value.strip():
            text = value.strip().replace("Z", "+00:00").replace(" ", "T", 1)
            try:
                dt = datetime.fromisoformat(text)
            except ValueError:
                raise FixtureError(f"could not read the time in field '{name}': use ISO 8601, "
                                   "for example 2026-03-12T09:14:05Z") from None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
    return None


def clean_events(raw: Any) -> list[dict]:
    """Validate a multi-event sample: a list of flat events, each with a time.
    Returns [{"t": seconds from the first event, "fields": {...}}] in time order."""
    if not isinstance(raw, list) or len(raw) < 2:
        raise FixtureError("a multi-event sample is a JSON list of at least two events")
    if len(raw) > MAX_EVENTS:
        raise FixtureError(f"a sample may have at most {MAX_EVENTS} events")
    out: list[tuple[float, dict]] = []
    size = 0
    for i, item in enumerate(raw, 1):
        if not isinstance(item, dict):
            raise FixtureError(f"event {i} is not a JSON object")
        when = _event_time(item)
        if when is None:
            raise FixtureError(f"event {i} has no time: give each event a timestamp field "
                               f"({', '.join(TIME_FIELDS[:3])}...) or {OFFSET_KEY} in seconds")
        fields = clean_fields({k: v for k, v in item.items() if k != OFFSET_KEY})
        size += sum(len(k) + len(v) for k, v in fields.items())
        if size > MAX_SEQUENCE_BYTES:
            raise FixtureError("the sample is too large; keep the events that matter")
        out.append((when, fields))
    out.sort(key=lambda e: e[0])
    start = out[0][0]
    if out[-1][0] - start > MAX_SEQUENCE_SPAN_SECONDS:
        raise FixtureError("the events span more than 31 days")
    return [{"t": round(t - start, 3), "fields": f} for t, f in out]


def clean_fields(raw: Any) -> dict[str, str]:
    """Validate a user-supplied event: a flat mapping of text fields."""
    if not isinstance(raw, dict) or not raw:
        raise FixtureError("an event must be a JSON object with at least one field")
    if len(raw) > MAX_FIELDS:
        raise FixtureError(f"an event may have at most {MAX_FIELDS} fields")
    out: dict[str, str] = {}
    for key, value in raw.items():
        if not isinstance(key, str) or not key.strip() or len(key) > MAX_FIELD_NAME:
            raise FixtureError("field names must be non-empty text of at most "
                               f"{MAX_FIELD_NAME} characters")
        if isinstance(value, (dict, list)):
            raise FixtureError(f"field '{key}' is nested; flatten the event first "
                               "(for example user.name instead of user: {name: ...})")
        text = "" if value is None else ("true" if value is True else "false" if value is False else str(value))
        if len(text) > MAX_FIELD_VALUE:
            raise FixtureError(f"field '{key}' is too long (max {MAX_FIELD_VALUE} characters)")
        out[key.strip()] = text
    return out


def check_technique(value: str) -> str:
    value = (value or "").strip().upper()
    if value and not TECHNIQUE_RE.match(value):
        raise FixtureError("technique must look like T1059 or T1059.001")
    return value
