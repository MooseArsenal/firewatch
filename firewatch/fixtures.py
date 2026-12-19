"""Sample events ("fixtures") that rules are tested against.

The built-in set is the 105 alerts from the Garrison triage drill. Each one is
a flat set of fields plus an analyst verdict, which is what makes it useful as
a test case:

  true_positive         a real attack: a rule for its technique should fire
  false_positive        the original alert was wrong: a good rule stays quiet
  benign_true_positive  the behaviour is real but authorised: a rule may fire,
                        and the analyst closes it from context
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

from .attack import TECHNIQUE_RE, _seed

VERDICTS = ("true_positive", "false_positive", "benign_true_positive")
CATEGORIES = ("endpoint", "network", "identity", "email", "cloud", "other")

MAX_FIELDS = 80
MAX_FIELD_NAME = 120
MAX_FIELD_VALUE = 8_000


class FixtureError(ValueError):
    pass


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
    return out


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
