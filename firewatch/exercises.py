"""Imported exercises: what a red team or a tabletop actually did, as a list
of ATT&CK techniques, to set against FireWatch's coverage.

The import format is an ATT&CK Navigator layer, which Siege Tower ("ATT&CK
layer" on an engagement) and Gauntlet (a session's detection layer) both
export. A layer from either is recognised and its per-technique result read;
any other layer imports as a plain list.

A layer is untrusted input: sizes are capped, technique ids are checked,
and text is clipped and stripped of control characters. Nothing in it is
executed or fetched.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any

from . import attack
from .attack import TECHNIQUE_RE

MAX_TECHNIQUES = 3_000
MAX_NAME = 200
MAX_NOTE = 300

SOURCES = ("siegetower", "gauntlet", "navigator")
# What happened to the technique in the exercise.
#   succeeded  the red team used it and it worked            (Siege Tower)
#   attempted  used, result not recorded                     (Siege Tower)
#   stopped    used, and it failed or was blocked            (Siege Tower)
#   planned    in the plan, not carried out                  (Siege Tower)
#   finding    named in a finding only                       (Siege Tower)
#   missed     played, and the blue team never detected it   (Gauntlet)
#   partial    detected some of the times it was played      (Gauntlet)
#   detected   detected every time                           (Gauntlet)
#   listed     no result in the file                         (any layer)
STATUSES = ("succeeded", "attempted", "stopped", "planned", "finding",
            "missed", "partial", "detected", "listed")
# Statuses that mean an attack got through or went unseen: a technique with
# one of these and no verified rule is the first thing to work on.
HOT = {"succeeded", "finding", "missed", "partial"}

_SIEGE_OUTCOMES = {
    "succeeded": "succeeded", "fell_back": "succeeded", "attempted": "attempted",
    "failed": "stopped", "blocked": "stopped", "skipped": "planned", "not_started": "planned",
    "planned": "planned",
}
SCHEMA = "moosearsenal-layer/1"
_GENERATORS = {"siege tower": "siegetower", "siegetower": "siegetower", "gauntlet": "gauntlet"}
_RANK = {s: i for i, s in enumerate(
    ("missed", "succeeded", "finding", "partial", "attempted", "stopped", "detected", "planned", "listed"))}
_DETECTED_RE = re.compile(r"^\s*(\d{1,4})\s*/\s*(\d{1,4})\s+detected", re.I)


class ExerciseError(ValueError):
    pass


def _clean(value: Any, max_len: int) -> str:
    if not isinstance(value, str):
        return ""
    out = "".join(" " if ch in "\r\n\t" else ch for ch in value
                  if ch in "\r\n\t" or unicodedata.category(ch)[0] != "C")
    return re.sub(r"\s+", " ", out).strip()[:max_len]


def _meta(entry: dict, key: str) -> str:
    for m in entry.get("metadata") or []:
        if isinstance(m, dict) and m.get("name") == key:
            return _clean(m.get("value"), 60).lower()
    return ""


def detect_source(layer: dict) -> str:
    # Suite products name themselves in the layer's metadata; the checks after
    # this are for files exported before they did.
    named = _GENERATORS.get(_meta(layer, "generator"))
    if named:
        return named
    if _clean(layer.get("description"), 60).lower().startswith("exported from siege tower"):
        return "siegetower"
    if _meta(layer, "generator") == "gauntlet":
        return "gauntlet"
    return "navigator"


def _status(source: str, entry: dict) -> str:
    result = _meta(entry, "result")  # the suite's layer contract: stated outright
    if result in STATUSES and result != "listed":
        return result
    if source == "siegetower":
        outcome = _meta(entry, "outcome")
        if outcome in _SIEGE_OUTCOMES:
            return _SIEGE_OUTCOMES[outcome]
        return "finding" if _meta(entry, "finding") else "listed"
    if source == "gauntlet":
        m = _DETECTED_RE.match(entry.get("comment") if isinstance(entry.get("comment"), str) else "")
        if m:
            got, total = int(m.group(1)), int(m.group(2))
            if total > 0:
                return "missed" if got == 0 else "detected" if got >= total else "partial"
        return "listed"
    return "listed"


def parse_layer(layer: Any) -> dict:
    """→ {"name", "source", "items": [{"technique", "status", "note"}]}"""
    if not isinstance(layer, dict) or not isinstance(layer.get("techniques"), list):
        raise ExerciseError("this is not an ATT&CK Navigator layer: it has no list of techniques")
    domain = layer.get("domain")
    if isinstance(domain, str) and domain and domain != "enterprise-attack":
        raise ExerciseError("only Enterprise ATT&CK layers can be imported")
    entries = layer["techniques"]
    if len(entries) > MAX_TECHNIQUES:
        raise ExerciseError(f"the layer lists more than {MAX_TECHNIQUES} techniques")
    source = detect_source(layer)
    items: dict[str, dict] = {}
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("enabled") is False:
            continue
        tid = entry.get("techniqueID")
        tid = tid.strip().upper() if isinstance(tid, str) else ""
        if not TECHNIQUE_RE.match(tid):
            continue
        now = attack.current_id(tid)  # ATT&CK may have replaced the id since the export
        item = {"technique": now, "status": _status(source, entry),
                "note": _clean(entry.get("comment"), MAX_NOTE)}
        if now != tid:
            item["was"] = tid
        tid = item["technique"]
        # A layer may list a technique once per tactic: keep the most serious result.
        old = items.get(tid)
        if old is None or _RANK[item["status"]] < _RANK[old["status"]]:
            items[tid] = item
    if not items:
        raise ExerciseError("the layer has no enabled techniques with a valid ATT&CK id")
    return {"name": _clean(layer.get("name"), MAX_NAME), "source": source,
            "items": [items[k] for k in sorted(items)]}


_STATE_RANK = {"verified": 4, "noisy": 3, "failing": 2, "unproven": 1, "none": 0}


def compare(items: list[dict], coverage: dict) -> dict:
    """Set an exercise's techniques against the coverage map.

    An exercise often names a parent technique (T1059) where the rules are
    tagged with a sub-technique (T1059.001), or the other way round. When the
    technique itself has no verified rule, the closest relative that has one
    is reported, and the row is marked "related" for a person to judge.

    priority:  gap      the attack got through or went unseen, and no verified rule
               related  no verified rule for this exact technique, but one for
                        its parent or a sub-technique
               open     no verified rule (and the exercise shows no harm from it)
               covered  a verified rule for this technique
    """
    cells = {c["id"]: c for t in coverage["tactics"] for c in t["techniques"]}
    children: dict[str, list[dict]] = {}
    for cid, cell in cells.items():
        if "." in cid:
            children.setdefault(cid.split(".")[0], []).append(cell)
    rows = []
    counts = {"gap": 0, "related": 0, "open": 0, "covered": 0}
    for item in items:
        tid = item["technique"]
        cell = cells.get(tid)
        parent = cells.get(tid.split(".")[0]) if "." in tid else None
        relatives = [parent] if parent else children.get(tid, [])
        state = cell["state"] if cell else "none"
        related = None
        if state != "verified":
            best = max(relatives, key=lambda c: (_STATE_RANK[c["state"]], c["id"]), default=None)
            if best is not None and best["state"] == "verified":
                related = {"technique": best["id"], "name": best["name"], "rules": best["rules"]}
        priority = ("covered" if state == "verified" else "related" if related
                    else "gap" if item["status"] in HOT else "open")
        counts[priority] += 1
        name = (cell or {}).get("name") or (parent or {}).get("name", "")
        if not name and children.get(tid):
            name = children[tid][0]["name"].split(":")[0]
        rows.append({
            **item, "name": name, "state": state,
            "samples": cell["samples"] if cell else 0,
            "rules": cell["rules"] if cell else [], "related": related, "priority": priority,
        })
    order = {"gap": 0, "related": 1, "open": 2, "covered": 3}
    rows.sort(key=lambda r: (order[r["priority"]], _RANK[r["status"]], r["technique"]))
    return {"rows": rows, "counts": counts}
