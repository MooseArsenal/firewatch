"""ATT&CK reference data used for the coverage map.

Technique ids, names, tactics and replacements come from MITRE's live
Enterprise list (see `attack_index`): a refreshed copy when the server has one,
else the snapshot shipped with this package.

Each technique is placed under ONE primary tactic so the map is a simple grid;
ATT&CK itself lists several tactics for some techniques. The primary tactic is
the technique's first tactic in ATT&CK's own order, unless `_PREFERRED` names
the one defenders usually file it under. This is a display grouping, not a
claim about the framework.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

from . import attack_index

SEED_FILE = Path(__file__).resolve().parent / "seed" / "garrison.json"

# Where a technique sits under several tactics, the one to show it under.
_PREFERRED = {
    "initial-access": "T1078 T1133",
    "persistence": "T1053 T1098 T1543 T1546 T1547 T1505",
    "privilege-escalation": "T1134 T1548",
    "lateral-movement": "T1021 T1550 T1563",
    "defense-impairment": "T1112 T1484",
}
_PREFERRED_TACTIC = {tid: tactic for tactic, ids in _PREFERRED.items() for tid in ids.split()}

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _index() -> dict:
    return attack_index.load()


def tactics() -> list[tuple[str, str]]:
    """(shortname, display name) in ATT&CK's order."""
    return [(t["shortname"], t["name"]) for t in _index()["tactics"]]


def attack_version() -> str:
    return _index()["attack_version"]


def _primary_tactic(tid: str, listed: list[str], order: list[str]) -> str:
    want = _PREFERRED_TACTIC.get(tid.split(".")[0])
    if want in listed:
        return want
    ranked = [t for t in order if t in listed]
    return ranked[0] if ranked else "other"


@lru_cache(maxsize=1)
def techniques() -> dict[str, dict]:
    """Current techniques: id -> {id, name, tactic}. Revoked and deprecated
    ids are left out; `current_id` maps a revoked one to its replacement."""
    raw = _index()["techniques"]
    order = [t["shortname"] for t in _index()["tactics"]]
    out = {}
    for tid, t in raw.items():
        if t.get("revoked") or t.get("deprecated"):
            continue
        name = t["name"]
        if "." in tid:
            parent = raw.get(tid.split(".")[0])
            if parent and not parent.get("revoked"):
                name = f"{parent['name']}: {name}"
        out[tid] = {"id": tid, "name": name, "tactic": _primary_tactic(tid, t["tactics"], order)}
    return out


def tactic_for(technique_id: str) -> str:
    t = techniques().get(technique_id) or techniques().get(technique_id.split(".")[0])
    return t["tactic"] if t else "other"


def technique_name(technique_id: str) -> str:
    t = techniques().get(technique_id)
    return t["name"] if t else ""


def current_id(technique_id: str) -> str:
    """The id ATT&CK uses today for `technique_id` (follows replacements)."""
    raw = _index()["techniques"]
    seen = set()
    tid = technique_id
    while tid in raw and raw[tid].get("revoked") and raw[tid].get("revoked_by") and tid not in seen:
        seen.add(tid)
        tid = raw[tid]["revoked_by"]
    return tid


def is_known(technique_id: str) -> bool:
    return technique_id in _index()["techniques"]


attack_index.on_change(techniques.cache_clear)
