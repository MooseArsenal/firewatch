"""ATT&CK coverage: for every technique, the best evidence any enabled rule has.

  verified  a rule tagged with the technique fires on a true positive for it
  noisy     the best rule also fires on a false positive
  failing   the best rule breaks a pinned expectation
  unproven  a rule is tagged with the technique but nothing proves it works
  none      no rule

`has_sample` says whether there is a true-positive sample event for the
technique at all; without one, a rule cannot be proven here.
"""
from __future__ import annotations

from typing import Iterable

from . import attack

_RANK = {"verified": 4, "noisy": 3, "failing": 2, "unproven": 1, "none": 0}


def build(rules: Iterable[dict], fixtures: Iterable[dict]) -> dict:
    """`rules` are stored rule rows: {id, title, enabled, techniques, health}."""
    samples: dict[str, int] = {}
    for fx in fixtures:
        if fx["verdict"] == "true_positive":
            for tid in {attack.current_id(t) for t in (fx["technique"], *fx.get("also_techniques", [])) if t}:
                samples[tid] = samples.get(tid, 0) + 1

    cells: dict[str, dict] = {}
    for tid, tech in attack.techniques().items():
        cells[tid] = {**tech, "state": "none", "rules": [], "samples": samples.get(tid, 0)}

    for rule in rules:
        if not rule.get("enabled"):
            continue
        health = rule.get("health") or "unproven"
        for tid in rule.get("techniques") or []:
            tid = attack.current_id(tid)  # a rule tagged with an id ATT&CK has replaced
            cell = cells.get(tid)
            if cell is None:  # a technique outside the list
                cell = cells[tid] = {"id": tid, "name": "", "tactic": attack.tactic_for(tid),
                                     "state": "none", "rules": [], "samples": samples.get(tid, 0)}
            cell["rules"].append({"id": rule["id"], "title": rule["title"], "health": health})
            if _RANK[health] > _RANK[cell["state"]]:
                cell["state"] = health

    totals = {k: 0 for k in _RANK}
    for cell in cells.values():
        totals[cell["state"]] += 1

    tactic_names = dict(attack.tactics())
    tactics = []
    for key in [k for k, _ in attack.tactics()] + ["other"]:
        members = sorted((c for c in cells.values() if c["tactic"] == key), key=lambda c: c["id"])
        if members:
            tactics.append({"id": key, "name": tactic_names.get(key, "Other"), "techniques": members})

    # The gaps worth working first: a sample attack exists and nothing verified detects it.
    gaps = sorted(
        (c for c in cells.values() if c["samples"] and c["state"] != "verified"),
        key=lambda c: (_RANK[c["state"]], -c["samples"], c["id"]),
    )
    return {
        "attack_version": attack.attack_version(), "totals": totals,
        "technique_count": len(cells), "tactics": tactics,
        "gaps": [{"id": c["id"], "name": c["name"], "state": c["state"], "samples": c["samples"]}
                 for c in gaps],
    }


_NAV_COLOR = {"verified": "#3E7A5A", "noisy": "#B08814", "failing": "#9C2B1B", "unproven": "#B4A788"}


def navigator_layer(coverage: dict, name: str = "FireWatch detection coverage") -> dict:
    """An ATT&CK Navigator layer of the coverage map (import it at
    mitre-attack.github.io/attack-navigator)."""
    techs = []
    for tactic in coverage["tactics"]:
        for c in tactic["techniques"]:
            if c["state"] == "none":
                continue
            techs.append({
                "techniqueID": c["id"], "color": _NAV_COLOR[c["state"]],
                "comment": f"{c['state']}: " + "; ".join(r["title"] for r in c["rules"])[:400],
                "metadata": [{"name": "result", "value": c["state"]}],
                "enabled": True,
            })
    return {
        "name": name[:120], "domain": "enterprise-attack",
        "versions": {"attack": attack.attack_version().split(".")[0], "layer": "4.5", "navigator": "5.1.0"},
        "description": "Detection coverage exported from FireWatch.",
        "metadata": [{"name": "generator", "value": "FireWatch"},
                     {"name": "schema", "value": "moosearsenal-layer/1"}],
        "techniques": techs,
        "legendItems": [{"label": k, "color": v} for k, v in _NAV_COLOR.items()],
    }
