"""ATT&CK reference data used for the coverage map.

Technique IDs and names come from the bundled seed file (exported from the
Garrison triage drill, which tracks a pinned ATT&CK release). Each technique is
placed under ONE primary tactic so the map is a simple grid; ATT&CK itself lists
several tactics for some techniques. This is a display grouping, not a claim
about the framework.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

SEED_FILE = Path(__file__).resolve().parent / "seed" / "garrison.json"

TACTICS: list[tuple[str, str]] = [
    ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"),
    ("execution", "Execution"),
    ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"),
    ("stealth", "Stealth"),
    ("defense-impairment", "Defense Impairment"),
    ("credential-access", "Credential Access"),
    ("discovery", "Discovery"),
    ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"),
    ("command-and-control", "Command and Control"),
    ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
]

_BY_TACTIC = {
    "resource-development": "T1583 T1586",
    "initial-access": "T1078 T1133 T1189 T1190 T1566",
    "execution": "T1047 T1059 T1203 T1204 T1569 T1609 T1610",
    "persistence": "T1053 T1098 T1136 T1176 T1505 T1543 T1546 T1547",
    "privilege-escalation": "T1134 T1548 T1611",
    # ATT&CK replaced Defense Evasion with Stealth (TA0005) and Defense
    # Impairment (TA0112). Placements checked against attack.mitre.org, Dec 2026.
    "stealth": "T1027 T1036 T1055 T1140 T1197 T1218 T1535 T1564 T1574 T1684",
    "defense-impairment": "T1112 T1207 T1484 T1553 T1578 T1685 T1686",
    "credential-access": ("T1003 T1040 T1110 T1111 T1528 T1539 T1552 T1555 T1556 T1558 "
                          "T1606 T1621"),
    "discovery": "T1012 T1018 T1046 T1069 T1087 T1135 T1482 T1613 T1619",
    "lateral-movement": "T1021 T1210 T1534 T1550 T1563",
    "collection": "T1114 T1530 T1560",
    "command-and-control": "T1008 T1071 T1090 T1095 T1102 T1105 T1219 T1568 T1571 T1572 T1573",
    "exfiltration": "T1020 T1030 T1041 T1048 T1537 T1567",
    "impact": "T1485 T1486 T1490 T1491 T1496 T1531",
}
_PARENT_TACTIC = {tid: tactic for tactic, ids in _BY_TACTIC.items() for tid in ids.split()}

TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def tactic_for(technique_id: str) -> str:
    return _PARENT_TACTIC.get(technique_id.split(".")[0], "other")


@lru_cache(maxsize=1)
def _seed() -> dict:
    with SEED_FILE.open(encoding="utf-8") as fh:
        return json.load(fh)


def attack_version() -> str:
    return str(_seed().get("attack_version", ""))


@lru_cache(maxsize=1)
def techniques() -> dict[str, dict]:
    """technique id -> {id, name, tactic}"""
    return {
        tid: {"id": tid, "name": name, "tactic": tactic_for(tid)}
        for tid, name in sorted(_seed()["attack"].items())
    }


def technique_name(technique_id: str) -> str:
    t = techniques().get(technique_id)
    return t["name"] if t else ""
