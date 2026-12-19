from pathlib import Path

import pytest

from firewatch import attack, coverage
from firewatch.fixtures import FixtureError, builtin, check_technique, clean_fields
from firewatch.sigma import SigmaError, parse_rule
from firewatch.testing import run_rule

SEED_RULES = sorted((Path(attack.SEED_FILE).parent / "rules").glob("*.yml"))


def fx(fid, verdict, technique, **fields):
    return {"id": fid, "title": fid, "verdict": verdict, "technique": technique,
            "also_techniques": [], "fields": fields}


RULE = parse_rule("title: r\ntags: [attack.t1105]\ndetection:\n  s:\n    A: '1'\n  condition: s\n")


def test_builtin_fixtures_are_well_formed():
    all_ = builtin()
    assert len(all_) == 109
    for f in all_.values():
        assert f["verdict"] in ("true_positive", "false_positive", "benign_true_positive")
        assert attack.TECHNIQUE_RE.match(f["technique"])
        assert f["technique"] in attack.techniques()
        assert f["fields"] and all(isinstance(v, str) for v in f["fields"].values())


def test_every_technique_has_a_known_tactic():
    known = {k for k, _ in attack.tactics()}
    assert all(t["tactic"] in known for t in attack.techniques().values())


@pytest.mark.parametrize("path", SEED_RULES, ids=lambda p: p.stem)
def test_starter_rules_parse_run_and_carry_a_technique(path):
    rule = parse_rule(path.read_text(encoding="utf-8"))
    assert rule.techniques and all(t in attack.techniques() for t in rule.techniques)
    assert rule.rule_id and rule.description
    run = run_rule(rule, builtin().values())
    assert run["tested"] == 109
    assert run["counts"]["hit"] + run["counts"]["benign"] + run["counts"]["noise"] >= 1


def test_starter_pack_health_is_as_documented():
    health = {}
    for path in SEED_RULES:
        rule = parse_rule(path.read_text(encoding="utf-8"))
        health[path.stem] = run_rule(rule, builtin().values())["health"]
    assert len(health) == 25
    noisy = sorted(k for k, v in health.items() if v == "noisy")
    assert noisy == ["kerberoast_rc4_tickets", "procdump_full_dump"]
    assert all(v == "verified" for k, v in health.items() if k not in noisy)


def test_starter_rule_ids_are_unique():
    ids = [parse_rule(p.read_text(encoding="utf-8")).rule_id for p in SEED_RULES]
    assert len(set(ids)) == len(ids)


def test_outcomes():
    run = run_rule(RULE, [
        fx("hit", "true_positive", "T1105", A="1"),
        fx("other", "true_positive", "T1059", A="1"),
        fx("benign", "benign_true_positive", "T1105", A="1"),
        fx("noise", "false_positive", "T1105", A="1"),
        fx("miss", "true_positive", "T1105", A="2"),
        fx("quiet-fp", "false_positive", "T1105", A="2"),
        fx("unrelated", "true_positive", "T1059", A="2"),
    ])
    assert {r["fixture_id"]: r["outcome"] for r in run["results"]} == {
        "hit": "hit", "other": "other", "benign": "benign", "noise": "noise", "miss": "miss"}
    assert run["counts"] == {"hit": 1, "other": 1, "benign": 1, "noise": 1, "miss": 1}
    assert run["tested"] == 7
    assert run["health"] == "noisy"


@pytest.mark.parametrize("fixtures,pins,health", [
    ([fx("a", "true_positive", "T1105", A="1")], {}, "verified"),
    ([fx("a", "benign_true_positive", "T1105", A="1")], {}, "verified"),
    ([fx("a", "true_positive", "T1059", A="1")], {}, "unproven"),
    ([fx("a", "benign_true_positive", "T1059", A="1")], {}, "unproven"),
    ([fx("a", "true_positive", "T1105", A="2")], {}, "unproven"),
    ([], {}, "unproven"),
    ([fx("a", "true_positive", "T1105", A="1"), fx("b", "false_positive", "T1059", A="1")], {}, "noisy"),
    ([fx("a", "true_positive", "T1105", A="1")], {"a": "quiet"}, "failing"),
    ([fx("a", "true_positive", "T1105", A="1"), fx("b", "true_positive", "T1105", A="2")],
     {"b": "fire"}, "failing"),
    ([fx("a", "true_positive", "T1105", A="1"), fx("b", "false_positive", "T1105", A="2")],
     {"a": "fire", "b": "quiet"}, "verified"),
])
def test_health(fixtures, pins, health):
    assert run_rule(RULE, fixtures, pins)["health"] == health


def test_also_techniques_count_as_relevant():
    f = fx("a", "true_positive", "T1059", A="1")
    f["also_techniques"] = ["T1105"]
    assert run_rule(RULE, [f])["counts"]["hit"] == 1


def test_pinned_quiet_sample_is_listed_and_stale_pins_reported():
    run = run_rule(RULE, [fx("a", "false_positive", "T1105", A="2")], {"a": "quiet", "gone": "fire"})
    assert run["results"][0]["pin_ok"] is True and run["results"][0]["outcome"] is None
    assert run["stale_pins"] == ["gone"]


def test_run_budget_is_enforced():
    with pytest.raises(SigmaError, match="too long"):
        run_rule(RULE, [fx(str(i), "true_positive", "T1105", A="1") for i in range(50)],
                 budget_seconds=-1)


def test_coverage_states_totals_and_gaps():
    rules = [
        {"id": "1", "title": "v", "enabled": True, "techniques": ["T1105"], "health": "verified"},
        {"id": "2", "title": "n", "enabled": True, "techniques": ["T1105", "T1490"], "health": "noisy"},
        {"id": "3", "title": "off", "enabled": False, "techniques": ["T1486"], "health": "verified"},
        {"id": "4", "title": "new", "enabled": True, "techniques": ["T1059.001"], "health": None},
        {"id": "5", "title": "odd", "enabled": True, "techniques": ["T9999"], "health": "verified"},
    ]
    cov = coverage.build(rules, builtin().values())
    cells = {c["id"]: c for t in cov["tactics"] for c in t["techniques"]}
    assert cells["T1105"]["state"] == "verified" and len(cells["T1105"]["rules"]) == 2
    assert cells["T1490"]["state"] == "noisy"
    assert cells["T1486"]["state"] == "none"            # disabled rules do not count
    assert cells["T1059.001"]["state"] == "unproven"    # never tested
    assert cells["T9999"]["tactic"] == "other"
    assert sum(cov["totals"].values()) == cov["technique_count"] == len(attack.techniques()) + 1
    gap_ids = [g["id"] for g in cov["gaps"]]
    assert "T1486" in gap_ids and "T1490" in gap_ids and "T1105" not in gap_ids
    assert all(g["samples"] > 0 for g in cov["gaps"])
    states = [g["state"] for g in cov["gaps"]]
    assert states == sorted(states, key=lambda s: ["none", "unproven", "failing", "noisy"].index(s))


def test_navigator_layer_lists_only_covered_techniques():
    rules = [{"id": "1", "title": "v", "enabled": True, "techniques": ["T1105"], "health": "verified"}]
    layer = coverage.navigator_layer(coverage.build(rules, builtin().values()))
    assert layer["domain"] == "enterprise-attack"
    assert [t["techniqueID"] for t in layer["techniques"]] == ["T1105"]


def test_clean_fields_validation():
    assert clean_fields({" A ": 1, "B": None, "C": True}) == {"A": "1", "B": "", "C": "true"}
    for bad in ({}, [], {"a": {"b": 1}}, {"": "x"}, {"a": "x" * 9000},
                {f"f{i}": "x" for i in range(100)}):
        with pytest.raises(FixtureError):
            clean_fields(bad)


def test_check_technique():
    assert check_technique(" t1059.001 ") == "T1059.001"
    assert check_technique("") == ""
    with pytest.raises(FixtureError):
        check_technique("1059")
