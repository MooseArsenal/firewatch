"""Importing an ATT&CK Navigator layer from Siege Tower, Gauntlet or elsewhere."""
import json

import pytest

from firewatch.exercises import ExerciseError, parse_layer

from test_server import make_user, second_org


def siege(techs):
    return {"name": "Acme external 2026", "domain": "enterprise-attack",
            "versions": {"attack": "14", "navigator": "4.9.1", "layer": "4.5"},
            "description": "Exported from Siege Tower. Engagement outcomes.",
            "techniques": [{"techniqueID": t, "score": 1, "comment": c, "enabled": True,
                            "metadata": [{"name": k, "value": v} for k, v in meta.items()]}
                           for t, c, meta in techs]}


def gauntlet(techs):
    return {"name": "Gauntlet \u2014 Q4 tabletop (detection)", "domain": "enterprise-attack",
            "metadata": [{"name": "generator", "value": "Gauntlet"}],
            "techniques": [{"techniqueID": t, "score": 50, "color": "#FF4D6D", "comment": c, "enabled": True}
                           for t, c in techs]}


def test_siege_tower_outcomes_are_read():
    out = parse_layer(siege([
        ("T1105", "pulled tooling", {"outcome": "succeeded", "operator": "kim"}),
        ("T1059.001", "", {"outcome": "blocked"}),
        ("T1003.001", "", {"outcome": "fell_back"}),
        ("T1021.002", "", {"outcome": "not_started"}),
        ("T1566.001", "", {"outcome": "attempted"}),
        ("T1486", "", {"finding": "F-3"}),
        ("T1490", "", {}),
    ]))
    assert out["source"] == "siegetower" and out["name"] == "Acme external 2026"
    got = {i["technique"]: i["status"] for i in out["items"]}
    assert got == {"T1105": "succeeded", "T1059.001": "stopped", "T1003.001": "succeeded",
                   "T1021.002": "planned", "T1566.001": "attempted", "T1486": "finding", "T1490": "listed"}
    assert [i["note"] for i in out["items"] if i["technique"] == "T1105"] == ["pulled tooling"]


def test_gauntlet_detection_counts_are_read():
    out = parse_layer(gauntlet([("T1105", "0/2 detected"), ("T1059.001", "1/2 detected"),
                                ("T1003.001", "3/3 detected"), ("T1486", "odd comment"), ("T1490", "0/0 detected")]))
    assert out["source"] == "gauntlet"
    assert {i["technique"]: i["status"] for i in out["items"]} == {
        "T1105": "missed", "T1059.001": "partial", "T1003.001": "detected", "T1486": "listed", "T1490": "listed"}


def test_any_other_layer_is_a_plain_list_and_untrusted_text_is_cleaned():
    out = parse_layer({"name": "  My\u202e layer\n<script>  ", "techniques": [
        {"techniqueID": "t1105", "comment": "x" * 900 + "\x00"},
        {"techniqueID": "T1105", "comment": "dup"},
        {"techniqueID": "T1059", "enabled": False},
        {"techniqueID": "../../etc/passwd"}, {"techniqueID": 7}, "junk", {"nope": 1},
        {"techniqueID": "T1486", "metadata": "not a list we expect".split()},
    ]})
    assert out["source"] == "navigator" and out["name"] == "My layer <script>"
    assert [i["technique"] for i in out["items"]] == ["T1105", "T1486"]
    assert len(out["items"][0]["note"]) == 300 and all(i["status"] == "listed" for i in out["items"])


def test_a_technique_listed_twice_keeps_the_most_serious_result():
    out = parse_layer(siege([("T1105", "a", {"outcome": "blocked"}), ("T1105", "b", {"outcome": "succeeded"})]))
    assert out["items"] == [{"technique": "T1105", "status": "succeeded", "note": "b"}]


@pytest.mark.parametrize("layer,needle", [
    ([], "not an ATT&CK Navigator layer"), ({"techniques": "x"}, "not an ATT&CK Navigator layer"),
    ({"name": "x"}, "not an ATT&CK Navigator layer"),
    ({"domain": "mobile-attack", "techniques": []}, "Enterprise"),
    ({"techniques": []}, "no enabled techniques"),
    ({"techniques": [{"techniqueID": "bad"}]}, "no enabled techniques"),
    ({"techniques": [{"techniqueID": "T1105"}] * 3001}, "more than 3000"),
])
def test_bad_layers_are_rejected(layer, needle):
    with pytest.raises(ExerciseError) as exc:
        parse_layer(layer)
    assert needle in str(exc.value)


def test_planned_and_renumbered_techniques():
    out = parse_layer(siege([("T1562.001", "", {"outcome": "planned"}), ("T1656", "", {"outcome": "succeeded"}),
                             ("T1070.001", "", {"outcome": "succeeded"}), ("T1685.005", "", {"outcome": "blocked"})]))
    got = {i["technique"]: i for i in out["items"]}
    assert got["T1685"]["status"] == "planned" and got["T1685"]["was"] == "T1562.001"
    assert got["T1684.001"]["was"] == "T1656"
    # old and new id for the same technique merge, keeping the more serious result
    assert got["T1685.005"]["status"] == "succeeded" and len(out["items"]) == 3


def test_parent_and_sub_technique_matches_are_reported_as_related():
    from firewatch.exercises import compare
    cell = lambda i, state, rules=(): {"id": i, "name": f"N {i}", "state": state, "samples": 1,  # noqa: E731
                                       "rules": [{"id": r, "title": r, "health": state} for r in rules]}
    cov = {"tactics": [{"techniques": [cell("T1059.001", "verified", ["ps"]), cell("T1059.003", "none"),
                                       cell("T1003", "verified", ["lsass"]), cell("T1003.001", "none"),
                                       cell("T1105", "noisy", ["n"]), cell("T1486", "none")]}]}
    items = [{"technique": t, "status": "succeeded", "note": ""} for t in
             ("T1059", "T1003.001", "T1059.003", "T1105", "T1486", "T1003")]
    out = compare(items, cov)
    rows = {r["technique"]: r for r in out["rows"]}
    assert rows["T1059"]["priority"] == "related" and rows["T1059"]["related"]["technique"] == "T1059.001"
    assert rows["T1059"]["name"] == "N T1059.001"            # parent not in the table: named from a child
    assert rows["T1003.001"]["priority"] == "related" and rows["T1003.001"]["related"]["technique"] == "T1003"
    assert rows["T1059.003"]["priority"] == "gap" and rows["T1059.003"]["related"] is None   # siblings do not count
    assert rows["T1105"]["priority"] == "gap" and rows["T1486"]["priority"] == "gap"
    assert rows["T1003"]["priority"] == "covered" and rows["T1003"]["related"] is None
    assert out["counts"] == {"gap": 3, "related": 2, "open": 0, "covered": 1}
    assert [r["priority"] for r in out["rows"]] == ["gap"] * 3 + ["related"] * 2 + ["covered"]


# ── through the API ──────────────────────────────────────────────

LAYER = siege([("T1105", "tooling pulled", {"outcome": "succeeded"}),      # starter rule: verified
               ("T1486", "", {"outcome": "succeeded"}),                    # no rule
               ("T1021.002", "", {"outcome": "blocked"}),
               ("T1999.001", "", {"outcome": "succeeded"})])               # not in the bundled list


def test_import_compare_and_delete(client, admin):
    r = client.post("/api/exercises", headers=admin, json={"layer": LAYER})
    assert r.status_code == 201
    brief = r.json()
    assert brief["name"] == "Acme external 2026" and brief["source"] == "siegetower" and brief["technique_count"] == 4
    eid = brief["id"]
    assert [e["id"] for e in client.get("/api/exercises", headers=admin).json()] == [eid]
    x = client.get(f"/api/exercises/{eid}", headers=admin).json()
    rows = {r["technique"]: r for r in x["rows"]}
    assert rows["T1105"]["priority"] == "covered" and rows["T1105"]["state"] == "verified" and rows["T1105"]["rules"]
    assert rows["T1105"]["name"] and rows["T1105"]["note"] == "tooling pulled"
    assert rows["T1999.001"]["priority"] == "gap" and rows["T1999.001"]["state"] == "none" and rows["T1999.001"]["name"] == ""
    assert x["counts"]["covered"] == 1 and sum(x["counts"].values()) == 4
    assert x["rows"][0]["priority"] == "gap" and x["rows"][-1]["priority"] == "covered"
    assert rows["T1021.002"]["priority"] in ("open", "covered")
    # Disabling the rule that covers T1105 turns it into a gap.
    rid = rows["T1105"]["rules"][0]["id"]
    assert client.patch(f"/api/rules/{rid}", headers=admin, json={"enabled": False}).status_code == 200
    x = client.get(f"/api/exercises/{eid}", headers=admin).json()
    assert {r["technique"]: r for r in x["rows"]}["T1105"]["priority"] == "gap"
    assert client.delete(f"/api/exercises/{eid}", headers=admin).status_code == 204
    assert client.get(f"/api/exercises/{eid}", headers=admin).status_code == 404
    audit = client.get("/api/audit", headers=admin).json()
    entry = [a for a in audit if a["action"] == "exercise_import"][0]
    assert entry["detail"] == "source=siegetower techniques=4" and "Acme" not in json.dumps(audit)


def test_name_override_and_default(client, admin):
    r = client.post("/api/exercises", headers=admin, json={"name": " Red team\u202e Q4 ", "layer": LAYER})
    assert r.json()["name"] == "Red team Q4"
    r = client.post("/api/exercises", headers=admin, json={"layer": {"techniques": [{"techniqueID": "T1105"}]}})
    assert r.json()["name"] == "Imported exercise" and r.json()["source"] == "navigator"


def test_roles_tenancy_and_validation(client, admin):
    assert client.get("/api/exercises").status_code == 401
    assert client.post("/api/exercises", json={"layer": LAYER}).status_code == 401
    viewer = make_user(client, admin, "view1", "viewer")
    assert client.post("/api/exercises", headers=viewer, json={"layer": LAYER}).status_code == 403
    eid = client.post("/api/exercises", headers=admin, json={"layer": LAYER}).json()["id"]
    assert client.get(f"/api/exercises/{eid}", headers=viewer).status_code == 200
    assert client.delete(f"/api/exercises/{eid}", headers=viewer).status_code == 403
    other, _ = second_org(client)
    assert client.get("/api/exercises", headers=other).json() == []
    assert client.get(f"/api/exercises/{eid}", headers=other).status_code == 404
    assert client.delete(f"/api/exercises/{eid}", headers=other).status_code == 404
    for bad in ({"layer": {"techniques": []}}, {"layer": {"x": 1}}, {"layer": []}, {}, {"layer": LAYER, "name": "x" * 300}):
        assert client.post("/api/exercises", headers=admin, json=bad).status_code == 422


def test_exercise_limit(client, admin, monkeypatch):
    from server import db
    monkeypatch.setattr(db, "MAX_EXERCISES_PER_ORG", 2)
    codes = [client.post("/api/exercises", headers=admin, json={"layer": LAYER}).status_code for _ in range(3)]
    assert codes == [201, 201, 409]


# ── The suite's layer contract (moosearsenal-layer/1) ────────────

def test_generator_and_result_metadata_win_over_older_heuristics():
    from firewatch import exercises
    layer = {"name": "x", "domain": "enterprise-attack", "description": "reworded by someone",
             "metadata": [{"name": "generator", "value": "Siege Tower"},
                          {"name": "schema", "value": "moosearsenal-layer/1"}],
             "techniques": [
                 {"techniqueID": "T1105", "metadata": [{"name": "result", "value": "succeeded"}]},
                 {"techniqueID": "T1059", "comment": "0/2 detected",
                  "metadata": [{"name": "result", "value": "detected"}]},
                 {"techniqueID": "T1003", "metadata": [{"name": "result", "value": "<b>nonsense</b>"}]},
             ]}
    out = exercises.parse_layer(layer)
    assert out["source"] == "siegetower"
    assert {i["technique"]: i["status"] for i in out["items"]} == {
        "T1105": "succeeded", "T1059": "detected", "T1003": "listed"}


def test_gauntlet_generator_with_result_needs_no_comment_parsing():
    from firewatch import exercises
    layer = {"domain": "enterprise-attack", "metadata": [{"name": "generator", "value": "Gauntlet"}],
             "techniques": [{"techniqueID": "T1110", "comment": "copy changed",
                             "metadata": [{"name": "result", "value": "missed"}]}]}
    out = exercises.parse_layer(layer)
    assert out["source"] == "gauntlet" and out["items"][0]["status"] == "missed"


def test_coverage_export_follows_the_contract():
    from firewatch import coverage
    cov = coverage.build([{"id": "r1", "title": "t", "enabled": True, "techniques": ["T1562.001"],
                           "health": "verified"}], [])
    layer = coverage.navigator_layer(cov)
    meta = {m["name"]: m["value"] for m in layer["metadata"]}
    assert meta == {"generator": "FireWatch", "schema": "moosearsenal-layer/1"}
    # A rule tagged with a replaced id is counted under the id ATT&CK uses now.
    assert [(t["techniqueID"], t["metadata"]) for t in layer["techniques"]] == [
        ("T1685", [{"name": "result", "value": "verified"}])]
