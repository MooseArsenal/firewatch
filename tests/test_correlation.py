"""Correlation rules (several events in time order) and multi-event samples."""
import pytest

from firewatch import fixtures
from firewatch.fixtures import FixtureError, clean_events
from firewatch.sigma import SigmaError, evaluate_sequence, parse_rule
from firewatch.testing import run_rule

from conftest import login  # noqa: F401  (fixtures)

BASE = """title: Failed logon
name: failed
id: aaaa
detection:
  s: {EventID: 4625}
  condition: s
---
title: Good logon
name: good
detection:
  s: {EventID: 4624}
  condition: s
---
"""


def corr(body: str, tags: str = "tags: [attack.t1110.003]\n") -> str:
    return BASE + "title: Correlated\n" + tags + "correlation:\n" + body


def ev(t, eid=4625, user="u1", ip="1.1.1.1", **extra):
    return (t, {"EventID": str(eid), "User": user, "Ip": ip, **extra})


def fires(rule_text, events):
    return evaluate_sequence(parse_rule(rule_text), events)[0]


# ── event_count ──────────────────────────────────────────────────

EC = corr("  type: event_count\n  rules: [failed]\n  group-by: [Ip]\n  timespan: 1m\n  condition: {gte: 3}\n")


def test_event_count_needs_enough_events_in_the_window():
    assert fires(EC, [ev(0), ev(10), ev(20)])
    assert not fires(EC, [ev(0), ev(10)])
    assert not fires(EC, [ev(0), ev(50), ev(100)])          # never three within 60 s
    assert fires(EC, [ev(0), ev(100), ev(110), ev(120)])    # a later window qualifies
    assert fires(EC, [ev(0), ev(30), ev(60)])               # the window edge is inclusive


def test_event_count_groups_and_ignores_other_events():
    assert not fires(EC, [ev(0, ip="a"), ev(1, ip="b"), ev(2, ip="c")])
    assert fires(EC, [ev(0, ip="A"), ev(1, ip="a"), ev(2, ip="a")])      # group values ignore case
    assert not fires(EC, [ev(0), ev(1), ev(2, eid=4624)])                # only the named rule counts
    assert not fires(EC, [(0, {"EventID": "4625"}), (1, {"EventID": "4625"}), (2, {"EventID": "4625"})])  # no group field
    assert fires(EC, [ev(2), ev(0), ev(1)])                              # order given does not matter


def test_no_group_by_counts_everything_together():
    rule = corr("  type: event_count\n  rules: [failed]\n  timespan: 10s\n  condition: {gte: 2}\n")
    assert fires(rule, [ev(0, ip="a"), ev(5, ip="b")])


def test_range_and_exact_conditions():
    between = corr("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: 2, lte: 3}\n")
    assert fires(between, [ev(0), ev(1)]) and fires(between, [ev(0), ev(1), ev(2)])
    exact = corr("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {eq: 2}\n")
    assert fires(exact, [ev(0), ev(1)]) and not fires(exact, [ev(0)])


# ── value_count ──────────────────────────────────────────────────

VC = corr("  type: value_count\n  rules: [failed]\n  group-by: [Ip]\n  timespan: 5m\n"
          "  condition: {field: User, gte: 3}\n")


def test_value_count_counts_distinct_values():
    assert fires(VC, [ev(0, user="a"), ev(1, user="b"), ev(2, user="c")])
    assert not fires(VC, [ev(i, user="same") for i in range(20)])
    assert not fires(VC, [ev(0, user="a"), ev(1, user="A"), ev(2, user="b")])


# ── temporal ─────────────────────────────────────────────────────

def test_temporal_needs_every_rule_in_the_window_in_any_order():
    rule = corr("  type: temporal\n  rules: [failed, good]\n  group-by: [User]\n  timespan: 1m\n")
    assert fires(rule, [ev(0), ev(5, eid=4624)]) and fires(rule, [ev(0, eid=4624), ev(5)])
    assert not fires(rule, [ev(0), ev(5)])
    assert not fires(rule, [ev(0), ev(500, eid=4624)])
    assert not fires(rule, [ev(0, user="a"), ev(5, eid=4624, user="b")])


def test_temporal_ordered_needs_the_listed_order():
    rule = corr("  type: temporal_ordered\n  rules: [failed, good]\n  group-by: [User]\n  timespan: 1m\n")
    assert fires(rule, [ev(0), ev(1), ev(5, eid=4624)])
    assert not fires(rule, [ev(0, eid=4624), ev(5)])
    assert fires(rule, [ev(0, eid=4624), ev(5), ev(9, eid=4624)])


def test_matched_names_the_base_rules_that_fired():
    rule = parse_rule(corr("  type: temporal\n  rules: [failed, good]\n  timespan: 1m\n"))
    assert evaluate_sequence(rule, [ev(0)]) == (False, ["failed"])


# ── parsing ──────────────────────────────────────────────────────

def test_summary_and_techniques():
    r = parse_rule(VC)
    s = r.summary()
    assert r.techniques == ["T1110.003"] and s["correlation"]["type"] == "value_count"
    assert s["correlation"]["timespan_seconds"] == 300 and s["selections"] == ["failed"]
    assert "distinct User gte 3 by Ip within 5m" in s["condition"]


def test_techniques_fall_back_to_the_base_rules():
    text = BASE.replace("name: failed\n", "name: failed\ntags: [attack.t1110.001]\n") + \
        "title: C\ncorrelation:\n  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: 2}\n"
    assert parse_rule(text).techniques == ["T1110.001"]


def test_rules_can_be_referenced_by_id():
    assert fires(corr("  type: event_count\n  rules: [aaaa]\n  timespan: 1m\n  condition: {gte: 1}\n"), [ev(0)])


@pytest.mark.parametrize("body,needle", [
    ("  type: sum\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: 1}\n", "type must be one of"),
    ("  type: event_count\n  rules: [nope]\n  timespan: 1m\n  condition: {gte: 1}\n", "not the name or id"),
    ("  type: event_count\n  rules: [failed, failed]\n  timespan: 1m\n  condition: {gte: 1}\n", "twice"),
    ("  type: event_count\n  timespan: 1m\n  condition: {gte: 1}\n", "at least one rule"),
    ("  type: event_count\n  rules: [failed]\n  timespan: soon\n  condition: {gte: 1}\n", "timespan"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 90d\n  condition: {gte: 1}\n", "30 days"),
    ("  type: event_count\n  rules: [failed]\n  condition: {gte: 1}\n", "timespan"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n", "condition"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: many}\n", "whole number"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: true}\n", "whole number"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {about: 3}\n", "unknown correlation condition"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {field: User, gte: 3}\n", "only used by value_count"),
    ("  type: value_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: 3}\n", "condition.field"),
    ("  type: temporal\n  rules: [failed]\n  timespan: 1m\n", "at least two rules"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: 1}\n  aliases: {x: {}}\n", "aliases"),
    ("  type: event_count\n  rules: [failed]\n  timespan: 1m\n  condition: {gte: 1}\n  window: 3\n", "unknown correlation key"),
    ("  type: event_count\n  rules: [failed]\n  group-by: [a, b, c, d, e, f]\n  timespan: 1m\n  condition: {gte: 1}\n", "too many"),
])
def test_bad_correlations_are_rejected_with_a_reason(body, needle):
    with pytest.raises(SigmaError) as exc:
        parse_rule(corr(body))
    assert needle in str(exc.value)


@pytest.mark.parametrize("text,needle", [
    ("title: C\ncorrelation:\n  type: event_count\n  rules: [x]\n  timespan: 1m\n  condition: {gte: 1}\n", "same file"),
    (BASE.replace("name: good\n", "") + "title: C\ncorrelation: {type: event_count, rules: [failed], timespan: 1m, condition: {gte: 1}}\n", "needs a name"),
    (BASE.replace("name: good", "name: failed") + "title: C\ncorrelation: {type: event_count, rules: [failed], timespan: 1m, condition: {gte: 1}}\n", "are named"),
    (BASE + "title: C\ncorrelation: {type: event_count, rules: [failed], timespan: 1m, condition: {gte: 1}}\n---\ntitle: D\ncorrelation: {}\n", "only one correlation"),
    (BASE + "title: C\ndetection: {s: {A: 1}, condition: s}\ncorrelation: {type: event_count, rules: [failed], timespan: 1m, condition: {gte: 1}}\n", "cannot also have a detection"),
    (BASE.replace("name: good", "name: bad name!") + "title: C\ncorrelation: {}\n", "name may use"),
    (BASE + "title: C\ncorrelation: [1]\n", "must be a mapping"),
    ("title: x\ndetection:\n  s: {A: 1}\n  condition: s | count() by B > 3\n", "correlation document"),
    ("\n---\n".join(f"title: r{i}\nname: r{i}\ndetection: {{s: {{A: 1}}, condition: s}}" for i in range(7))
     + "\n---\ntitle: C\ncorrelation: {type: event_count, rules: [r0], timespan: 1m, condition: {gte: 1}}\n", "at most 6"),
])
def test_bad_files_are_rejected_with_a_reason(text, needle):
    with pytest.raises(SigmaError) as exc:
        parse_rule(text)
    assert needle in str(exc.value)


def test_a_plain_rule_fires_on_any_event_of_a_sequence():
    rule = parse_rule("title: t\ndetection:\n  s: {EventID: 4624}\n  condition: s\n")
    assert evaluate_sequence(rule, [ev(0), ev(1, eid=4624)]) == (True, ["s"])
    assert evaluate_sequence(rule, [ev(0), ev(1)]) == (False, [])


# ── multi-event samples ──────────────────────────────────────────

def test_clean_events_reads_timestamps_and_offsets():
    out = clean_events([{"@timestamp": "2026-03-12T09:14:10Z", "a": 1},
                        {"@timestamp": "2026-03-12T09:14:05Z", "a": 2}])
    assert [e["t"] for e in out] == [0, 5.0] and out[0]["fields"]["a"] == "2"
    out = clean_events([{"_offset": 0, "a": "x"}, {"_offset": 2.5, "a": "y"}])
    assert out[1] == {"t": 2.5, "fields": {"a": "y"}}
    out = clean_events([{"UtcTime": "2026-03-12 09:14:05.123", "a": 1}, {"utctime": "2026-03-12 09:14:06.123", "a": 1}])
    assert out[1]["t"] == 1.0


@pytest.mark.parametrize("raw,needle", [
    ({"a": 1}, "list of at least two"), ([{"_offset": 0, "a": 1}], "at least two"),
    ([{"_offset": 0, "a": 1}, "x"], "not a JSON object"),
    ([{"_offset": 0, "a": 1}, {"a": 1}], "has no time"),
    ([{"_offset": 0, "a": 1}, {"_offset": -1, "a": 1}], "zero or more"),
    ([{"_offset": 0, "a": 1}, {"_offset": True, "a": 1}], "number of seconds"),
    ([{"_offset": 0, "a": 1}, {"_offset": float("nan"), "a": 1}], "number of seconds"),
    ([{"timestamp": "yesterday", "a": 1}, {"_offset": 1, "a": 1}], "could not read the time"),
    ([{"_offset": 0, "a": 1}, {"_offset": 40 * 86400, "a": 1}], "31 days"),
    ([{"_offset": i, "a": 1} for i in range(201)], "at most 200"),
    ([{"_offset": 0, "a": {"b": 1}}, {"_offset": 1, "a": 1}], "nested"),
    ([{"_offset": i, "a": "x" * 7000} for i in range(40)], "too large"),
    ([{"_offset": 0}, {"_offset": 1, "a": 1}], "at least one field"),
])
def test_bad_event_lists_are_rejected(raw, needle):
    with pytest.raises(FixtureError) as exc:
        clean_events(raw)
    assert needle in str(exc.value)


def test_starter_correlation_rules_on_the_bundled_sequences():
    fx = list(fixtures.builtin().values())
    assert len(fx) == 109 and sum(1 for f in fx if f.get("events")) == 4
    spray = run_rule(parse_rule(open("firewatch/seed/rules/password_spray_many_accounts.yml", encoding="utf-8").read()), fx)
    got = {r["fixture_id"]: r["outcome"] for r in spray["results"]}
    assert got["seq-01"] == "hit" and got["seq-04"] == "benign" and "seq-02" not in got
    assert spray["health"] == "verified" and spray["counts"]["noise"] == 0
    naive = corr("  type: event_count\n  rules: [failed]\n  group-by: [IpAddress]\n  timespan: 5m\n  condition: {gte: 8}\n")
    run = run_rule(parse_rule(naive), fx)
    assert run["health"] == "noisy" and {r["fixture_id"] for r in run["results"] if r["outcome"] == "noise"} == {"seq-02"}
    brute = run_rule(parse_rule(open("firewatch/seed/rules/bruteforce_then_success.yml", encoding="utf-8").read()), fx)
    assert {r["fixture_id"] for r in brute["results"] if r["outcome"] == "hit"} == {"seq-03"}


# ── through the API ──────────────────────────────────────────────

def test_api_multi_event_sample_and_correlation_rule(client, admin):
    events = [{"_offset": i * 2, "EventID": 4625, "Ip": "9.9.9.9", "User": f"u{i}"} for i in range(6)]
    r = client.post("/api/fixtures", headers=admin, json={
        "title": "spray", "verdict": "true_positive", "technique": "T1110.003", "events": events})
    assert r.status_code == 201 and r.json()["events"] == 6
    fid = r.json()["id"]
    got = client.get(f"/api/fixtures/{fid}", headers=admin).json()
    assert len(got["events"]) == 6 and got["events"][5]["t"] == 10 and got["fields"]["User"] == "u0"
    assert "_offset" not in got["events"][0]["fields"]
    rule = corr("  type: value_count\n  rules: [failed]\n  group-by: [Ip]\n  timespan: 1m\n  condition: {field: User, gte: 5}\n")
    out = client.post("/api/rules/validate", headers=admin, json={"body": rule}).json()
    assert out["run"]["health"] == "verified"
    assert fid in [x["fixture_id"] for x in out["run"]["results"] if x["outcome"] == "hit"]
    made = client.post("/api/rules", headers=admin, json={"body": rule})
    assert made.status_code == 201 and made.json()["rule"]["techniques"] == ["T1110.003"]
    listed = [f for f in client.get("/api/fixtures", headers=admin).json() if f["id"] == "gar-01"][0]
    assert listed["events"] == 1


@pytest.mark.parametrize("body", [
    {"fields": {"a": "1"}, "events": [{"_offset": 0, "a": 1}, {"_offset": 1, "a": 1}]},
    {}, {"events": [{"a": 1}, {"a": 2}]}, {"events": "nope"}, {"events": [{"_offset": 0, "a": 1}]},
])
def test_api_rejects_bad_multi_event_samples(client, admin, body):
    r = client.post("/api/fixtures", headers=admin, json={"title": "x", "verdict": "true_positive", **body})
    assert r.status_code == 422
