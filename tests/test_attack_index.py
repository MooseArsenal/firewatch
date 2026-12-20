"""The live ATT&CK index: reducing a STIX bundle, the snapshot, and fetch guards."""
import json

import pytest

from firewatch import attack, attack_index, fixtures
from firewatch.sigma import parse_rule
from pathlib import Path


def _tech(stix, tid, name, phases, **extra):
    return {"type": "attack-pattern", "id": stix, "name": name,
            "x_mitre_domains": ["enterprise-attack"],
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
            "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": p} for p in phases],
            **extra}


def _bundle(n=120):
    objs = [
        {"type": "x-mitre-collection", "x_mitre_version": "99.1"},
        {"type": "x-mitre-tactic", "id": "tac-b", "name": "Execution", "x_mitre_shortname": "execution",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002"}]},
        {"type": "x-mitre-tactic", "id": "tac-a", "name": "Initial Access", "x_mitre_shortname": "initial-access",
         "external_references": [{"source_name": "mitre-attack", "external_id": "TA0001"}]},
        {"type": "x-mitre-matrix", "tactic_refs": ["tac-a", "tac-b"]},
        _tech("ap-old", "T9001", "Old name", ["execution"], revoked=True),
        _tech("ap-new", "T9002", "New name", ["execution", "initial-access"]),
        _tech("ap-dep", "T9003", "Retired", ["execution"], x_mitre_deprecated=True),
        _tech("ap-bad", "<script>", "Bad id", ["execution"]),
        {"type": "relationship", "relationship_type": "revoked-by", "source_ref": "ap-old", "target_ref": "ap-new"},
        "not an object",
    ]
    objs += [_tech(f"ap-{i}", f"T8{i:03d}", f"Filler {i}", ["execution"]) for i in range(n)]
    return {"type": "bundle", "objects": objs}


def test_reduce_bundle_keeps_order_replacements_and_drops_bad_ids():
    idx = attack_index.validate_index(attack_index.reduce_bundle(_bundle()))
    assert idx["attack_version"] == "99.1"
    assert [t["shortname"] for t in idx["tactics"]] == ["initial-access", "execution"]
    assert idx["techniques"]["T9001"] == {"name": "Old name", "tactics": ["execution"],
                                          "revoked": True, "revoked_by": "T9002"}
    assert idx["techniques"]["T9003"]["deprecated"] is True
    assert "<script>" not in idx["techniques"]


@pytest.mark.parametrize("bad", [None, [], {"objects": "x"}, {"objects": []}])
def test_reduce_bundle_rejects_junk(bad):
    with pytest.raises(ValueError):
        attack_index.reduce_bundle(bad)


def test_validate_index_rejects_malformed_entries():
    good = attack_index.reduce_bundle(_bundle())
    for breaker in (
        lambda d: d["techniques"].__setitem__("T1", {"name": "x", "tactics": []}),
        lambda d: d["techniques"]["T9002"].__setitem__("tactics", ["<b>"]),
        lambda d: d["techniques"]["T9001"].__setitem__("revoked_by", "javascript:1"),
        lambda d: d.__setitem__("attack_version", "v1; drop"),
        lambda d: d["tactics"].append({"shortname": "UPPER", "name": "x"}),
    ):
        broken = json.loads(json.dumps(good))
        breaker(broken)
        with pytest.raises(ValueError):
            attack_index.validate_index(broken)


@pytest.mark.parametrize("url", [
    "http://raw.githubusercontent.com/mitre-attack/x.json",
    "https://example.com/enterprise-attack.json",
    "https://raw.githubusercontent.com.evil.test/x.json",
    "file:///etc/passwd",
])
def test_fetch_refuses_other_hosts_and_schemes(url):
    with pytest.raises(ValueError):
        attack_index.fetch_bundle(url)


def test_offline_switch_stops_refresh(tmp_path, monkeypatch):
    monkeypatch.setenv("FIREWATCH_ATTACK_OFFLINE", "1")
    monkeypatch.setattr(attack_index, "fetch_bundle", lambda *a, **k: pytest.fail("fetched while offline"))
    attack_index.use_cache(tmp_path / "attack_index.json")
    try:
        assert attack_index.refresh(force=True) is False
        assert attack_index.refresh_in_background() is None
    finally:
        attack_index.use_cache(None)


def test_refresh_installs_a_newer_list_and_survives_a_failed_fetch(tmp_path, monkeypatch):
    monkeypatch.delenv("FIREWATCH_ATTACK_OFFLINE")
    cache = tmp_path / "attack_index.json"
    attack_index.use_cache(cache)
    try:
        monkeypatch.setattr(attack_index, "fetch_bundle", lambda *a, **k: (_ for _ in ()).throw(OSError("down")))
        assert attack_index.refresh(force=True) is False and not cache.exists()
        before = attack.attack_version()

        monkeypatch.setattr(attack_index, "fetch_bundle", lambda *a, **k: _bundle())
        assert attack_index.refresh(force=True) is True
        assert attack.attack_version() == "99.1" != before
        assert attack.current_id("T9001") == "T9002"
        assert "T9003" not in attack.techniques() and "T9002" in attack.techniques()
        assert attack_index.refresh() is False  # fresh cache: no second fetch
    finally:
        attack_index.use_cache(None)
        attack.techniques.cache_clear()


def test_an_older_or_corrupt_cache_is_ignored(tmp_path, monkeypatch):
    monkeypatch.delenv("FIREWATCH_ATTACK_OFFLINE")
    cache = tmp_path / "attack_index.json"
    try:
        cache.write_text("{not json", encoding="utf-8")
        attack_index.use_cache(cache)
        snapshot_version = attack_index.load()["attack_version"]
        old = attack_index.reduce_bundle(_bundle())
        old["attack_version"] = "1.0"
        cache.write_text(json.dumps(old), encoding="utf-8")
        attack_index.use_cache(cache)
        assert attack_index.load()["attack_version"] == snapshot_version
    finally:
        attack_index.use_cache(None)
        attack.techniques.cache_clear()


def test_snapshot_has_current_tactics_and_follows_replacements():
    names = dict(attack.tactics())
    assert "stealth" in names and "defense-impairment" in names and "defense-evasion" not in names
    assert attack.current_id("T1562.001") == "T1685"
    assert attack.current_id("T1105") == "T1105"
    assert attack.current_id("T0000") == "T0000"
    assert attack.technique_name("T1003.001") == "OS Credential Dumping: LSASS Memory"
    assert len(attack.techniques()) > 600


def test_nothing_bundled_uses_a_replaced_or_unknown_technique():
    """Samples and starter rules must use ids ATT&CK uses today."""
    live = attack.techniques()
    used = {f["technique"] for f in fixtures.builtin().values()}
    for f in fixtures.builtin().values():
        used.update(f.get("also_techniques") or [])
    for path in sorted((Path(attack.SEED_FILE).parent / "rules").glob("*.yml")):
        used.update(parse_rule(path.read_text(encoding="utf-8")).techniques)
    stale = sorted(t for t in used - {""} if t not in live)
    assert not stale, f"replaced or unknown technique ids: {stale}"
