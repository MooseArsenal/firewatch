import json

import pytest

from conftest import RULE, login

PW = "another-long-passphrase"


def make_user(client, admin, username, role):
    r = client.post("/api/users", headers=admin,
                    json={"username": username, "password": "temporary-pass-123", "role": role})
    assert r.status_code == 201, r.text
    h = login(client, username, "temporary-pass-123")
    r = client.post("/api/auth/change-password", headers=h,
                    json={"current_password": "temporary-pass-123", "new_password": PW})
    assert r.status_code == 200, r.text
    return h


def second_org(client, username="other-admin"):
    """A user in a different org, created directly in the database."""
    from server import db
    org = db.create_org("Other")
    db.create_user(org["id"], username, PW, role="admin")
    return login(client, username, PW), org["id"]


# ── auth ─────────────────────────────────────────────────────────

PROTECTED = [
    ("get", "/api/auth/me"), ("get", "/api/users"), ("get", "/api/audit"),
    ("get", "/api/bootstrap"), ("get", "/api/fixtures"), ("get", "/api/fixtures/gar-01"),
    ("get", "/api/rules"), ("get", "/api/rules/x"), ("get", "/api/rules/x/versions"),
    ("get", "/api/coverage"), ("get", "/api/coverage/navigator"),
    ("post", "/api/rules"), ("post", "/api/rules/validate"), ("post", "/api/rules/run-all"),
    ("post", "/api/rules/x/run"), ("put", "/api/rules/x"), ("patch", "/api/rules/x"),
    ("delete", "/api/rules/x"), ("put", "/api/rules/x/pins"), ("post", "/api/fixtures"),
    ("delete", "/api/fixtures/x"), ("post", "/api/users"), ("patch", "/api/users/x"),
    ("post", "/api/auth/logout"), ("post", "/api/auth/change-password"),
]


@pytest.mark.parametrize("method,path", PROTECTED)
def test_every_route_needs_a_token(client, method, path):
    assert getattr(client, method)(path).status_code == 401
    bad = {"Authorization": "Bearer not-a-real-token"}
    assert getattr(client, method)(path, headers=bad).status_code == 401


def test_health_is_public_and_says_little(client):
    r = client.get("/api/health")
    assert r.status_code == 200 and r.json() == {"status": "ok", "service": "firewatch"}


def test_api_docs_are_not_served(client):
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404


def test_login_logout(client):
    assert client.post("/api/auth/login",
                       json={"username": "admin", "password": "wrong-password-1"}).status_code == 401
    assert client.post("/api/auth/login",
                       json={"username": "nobody", "password": "wrong-password-1"}).status_code == 401
    h = login(client)
    assert client.get("/api/auth/me", headers=h).json()["role"] == "admin"
    assert client.post("/api/auth/logout", headers=h).status_code == 200
    assert client.get("/api/auth/me", headers=h).status_code == 401


def test_login_is_rate_limited(client):
    codes = [client.post("/api/auth/login",
                         json={"username": "admin", "password": "wrong-password-1"}).status_code
             for _ in range(12)]
    assert codes[:10] == [401] * 10 and codes[10:] == [429, 429]
    # The right password does not get through while locked out.
    assert client.post("/api/auth/login", json={
        "username": "ADMIN", "password": "correct-horse-battery"}).status_code == 429


def test_password_is_never_returned_and_tokens_are_stored_hashed(client, admin):
    dumped = json.dumps(client.get("/api/users", headers=admin).json())
    assert "password_hash" not in dumped and "pbkdf2" not in dumped
    import sqlite3, os
    rows = sqlite3.connect(os.environ["FIREWATCH_DB"]).execute(
        "SELECT token_hash FROM sessions").fetchall()
    token = admin["Authorization"][7:]
    assert rows and all(token not in r[0] and len(r[0]) == 64 for r in rows)


def test_new_user_must_change_password_before_anything_else(client, admin):
    client.post("/api/users", headers=admin,
                json={"username": "newbie", "password": "temporary-pass-123", "role": "engineer"})
    h = login(client, "newbie", "temporary-pass-123")
    assert client.get("/api/rules", headers=h).status_code == 403
    assert client.get("/api/auth/me", headers=h).json()["must_change_password"] is True
    assert client.post("/api/auth/change-password", headers=h, json={
        "current_password": "temporary-pass-123", "new_password": "short"}).status_code == 422
    assert client.post("/api/auth/change-password", headers=h, json={
        "current_password": "temporary-pass-123",
        "new_password": "temporary-pass-123"}).status_code == 400
    assert client.post("/api/auth/change-password", headers=h, json={
        "current_password": "temporary-pass-123", "new_password": PW}).status_code == 200
    assert client.get("/api/rules", headers=h).status_code == 200


def test_changing_password_ends_other_sessions(client, admin):
    other = login(client)
    r = client.post("/api/auth/change-password", headers=admin, json={
        "current_password": "correct-horse-battery", "new_password": PW})
    assert r.status_code == 200
    assert client.get("/api/auth/me", headers=admin).status_code == 200
    assert client.get("/api/auth/me", headers=other).status_code == 401


def test_generated_admin_password_must_be_changed(tmp_path, monkeypatch, capsys):
    import importlib, sys
    monkeypatch.setenv("FIREWATCH_DB", str(tmp_path / "gen.db"))
    monkeypatch.delenv("FIREWATCH_ADMIN_PASSWORD", raising=False)
    for name in [m for m in sys.modules if m == "server" or m.startswith("server.")]:
        del sys.modules[name]
    app_mod = importlib.import_module("server.app")
    from fastapi.testclient import TestClient
    with TestClient(app_mod.app) as c:
        out = capsys.readouterr().out
        password = out.split("password: ")[1].split()[0]
        h = login(c, "admin", password)
        assert c.get("/api/rules", headers=h).status_code == 403


# ── roles ────────────────────────────────────────────────────────

def test_viewer_can_read_but_not_change(client, admin):
    v = make_user(client, admin, "viewer1", "viewer")
    rid = client.get("/api/rules", headers=v).json()[0]["id"]
    assert client.get("/api/coverage", headers=v).status_code == 200
    assert client.get(f"/api/rules/{rid}", headers=v).status_code == 200
    assert client.post(f"/api/rules/{rid}/run", headers=v).status_code == 200
    for method, path, body in [
        ("post", "/api/rules", {"body": RULE}),
        ("post", "/api/rules/validate", {"body": RULE}),
        ("put", f"/api/rules/{rid}", {"body": RULE}),
        ("patch", f"/api/rules/{rid}", {"enabled": False}),
        ("delete", f"/api/rules/{rid}", None),
        ("put", f"/api/rules/{rid}/pins", {"fixture_id": "gar-01", "expect": "fire"}),
        ("post", "/api/rules/run-all", None),
        ("post", "/api/fixtures", {"title": "x", "verdict": "true_positive", "fields": {"a": "1"}}),
        ("delete", "/api/fixtures/cus-1", None),
        ("get", "/api/users", None), ("get", "/api/audit", None),
        ("post", "/api/users", {"username": "x", "password": PW}),
    ]:
        kwargs = {"json": body} if body is not None else {}
        assert getattr(client, method)(path, headers=v, **kwargs).status_code == 403, path


def test_viewer_run_does_not_overwrite_stored_result(client, admin):
    v = make_user(client, admin, "viewer1", "viewer")
    rid = client.get("/api/rules", headers=admin).json()[0]["id"]
    before = client.get(f"/api/rules/{rid}", headers=admin).json()["rule"]["last_tested_at"]
    client.post(f"/api/rules/{rid}/run", headers=v)
    assert client.get(f"/api/rules/{rid}", headers=admin).json()["rule"]["last_tested_at"] == before


def test_engineer_cannot_manage_users(client, admin):
    e = make_user(client, admin, "eng1", "engineer")
    assert client.get("/api/users", headers=e).status_code == 403
    assert client.post("/api/users", headers=e,
                       json={"username": "x", "password": PW, "role": "admin"}).status_code == 403
    assert client.post("/api/rules", headers=e, json={"body": RULE}).status_code == 201


def test_user_admin_rules(client, admin):
    e = make_user(client, admin, "eng1", "engineer")
    me = client.get("/api/auth/me", headers=admin).json()["id"]
    assert client.patch(f"/api/users/{me}", headers=admin,
                        json={"role": "viewer"}).status_code == 400   # last admin
    assert client.patch(f"/api/users/{me}", headers=admin,
                        json={"is_active": False}).status_code == 400
    assert client.post("/api/users", headers=admin,
                       json={"username": "ENG1", "password": PW}).status_code == 409
    assert client.post("/api/users", headers=admin,
                       json={"username": "bad name<", "password": PW}).status_code == 422
    assert client.post("/api/users", headers=admin,
                       json={"username": "x", "password": PW, "role": "owner"}).status_code == 422
    eid = [u for u in client.get("/api/users", headers=admin).json() if u["username"] == "eng1"][0]["id"]
    assert client.patch(f"/api/users/{eid}", headers=admin, json={"is_active": False}).status_code == 200
    assert client.get("/api/auth/me", headers=e).status_code == 401   # session ended
    assert client.post("/api/auth/login",
                       json={"username": "eng1", "password": PW}).status_code == 401


# ── tenancy ──────────────────────────────────────────────────────

def test_orgs_cannot_see_or_touch_each_other(client, admin):
    other, other_org = second_org(client)
    rid = client.post("/api/rules", headers=admin, json={"body": RULE}).json()["rule"]["id"]
    fid = client.post("/api/fixtures", headers=admin, json={
        "title": "mine", "verdict": "true_positive", "technique": "T1105",
        "fields": {"Image": "C:\\x\\certutil.exe", "CommandLine": "certutil -urlcache"}}).json()["id"]
    uid = client.get("/api/auth/me", headers=admin).json()["id"]

    assert client.get("/api/rules", headers=other).json() == []
    assert all(f["builtin"] for f in client.get("/api/fixtures", headers=other).json())
    for method, path, body in [
        ("get", f"/api/rules/{rid}", None), ("get", f"/api/rules/{rid}/versions", None),
        ("post", f"/api/rules/{rid}/run", None), ("put", f"/api/rules/{rid}", {"body": RULE}),
        ("patch", f"/api/rules/{rid}", {"enabled": False}), ("delete", f"/api/rules/{rid}", None),
        ("put", f"/api/rules/{rid}/pins", {"fixture_id": "gar-01", "expect": "fire"}),
        ("get", f"/api/fixtures/{fid}", None), ("delete", f"/api/fixtures/{fid}", None),
        ("patch", f"/api/users/{uid}", {"role": "viewer"}),
    ]:
        kwargs = {"json": body} if body is not None else {}
        assert getattr(client, method)(path, headers=other, **kwargs).status_code == 404, path

    # Another org's sample cannot be pinned to my rule either.
    mine_other = client.post("/api/rules", headers=other, json={"body": RULE}).json()["rule"]["id"]
    assert client.put(f"/api/rules/{mine_other}/pins", headers=other,
                      json={"fixture_id": fid, "expect": "fire"}).status_code == 404
    # ...and it is not used when the other org tests rules.
    run = client.post(f"/api/rules/{mine_other}/run", headers=other).json()["run"]
    assert fid not in [r["fixture_id"] for r in run["results"]] and run["tested"] == 105
    assert client.get("/api/users", headers=other).json()[0]["username"] == "other-admin"
    assert len(client.get("/api/users", headers=other).json()) == 1
    assert all(a["actor"] != "admin" for a in client.get("/api/audit", headers=other).json())
    # Still intact for the owner.
    assert client.get(f"/api/rules/{rid}", headers=admin).status_code == 200
    assert client.get(f"/api/fixtures/{fid}", headers=admin).status_code == 200


def test_new_org_from_bootstrap_gets_starter_pack(client, admin):
    rules = client.get("/api/rules", headers=admin).json()
    assert len(rules) == 23 and all(r["health"] for r in rules)
    assert "body" not in rules[0]


# ── rules ────────────────────────────────────────────────────────

def test_rule_lifecycle(client, admin):
    r = client.post("/api/rules/validate", headers=admin, json={"body": RULE})
    assert r.status_code == 200
    assert r.json()["rule"]["techniques"] == ["T1105"] and r.json()["run"]["health"] == "verified"
    n = len(client.get("/api/rules", headers=admin).json())

    r = client.post("/api/rules", headers=admin, json={"body": RULE, "note": "first"})
    rule = r.json()["rule"]
    rid = rule["id"]
    assert rule["version"] == 1 and rule["health"] == "verified" and rule["body"] == RULE
    assert len(client.get("/api/rules", headers=admin).json()) == n + 1

    worse = RULE.replace("CommandLine|contains: 'urlcache'", "CommandLine|contains: 'nothing-matches'")
    r = client.put(f"/api/rules/{rid}", headers=admin, json={"body": worse, "note": "tune", "version": 1})
    assert r.status_code == 200 and r.json()["rule"]["version"] == 2
    assert r.json()["rule"]["health"] == "unproven"
    # A stale editor cannot overwrite the newer save.
    assert client.put(f"/api/rules/{rid}", headers=admin,
                      json={"body": RULE, "version": 1}).status_code == 409

    versions = client.get(f"/api/rules/{rid}/versions", headers=admin).json()
    assert [(v["version"], v["note"], v["author_name"]) for v in versions] == [
        (2, "tune", "admin"), (1, "first", "admin")]
    assert versions[1]["body"] == RULE

    assert client.patch(f"/api/rules/{rid}", headers=admin, json={"enabled": False}).status_code == 200
    assert client.get(f"/api/rules/{rid}", headers=admin).json()["rule"]["enabled"] is False
    assert client.delete(f"/api/rules/{rid}", headers=admin).status_code == 204
    assert client.get(f"/api/rules/{rid}", headers=admin).status_code == 404
    assert client.get(f"/api/rules/{rid}/versions", headers=admin).status_code == 404


@pytest.mark.parametrize("body,needle", [
    ("title: [unclosed", "not valid YAML"),
    ("title: t\ndetection:\n  s: {A|re: '('}\n  condition: s\n", "invalid regular expression"),
    ("title: t\ndetection:\n  a: &x {F: 1}\n  b: *x\n  condition: a\n", "anchors"),
])
def test_bad_rules_get_a_422_with_the_reason(client, admin, body, needle):
    for path in ("/api/rules", "/api/rules/validate"):
        r = client.post(path, headers=admin, json={"body": body})
        assert r.status_code == 422 and needle in r.json()["detail"]


def test_slow_regex_rule_is_rejected_not_hung(client, admin):
    body = "title: t\ndetection:\n  s:\n    CommandLine|re: '(\\w+\\s?)+$'\n  condition: s\n"
    r = client.post("/api/rules", headers=admin, json={"body": body})
    # Either it completes within the limits or it is refused; it must not be saved slow.
    assert r.status_code in (201, 422)
    evil = "title: t\ndetection:\n  s:\n    CommandLine|re: '(.*a){25}'\n  condition: s\n"
    r = client.post("/api/rules/validate", headers=admin, json={"body": evil})
    assert r.status_code in (200, 422)


def test_oversized_bodies_are_refused(client, admin):
    big = "title: t\n# " + "x" * 40_000 + "\ndetection: {s: {A: 1}, condition: s}\n"
    assert client.post("/api/rules", headers=admin, json={"body": big}).status_code == 422
    assert client.post("/api/rules", headers=admin,
                       json={"body": "x" * 400_000}).status_code == 413


def test_pins_drive_health_and_validate_the_sample(client, admin):
    rid = client.post("/api/rules", headers=admin, json={"body": RULE}).json()["rule"]["id"]
    r = client.put(f"/api/rules/{rid}/pins", headers=admin, json={"fixture_id": "gar-09", "expect": "fire"})
    assert r.status_code == 200 and r.json()["run"]["health"] == "verified"
    r = client.put(f"/api/rules/{rid}/pins", headers=admin, json={"fixture_id": "gar-01", "expect": "fire"})
    assert r.json()["run"]["health"] == "failing"
    assert client.get(f"/api/rules/{rid}", headers=admin).json()["rule"]["health"] == "failing"
    r = client.put(f"/api/rules/{rid}/pins", headers=admin, json={"fixture_id": "gar-01", "expect": None})
    assert r.json()["run"]["health"] == "verified" and r.json()["pins"] == {"gar-09": "fire"}
    assert client.put(f"/api/rules/{rid}/pins", headers=admin,
                      json={"fixture_id": "nope", "expect": "fire"}).status_code == 404
    assert client.put(f"/api/rules/{rid}/pins", headers=admin,
                      json={"fixture_id": "gar-01", "expect": "maybe"}).status_code == 422
    assert client.put(f"/api/rules/{rid}/pins", headers=admin,
                      json={"fixture_id": "../x", "expect": "fire"}).status_code == 422


def test_run_all_retests_everything(client, admin):
    client.post("/api/fixtures", headers=admin, json={
        "title": "x", "verdict": "true_positive", "technique": "T1105", "fields": {"a": "1"}})
    assert all(r["health"] is None for r in client.get("/api/rules", headers=admin).json())
    r = client.post("/api/rules/run-all", headers=admin).json()
    assert r == {"tested": 23, "errors": [], "skipped": 0}
    assert all(r["health"] for r in client.get("/api/rules", headers=admin).json())


def test_rule_tests_are_rate_limited_per_user(client, admin):
    codes = [client.post("/api/rules/validate", headers=admin, json={"body": RULE}).status_code
             for _ in range(62)]
    assert codes[:60] == [200] * 60 and codes[60:] == [429, 429]


# ── sample events ────────────────────────────────────────────────

def test_custom_sample_lifecycle(client, admin):
    assert len(client.get("/api/fixtures", headers=admin).json()) == 105
    body = {"title": "Certutil FP: patch script", "source": "Sysmon 1", "category": "endpoint",
            "verdict": "false_positive", "technique": "t1105", "summary": "WSUS helper",
            "fields": {"Image": "C:\\Windows\\System32\\certutil.exe",
                       "CommandLine": "certutil -urlcache -f http://wsus.local/x", "n": 5}}
    r = client.post("/api/fixtures", headers=admin, json=body)
    assert r.status_code == 201
    fid = r.json()["id"]
    assert fid.startswith("cus-") and r.json()["technique"] == "T1105"
    got = client.get(f"/api/fixtures/{fid}", headers=admin).json()
    assert got["fields"]["n"] == "5" and got["builtin"] is False and got["summary"] == "WSUS helper"

    run = client.post("/api/rules/validate", headers=admin, json={"body": RULE}).json()["run"]
    assert run["tested"] == 106 and run["health"] == "noisy"
    assert {"fixture_id": fid, "outcome": "noise"}.items() <= [
        r for r in run["results"] if r["fixture_id"] == fid][0].items()

    assert client.delete("/api/fixtures/gar-01", headers=admin).status_code == 400
    assert client.delete(f"/api/fixtures/{fid}", headers=admin).status_code == 204
    assert client.get(f"/api/fixtures/{fid}", headers=admin).status_code == 404
    assert client.delete(f"/api/fixtures/{fid}", headers=admin).status_code == 404


@pytest.mark.parametrize("patch", [
    {"fields": {}}, {"fields": {"a": {"b": 1}}}, {"fields": []}, {"verdict": "maybe"},
    {"technique": "1059"}, {"category": "space"}, {"title": ""}, {"title": "x" * 300},
])
def test_bad_samples_are_refused(client, admin, patch):
    body = {"title": "x", "verdict": "true_positive", "fields": {"a": "1"}, **patch}
    assert client.post("/api/fixtures", headers=admin, json=body).status_code == 422


def test_get_builtin_sample(client, admin):
    f = client.get("/api/fixtures/gar-01", headers=admin).json()
    assert f["builtin"] and f["technique"] == "T1059.001" and "CommandLine" in f["fields"]
    assert client.get("/api/fixtures/gar-999", headers=admin).status_code == 404


# ── coverage ─────────────────────────────────────────────────────

def test_coverage_and_navigator(client, admin):
    cov = client.get("/api/coverage", headers=admin).json()
    assert cov["rules"] == {"total": 23, "enabled": 23, "untested": 0}
    assert cov["totals"]["verified"] == 21 and cov["totals"]["noisy"] == 1
    assert sum(cov["totals"].values()) == cov["technique_count"]
    rid = [r for r in client.get("/api/rules", headers=admin).json()
           if r["techniques"] == ["T1105"]][0]["id"]
    client.patch(f"/api/rules/{rid}", headers=admin, json={"enabled": False})
    cov = client.get("/api/coverage", headers=admin).json()
    assert cov["totals"]["verified"] == 20 and "T1105" in [g["id"] for g in cov["gaps"]]
    layer = client.get("/api/coverage/navigator", headers=admin).json()
    assert len(layer["techniques"]) == 21


# ── hardening ────────────────────────────────────────────────────

def test_security_headers(client):
    for path in ("/api/health", "/"):
        h = client.get(path).headers
        csp = h["content-security-policy"]
        assert "default-src 'self'" in csp and "script-src 'self'" in csp
        assert "unsafe-inline" not in csp and "unsafe-eval" not in csp and "http" not in csp
        assert "frame-ancestors 'none'" in csp and "object-src 'none'" in csp
        assert h["x-content-type-options"] == "nosniff" and h["x-frame-options"] == "DENY"
        assert h["referrer-policy"] == "no-referrer"
    assert client.get("/api/health").headers["cache-control"] == "no-store"


def test_errors_do_not_leak_internals(client, admin, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret internal detail /etc/passwd")
    monkeypatch.setattr(client.app_mod.db, "list_rules", boom)
    from fastapi.testclient import TestClient
    with TestClient(client.app_mod.app, raise_server_exceptions=False) as c:
        r = c.get("/api/rules", headers=admin)
    assert r.status_code == 500 and r.json() == {"detail": "Internal server error"}


def test_static_files_do_not_escape_the_web_folder(client):
    for path in ("/../pyproject.toml", "/..%2fpyproject.toml", "/%2e%2e/server/app.py",
                 "/..%5cserver%5capp.py"):
        assert client.get(path).status_code in (404, 400)


def test_audit_records_actions_without_secrets(client, admin):
    client.post("/api/rules", headers=admin, json={"body": RULE})
    client.post("/api/auth/login", json={"username": "admin", "password": "hunter2-wrong-pw"})
    log = client.get("/api/audit", headers=admin).json()
    actions = [a["action"] for a in log]
    assert {"login", "rule_create", "login_failed"} <= set(actions)
    dumped = json.dumps(log)
    assert "hunter2" not in dumped and "correct-horse" not in dumped


def test_content_is_encrypted_at_rest_when_a_key_is_set(tmp_path, monkeypatch):
    import importlib, sqlite3, sys
    from cryptography.fernet import Fernet
    path = tmp_path / "enc.db"
    monkeypatch.setenv("FIREWATCH_DB", str(path))
    monkeypatch.setenv("FIREWATCH_ADMIN_PASSWORD", "correct-horse-battery")
    monkeypatch.setenv("FIREWATCH_NO_STARTER_PACK", "1")
    monkeypatch.setenv("FIREWATCH_ENCRYPTION_KEY", Fernet.generate_key().decode())
    for name in [m for m in sys.modules if m == "server" or m.startswith("server.")]:
        del sys.modules[name]
    app_mod = importlib.import_module("server.app")
    from fastapi.testclient import TestClient
    with TestClient(app_mod.app) as c:
        h = login(c)
        assert c.get("/api/rules", headers=h).json() == []
        rid = c.post("/api/rules", headers=h, json={"body": RULE}).json()["rule"]["id"]
        c.post("/api/fixtures", headers=h, json={
            "title": "s", "verdict": "true_positive", "fields": {"secret_field": "PAYROLL-HOST-7"}})
        assert c.get(f"/api/rules/{rid}", headers=h).json()["rule"]["body"] == RULE
    raw = path.read_bytes() + (path.parent / "enc.db-wal").read_bytes() \
        if (path.parent / "enc.db-wal").exists() else path.read_bytes()
    assert b"urlcache" not in raw and b"PAYROLL-HOST-7" not in raw
    db = sqlite3.connect(path)
    assert db.execute("SELECT body FROM rules").fetchone()[0].startswith("enc:v1:")
    assert db.execute("SELECT body FROM fixtures").fetchone()[0].startswith("enc:v1:")
    assert db.execute("SELECT body FROM rule_versions").fetchone()[0].startswith("enc:v1:")
