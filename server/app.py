"""
FireWatch — FastAPI application.

A detection-as-code workbench: write Sigma rules, test them against sample
events, and see ATT&CK coverage. It evaluates rules against stored sample
events only; it never connects to a SIEM, an endpoint or any other system.

Security posture (see server/security.py, server/db.py, server/auth.py):
  * bearer-token authentication on every /api route except health and login;
  * per-organization tenancy — the org always comes from the session;
  * role-based authorization (admin / engineer / viewer);
  * validated, size-limited request bodies;
  * rules are untrusted input: safe YAML, bounded sizes, time-limited regexes
    and a time budget per test run (see firewatch/sigma.py);
  * rate limiting, security headers + strict CSP, and audit logging;
  * AI assist is off unless configured and switched on by an admin, has no
    tools, and its drafts are parsed, tested and never saved (server/ai_assist.py);
  * rule and sample-event content encrypted at rest when a key is configured.
"""
from __future__ import annotations

import logging
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from firewatch import __version__, attack, attack_index, coverage, exercises as ex_mod, fixtures as fx_mod
from firewatch.sigma import MAX_RULE_BYTES, SigmaError, parse_rule
from firewatch.testing import run_rule, summarize

from . import ai_assist, auth, db
from .security import (
    MIN_PASSWORD_LENGTH,
    BodySizeLimitMiddleware,
    RateLimiter,
    SecurityHeadersMiddleware,
    hash_password,
    verify_password,
)

log = logging.getLogger("firewatch.app")

_MAX_BODY_BYTES = int(os.environ.get("FIREWATCH_MAX_BODY_BYTES", str(262_144)))
_BEHIND_TLS = os.environ.get("FIREWATCH_BEHIND_TLS") == "1" or bool(
    os.environ.get("FIREWATCH_TLS_CERT")
)
_RUN_ALL_BUDGET_SECONDS = 20.0

_login_limiter = RateLimiter(limit=10, window_seconds=300)     # 10 / 5 min / ip+user
_api_limiter = RateLimiter(limit=600, window_seconds=60)       # 600 / min / ip
_test_limiter = RateLimiter(limit=60, window_seconds=60)       # rule tests / min / user
_DUMMY_HASH = hash_password("timing-equaliser-" + os.urandom(16).hex())

_SEED_RULES_DIR = Path(attack.SEED_FILE).parent / "rules"
_WEB_DIR = Path(__file__).resolve().parent.parent / "web"


@asynccontextmanager
async def _lifespan(app: "FastAPI"):
    db.init_db()
    db.purge_expired_sessions()
    _ensure_bootstrap_admin()
    # The technique list: use the refreshed copy beside the database if there is
    # one, and fetch a newer one in the background. Start-up never waits on it.
    attack_index.use_cache(Path(db._DB_PATH).resolve().parent / "attack_index.json")
    attack_index.refresh_in_background()
    yield


app = FastAPI(title="FireWatch", version=__version__, lifespan=_lifespan,
              docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SecurityHeadersMiddleware, hsts=_BEHIND_TLS)
app.add_middleware(BodySizeLimitMiddleware, max_bytes=_MAX_BODY_BYTES)


@app.middleware("http")
async def _rate_limit(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.url.path != "/api/health":
        if not _api_limiter.check(auth._client_ip(request)):
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
    return await call_next(request)


@app.exception_handler(Exception)
async def _unhandled(request: Request, exc: Exception):
    log.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


# ── First run ────────────────────────────────────────────────────

def seed_starter_rules(org_id: str) -> int:
    """Give a new org the starter pack, tested, so the map is not empty."""
    n = 0
    samples = list(fx_mod.builtin().values())
    for path in sorted(_SEED_RULES_DIR.glob("*.yml")):
        body = path.read_text(encoding="utf-8")
        try:
            rule = parse_rule(body)
            row = db.create_rule(org_id, None, title=rule.title, body=body, level=rule.level,
                                 status=rule.status, techniques=rule.techniques,
                                 note="Starter pack")
            db.record_run(row["id"], org_id, summarize(run_rule(rule, samples)))
            n += 1
        except (SigmaError, db.LimitError):
            log.exception("starter rule %s could not be loaded", path.name)
    return n


def _ensure_bootstrap_admin() -> None:
    """On an empty install, create the first org + admin so the app is usable
    but never open. The password comes from FIREWATCH_ADMIN_PASSWORD, or is
    generated and printed once (and must then be changed at first sign-in)."""
    if db.count_users() > 0:
        return
    org = db.create_org(os.environ.get("FIREWATCH_ORG_NAME", "Default"))
    username = os.environ.get("FIREWATCH_ADMIN_USERNAME", "admin")
    password = os.environ.get("FIREWATCH_ADMIN_PASSWORD")
    generated = not password
    if generated:
        password = secrets.token_urlsafe(18)
    db.create_user(org["id"], username, password, role="admin", must_change_password=generated)
    if os.environ.get("FIREWATCH_NO_STARTER_PACK") != "1":
        seed_starter_rules(org["id"])
    if generated:
        banner = "=" * 72
        print(
            f"\n{banner}\nFIREWATCH — first-run admin created\n"
            f"  username: {username}\n  password: {password}\n"
            f"  (you will be asked to change it at first sign-in; set\n"
            f"   FIREWATCH_ADMIN_PASSWORD to choose your own)\n{banner}",
            flush=True,
        )


# ── Helpers ──────────────────────────────────────────────────────

def _public_user(u: dict) -> dict:
    return {"id": u["id"], "username": u["username"], "role": u["role"],
            "is_active": u["is_active"], "must_change_password": u["must_change_password"],
            "last_login_at": u.get("last_login_at")}


def _ip(request: Request) -> str | None:
    return getattr(request.state, "client_ip", None)


def _all_fixtures(org_id: str) -> list[dict]:
    return list(fx_mod.builtin().values()) + db.list_fixtures(org_id)


def _parse_or_422(body: str):
    try:
        return parse_rule(body)
    except SigmaError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _run_or_422(rule, org_id: str, pins: dict[str, str] | None = None) -> dict:
    try:
        return run_rule(rule, _all_fixtures(org_id), pins)
    except SigmaError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


def _take_test_slot(user: dict) -> None:
    if not _test_limiter.check(user["id"]):
        raise HTTPException(status_code=429, detail="Too many test runs; wait a minute")


def _rule_public(r: dict, with_body: bool = True) -> dict:
    out = {k: r[k] for k in ("id", "title", "level", "status", "techniques", "enabled",
                             "version", "health", "last_run", "last_tested_at", "updated_at")}
    if with_body:
        out["body"] = r["body"]
    return out


require_engineer = auth.require_role("engineer")
require_admin = auth.require_role("admin")


# ── Request models ───────────────────────────────────────────────

class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Field(min_length=1, max_length=1024)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(min_length=1, max_length=1024)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)


class UserCreateIn(BaseModel):
    username: str = Field(min_length=1, max_length=150, pattern=r"^[A-Za-z0-9._@-]+$")
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=1024)
    role: Literal["admin", "engineer", "viewer"] = "engineer"


class UserUpdateIn(BaseModel):
    role: Literal["admin", "engineer", "viewer"] | None = None
    is_active: bool | None = None


class RuleBodyIn(BaseModel):
    body: str = Field(min_length=1, max_length=MAX_RULE_BYTES)


class RuleSaveIn(RuleBodyIn):
    note: str = Field(default="", max_length=300)
    version: int | None = Field(default=None, ge=1)


class RuleEnabledIn(BaseModel):
    enabled: bool


class PinIn(BaseModel):
    fixture_id: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9-]+$")
    expect: Literal["fire", "quiet"] | None = None


class FixtureIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    source: str = Field(default="", max_length=200)
    category: Literal["endpoint", "network", "identity", "email", "cloud", "other"] = "other"
    verdict: Literal["true_positive", "false_positive", "benign_true_positive"]
    technique: str = Field(default="", max_length=12)
    summary: str = Field(default="", max_length=2000)
    fields: dict | None = None
    # A multi-event sample: a list of flat events in place of `fields`.
    events: list | None = None


# ── Health & auth ────────────────────────────────────────────────

@app.get("/api/health")
def health():
    return {"status": "ok", "service": "firewatch"}


@app.post("/api/auth/login")
def login(body: LoginIn, request: Request):
    ip = auth._client_ip(request)
    if not _login_limiter.check(f"{ip}:{body.username.lower()}"):
        raise HTTPException(status_code=429, detail="Too many attempts; try again later")
    user = db.get_user_by_username(body.username)
    # Always do the (slow) hash comparison, so response time doesn't reveal
    # whether the username exists or is active.
    pw_ok = verify_password(body.password, user["password_hash"] if user else _DUMMY_HASH)
    if not (user and user["is_active"] and pw_ok):
        db.audit("login_failed", org_id=(user or {}).get("org_id"),
                 target_id=(user or {}).get("id"), ip=ip)
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = db.create_session(user["id"])
    db.mark_login(user["id"])
    db.audit("login", actor_id=user["id"], org_id=user["org_id"], ip=ip)
    return {"token": token, "user": _public_user(user)}


@app.post("/api/auth/logout")
def logout(request: Request, user: dict = Depends(auth.current_user)):
    hdr = request.headers.get("authorization", "")
    if hdr.lower().startswith("bearer "):
        db.revoke_session(hdr[7:].strip())
    db.audit("logout", actor_id=user["id"], org_id=user["org_id"], ip=_ip(request))
    return {"status": "ok"}


@app.get("/api/auth/me")
def me(user: dict = Depends(auth.current_user)):
    return _public_user(user)


@app.post("/api/auth/change-password")
def change_password(body: ChangePasswordIn, request: Request,
                    user: dict = Depends(auth.current_user)):
    if not _login_limiter.check(f"chpw:{user['id']}"):
        raise HTTPException(status_code=429, detail="Too many attempts; try again later")
    full = db.get_user(user["id"])
    if not full or not verify_password(body.current_password, full["password_hash"]):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    if body.new_password == body.current_password:
        raise HTTPException(status_code=400, detail="Choose a different password")
    hdr = request.headers.get("authorization", "")
    db.set_password(user["id"], body.new_password, keep_token=hdr[7:].strip())
    db.audit("password_change", actor_id=user["id"], org_id=user["org_id"], ip=_ip(request))
    return {"status": "ok"}


# ── Users & audit (admin) ────────────────────────────────────────

@app.get("/api/users")
def list_users(user: dict = Depends(require_admin)):
    return [_public_user(u) for u in db.list_users(user["org_id"])]


@app.post("/api/users", status_code=201)
def create_user(body: UserCreateIn, request: Request, user: dict = Depends(require_admin)):
    if db.get_user_by_username(body.username):
        raise HTTPException(status_code=409, detail="Username already exists")
    # The admin chose this password, so the new user must replace it.
    new = db.create_user(user["org_id"], body.username, body.password, role=body.role,
                         must_change_password=True)
    db.audit("user_create", actor_id=user["id"], org_id=user["org_id"], target_id=new["id"],
             ip=_ip(request), detail=f"role={body.role}")
    return _public_user(new)


@app.patch("/api/users/{uid}")
def update_user(uid: str, body: UserUpdateIn, request: Request,
                user: dict = Depends(require_admin)):
    target = db.get_user(uid)
    if not target or target["org_id"] != user["org_id"]:
        raise HTTPException(status_code=404, detail="User not found")
    losing_admin = target["role"] == "admin" and target["is_active"] and (
        (body.role is not None and body.role != "admin") or body.is_active is False)
    if losing_admin and db.count_active_admins(user["org_id"]) <= 1:
        raise HTTPException(status_code=400, detail="The last active admin cannot be removed")
    updated = db.update_user(uid, user["org_id"], role=body.role, is_active=body.is_active)
    db.audit("user_update", actor_id=user["id"], org_id=user["org_id"], target_id=uid,
             ip=_ip(request), detail=f"role={body.role} active={body.is_active}")
    return _public_user(updated)


@app.get("/api/audit")
def audit_log(user: dict = Depends(require_admin)):
    return db.list_audit(user["org_id"])


# ── Reference data & sample events ───────────────────────────────

@app.get("/api/bootstrap")
def bootstrap(user: dict = Depends(auth.current_user)):
    return {
        "version": __version__,
        "attack_version": attack.attack_version(),
        "tactics": [{"id": k, "name": v} for k, v in attack.tactics()],
        "techniques": list(attack.techniques().values()),
        "limits": {"rule_bytes": MAX_RULE_BYTES},
    }


def _fixture_brief(f: dict) -> dict:
    out = {k: f[k] for k in ("id", "title", "source", "category", "verdict", "technique", "builtin")}
    out["events"] = len(f.get("events") or []) or 1
    return out


@app.get("/api/fixtures")
def list_fixtures(user: dict = Depends(auth.current_user)):
    return [_fixture_brief(f) for f in _all_fixtures(user["org_id"])]


@app.get("/api/fixtures/{fid}")
def get_fixture(fid: str, user: dict = Depends(auth.current_user)):
    f = fx_mod.builtin().get(fid) or db.get_fixture(fid, user["org_id"])
    if not f:
        raise HTTPException(status_code=404, detail="Sample event not found")
    out = {k: f[k] for k in ("id", "title", "source", "category", "verdict", "technique",
                             "also_techniques", "severity", "fields", "context", "summary",
                             "builtin")}
    if f.get("events"):
        out["events"] = f["events"]
    return out


@app.post("/api/fixtures", status_code=201)
def create_fixture(body: FixtureIn, request: Request, user: dict = Depends(require_engineer)):
    try:
        if (body.fields is None) == (body.events is None):
            raise fx_mod.FixtureError("give either fields (one event) or events (a list), not both")
        events = fx_mod.clean_events(body.events) if body.events is not None else None
        fields = events[0]["fields"] if events else fx_mod.clean_fields(body.fields)
        technique = fx_mod.check_technique(body.technique)
        f = db.create_fixture(user["org_id"], user, title=body.title.strip(),
                              source=body.source.strip(), category=body.category,
                              verdict=body.verdict, technique=technique, fields=fields,
                              summary=body.summary.strip(), events=events)
    except fx_mod.FixtureError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except db.LimitError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    db.invalidate_runs(user["org_id"])
    db.audit("fixture_create", actor_id=user["id"], org_id=user["org_id"], target_id=f["id"],
             ip=_ip(request))
    return _fixture_brief(f)


@app.delete("/api/fixtures/{fid}", status_code=204)
def delete_fixture(fid: str, request: Request, user: dict = Depends(require_engineer)):
    if fid in fx_mod.builtin():
        raise HTTPException(status_code=400, detail="Built-in sample events cannot be deleted")
    if not db.delete_fixture(fid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Sample event not found")
    db.audit("fixture_delete", actor_id=user["id"], org_id=user["org_id"], target_id=fid,
             ip=_ip(request))


# ── Rules ────────────────────────────────────────────────────────

@app.get("/api/rules")
def list_rules(user: dict = Depends(auth.current_user)):
    return [_rule_public(r, with_body=False) for r in db.list_rules(user["org_id"])]


@app.post("/api/rules/validate")
def validate_rule(body: RuleBodyIn, user: dict = Depends(require_engineer)):
    """Parse a rule and run it against every sample event, without saving."""
    _take_test_slot(user)
    rule = _parse_or_422(body.body)
    return {"rule": rule.summary(), "run": _run_or_422(rule, user["org_id"])}


@app.post("/api/rules", status_code=201)
def create_rule(body: RuleSaveIn, request: Request, user: dict = Depends(require_engineer)):
    _take_test_slot(user)
    rule = _parse_or_422(body.body)
    run = _run_or_422(rule, user["org_id"])
    try:
        row = db.create_rule(user["org_id"], user, title=rule.title, body=body.body,
                             level=rule.level, status=rule.status, techniques=rule.techniques,
                             note=body.note or "Created")
    except db.LimitError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    db.record_run(row["id"], user["org_id"], summarize(run))
    db.audit("rule_create", actor_id=user["id"], org_id=user["org_id"], target_id=row["id"],
             ip=_ip(request), detail=rule.title)
    return {"rule": _rule_public(db.get_rule(row["id"], user["org_id"])), "run": run}


@app.post("/api/rules/run-all")
def run_all(request: Request, user: dict = Depends(require_engineer)):
    """Re-test every rule. Stops when the time budget is spent and says so."""
    _take_test_slot(user)
    samples = _all_fixtures(user["org_id"])
    deadline = time.monotonic() + _RUN_ALL_BUDGET_SECONDS
    done, errors, skipped = 0, [], 0
    for r in db.list_rules(user["org_id"], with_body=True):
        if time.monotonic() > deadline:
            skipped += 1
            continue
        try:
            rule = parse_rule(r["body"])
            run = run_rule(rule, samples, db.get_pins(r["id"], user["org_id"]))
            db.record_run(r["id"], user["org_id"], summarize(run))
            done += 1
        except SigmaError as exc:
            errors.append({"id": r["id"], "title": r["title"], "error": str(exc)})
    db.audit("rule_run_all", actor_id=user["id"], org_id=user["org_id"], ip=_ip(request),
             detail=f"tested={done} errors={len(errors)} skipped={skipped}")
    return {"tested": done, "errors": errors, "skipped": skipped}


@app.get("/api/rules/{rid}")
def get_rule(rid: str, user: dict = Depends(auth.current_user)):
    r = db.get_rule(rid, user["org_id"])
    if not r:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"rule": _rule_public(r), "pins": db.get_pins(rid, user["org_id"])}


@app.put("/api/rules/{rid}")
def update_rule(rid: str, body: RuleSaveIn, request: Request,
                user: dict = Depends(require_engineer)):
    _take_test_slot(user)
    rule = _parse_or_422(body.body)
    pins = db.get_pins(rid, user["org_id"])
    run = _run_or_422(rule, user["org_id"], pins)
    row = db.update_rule(rid, user["org_id"], user, title=rule.title, body=body.body,
                         level=rule.level, status=rule.status, techniques=rule.techniques,
                         note=body.note, expected_version=body.version)
    if row is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    if row is False:
        raise HTTPException(status_code=409,
                            detail="Someone else saved this rule; reload it and try again")
    db.record_run(rid, user["org_id"], summarize(run))
    db.audit("rule_update", actor_id=user["id"], org_id=user["org_id"], target_id=rid,
             ip=_ip(request), detail=f"v{row['version']} {body.note}".strip())
    return {"rule": _rule_public(db.get_rule(rid, user["org_id"])), "run": run}


@app.post("/api/rules/{rid}/run")
def run_saved_rule(rid: str, user: dict = Depends(auth.current_user)):
    """Run the saved rule. Viewers can see results; only engineers store them."""
    _take_test_slot(user)
    r = db.get_rule(rid, user["org_id"])
    if not r:
        raise HTTPException(status_code=404, detail="Rule not found")
    run = _run_or_422(_parse_or_422(r["body"]), user["org_id"], db.get_pins(rid, user["org_id"]))
    if user["role"] in ("admin", "engineer"):
        db.record_run(rid, user["org_id"], summarize(run))
    return {"run": run}


@app.patch("/api/rules/{rid}")
def set_enabled(rid: str, body: RuleEnabledIn, request: Request,
                user: dict = Depends(require_engineer)):
    if not db.set_rule_enabled(rid, user["org_id"], body.enabled):
        raise HTTPException(status_code=404, detail="Rule not found")
    db.audit("rule_enable" if body.enabled else "rule_disable", actor_id=user["id"],
             org_id=user["org_id"], target_id=rid, ip=_ip(request))
    return {"enabled": body.enabled}


@app.delete("/api/rules/{rid}", status_code=204)
def delete_rule(rid: str, request: Request, user: dict = Depends(require_engineer)):
    r = db.get_rule(rid, user["org_id"])
    if not r or not db.delete_rule(rid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Rule not found")
    db.audit("rule_delete", actor_id=user["id"], org_id=user["org_id"], target_id=rid,
             ip=_ip(request), detail=r["title"])


@app.get("/api/rules/{rid}/versions")
def rule_versions(rid: str, user: dict = Depends(auth.current_user)):
    if not db.get_rule(rid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Rule not found")
    return db.list_versions(rid, user["org_id"])


@app.put("/api/rules/{rid}/pins")
def set_pin(rid: str, body: PinIn, request: Request, user: dict = Depends(require_engineer)):
    """Pin an expectation: this rule must fire (or stay quiet) on this sample."""
    _take_test_slot(user)
    r = db.get_rule(rid, user["org_id"])
    if not r:
        raise HTTPException(status_code=404, detail="Rule not found")
    if body.fixture_id not in fx_mod.builtin() and not db.get_fixture(body.fixture_id, user["org_id"]):
        raise HTTPException(status_code=404, detail="Sample event not found")
    db.set_pin(rid, user["org_id"], body.fixture_id, body.expect)
    pins = db.get_pins(rid, user["org_id"])
    run = _run_or_422(_parse_or_422(r["body"]), user["org_id"], pins)
    db.record_run(rid, user["org_id"], summarize(run))
    db.audit("rule_pin", actor_id=user["id"], org_id=user["org_id"], target_id=rid,
             ip=_ip(request), detail=f"{body.fixture_id}={body.expect}")
    return {"pins": pins, "run": run}


# ── Coverage ─────────────────────────────────────────────────────

def _coverage(org_id: str) -> dict:
    return coverage.build(db.list_rules(org_id), _all_fixtures(org_id))


@app.get("/api/coverage")
def get_coverage(user: dict = Depends(auth.current_user)):
    cov = _coverage(user["org_id"])
    rules = db.list_rules(user["org_id"])
    cov["rules"] = {
        "total": len(rules), "enabled": sum(1 for r in rules if r["enabled"]),
        "untested": sum(1 for r in rules if r["enabled"] and not r["health"]),
    }
    return cov


@app.get("/api/coverage/navigator")
def get_navigator_layer(user: dict = Depends(auth.current_user)):
    return coverage.navigator_layer(_coverage(user["org_id"]))


# ── Imported exercises ───────────────────────────────────────────
#
# An ATT&CK Navigator layer exported from Siege Tower or Gauntlet (or anywhere
# else), stored as a list of techniques and set against the coverage map. The
# layer is parsed, never fetched or executed; see firewatch/exercises.py.

class ExerciseIn(BaseModel):
    name: str = Field(default="", max_length=200)
    layer: dict


def _exercise_brief(e: dict) -> dict:
    return {k: e[k] for k in ("id", "name", "source", "technique_count", "created_at")}


@app.get("/api/exercises")
def list_exercises(user: dict = Depends(auth.current_user)):
    return [_exercise_brief(e) for e in db.list_exercises(user["org_id"])]


@app.post("/api/exercises", status_code=201)
def create_exercise(body: ExerciseIn, request: Request, user: dict = Depends(require_engineer)):
    try:
        parsed = ex_mod.parse_layer(body.layer)
        name = ex_mod._clean(body.name, ex_mod.MAX_NAME) or parsed["name"] or "Imported exercise"
        e = db.create_exercise(user["org_id"], user, name=name, source=parsed["source"],
                               items=parsed["items"])
    except ex_mod.ExerciseError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except db.LimitError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    db.audit("exercise_import", actor_id=user["id"], org_id=user["org_id"], target_id=e["id"],
             ip=_ip(request), detail=f"source={e['source']} techniques={e['technique_count']}")
    return _exercise_brief(e)


@app.get("/api/exercises/{eid}")
def get_exercise(eid: str, user: dict = Depends(auth.current_user)):
    e = db.get_exercise(eid, user["org_id"])
    if not e:
        raise HTTPException(status_code=404, detail="Exercise not found")
    return {**_exercise_brief(e), **ex_mod.compare(e["items"], _coverage(user["org_id"]))}


@app.delete("/api/exercises/{eid}", status_code=204)
def delete_exercise(eid: str, request: Request, user: dict = Depends(require_engineer)):
    if not db.delete_exercise(eid, user["org_id"]):
        raise HTTPException(status_code=404, detail="Exercise not found")
    db.audit("exercise_delete", actor_id=user["id"], org_id=user["org_id"], target_id=eid,
             ip=_ip(request))


# ── AI assist (opt-in drafting; see server/ai_assist.py) ─────────
#
# Every drafting route: authenticated, engineer role, refused unless AI assist
# is configured for the install AND switched on for the caller's org by an
# admin, rate-limited per user, and counted against a per-user daily quota.
# Each call is audited with feature and token counts only. Nothing a route
# returns is saved: the engineer loads a draft into the editor and saves it
# through the ordinary validated route above.

_ai_limiter = RateLimiter(
    limit=max(1, min(60, int(os.environ.get("FIREWATCH_AI_RATE_PER_MIN", "6") or 6))),
    window_seconds=60,
)


class AiToggleIn(BaseModel):
    enabled: bool


class AiDraftIn(BaseModel):
    technique: str = Field(min_length=5, max_length=9, pattern=r"^[Tt]\d{4}(\.\d{3})?$")
    hint: str = Field(default="", max_length=ai_assist.MAX_HINT_CHARS)


class AiDescribeIn(BaseModel):
    description: str = Field(default="", max_length=ai_assist.MAX_DESCRIPTION_CHARS)
    alert: str = Field(default="", max_length=ai_assist.MAX_ALERT_CHARS)
    alert_is: Literal["attack", "benign"] = "attack"


class AiTuneIn(RuleBodyIn):
    rule_id: str | None = Field(default=None, max_length=64)


def _ai_gate(user: dict) -> None:
    """Both switches. Spends nothing."""
    if not ai_assist.globally_enabled():
        raise HTTPException(status_code=503, detail=ai_assist.NOT_CONFIGURED)
    if not db.org_ai_enabled(user["org_id"]):
        raise HTTPException(status_code=403,
                            detail="AI assist is switched off for this organization")


def _ai_run(request: Request, user: dict, feature: str, target_id: str | None, fn):
    """Rate-limit, take quota, run one AI feature, audit it (no content)."""
    if not _ai_limiter.check(f"ai:{user['id']}"):
        raise HTTPException(status_code=429, detail="AI assist rate limit exceeded; wait a minute")
    if not db.ai_quota_take(user["id"], ai_assist.daily_quota()):
        raise HTTPException(status_code=429, detail="Daily AI assist quota reached")
    status, usage = "ok", {"input_tokens": 0, "output_tokens": 0}
    try:
        payload, usage = fn()
        if not payload.get("valid"):
            status = "invalid_draft"
        return payload
    except ai_assist.AIError as exc:
        status, usage = exc.kind, exc.usage
        raise HTTPException(status_code=exc.status, detail=exc.detail)
    except Exception as exc:
        status = "error"
        log.error("AI %s failed: %s", feature, type(exc).__name__)
        raise HTTPException(status_code=502, detail="AI assist failed. Try again later.")
    finally:
        db.ai_usage_add_tokens(user["id"], usage["input_tokens"], usage["output_tokens"])
        db.audit("ai_call", actor_id=user["id"], org_id=user["org_id"], target_id=target_id,
                 ip=_ip(request),
                 detail=(f"feature={feature} model={ai_assist.model_name()} status={status} "
                         f"input_tokens={usage['input_tokens']} "
                         f"output_tokens={usage['output_tokens']}"))


@app.get("/api/ai/status")
def ai_status(user: dict = Depends(auth.current_user)):
    """Whether AI assist is available, for the UI to show or hide its controls."""
    configured = ai_assist.globally_enabled()
    out = {"configured": configured, "org_enabled": db.org_ai_enabled(user["org_id"]),
           "notices": ai_assist.NOTICES}
    if configured:
        out["model"] = ai_assist.model_name()
        out["quota"] = {"limit": ai_assist.daily_quota(),
                        "used": db.ai_usage_today(user["id"])["calls"]}
    return out


@app.put("/api/ai/org")
def ai_set_org(body: AiToggleIn, request: Request, user: dict = Depends(require_admin)):
    """Switch AI assist on or off for the organization. Turning it on means
    sample events may be sent to Anthropic, so it is an admin decision."""
    if body.enabled and not ai_assist.globally_enabled():
        raise HTTPException(status_code=503, detail=ai_assist.NOT_CONFIGURED)
    db.set_org_ai_enabled(user["org_id"], body.enabled)
    db.audit("ai_org_enable" if body.enabled else "ai_org_disable", actor_id=user["id"],
             org_id=user["org_id"], ip=_ip(request))
    return {"org_enabled": body.enabled}


@app.post("/api/ai/draft-rule")
def ai_draft_rule(body: AiDraftIn, request: Request, user: dict = Depends(require_engineer)):
    _ai_gate(user)
    technique = body.technique.upper()
    samples = _all_fixtures(user["org_id"])
    return _ai_run(request, user, "draft_rule", technique,
                   lambda: ai_assist.draft_rule(technique, body.hint, samples))


@app.post("/api/ai/describe-rule")
def ai_describe_rule(body: AiDescribeIn, request: Request, user: dict = Depends(require_engineer)):
    """Draft a rule from a plain-English description and/or one pasted alert,
    then test it against the samples and against that alert."""
    _ai_gate(user)
    if not (body.description.strip() or body.alert.strip()):
        raise HTTPException(status_code=422,
                            detail="Describe what to detect, or paste an alert, or both")
    samples = _all_fixtures(user["org_id"])
    return _ai_run(request, user, "describe_rule", None,
                   lambda: ai_assist.describe_rule(body.description, body.alert,
                                                   body.alert_is, samples))


@app.post("/api/ai/tune-rule")
def ai_tune_rule(body: AiTuneIn, request: Request, user: dict = Depends(require_engineer)):
    _ai_gate(user)
    pins: dict[str, str] = {}
    if body.rule_id:
        if not db.get_rule(body.rule_id, user["org_id"]):
            raise HTTPException(status_code=404, detail="Rule not found")
        pins = db.get_pins(body.rule_id, user["org_id"])
    # Parse and test first: a rule that is already clean costs nothing.
    _take_test_slot(user)
    rule = _parse_or_422(body.body)
    samples = _all_fixtures(user["org_id"])
    before = _run_or_422(rule, user["org_id"], pins)
    targets = ai_assist.tuning_targets(before)
    if not (targets["noise"] or targets["miss"] or targets["pins"]):
        return {"called": False, "valid": False,
                "message": "Nothing to tune: the rule has no noise, no misses and no broken expectations."}
    return _ai_run(request, user, "tune_rule", body.rule_id,
                   lambda: ai_assist.tune_rule(body.body, before, samples, pins))


# ── Web UI ───────────────────────────────────────────────────────

if _WEB_DIR.is_dir():
    app.mount("/", StaticFiles(directory=str(_WEB_DIR), html=True), name="web")
