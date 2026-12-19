"""
SQLite storage for FireWatch: orgs, users, sessions, rules (with version
history and pinned expectations), custom sample events, and an audit log.

Every query that touches tenant data takes the org id from the authenticated
session and filters on it. Rule YAML and custom sample events are encrypted at
rest when FIREWATCH_ENCRYPTION_KEY is set.
"""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .security import Encryptor, hash_password, hash_token, new_token

_DB_PATH = os.environ.get(
    "FIREWATCH_DB", str(Path(__file__).resolve().parent.parent / "firewatch.db")
)

SESSION_TTL = timedelta(hours=int(os.environ.get("FIREWATCH_SESSION_TTL_HOURS", "12")))
SESSION_MAX_AGE = timedelta(days=int(os.environ.get("FIREWATCH_SESSION_MAX_DAYS", "7")))

MAX_RULES_PER_ORG = 2_000
MAX_FIXTURES_PER_ORG = 2_000
MAX_EXERCISES_PER_ORG = 100
MAX_VERSIONS_PER_RULE = 100

VALID_ROLES = ("admin", "engineer", "viewer")

_ENC = Encryptor()


class LimitError(ValueError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _new_id() -> str:
    return str(uuid.uuid4())


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(_DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA foreign_keys = ON")
    c.execute("PRAGMA journal_mode = WAL")
    return c


def init_db() -> None:
    with _conn() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS orgs (
                id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL, expires_at TEXT NOT NULL, last_used_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rules (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                body TEXT NOT NULL,
                level TEXT NOT NULL,
                status TEXT NOT NULL,
                techniques TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                version INTEGER NOT NULL DEFAULT 1,
                health TEXT,
                last_run TEXT,
                last_tested_at TEXT,
                created_by TEXT, created_at TEXT NOT NULL,
                updated_by TEXT, updated_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS rules_org ON rules(org_id);
            CREATE TABLE IF NOT EXISTS rule_versions (
                id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                org_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                body TEXT NOT NULL,
                note TEXT,
                author_id TEXT, author_name TEXT,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS rule_versions_rule ON rule_versions(rule_id, version);
            CREATE TABLE IF NOT EXISTS rule_pins (
                rule_id TEXT NOT NULL REFERENCES rules(id) ON DELETE CASCADE,
                org_id TEXT NOT NULL,
                fixture_id TEXT NOT NULL,
                expect TEXT NOT NULL,
                PRIMARY KEY (rule_id, fixture_id)
            );
            CREATE TABLE IF NOT EXISTS fixtures (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
                title TEXT NOT NULL,
                source TEXT NOT NULL,
                category TEXT NOT NULL,
                verdict TEXT NOT NULL,
                technique TEXT NOT NULL,
                body TEXT NOT NULL,
                created_by TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS fixtures_org ON fixtures(org_id);
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY, ts TEXT NOT NULL, actor_id TEXT, org_id TEXT,
                action TEXT NOT NULL, target_id TEXT, ip TEXT, detail TEXT
            );
            CREATE INDEX IF NOT EXISTS audit_org ON audit_log(org_id, ts);
            CREATE TABLE IF NOT EXISTS exercises (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                source TEXT NOT NULL,
                technique_count INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_by TEXT, created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS exercises_org ON exercises(org_id);
            CREATE TABLE IF NOT EXISTS ai_usage (
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                day TEXT NOT NULL,
                calls INTEGER NOT NULL DEFAULT 0,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (user_id, day)
            );
            """
        )
        # Added after the first release: per-org switch for AI assist (off by default).
        cols = {r["name"] for r in c.execute("PRAGMA table_info(orgs)")}
        if "ai_enabled" not in cols:
            c.execute("ALTER TABLE orgs ADD COLUMN ai_enabled INTEGER NOT NULL DEFAULT 0")


# ── Orgs & users ─────────────────────────────────────────────────

def create_org(name: str) -> dict:
    oid = _new_id()
    with _conn() as c:
        c.execute("INSERT INTO orgs (id, name, created_at) VALUES (?,?,?)", (oid, name, _now()))
    return {"id": oid, "name": name}


def org_ai_enabled(org_id: str) -> bool:
    with _conn() as c:
        row = c.execute("SELECT ai_enabled FROM orgs WHERE id=?", (org_id,)).fetchone()
    return bool(row and row["ai_enabled"])


def set_org_ai_enabled(org_id: str, enabled: bool) -> None:
    with _conn() as c:
        c.execute("UPDATE orgs SET ai_enabled=? WHERE id=?", (int(enabled), org_id))


def count_users() -> int:
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def _user_row(row: sqlite3.Row | None) -> dict | None:
    if not row:
        return None
    d = dict(row)
    d["is_active"] = bool(d["is_active"])
    d["must_change_password"] = bool(d["must_change_password"])
    return d


def create_user(org_id: str, username: str, password: str, role: str = "engineer",
                must_change_password: bool = False) -> dict:
    if role not in VALID_ROLES:
        raise ValueError("Invalid role")
    uid = _new_id()
    with _conn() as c:
        c.execute(
            """INSERT INTO users (id, org_id, username, password_hash, role,
                                  must_change_password, created_at)
               VALUES (?,?,?,?,?,?,?)""",
            (uid, org_id, username.strip(), hash_password(password), role,
             int(must_change_password), _now()),
        )
    return get_user(uid)


def get_user(uid: str) -> dict | None:
    with _conn() as c:
        return _user_row(c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone())


def get_user_by_username(username: str) -> dict | None:
    with _conn() as c:
        return _user_row(c.execute("SELECT * FROM users WHERE username=?",
                                   (username.strip(),)).fetchone())


def list_users(org_id: str) -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT * FROM users WHERE org_id=? ORDER BY username", (org_id,)).fetchall()
    return [_user_row(r) for r in rows]


def count_active_admins(org_id: str) -> int:
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM users WHERE org_id=? AND role='admin' AND is_active=1",
                         (org_id,)).fetchone()[0]


def update_user(uid: str, org_id: str, *, role: str | None = None,
                is_active: bool | None = None) -> dict | None:
    if role is not None and role not in VALID_ROLES:
        raise ValueError("Invalid role")
    with _conn() as c:
        row = c.execute("SELECT id FROM users WHERE id=? AND org_id=?", (uid, org_id)).fetchone()
        if not row:
            return None
        if role is not None:
            c.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
        if is_active is not None:
            c.execute("UPDATE users SET is_active=? WHERE id=?", (int(is_active), uid))
        if is_active is False or role is not None:
            # A demoted or disabled account must not keep working on old tokens.
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
    return get_user(uid)


def set_password(uid: str, password: str, *, must_change: bool = False,
                 keep_token: str | None = None) -> None:
    """Set a password and end the user's other sessions."""
    with _conn() as c:
        c.execute("UPDATE users SET password_hash=?, must_change_password=? WHERE id=?",
                  (hash_password(password), int(must_change), uid))
        if keep_token:
            c.execute("DELETE FROM sessions WHERE user_id=? AND token_hash<>?",
                      (uid, hash_token(keep_token)))
        else:
            c.execute("DELETE FROM sessions WHERE user_id=?", (uid,))


def mark_login(uid: str) -> None:
    with _conn() as c:
        c.execute("UPDATE users SET last_login_at=? WHERE id=?", (_now(), uid))


# ── Sessions (bearer tokens; only the hash is stored) ────────────

def create_session(user_id: str) -> str:
    token = new_token()
    now = datetime.now(timezone.utc)
    with _conn() as c:
        c.execute(
            """INSERT INTO sessions (token_hash, user_id, created_at, expires_at, last_used_at)
               VALUES (?,?,?,?,?)""",
            (hash_token(token), user_id, now.isoformat(),
             (now + SESSION_TTL).isoformat(), now.isoformat()),
        )
    return token


def resolve_session(token: str) -> dict | None:
    th = hash_token(token)
    now = datetime.now(timezone.utc)
    with _conn() as c:
        row = c.execute("SELECT * FROM sessions WHERE token_hash=?", (th,)).fetchone()
        if not row:
            return None
        if (datetime.fromisoformat(row["expires_at"]) < now
                or datetime.fromisoformat(row["created_at"]) + SESSION_MAX_AGE < now):
            c.execute("DELETE FROM sessions WHERE token_hash=?", (th,))
            return None
        c.execute("UPDATE sessions SET last_used_at=?, expires_at=? WHERE token_hash=?",
                  (now.isoformat(), (now + SESSION_TTL).isoformat(), th))
        user = c.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    u = _user_row(user)
    if not u or not u["is_active"]:
        return None
    return u


def revoke_session(token: str) -> None:
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE token_hash=?", (hash_token(token),))


def purge_expired_sessions() -> None:
    with _conn() as c:
        c.execute("DELETE FROM sessions WHERE expires_at < ?", (_now(),))


# ── Rules ────────────────────────────────────────────────────────

def _rule_row(row: sqlite3.Row | None, with_body: bool = True) -> dict | None:
    if not row:
        return None
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    d["techniques"] = json.loads(d["techniques"])
    d["last_run"] = json.loads(d["last_run"]) if d["last_run"] else None
    if with_body:
        d["body"] = _ENC.decrypt(d["body"])
    else:
        d.pop("body", None)
    return d


def count_rules(org_id: str) -> int:
    with _conn() as c:
        return c.execute("SELECT COUNT(*) FROM rules WHERE org_id=?", (org_id,)).fetchone()[0]


def create_rule(org_id: str, user: dict | None, *, title: str, body: str, level: str,
                status: str, techniques: list[str], note: str = "Created") -> dict:
    if count_rules(org_id) >= MAX_RULES_PER_ORG:
        raise LimitError(f"Rule limit reached ({MAX_RULES_PER_ORG})")
    rid, now = _new_id(), _now()
    uid = user["id"] if user else None
    uname = user["username"] if user else "starter pack"
    enc = _ENC.encrypt(body)
    with _conn() as c:
        c.execute(
            """INSERT INTO rules (id, org_id, title, body, level, status, techniques,
                                  created_by, created_at, updated_by, updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
            (rid, org_id, title, enc, level, status, json.dumps(techniques), uid, now, uid, now),
        )
        c.execute(
            """INSERT INTO rule_versions (id, rule_id, org_id, version, body, note,
                                          author_id, author_name, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (_new_id(), rid, org_id, 1, enc, note[:300], uid, uname, now),
        )
    return get_rule(rid, org_id)


def get_rule(rid: str, org_id: str) -> dict | None:
    with _conn() as c:
        return _rule_row(c.execute("SELECT * FROM rules WHERE id=? AND org_id=?",
                                   (rid, org_id)).fetchone())


def list_rules(org_id: str, with_body: bool = False) -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT * FROM rules WHERE org_id=? ORDER BY title COLLATE NOCASE",
                         (org_id,)).fetchall()
    return [_rule_row(r, with_body) for r in rows]


def update_rule(rid: str, org_id: str, user: dict, *, title: str, body: str, level: str,
                status: str, techniques: list[str], note: str,
                expected_version: int | None = None) -> dict | None | bool:
    """Save a new version. Returns None if the rule does not exist, False if
    someone else saved first (`expected_version` no longer current)."""
    now = _now()
    enc = _ENC.encrypt(body)
    with _conn() as c:
        row = c.execute("SELECT version FROM rules WHERE id=? AND org_id=?", (rid, org_id)).fetchone()
        if not row:
            return None
        if expected_version is not None and row["version"] != expected_version:
            return False
        version = row["version"] + 1
        c.execute(
            """UPDATE rules SET title=?, body=?, level=?, status=?, techniques=?, version=?,
                                health=NULL, last_run=NULL, last_tested_at=NULL,
                                updated_by=?, updated_at=?
               WHERE id=? AND org_id=?""",
            (title, enc, level, status, json.dumps(techniques), version, user["id"], now, rid, org_id),
        )
        c.execute(
            """INSERT INTO rule_versions (id, rule_id, org_id, version, body, note,
                                          author_id, author_name, created_at)
               VALUES (?,?,?,?,?,?,?,?,?)""",
            (_new_id(), rid, org_id, version, enc, (note or "")[:300], user["id"], user["username"], now),
        )
        # Keep history bounded: drop the oldest versions past the cap.
        c.execute(
            """DELETE FROM rule_versions WHERE rule_id=? AND version <= ?""",
            (rid, version - MAX_VERSIONS_PER_RULE),
        )
    return get_rule(rid, org_id)


def set_rule_enabled(rid: str, org_id: str, enabled: bool) -> bool:
    with _conn() as c:
        cur = c.execute("UPDATE rules SET enabled=? WHERE id=? AND org_id=?",
                        (int(enabled), rid, org_id))
        return cur.rowcount > 0


def record_run(rid: str, org_id: str, summary: dict) -> None:
    with _conn() as c:
        c.execute("UPDATE rules SET health=?, last_run=?, last_tested_at=? WHERE id=? AND org_id=?",
                  (summary["health"], json.dumps(summary), _now(), rid, org_id))


def delete_rule(rid: str, org_id: str) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM rules WHERE id=? AND org_id=?", (rid, org_id))
        return cur.rowcount > 0


def list_versions(rid: str, org_id: str) -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            """SELECT version, body, note, author_name, created_at FROM rule_versions
               WHERE rule_id=? AND org_id=? ORDER BY version DESC""", (rid, org_id)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["body"] = _ENC.decrypt(d["body"])
        out.append(d)
    return out


def get_pins(rid: str, org_id: str) -> dict[str, str]:
    with _conn() as c:
        rows = c.execute("SELECT fixture_id, expect FROM rule_pins WHERE rule_id=? AND org_id=?",
                         (rid, org_id)).fetchall()
    return {r["fixture_id"]: r["expect"] for r in rows}


def set_pin(rid: str, org_id: str, fixture_id: str, expect: str | None) -> None:
    with _conn() as c:
        if expect is None:
            c.execute("DELETE FROM rule_pins WHERE rule_id=? AND org_id=? AND fixture_id=?",
                      (rid, org_id, fixture_id))
        else:
            c.execute(
                """INSERT INTO rule_pins (rule_id, org_id, fixture_id, expect) VALUES (?,?,?,?)
                   ON CONFLICT(rule_id, fixture_id) DO UPDATE SET expect=excluded.expect""",
                (rid, org_id, fixture_id, expect),
            )
        c.execute("UPDATE rules SET health=NULL, last_run=NULL, last_tested_at=NULL "
                  "WHERE id=? AND org_id=?", (rid, org_id))


# ── Custom sample events ─────────────────────────────────────────

def _fixture_row(row: sqlite3.Row | None) -> dict | None:
    if not row:
        return None
    d = dict(row)
    body = json.loads(_ENC.decrypt(d.pop("body")))
    if body.get("events"):
        d["events"] = body["events"]
    d.update({"fields": body["fields"], "context": body.get("context", []),
              "summary": body.get("summary", ""), "also_techniques": [],
              "severity": "", "builtin": False})
    return d


def create_fixture(org_id: str, user: dict, *, title: str, source: str, category: str,
                   verdict: str, technique: str, fields: dict, summary: str,
                   events: list[dict] | None = None) -> dict:
    fid = "cus-" + uuid.uuid4().hex[:12]
    payload = {"fields": fields, "summary": summary}
    if events:
        payload["events"] = events
    body = _ENC.encrypt(json.dumps(payload))
    with _conn() as c:
        n = c.execute("SELECT COUNT(*) FROM fixtures WHERE org_id=?", (org_id,)).fetchone()[0]
        if n >= MAX_FIXTURES_PER_ORG:
            raise LimitError(f"Sample event limit reached ({MAX_FIXTURES_PER_ORG})")
        c.execute(
            """INSERT INTO fixtures (id, org_id, title, source, category, verdict, technique,
                                     body, created_by, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (fid, org_id, title, source, category, verdict, technique, body, user["id"], _now()),
        )
    return get_fixture(fid, org_id)


def get_fixture(fid: str, org_id: str) -> dict | None:
    with _conn() as c:
        return _fixture_row(c.execute("SELECT * FROM fixtures WHERE id=? AND org_id=?",
                                      (fid, org_id)).fetchone())


def list_fixtures(org_id: str) -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT * FROM fixtures WHERE org_id=? ORDER BY created_at", (org_id,)).fetchall()
    return [_fixture_row(r) for r in rows]


def delete_fixture(fid: str, org_id: str) -> bool:
    with _conn() as c:
        cur = c.execute("DELETE FROM fixtures WHERE id=? AND org_id=?", (fid, org_id))
        if cur.rowcount:
            c.execute("DELETE FROM rule_pins WHERE org_id=? AND fixture_id=?", (org_id, fid))
            # Stored results may have counted this sample.
            c.execute("UPDATE rules SET health=NULL, last_run=NULL, last_tested_at=NULL WHERE org_id=?",
                      (org_id,))
        return cur.rowcount > 0


def invalidate_runs(org_id: str) -> None:
    with _conn() as c:
        c.execute("UPDATE rules SET health=NULL, last_run=NULL, last_tested_at=NULL WHERE org_id=?",
                  (org_id,))


# ── Audit log ────────────────────────────────────────────────────

def audit(action: str, *, actor_id: str | None = None, org_id: str | None = None,
          target_id: str | None = None, ip: str | None = None,
          detail: str | None = None) -> None:
    with _conn() as c:
        c.execute(
            """INSERT INTO audit_log (id, ts, actor_id, org_id, action, target_id, ip, detail)
               VALUES (?,?,?,?,?,?,?,?)""",
            (_new_id(), _now(), actor_id, org_id, action, target_id, ip,
             (detail or "")[:300] or None),
        )


def list_audit(org_id: str, limit: int = 200) -> list[dict]:
    with _conn() as c:
        rows = c.execute(
            """SELECT a.ts, a.action, a.target_id, a.ip, a.detail, u.username AS actor
               FROM audit_log a LEFT JOIN users u ON u.id = a.actor_id
               WHERE a.org_id=? ORDER BY a.ts DESC LIMIT ?""", (org_id, limit)).fetchall()
    return [dict(r) for r in rows]


# ── AI assist usage (per-user daily quota; counts only, never content) ──

def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def ai_quota_take(user_id: str, limit: int) -> bool:
    """Atomically reserve one AI call from the user's daily quota (UTC day).
    Returns False when the quota is exhausted. Reserved before the call is
    made, so failed and declined calls count too."""
    day = _today()
    with _conn() as c:
        c.execute("INSERT OR IGNORE INTO ai_usage (user_id, day) VALUES (?,?)", (user_id, day))
        cur = c.execute(
            "UPDATE ai_usage SET calls = calls + 1 WHERE user_id=? AND day=? AND calls < ?",
            (user_id, day, limit),
        )
        return cur.rowcount > 0


def ai_usage_add_tokens(user_id: str, input_tokens: int, output_tokens: int) -> None:
    with _conn() as c:
        c.execute(
            "UPDATE ai_usage SET input_tokens = input_tokens + ?, "
            "output_tokens = output_tokens + ? WHERE user_id=? AND day=?",
            (int(input_tokens), int(output_tokens), user_id, _today()),
        )


def ai_usage_today(user_id: str) -> dict:
    with _conn() as c:
        row = c.execute(
            "SELECT calls, input_tokens, output_tokens FROM ai_usage WHERE user_id=? AND day=?",
            (user_id, _today()),
        ).fetchone()
    return dict(row) if row else {"calls": 0, "input_tokens": 0, "output_tokens": 0}


# ── Imported exercises (Siege Tower / Gauntlet / any Navigator layer) ──

def create_exercise(org_id: str, user: dict, *, name: str, source: str, items: list[dict]) -> dict:
    eid = "exr-" + uuid.uuid4().hex[:12]
    body = _ENC.encrypt(json.dumps({"items": items}))
    with _conn() as c:
        n = c.execute("SELECT COUNT(*) FROM exercises WHERE org_id=?", (org_id,)).fetchone()[0]
        if n >= MAX_EXERCISES_PER_ORG:
            raise LimitError(f"Exercise limit reached ({MAX_EXERCISES_PER_ORG}); delete one first")
        c.execute(
            """INSERT INTO exercises (id, org_id, name, source, technique_count, body, created_by, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (eid, org_id, name, source, len(items), body, user["id"], _now()),
        )
    return get_exercise(eid, org_id)


def _exercise_row(row: sqlite3.Row | None, with_items: bool) -> dict | None:
    if not row:
        return None
    d = dict(row)
    body = d.pop("body")
    if with_items:
        d["items"] = json.loads(_ENC.decrypt(body))["items"]
    return d


def get_exercise(eid: str, org_id: str) -> dict | None:
    with _conn() as c:
        return _exercise_row(c.execute("SELECT * FROM exercises WHERE id=? AND org_id=?",
                                       (eid, org_id)).fetchone(), True)


def list_exercises(org_id: str) -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT * FROM exercises WHERE org_id=? ORDER BY created_at DESC",
                         (org_id,)).fetchall()
    return [_exercise_row(r, False) for r in rows]


def delete_exercise(eid: str, org_id: str) -> bool:
    with _conn() as c:
        return c.execute("DELETE FROM exercises WHERE id=? AND org_id=?", (eid, org_id)).rowcount > 0
