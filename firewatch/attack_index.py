"""The ATT&CK technique list, taken from MITRE's live Enterprise STIX bundle.

MITRE publishes the whole of Enterprise ATT&CK as one large JSON file. This
module reduces it to a small index (ids, names, tactics, what replaced a
revoked id) and keeps three copies in order of preference:

  1. a cache the server refreshes in the background (see `refresh`)
  2. the snapshot shipped in this package (`seed/attack_index.json`)

Nothing here touches the network at import time. `fetch_bundle` is the only
function that does, and only the server's start-up task and
`python -m firewatch.attack_index` call it. The bundle is untrusted input: it is
size-capped, parsed as plain JSON, and every value copied out is type-checked
and clipped.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

BUNDLE_HOST = "raw.githubusercontent.com"
BUNDLE_URL = (f"https://{BUNDLE_HOST}/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack.json")
SNAPSHOT_FILE = Path(__file__).resolve().parent / "seed" / "attack_index.json"

MAX_BUNDLE_BYTES = 120 * 1024 * 1024
MAX_INDEX_BYTES = 4 * 1024 * 1024
FETCH_TIMEOUT_SECONDS = 60
REFRESH_AFTER_SECONDS = 24 * 3600
_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
_TACTIC_RE = re.compile(r"^[a-z][a-z-]{1,40}$")
_VERSION_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){0,2}$")

_lock = threading.Lock()
_current: dict | None = None
_cache_path: Path | None = None


def offline() -> bool:
    return (os.environ.get("FIREWATCH_ATTACK_OFFLINE") or "").strip().lower() in {"1", "true", "yes", "on"}


# ── Reduce a STIX bundle to the index ────────────────────────────

def _attack_id(obj: dict) -> str | None:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
            ext = ref.get("external_id")
            if isinstance(ext, str):
                return ext
    return None


def reduce_bundle(bundle: dict) -> dict:
    """STIX bundle -> {attack_version, fetched_at, tactics, techniques}."""
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("not a STIX bundle")
    objects = [o for o in bundle["objects"] if isinstance(o, dict)]

    version = ""
    tactic_by_stix: dict[str, dict] = {}
    order: list[str] = []
    by_stix: dict[str, str] = {}
    techniques: dict[str, dict] = {}

    for o in objects:
        kind = o.get("type")
        if kind == "x-mitre-collection":
            v = o.get("x_mitre_version")
            if isinstance(v, str) and _VERSION_RE.match(v):
                version = v
        elif kind == "x-mitre-tactic":
            short, name, tid = o.get("x_mitre_shortname"), o.get("name"), _attack_id(o)
            if (isinstance(short, str) and _TACTIC_RE.match(short) and isinstance(name, str)
                    and not o.get("revoked") and not o.get("x_mitre_deprecated")):
                tactic_by_stix[str(o.get("id"))] = {"id": str(tid or "")[:12], "shortname": short,
                                                    "name": name[:60]}
        elif kind == "x-mitre-matrix":
            refs = o.get("tactic_refs")
            if isinstance(refs, list) and not order:
                order = [r for r in refs if isinstance(r, str)]
        elif kind == "attack-pattern":
            tid = _attack_id(o)
            if not tid or not _ID_RE.match(tid) or not isinstance(o.get("name"), str):
                continue
            if "enterprise-attack" not in (o.get("x_mitre_domains") or ["enterprise-attack"]):
                continue
            tactics = []
            for phase in o.get("kill_chain_phases") or []:
                if (isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack"
                        and isinstance(phase.get("phase_name"), str)
                        and _TACTIC_RE.match(phase["phase_name"])):
                    tactics.append(phase["phase_name"])
            by_stix[str(o.get("id"))] = tid
            entry = {"name": o["name"][:160], "tactics": tactics[:14]}
            if o.get("x_mitre_deprecated"):
                entry["deprecated"] = True
            if o.get("revoked"):
                entry["revoked"] = True
            # Two objects can carry one id (a revoked one and its successor): keep the live one.
            old = techniques.get(tid)
            if old is None or (old.get("revoked") or old.get("deprecated")):
                techniques[tid] = entry

    for o in objects:
        if o.get("type") == "relationship" and o.get("relationship_type") == "revoked-by":
            src, dst = by_stix.get(str(o.get("source_ref"))), by_stix.get(str(o.get("target_ref")))
            if src and dst and src != dst and techniques.get(src, {}).get("revoked"):
                techniques[src]["revoked_by"] = dst

    ordered = [tactic_by_stix[r] for r in order if r in tactic_by_stix]
    ordered += [t for s, t in sorted(tactic_by_stix.items()) if s not in set(order)]
    if not techniques or not ordered:
        raise ValueError("the bundle has no techniques or no tactics")
    return {
        "attack_version": version,
        "fetched_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tactics": ordered,
        "techniques": dict(sorted(techniques.items())),
    }


def validate_index(index: object) -> dict:
    """Check a loaded index has the shape this package relies on."""
    if not isinstance(index, dict):
        raise ValueError("index is not an object")
    techs, tactics = index.get("techniques"), index.get("tactics")
    if not isinstance(techs, dict) or not isinstance(tactics, list) or len(techs) < 100:
        raise ValueError("index is missing techniques or tactics")
    if not isinstance(index.get("attack_version"), str) or not _VERSION_RE.match(index["attack_version"]):
        raise ValueError("index has no ATT&CK version")
    for t in tactics:
        if not (isinstance(t, dict) and isinstance(t.get("shortname"), str)
                and _TACTIC_RE.match(t["shortname"]) and isinstance(t.get("name"), str)):
            raise ValueError("index has a malformed tactic")
    for tid, t in techs.items():
        if not (isinstance(tid, str) and _ID_RE.match(tid) and isinstance(t, dict)
                and isinstance(t.get("name"), str) and isinstance(t.get("tactics"), list)
                and all(isinstance(x, str) and _TACTIC_RE.match(x) for x in t["tactics"])):
            raise ValueError(f"index has a malformed technique: {str(tid)[:20]}")
        rb = t.get("revoked_by")
        if rb is not None and not (isinstance(rb, str) and _ID_RE.match(rb)):
            raise ValueError("index has a malformed replacement id")
    return index


# ── Load ─────────────────────────────────────────────────────────

def _read(path: Path) -> dict:
    if path.stat().st_size > MAX_INDEX_BYTES:
        raise ValueError("index file is too large")
    with path.open(encoding="utf-8") as fh:
        return validate_index(json.load(fh))


def use_cache(path: Path | str | None) -> None:
    """Tell the package where the server keeps its refreshed copy."""
    global _cache_path, _current
    with _lock:
        _cache_path = Path(path) if path else None
        _current = None


def load() -> dict:
    """The index in use: the refreshed cache if it is readable and at least as
    new as the bundled snapshot, else the snapshot."""
    global _current
    with _lock:
        if _current is not None:
            return _current
        snapshot = _read(SNAPSHOT_FILE)
        chosen = snapshot
        if _cache_path is not None and not offline():
            try:
                cached = _read(_cache_path)
                if _version_key(cached["attack_version"]) >= _version_key(snapshot["attack_version"]):
                    chosen = cached
            except (OSError, ValueError):
                pass
        _current = chosen
        return chosen


def _version_key(v: str) -> tuple:
    return tuple(int(p) for p in v.split("."))


def _install(index: dict) -> None:
    global _current
    with _lock:
        _current = index
    for hook in list(_on_change):
        hook()


_on_change: list = []


def on_change(hook) -> None:
    """Call `hook()` whenever a refreshed index is installed (to clear caches)."""
    _on_change.append(hook)


# ── Fetch (the only network access) ──────────────────────────────

def fetch_bundle(url: str = BUNDLE_URL, timeout: int = FETCH_TIMEOUT_SECONDS) -> dict:
    import urllib.error
    import urllib.request
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    if parts.scheme != "https" or parts.hostname != BUNDLE_HOST:
        raise ValueError("the ATT&CK bundle is only fetched over https from " + BUNDLE_HOST)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    req = urllib.request.Request(url, headers={"User-Agent": "attack-index-sync"})
    with opener.open(req, timeout=timeout) as resp:
        chunks, size = [], 0
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_BUNDLE_BYTES:
                raise ValueError("the ATT&CK bundle is larger than expected")
            chunks.append(chunk)
    return json.loads(b"".join(chunks).decode("utf-8"))


def _write(path: Path, index: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(index, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text + "\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def refresh(force: bool = False) -> bool:
    """Download the live list into the cache if the cache is missing or older
    than a day. Returns True when a new index was installed. Never raises."""
    if offline() or _cache_path is None:
        return False
    try:
        if (not force and _cache_path.exists()
                and time.time() - _cache_path.stat().st_mtime < REFRESH_AFTER_SECONDS):
            return False
        index = validate_index(reduce_bundle(fetch_bundle()))
        _write(_cache_path, index)
        _install(index)
        return True
    except Exception as exc:  # network down, odd payload: keep what we have
        print(f"[firewatch] ATT&CK refresh skipped: {type(exc).__name__}", file=sys.stderr)
        return False


def refresh_in_background() -> threading.Thread | None:
    if offline() or _cache_path is None:
        return None
    thread = threading.Thread(target=refresh, name="attack-refresh", daemon=True)
    thread.start()
    return thread


def main(argv: list[str] | None = None) -> int:
    """`python -m firewatch.attack_index [bundle.json]` rewrites the bundled snapshot."""
    args = sys.argv[1:] if argv is None else argv
    if args:
        with open(args[0], encoding="utf-8") as fh:
            bundle = json.load(fh)
    else:
        bundle = fetch_bundle()
    index = validate_index(reduce_bundle(bundle))
    _write(SNAPSHOT_FILE, index)
    live = sum(1 for t in index["techniques"].values() if not t.get("revoked") and not t.get("deprecated"))
    print(f"ATT&CK {index['attack_version']}: {live} current techniques, "
          f"{len(index['techniques']) - live} revoked or deprecated, {len(index['tactics'])} tactics")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
