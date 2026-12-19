import importlib
import os
import sys

import pytest

# Tests never fetch the live ATT&CK list: they use the snapshot in the package.
os.environ["FIREWATCH_ATTACK_OFFLINE"] = "1"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """A fresh app on an empty database, with a known admin."""
    monkeypatch.setenv("FIREWATCH_DB", str(tmp_path / "fw.db"))
    monkeypatch.setenv("FIREWATCH_ADMIN_USERNAME", "admin")
    monkeypatch.setenv("FIREWATCH_ADMIN_PASSWORD", "correct-horse-battery")
    monkeypatch.delenv("FIREWATCH_ENCRYPTION_KEY", raising=False)
    for name in [m for m in sys.modules if m == "server" or m.startswith("server.")]:
        del sys.modules[name]
    app_mod = importlib.import_module("server.app")
    from fastapi.testclient import TestClient
    with TestClient(app_mod.app) as c:
        c.app_mod = app_mod
        yield c


def login(client, username="admin", password="correct-horse-battery"):
    r = client.post("/api/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}


@pytest.fixture()
def admin(client):
    return login(client)


RULE = r"""
title: Certutil download test
tags: [attack.t1105]
level: high
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains: 'urlcache'
  condition: selection
"""
