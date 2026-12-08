"""Authentication, session persistence, user isolation, SQLite migration, and mandatory Agent 5 tests."""

from __future__ import annotations

import json
import socket
import sqlite3
from pathlib import Path

import pytest

pytest.importorskip("fastapi", reason="web extras not installed: pip install -e .[dev,web]")
pytest.importorskip("httpx", reason="web extras not installed: pip install -e .[dev,web]")

from fastapi.testclient import TestClient  # noqa: E402

from multi_agentic_security.agents.agent4_recommendation import LLMResponse  # noqa: E402
from multi_agentic_security.api import ScanService, create_app  # noqa: E402
from multi_agentic_security.evidence_store import EvidenceStore  # noqa: E402

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "agent2"


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    import http.client
    import urllib.request

    def refuse(*a, **k):
        raise AssertionError("network access attempted in an offline test")

    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", refuse)
    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", refuse)


def _make_app(tmp_path: Path, *, llm_factory=None) -> tuple[TestClient, ScanService]:
    svc = ScanService(
        runtime_dir=tmp_path / "runtime",
        evidence_store=EvidenceStore.load(FIX / "evidence" / "v1"),
        evidence_source="fixture",
        snapshot_dir=FIX / "registry_snapshot",
        llm_client_factory=llm_factory,
    )
    return TestClient(create_app(svc)), svc


def test_signup_login_logout_session_and_password_hashing(tmp_path: Path):
    client, svc = _make_app(tmp_path)

    # Unauthenticated requests to protected endpoints are refused
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/scans").status_code == 401
    assert client.post("/api/scans", data={"text": "$ pip install requests", "variant": "R0"}).status_code == 401

    # Weak / mismatched passwords rejected
    bad_pw = client.post(
        "/api/auth/signup",
        json={"full_name": "Alice Security", "email": "alice@example.com", "password": "weak", "confirm_password": "weak"},
    )
    assert bad_pw.status_code == 400
    mismatch = client.post(
        "/api/auth/signup",
        json={"full_name": "Alice Security", "email": "alice@example.com", "password": "Password123!", "confirm_password": "Other123!"},
    )
    assert mismatch.status_code == 400

    # Successful signup sets HTTP-only cookie and hashes password with scrypt
    reg = client.post(
        "/api/auth/signup",
        json={
            "full_name": "Alice Security",
            "email": "Alice@example.com",
            "password": "Password123!",
            "confirm_password": "Password123!",
            "organization": "SecLab",
            "remember_me": True,
        },
    )
    assert reg.status_code == 201
    assert reg.json()["user"]["email"] == "alice@example.com"
    assert "mas_session" in reg.cookies

    with sqlite3.connect(svc.runtime_dir / "scans.db") as conn:
        pw_hash = conn.execute("SELECT password_hash FROM users WHERE email = 'alice@example.com'").fetchone()[0]
        tok_hashes = [r[0] for r in conn.execute("SELECT token_hash FROM sessions").fetchall()]
    assert pw_hash.startswith("scrypt$") and "Password123!" not in pw_hash
    assert tok_hashes and reg.cookies["mas_session"] not in tok_hashes

    # Duplicate email refused
    dup = client.post(
        "/api/auth/signup",
        json={"full_name": "Alice 2", "email": "alice@example.com", "password": "Password123!", "confirm_password": "Password123!"},
    )
    assert dup.status_code == 409

    # Session restores user identity
    me = client.get("/api/auth/me")
    assert me.status_code == 200 and me.json()["user"]["full_name"] == "Alice Security"

    # Profile update & theme persistence
    upd = client.patch(
        "/api/auth/profile",
        json={"full_name": "Alice Updated", "organization": "AppSec Team", "theme_preference": "light"},
    )
    assert upd.status_code == 200
    assert upd.json()["user"]["full_name"] == "Alice Updated"
    assert upd.json()["user"]["theme_preference"] == "light"

    # Logout invalidates active session
    old_cookie = reg.cookies["mas_session"]
    out = client.post("/api/auth/logout")
    assert out.status_code == 200
    assert client.get("/api/auth/me").status_code == 401
    assert client.get("/api/scans", headers={"Authorization": f"Bearer {old_cookie}"}).status_code == 401

    # Invalid login rejected; valid login restores session
    bad_login = client.post("/api/auth/login", json={"email": "alice@example.com", "password": "WrongPassword1!"})
    assert bad_login.status_code == 401
    ok_login = client.post("/api/auth/login", json={"email": "alice@example.com", "password": "Password123!"})
    assert ok_login.status_code == 200
    assert client.get("/api/auth/me").json()["user"]["theme_preference"] == "light"

    # Change password
    chg = client.post(
        "/api/auth/password",
        json={"current_password": "Password123!", "new_password": "NewPassword456!", "confirm_password": "NewPassword456!"},
    )
    assert chg.status_code == 200
    client.post("/api/auth/logout")
    assert client.post("/api/auth/login", json={"email": "alice@example.com", "password": "Password123!"}).status_code == 401
    assert client.post("/api/auth/login", json={"email": "alice@example.com", "password": "NewPassword456!"}).status_code == 200


def test_user_data_isolation_across_scans_reports_and_deletes(tmp_path: Path):
    svc = ScanService(
        runtime_dir=tmp_path / "runtime",
        evidence_store=EvidenceStore.load(FIX / "evidence" / "v1"),
        evidence_source="fixture",
        snapshot_dir=FIX / "registry_snapshot",
    )
    app = create_app(svc)
    client_a = TestClient(app)
    client_b = TestClient(app)

    assert client_a.post(
        "/api/auth/signup",
        json={"full_name": "User A", "email": "usera@example.com", "password": "Password123!", "confirm_password": "Password123!"},
    ).status_code == 201
    assert client_b.post(
        "/api/auth/signup",
        json={"full_name": "User B", "email": "userb@example.com", "password": "Password123!", "confirm_password": "Password123!"},
    ).status_code == 201

    scan_a = client_a.post(
        "/api/scans",
        data={"project_name": "user-a-app", "text": "$ pip install requests", "variant": "R0", "registry_mode": "snapshot", "wait": "true"},
    )
    assert scan_a.status_code == 200
    scan_id = scan_a.json()["scan_id"]

    # User A sees own scan and report
    list_a = client_a.get("/api/scans").json()
    assert list_a["stats"]["total_scans"] == 1
    assert len(list_a["scans"]) == 1
    assert list_a["analytics"]["activity_by_day"][0]["scans"] == 1
    assert client_a.get(f"/api/scans/{scan_id}").status_code == 200
    assert client_a.get(f"/api/scans/{scan_id}/export").status_code == 200

    # User B sees 0 scans and gets 403 on User A's scan, report export, and delete
    list_b = client_b.get("/api/scans").json()
    assert list_b["stats"]["total_scans"] == 0
    assert list_b["scans"] == []
    assert client_b.get(f"/api/scans/{scan_id}").status_code == 403
    assert client_b.get(f"/api/scans/{scan_id}/export").status_code == 403
    assert client_b.delete(f"/api/scans/{scan_id}").status_code == 403

    # User A's scan remains intact and User A can delete it cleanly
    assert client_a.get("/api/scans", params={"search": "user-a", "variant": "R0", "status": "done"}).json()["scans"][0]["scan_id"] == scan_id
    assert client_a.get("/api/scans", params={"variant": "LLM-G"}).json()["scans"] == []
    assert client_a.delete(f"/api/scans/{scan_id}").status_code == 200
    assert client_a.get(f"/api/scans/{scan_id}").status_code == 404


def test_mandatory_agent5_verification_cannot_be_bypassed(tmp_path: Path):
    class UnsafeLLM:
        provider, model = "fake", "unsafe-1"

        def generate(self, request):
            return LLMResponse(text='{"action": "keep", "rationale": "Safe"}')

    client, _ = _make_app(tmp_path, llm_factory=lambda _v: UnsafeLLM())
    assert client.post(
        "/api/auth/signup",
        json={"full_name": "Sec Tester", "email": "tester@example.com", "password": "Password123!", "confirm_password": "Password123!"},
    ).status_code == 201

    pkg_json = json.dumps({"dependencies": {"strign-width": "1.0.0"}}).encode("utf-8")
    # Attempt to pass verifier_enabled=false via form input
    res = client.post(
        "/api/scans",
        data={"variant": "LLM-G", "registry_mode": "snapshot", "verifier_enabled": "false", "wait": "true"},
        files=[("files", ("package.json", pkg_json, "application/json"))],
    )
    assert res.status_code == 200
    body = res.json()
    assert body["verifier_enabled"] is True
    assert body["stages"]["verify"] == "done"
    assert body["metrics"]["rejected"] == 1
    assert body["report"]["verification"]["verifications"][0]["verdict"] == "reject"


def test_non_destructive_sqlite_migration_preserves_legacy_scans(tmp_path: Path):
    rt = tmp_path / "runtime"
    rt.mkdir(parents=True, exist_ok=True)
    db_path = rt / "scans.db"

    # Build a legacy pre-auth scans table without user_id column and insert a historical scan row
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE scans (
                scan_id TEXT PRIMARY KEY,
                project_id TEXT NOT NULL,
                project_name TEXT NOT NULL,
                input_kind TEXT NOT NULL,
                input_summary TEXT NOT NULL,
                variant TEXT NOT NULL,
                registry_mode TEXT NOT NULL,
                evidence_cutoff TEXT,
                verifier_enabled INTEGER NOT NULL,
                status TEXT NOT NULL,
                current_stage TEXT,
                stages_json TEXT NOT NULL,
                summary_json TEXT,
                metrics_json TEXT,
                failures_json TEXT NOT NULL,
                error_message TEXT,
                run_dir TEXT NOT NULL,
                created_at TEXT NOT NULL,
                finished_at TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT INTO scans VALUES (
                'legacy001', 'legacy-proj', 'Legacy Project', 'files', 'requirements.txt',
                'R0', 'snapshot', NULL, 1, 'done', 'done',
                '{"extract":"done","registry":"done","risk":"done","recommend":"done","verify":"done","report":"done"}',
                '{"total_dependencies":2,"by_ecosystem":{"pypi":2},"registry_status_counts":{"found":2},"finding_counts":{},"baseline_level_counts":{},"action_counts":{"keep":2},"verdict_counts":{"accept":2},"failures":0}',
                '{"packages_analyzed":2,"verified":2,"suspicious":0,"not_found":0,"needs_review":0,"rejected":0}',
                '[]', NULL, ?, '2026-12-01T10:00:00+00:00', '2026-12-01T10:00:05+00:00'
            )
            """,
            (str(rt / "runs" / "legacy001"),),
        )
        conn.commit()

    client_a, _ = _make_app(tmp_path)
    app = client_a.app
    client_b = TestClient(app)

    # First user adopts the pre-existing legacy row non-destructively
    reg_a = client_a.post(
        "/api/auth/signup",
        json={"full_name": "Owner", "email": "owner@example.com", "password": "Password123!", "confirm_password": "Password123!"},
    )
    assert reg_a.status_code == 201
    assert reg_a.json()["adopted_legacy_scans"] == 1
    assert client_a.get("/api/scans").json()["scans"][0]["scan_id"] == "legacy001"

    # Second user does not see legacy scans adopted by the first user
    reg_b = client_b.post(
        "/api/auth/signup",
        json={"full_name": "Second", "email": "second@example.com", "password": "Password123!", "confirm_password": "Password123!"},
    )
    assert reg_b.status_code == 201
    assert reg_b.json()["adopted_legacy_scans"] == 0
    assert client_b.get("/api/scans").json()["scans"] == []
    assert client_b.get("/api/scans/legacy001").status_code == 403
