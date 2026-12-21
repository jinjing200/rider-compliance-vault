"""Security & compliance tests for ClawHunt #1804 (AC1-AC8 subset)."""
import importlib.util
import json
import os
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from app import audit, pii, retention, vault
from app import main as main_mod

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ADMIN = {"X-Actor-Role": "admin", "X-Actor-Id": "admin:test"}
AUDITOR = {"X-Actor-Role": "auditor", "X-Actor-Id": "auditor:test"}


def h(role, city=None, station=None):
    d = {"X-Actor-Role": role, "X-Actor-Id": "%s:test" % role}
    if city:
        d["X-Actor-City"] = city
    if station:
        d["X-Actor-Station"] = station
    return d


@pytest.fixture()
def env(tmp_path, monkeypatch):
    vault.reset()
    monkeypatch.setattr(main_mod, "AUDIT", audit.AuditLog(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(main_mod, "DELETIONS_PATH", str(tmp_path / "deletions.jsonl"))
    monkeypatch.setattr(main_mod, "STORE", retention.Store())
    monkeypatch.setattr(main_mod, "CLOCK", retention.Clock())
    yield tmp_path
    vault.reset()


client = TestClient(main_mod.app)


def add_candidate(city="A", station="A1", retention_until="2099-01-01T00:00:00Z", phone="13800138000"):
    r = client.post("/api/v1/candidates", headers=ADMIN, json={
        "city_id": city, "station_id": station, "name": "王伟", "phone": phone,
        "area": "上海市浦东新区张江路88号3栋502室", "retention_until": retention_until})
    assert r.status_code == 200, r.text
    return r.json()["id"]


# --- AC1: tokenize/detokenize round-trip and mask formats --------------------
def test_ac1_roundtrip_and_mask_formats(env):
    assert pii.mask("13800138000", "phone") == "138****8000"
    assert pii.mask("138-0013-8000", "phone") == "138****8000"
    assert pii.mask("王伟", "name") == "王**"
    assert pii.mask("欧阳娜娜", "name").endswith("**")
    assert pii.mask("110105199003071239", "idcard") == "110105********1239"
    assert pii.mask("上海市浦东新区张江路88号", "address") == "上海****"
    tok = client.post("/api/v1/vault/tokenize", json={"type": "phone", "value": "138 0013 8000"}).json()["token"]
    assert tok.startswith("〔手机号_")
    r = client.post("/api/v1/vault/detokenize", headers=h("recruiter", "A"),
                    json={"token": tok, "reason": "回拨核验"})
    assert r.status_code == 200 and r.json()["value"] == "138 0013 8000"
    scan = client.post("/api/v1/pii/scan", json={"text": "联系王伟 138-0013-8000"}).json()
    assert "138" not in scan["text"] and "王伟" not in scan["text"]
    types = {e["type"]: e for e in scan["entities"]}
    assert types["phone"]["masked"] == "138****8000" and types["name"]["masked"] == "王**"


# --- AC2: detector evaluation on labelled synthetic samples ------------------
def test_ac2_eval_thresholds_and_fp_rate():
    spec = importlib.util.spec_from_file_location("pii_eval", os.path.join(ROOT, "eval", "pii_eval.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    samples = [json.loads(l) for l in open(os.path.join(ROOT, "eval", "samples.jsonl"), encoding="utf-8") if l.strip()]
    assert len(samples) >= 80 and sum(1 for s in samples if not s["entities"]) >= 20
    rep = mod.evaluate(samples)
    assert rep["types"]["phone"]["recall"] == 1.0
    assert rep["types"]["idcard"]["recall"] == 1.0
    assert rep["types"]["name"]["recall"] >= 0.95
    assert rep["types"]["address"]["recall"] >= 0.95
    for t in ("phone", "idcard", "name", "address"):
        assert "fp_rate" in rep["types"][t]
    assert rep["pass"] is True


# --- AC3: detokenize needs permission + reason, both audited -----------------
def test_ac3_detokenize_audited_refusals(env):
    tok = client.post("/api/v1/vault/tokenize", json={"type": "phone", "value": "13900001111"}).json()["token"]
    log = main_mod.AUDIT
    n0 = len(log.rows())
    r = client.post("/api/v1/vault/detokenize", headers=AUDITOR, json={"token": tok, "reason": "核对"})
    assert r.status_code == 403 and r.json()["code"] == "FORBIDDEN_ROLE"
    r = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": "核对"})
    assert r.status_code == 403
    r = client.post("/api/v1/vault/detokenize", headers=ADMIN, json={"token": tok, "reason": "  "})
    assert r.status_code == 400 and r.json()["code"] == "REASON_REQUIRED"
    rows = log.rows()[n0:]
    assert [x["action"] for x in rows] == ["detokenize_denied", "detokenize_denied", "detokenize_denied"]
    assert "no_permission" in rows[0]["detail"] and "missing_reason" in rows[2]["detail"]
    r = client.post("/api/v1/vault/detokenize", headers=h("recruiter", "A"), json={"token": tok, "reason": "回拨"})
    assert r.status_code == 200 and r.json()["value"] == "13900001111"
    assert log.rows()[-1]["action"] == "detokenize" and log.rows()[-1]["actor"] == "recruiter:test"
    assert audit.verify_chain(log.path) == []


# --- AC4: tampering is located by seq ---------------------------------------
def test_ac4_tamper_detection(env, tmp_path):
    log = main_mod.AUDIT
    for i in range(5):
        log.append("tester", "action_%d" % i, "t%d" % i, "detail %d" % i)
    path = log.path
    assert audit.verify_chain(path) == []
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "verify_audit.py"), path],
                         capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.strip() == "OK"
    lines = open(path, encoding="utf-8").read().splitlines()
    edited = os.path.join(str(tmp_path), "edited.jsonl")
    bad = list(lines)
    row = json.loads(bad[2])
    row["detail"] = "tampered"
    bad[2] = json.dumps(row, ensure_ascii=False)
    open(edited, "w", encoding="utf-8").write("\n".join(bad) + "\n")
    assert audit.verify_chain(edited) == [3]
    out = subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "verify_audit.py"), edited],
                         capture_output=True, text=True)
    assert out.returncode == 1 and "TAMPERED at seq 3" in out.stdout
    deleted = os.path.join(str(tmp_path), "deleted.jsonl")
    open(deleted, "w", encoding="utf-8").write("\n".join(lines[:1] + lines[2:]) + "\n")
    assert audit.verify_chain(deleted) == [2]
    swapped = os.path.join(str(tmp_path), "swapped.jsonl")
    sw = list(lines)
    sw[3], sw[4] = sw[4], sw[3]
    open(swapped, "w", encoding="utf-8").write("\n".join(sw) + "\n")
    assert 4 in audit.verify_chain(swapped)
    truncated = os.path.join(str(tmp_path), "audit_trunc.jsonl")
    open(truncated, "w", encoding="utf-8").write("\n".join(lines[:4]) + "\n")
    open(truncated + ".head", "w", encoding="utf-8").write(json.dumps({"seq": 5, "hash": "x"}))
    assert audit.verify_chain(truncated) == [5]
    assert client.get("/api/v1/audit/verify", headers=ADMIN).json()["ok"] is True


# --- AC5: retention cleanup with injectable clock, consent withdrawal -------
def test_ac5_retention_cleanup_and_withdraw(env, tmp_path, monkeypatch):
    clock = retention.FixedClock(retention._parse("2026-03-01T00:00:00Z"))
    monkeypatch.setattr(main_mod, "CLOCK", clock)
    expired = add_candidate(retention_until="2026-03-10T00:00:00Z")
    alive = add_candidate(retention_until="2026-06-01T00:00:00Z")
    r = client.post("/api/v1/retention/cleanup", headers=ADMIN, json={})
    assert r.json()["deleted"] == 0
    clock.advance(days=20)  # fast-forward to 2026-03-21
    r = client.post("/api/v1/retention/cleanup", headers=ADMIN, json={})
    assert r.status_code == 200 and r.json()["deleted"] == 1
    assert r.json()["records"][0]["candidate_id"] == expired
    gone = main_mod.STORE.get(expired)
    assert gone["status"] == "deleted" and gone["name_token"] is None and gone["phone_token"] is None
    assert gone["area_text"] is None and gone["deletion_reason"] == "retention_expired"
    assert main_mod.STORE.get(alive)["status"] == "active"
    recs = [json.loads(l) for l in open(main_mod.DELETIONS_PATH, encoding="utf-8")]
    assert recs == [r.json()["records"][0]] and recs[0]["reason"] == "retention_expired"
    assert main_mod.AUDIT.rows()[-2]["action"] == "delete:retention_expired"
    # withdraw consent -> immediate deletion, no clock advance
    w = client.post("/api/v1/candidates/%s/withdraw-consent" % alive, headers=ADMIN)
    assert w.status_code == 200 and w.json()["deleted"] is True
    assert main_mod.STORE.get(alive)["status"] == "deleted"
    assert main_mod.STORE.get(alive)["deletion_reason"] == "consent_withdrawn"
    recs = [json.loads(l) for l in open(main_mod.DELETIONS_PATH, encoding="utf-8")]
    assert recs[-1]["candidate_id"] == alive and recs[-1]["reason"] == "consent_withdrawn"
    assert audit.verify_chain(main_mod.AUDIT.path) == []


# --- AC6: RBAC per role, allowed + denied ------------------------------------
def test_ac6_rbac_every_role(env):
    a1 = add_candidate("A", "A1")
    a2 = add_candidate("A", "A2")
    b1 = add_candidate("B", "B1")
    table = [
        ("admin", h("admin"), a1, 200, None),
        ("city_manager", h("city_manager", "A"), a1, 200, b1),
        ("station_manager", h("station_manager", "A", "A1"), a1, 200, a2),
        ("recruiter", h("recruiter", "A"), a2, 200, b1),
        ("auditor", h("auditor"), a1, 200, None),  # global read-only; denied on writes/detokenize
    ]
    for role, hdr, ok_cid, ok_code, denied_cid in table:
        r = client.get("/api/v1/candidates/%s" % ok_cid, headers=hdr)
        assert r.status_code == ok_code, (role, r.text)
        if role == "auditor":
            assert "name_token" in r.json() and "王伟" not in json.dumps(r.json(), ensure_ascii=False)
        if denied_cid:
            r = client.get("/api/v1/candidates/%s" % denied_cid, headers=hdr)
            assert r.status_code == 403 and r.json()["code"] == "forbidden_scope", (role, r.text)
    # station_manager denied same-city other station
    r = client.get("/api/v1/candidates/%s" % a2, headers=h("station_manager", "A", "A1"))
    assert r.status_code == 403 and r.json()["code"] == "forbidden_scope"
    # write denials per role
    body = {"city_id": "A", "station_id": "A1", "name": "李娜", "phone": "13700001234", "area": "上海市黄浦区南京东路100号", "retention_until": "2099-01-01T00:00:00Z"}
    for hdr in (h("recruiter", "A"), h("auditor"), h("city_manager", "B"), h("station_manager", "A", "A2")):
        r = client.post("/api/v1/candidates", headers=hdr, json=body)
        assert r.status_code == 403, (hdr, r.text)
    # admin denied: unknown/absent role and auditor detokenize
    assert client.get("/api/v1/candidates/%s" % a1).status_code == 403
    assert client.get("/api/v1/candidates/%s" % a1, headers=h("superuser")).status_code == 403
    # every denial that reached scope check is audited
    acts = [x["action"] for x in main_mod.AUDIT.rows()]
    assert "candidate_read_denied" in acts and "candidate_create_denied" in acts


# --- AC7 docs presence (no fake scans) --------------------------------------
def test_docs_present():
    deps = open(os.path.join(ROOT, "DEPENDENCIES.md"), encoding="utf-8").read()
    for pkg in ("fastapi", "pydantic", "starlette", "uvicorn", "httpx", "pytest", "MIT", "BSD"):
        assert pkg in deps
    owasp = open(os.path.join(ROOT, "docs", "owasp-self-check.md"), encoding="utf-8").read()
    assert "A01" in owasp and "A10" in owasp and "not covered" in owasp.lower()
