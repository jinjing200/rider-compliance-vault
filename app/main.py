"""FastAPI entrypoint: 共用接口契约 v1 subset (demo, synthetic data only)."""
import os
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Optional

from . import agent, audit, pii, rbac, retention, vault
from .fieldvault import FieldVault

app = FastAPI(title="Rider Recruit Agent Demo", version="1.0.0")
SESSIONS = {}
DATA_DIR = os.environ.get("CLAWHUNT_DATA_DIR", "data")
AUDIT = audit.AuditLog(os.path.join(DATA_DIR, "audit.jsonl"))
DELETIONS_PATH = os.path.join(DATA_DIR, "deletions.jsonl")
CLOCK = retention.Clock()
STORE = retention.Store()
# Optional encrypted, DB-backed field vault (AC1): set VAULT_DB to enable (SQLite + AES-256-GCM + KMS files)
VAULT = FieldVault(os.environ["VAULT_DB"], os.environ.get("VAULT_KEYS", "keys")) if os.environ.get("VAULT_DB") else None


class MessageIn(BaseModel):
    text: str


class TokenizeIn(BaseModel):
    type: str
    value: str


class DetokenizeIn(BaseModel):
    token: str
    reason: Optional[str] = ""


class CandidateIn(BaseModel):
    city_id: str
    station_id: str
    name: str
    phone: str
    area: str
    birth_ym: Optional[str] = None
    job_type: Optional[str] = "fulltime"
    has_ebike: Optional[bool] = False
    start_text: Optional[str] = "尽快"
    experience_text: Optional[str] = ""
    health_cert: Optional[str] = "unknown"
    source_channel: Optional[str] = "demo"
    consent_version: Optional[str] = "v1"
    retention_until: str


class ScanIn(BaseModel):
    text: str


class CleanupIn(BaseModel):
    now: Optional[str] = None


def _as_dict(model):
    return model.model_dump() if hasattr(model, "model_dump") else model.dict()


def _err(status: int, code: str, message: str):
    return JSONResponse(status_code=status, content={"code": code, "message": message})


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/api/v1/agent/sessions")
def create_session():
    sid = uuid.uuid4().hex[:12]
    SESSIONS[sid] = agent.new_state()
    return {"session_id": sid}


@app.post("/api/v1/agent/sessions/{session_id}/messages")
def post_message(session_id: str, body: MessageIn):
    state = SESSIONS.get(session_id)
    if state is None:
        return _err(404, "SESSION_NOT_FOUND", "unknown session_id")
    return agent.handle_message(state, body.text)


@app.post("/api/v1/vault/tokenize")
def vault_tokenize(body: TokenizeIn):
    tok = VAULT.tokenize(body.type, body.value) if VAULT else vault.tokenize(body.type, body.value)
    return {"token": tok}


@app.get("/api/v1/vault/tokens")
def vault_tokens():
    """List placeholders only; never returns plaintext."""
    return {"tokens": VAULT.tokens() if VAULT else vault.tokens()}


@app.post("/api/v1/vault/detokenize")
def vault_detokenize(body: DetokenizeIn, request: Request):
    """Needs X-Actor-Role with detokenize permission AND a non-empty reason; both refusals are audited."""
    p = rbac.principal_from_headers(request.headers)
    actor = p.actor if p else "anonymous"
    if not rbac.has_perm(p, "detokenize"):
        AUDIT.append(actor, "detokenize_denied", body.token, "reason=no_permission")
        return _err(403, "FORBIDDEN_ROLE", "role lacks detokenize permission")
    if not (body.reason or "").strip():
        AUDIT.append(actor, "detokenize_denied", body.token, "reason=missing_reason")
        return _err(400, "REASON_REQUIRED", "reason is required for detokenization")
    try:
        value = VAULT.detokenize(body.token) if VAULT else vault.detokenize(body.token, body.reason)
    except KeyError:
        AUDIT.append(actor, "detokenize_failed", body.token, "unknown token")
        return _err(404, "TOKEN_NOT_FOUND", "unknown token")
    AUDIT.append(actor, "detokenize", body.token, "reason=%s" % body.reason.strip())
    return {"token": body.token, "value": value}


@app.post("/api/v1/pii/scan")
def pii_scan(body: ScanIn):
    """Detect + mask + tokenize PII in free text (deterministic rules, no model)."""
    res = pii.tokenize(body.text)
    return {"text": res["text"], "entities": res["entities"]}


@app.post("/api/v1/candidates")
def create_candidate(body: CandidateIn, request: Request):
    p = rbac.principal_from_headers(request.headers)
    if not rbac.has_perm(p, "write_candidate"):
        return _err(403, "FORBIDDEN_ROLE", "role lacks write_candidate permission")
    if not rbac.can_access_candidate(p, _as_dict(body)):
        AUDIT.append(p.actor, "candidate_create_denied", body.station_id, "out_of_scope city=%s" % body.city_id)
        return _err(403, "forbidden_scope", "city/station outside your scope")
    rec = STORE.create(_as_dict(body), CLOCK)
    AUDIT.append(p.actor, "candidate_create", rec["id"], "city=%s station=%s" % (rec["city_id"], rec["station_id"]))
    return rec


@app.get("/api/v1/candidates/{candidate_id}")
def get_candidate(candidate_id: str, request: Request):
    p = rbac.principal_from_headers(request.headers)
    if not rbac.has_perm(p, "read_candidate"):
        return _err(403, "FORBIDDEN_ROLE", "role lacks read_candidate permission")
    rec = STORE.get(candidate_id)
    if rec is None:
        return _err(404, "CANDIDATE_NOT_FOUND", "unknown candidate_id")
    if not rbac.can_access_candidate(p, rec):
        AUDIT.append(p.actor, "candidate_read_denied", candidate_id, "out_of_scope")
        return _err(403, "forbidden_scope", "city/station outside your scope")
    AUDIT.append(p.actor, "candidate_read", candidate_id, "role=%s" % p.role)
    return rec


@app.post("/api/v1/candidates/{candidate_id}/withdraw-consent")
def withdraw_consent(candidate_id: str, request: Request):
    p = rbac.principal_from_headers(request.headers)
    if not rbac.has_perm(p, "withdraw_consent"):
        return _err(403, "FORBIDDEN_ROLE", "role lacks withdraw_consent permission")
    rec = STORE.get(candidate_id)
    if rec is None:
        return _err(404, "CANDIDATE_NOT_FOUND", "unknown candidate_id")
    if not rbac.can_access_candidate(p, rec):
        return _err(403, "forbidden_scope", "city/station outside your scope")
    record = retention.withdraw_consent(candidate_id, STORE, CLOCK, audit=AUDIT, deletions_path=DELETIONS_PATH)
    return {"candidate_id": candidate_id, "deleted": True, "deletion_record": record}


@app.post("/api/v1/retention/cleanup")
def retention_cleanup(body: CleanupIn, request: Request):
    p = rbac.principal_from_headers(request.headers)
    if not rbac.has_perm(p, "cleanup") or p.role != "admin":
        return _err(403, "FORBIDDEN_ROLE", "cleanup requires admin")
    now = retention._parse(body.now) if body.now else CLOCK.now()
    done = retention.run_cleanup(now, STORE, audit=AUDIT, deletions_path=DELETIONS_PATH)
    AUDIT.append(p.actor, "retention_cleanup", "store", "now=%s deleted=%d" % (retention._iso(now), len(done)))
    return {"now": retention._iso(now), "deleted": len(done), "records": done}


@app.get("/api/v1/audit/verify")
def audit_verify(request: Request):
    p = rbac.principal_from_headers(request.headers)
    if not rbac.has_perm(p, "audit_read"):
        return _err(403, "FORBIDDEN_ROLE", "role lacks audit_read permission")
    rep = audit.verify_chain_report(AUDIT.path)
    return {"ok": rep["ok"], "tampered": rep["tampered"], "rows": len(AUDIT.rows())}
