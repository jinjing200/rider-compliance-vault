"""AC1: field-level AES-256-GCM vault in SQLite + KMS key rotation (old data still decrypts)."""
import os
import sqlite3

from fastapi.testclient import TestClient

from app import main as main_mod
from app.fieldvault import FieldVault

ADMIN = {"X-Actor-Role": "admin", "X-Actor-Id": "admin:test"}
PHONE = "13800138000"
NAME = "王伟"


def _vault(tmp_path):
    return FieldVault(str(tmp_path / "vault.db"), str(tmp_path / "keys"))


def test_roundtrip_and_ciphertext_at_rest(tmp_path):
    fv = _vault(tmp_path)
    tok_p = fv.tokenize("phone", PHONE)
    tok_n = fv.tokenize("name", NAME)
    assert tok_p == "〔手机号_1〕" and tok_n == "〔姓名_1〕"
    assert fv.tokenize("phone", PHONE) == tok_p  # idempotent
    assert fv.detokenize(tok_p) == PHONE and fv.detokenize(tok_n) == NAME

    # raw SQL over the table: no plaintext in any column
    rows = fv.raw_rows()
    blob = b"".join(b if isinstance(b, bytes) else str(b).encode() for r in rows for b in r)
    assert PHONE.encode() not in blob and NAME.encode() not in blob
    # raw sqlite query as a DBA would run it
    con = sqlite3.connect(str(tmp_path / "vault.db"))
    dump = "\n".join(str(r) for r in con.execute("SELECT * FROM vault_fields"))
    assert PHONE not in dump and NAME not in dump
    # the DB file on disk does not contain the plaintext either
    raw = open(str(tmp_path / "vault.db"), "rb").read()
    assert PHONE.encode() not in raw and NAME.encode() not in raw
    # keys live in a separate directory, not in the DB
    assert os.path.exists(str(tmp_path / "keys" / "key_1.key"))
    assert PHONE.encode() not in open(str(tmp_path / "keys" / "key_1.key"), "rb").read()


def test_key_rotation_keeps_old_rows_decryptable(tmp_path):
    fv = _vault(tmp_path)
    old_tok = fv.tokenize("phone", PHONE)
    assert fv.raw_rows()[0][2] == 1  # key_version 1
    assert fv.rotate() == 2
    new_tok = fv.tokenize("phone", "13900139000")
    assert new_tok == "〔手机号_2〕"
    versions = {r[0]: r[2] for r in fv.raw_rows()}
    assert versions[old_tok] == 1 and versions[new_tok] == 2
    assert fv.detokenize(old_tok) == PHONE      # old key version still decrypts
    assert fv.detokenize(new_tok) == "13900139000"
    assert fv.tokenize("phone", PHONE) == old_tok  # lookup still idempotent after rotation


def test_tokenize_detokenize_api_with_encrypted_vault(tmp_path, monkeypatch):
    fv = _vault(tmp_path)
    monkeypatch.setattr(main_mod, "VAULT", fv)
    client = TestClient(main_mod.app)
    r = client.post("/api/v1/vault/tokenize", json={"type": "phone", "value": PHONE})
    assert r.status_code == 200 and r.json()["token"] == "〔手机号_1〕"
    tok = r.json()["token"]
    # contract requires permission + reason; both refusals audited
    r403 = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": "x"},
                       headers={"X-Actor-Role": "auditor", "X-Actor-Id": "auditor:test"})
    assert r403.status_code == 403
    r400 = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": "  "}, headers=ADMIN)
    assert r400.status_code == 400
    ok = client.post("/api/v1/vault/detokenize", json={"token": tok, "reason": "customer callback"},
                     headers=ADMIN)
    assert ok.status_code == 200 and ok.json()["value"] == PHONE
    assert client.get("/api/v1/vault/tokens").json()["tokens"] == [tok]
    assert PHONE.encode() not in open(str(tmp_path / "vault.db"), "rb").read()
