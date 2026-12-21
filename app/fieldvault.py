"""Field-level encrypted vault (AC1): AES-256-GCM in SQLite + file-backed KMS with key rotation.

Design:
- Every plaintext value is encrypted field-by-field with AES-256-GCM (cryptography.AESGCM,
  96-bit random nonce, AAD = "token|type|key_version") and written to SQLite as ciphertext.
  A raw SELECT over the table (or a hexdump of the DB file) never shows the plaintext.
- Keys live in a key directory (KMS adapter FileKMS): one 32-byte key per version in
  key_<version>.key plus a `current` file. Keys and data are separate files.
- rotate(): bumps the current key version. New writes use the new key; old rows keep their
  key_version and still decrypt with the old key (tested).
- Token format is the contract placeholder 〔类型_序号〕; an HMAC lookup column (lookup.key)
  keeps tokenize idempotent for the same (type, value) across rotations.
"""
import hashlib
import hmac
import os
import sqlite3
import threading

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

TYPE_LABEL = {
    "phone": "手机号", "name": "姓名", "idcard": "身份证号", "email": "邮箱",
    "wechat": "微信号", "bankcard": "银行卡号", "address": "地址",
}

SCHEMA = """
CREATE TABLE IF NOT EXISTS vault_fields (
  token TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  key_version INTEGER NOT NULL,
  nonce BLOB NOT NULL,
  ciphertext BLOB NOT NULL,
  lookup TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_lookup ON vault_fields(type, lookup);
CREATE TABLE IF NOT EXISTS vault_counters (type TEXT PRIMARY KEY, n INTEGER NOT NULL);
"""


class FileKMS:
    """Local file-backed KMS adapter (replaceable by HashiCorp Vault / cloud KMS in delivery)."""

    def __init__(self, keys_dir):
        self.dir = keys_dir
        os.makedirs(self.dir, exist_ok=True)
        cur = os.path.join(self.dir, "current")
        if not os.path.exists(cur):
            self._write_key(1)
            with open(cur, "w") as f:
                f.write("1")
        self.current = int(open(cur).read().strip())
        if not os.path.exists(os.path.join(self.dir, "lookup.key")):
            with open(os.path.join(self.dir, "lookup.key"), "wb") as f:
                f.write(os.urandom(32))

    def _write_key(self, version):
        p = os.path.join(self.dir, "key_%d.key" % version)
        if not os.path.exists(p):
            with open(p, "wb") as f:
                f.write(os.urandom(32))
            os.chmod(p, 0o600)

    def key(self, version):
        with open(os.path.join(self.dir, "key_%d.key" % int(version)), "rb") as f:
            return f.read()

    def lookup_key(self):
        with open(os.path.join(self.dir, "lookup.key"), "rb") as f:
            return f.read()

    def rotate(self):
        self.current += 1
        self._write_key(self.current)
        with open(os.path.join(self.dir, "current"), "w") as f:
            f.write(str(self.current))
        return self.current


class FieldVault:
    def __init__(self, db_path, keys_dir):
        self.kms = FileKMS(keys_dir)
        self.db_path = db_path
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def _aad(self, token, type_, version):
        return ("%s|%s|%d" % (token, type_, version)).encode("utf-8")

    def _lookup(self, type_, value):
        return hmac.new(self.kms.lookup_key(), ("%s\x00%s" % (type_, value)).encode("utf-8"),
                        hashlib.sha256).hexdigest()

    def tokenize(self, type_, value):
        type_ = (type_ or "other").strip()
        value = value or ""
        with self._lock:
            row = self.conn.execute(
                "SELECT token FROM vault_fields WHERE type=? AND lookup=?",
                (type_, self._lookup(type_, value))).fetchone()
            if row:
                return row[0]
            cur = self.conn.execute("SELECT n FROM vault_counters WHERE type=?", (type_,)).fetchone()
            n = (cur[0] if cur else 0) + 1
            self.conn.execute("INSERT OR REPLACE INTO vault_counters(type, n) VALUES(?,?)", (type_, n))
            token = "〔%s_%d〕" % (TYPE_LABEL.get(type_, type_), n)
            version = self.kms.current
            nonce = os.urandom(12)
            ct = AESGCM(self.kms.key(version)).encrypt(
                nonce, value.encode("utf-8"), self._aad(token, type_, version))
            self.conn.execute(
                "INSERT INTO vault_fields(token, type, key_version, nonce, ciphertext, lookup) VALUES(?,?,?,?,?,?)",
                (token, type_, version, nonce, ct, self._lookup(type_, value)))
            self.conn.commit()
            return token

    def detokenize(self, token):
        with self._lock:
            row = self.conn.execute(
                "SELECT type, key_version, nonce, ciphertext FROM vault_fields WHERE token=?",
                (token,)).fetchone()
            if row is None:
                raise KeyError(token)
            type_, version, nonce, ct = row
            key = self.kms.key(version)  # old key version still readable after rotation
            pt = AESGCM(key).decrypt(nonce, ct, self._aad(token, type_, int(version)))
            return pt.decode("utf-8")

    def rotate(self):
        with self._lock:
            return self.kms.rotate()

    def tokens(self):
        with self._lock:
            return [r[0] for r in self.conn.execute("SELECT token FROM vault_fields ORDER BY rowid")]

    def raw_rows(self):
        """Debug helper for tests: raw SQL rows as stored (ciphertext only)."""
        with self._lock:
            return self.conn.execute(
                "SELECT token, type, key_version, nonce, ciphertext FROM vault_fields").fetchall()
