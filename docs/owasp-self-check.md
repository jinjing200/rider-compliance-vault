# OWASP Top 10 (2021) self-check — 数据安全与合规模块 (ClawHunt #1804)

This is a **manual, code-reading self-check** of this demo repo, not a penetration test and not a
tool scan. "Covered" means code in this repo implements something for it and a test exercises it;
"not covered" means the module does nothing for it. Gaps are listed bluntly.

| # | Category | What this module does | Status / gaps |
|---|---|---|---|
| A01 | Broken Access Control | `app/rbac.py`: roles admin / city_manager / station_manager / recruiter / auditor scoped by city + station; `/api/v1/candidates/{id}` returns 403 `forbidden_scope` out of scope; denials audited. Tests: `test_ac6_rbac_every_role`. | Covered for the in-process demo. **Gap:** identity is a self-asserted `X-Actor-Role` header (no JWT signature verification in this module); no per-endpoint policy engine beyond the hand-written checks; `/api/v1/pii/scan` and `/api/v1/vault/tokenize` are unauthenticated (demo convenience). |
| A02 | Cryptographic Failures | Audit chain uses SHA-256; vault is in-memory token map. | **Gap / not covered:** no TLS termination (uvicorn plain HTTP; must sit behind a TLS reverse proxy); tokens are placeholders, not format-preserving encryption; SHA-256 chain is tamper-evident, not tamper-proof (an attacker who can rewrite the whole file + `.head` can recompute it — the `.head` file should live on append-only/WORM storage in production). No encryption at rest. |
| A03 | Injection | Pydantic-typed JSON bodies; no SQL, no shell, no template rendering; regexes are linear with bounded quantifiers. | Covered in what exists. **Gap:** no database layer here, so no parameterised-query evidence; regex ReDoS on very long inputs is not tested. |
| A04 | Insecure Design | Retention/anonymisation by default (`retention_until`), consent withdrawal deletes immediately, detokenize requires role + reason, deletion records kept. | Partially covered. **Gap:** no abuse-case rate limits on detokenize (a recruiter can detokenize unlimited tokens); no dual-control / approval for bulk export; no separate consent ledger. |
| A05 | Security Misconfiguration | Demo defaults only (`data/audit.jsonl` local files). | **Gap / not covered:** no security headers middleware, no CORS policy, no `/docs` disable switch, no config hardening, no secrets management. |
| A06 | Vulnerable & Outdated Components | `DEPENDENCIES.md` lists installed versions and licenses from metadata. | **Gap:** no SCA / CVE scan was run (tool not installed); versions are whatever is in the venv. |
| A07 | Identification & Authentication Failures | Contract says employees use Bearer JWT, candidates use session token (mock is fine); the base demo mocks sessions. | **Gap / not covered in this module:** no JWT issuance/validation, no password policy, no session expiry/rotation tests here. RBAC trusts request headers. |
| A08 | Software & Data Integrity Failures | Hash-chained audit log; `verify_chain` detects edit / deletion / reorder / tail truncation; CLI `scripts/verify_audit.py`. | Covered for the log. **Gap:** no signing key (HMAC) — anyone with write access can append valid rows; no integrity check on dependencies (no lockfile hashes). |
| A09 | Security Logging & Monitoring Failures | Audit rows for detokenize success/denial, candidate read/create/denial, retention deletion, cleanup runs; append-only file + `.head`. | Partially covered. **Gap:** no log shipping/alerting, no monitoring of repeated 403s, no retention policy for the audit log itself; audit file is plain local disk. |
| A10 | SSRF | The module makes no outbound HTTP requests from user input (httpx is used only for the optional LLM/webhook demo calls with fixed URLs). | **Gap:** no URL allow-list implemented because no user-supplied URL is fetched; if webhook URLs become user-configurable, SSRF filtering must be added. |

## Explicitly NOT covered anywhere in this repo

- TLS termination (run behind nginx/caddy in production)
- Rate limiting / throttling / brute-force protection
- WAF, DDoS protection, network segmentation
- Encryption at rest or in transit inside the app
- Real JWT signing/verification, OAuth/OIDC, MFA
- Real CVE/dependency scanning (no tool run — no result claimed)
- Load/DoS testing and regex ReDoS testing
- Penetration test or third-party security audit
