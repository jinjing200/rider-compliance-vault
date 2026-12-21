# rider-recruit-demo

Small, runnable reference skeleton for the **共用接口契约 v1** subset of a rider-recruitment Agent platform.
All data and policy text here are **synthetic** (no real stations, prices, or personal data). This is a bid-time runnable artifact, so this README separates what was actually executed on the authoring machine from what was not.

## What is inside

| Path | Purpose |
| --- | --- |
| `app/main.py` | FastAPI app: `/health`, `/api/v1/agent/sessions`, `/api/v1/agent/sessions/{id}/messages`, `/api/v1/vault/tokenize`, `/api/v1/vault/tokens`, `/api/v1/vault/detokenize` |
| `app/agent.py` | Deterministic slot-filling state machine for 7 fields (`name`, `birth_ym`, `area`, `job_type`, `has_ebike`, `start_text`, `experience_text`), under-18 exit (`end_minor`), policy Q&A with source, handoff on unknown questions, prompt-injection ignore, PII masking |
| `app/vault.py` | In-memory token vault: placeholders like `〔手机号_1〕`; plaintext only returned by detokenize with a non-empty `reason`; listing endpoint returns tokens only |
| `app/llm.py` | Optional LLM adapter (`OPENAI_BASE_URL` + `OPENAI_API_KEY`); default is a deterministic mock with no network |
| `docs/policy_faq.md` | Synthetic policy FAQ, `version: v1` (年龄要求 / 健康证 / 车辆要求 / 到站面试材料 / 收入与结算) |
| `outbox.py` | HMAC-SHA256 signed webhook sender: `X-Claw-Signature`, `X-Claw-Timestamp`, `X-Idempotency-Key`, retry with backoff on 5xx/429/network errors, same idempotency key across retries |
| `app/pii.py` | Deterministic (no-model) PII detectors: phone (incl. `138-0013-8000` / `138 0013 8000`), 18-digit ID with X checksum, Chinese names, city/district/street addresses; `detect(text)`, `mask(value, type)`, `tokenize(text)` (vault placeholders) |
| `eval/pii_eval.py`, `eval/samples.jsonl`, `eval/report.json` | Labelled synthetic eval set (95 samples, 28 negatives) + script printing per-type recall / false-positive rate and writing `eval/report.json` |
| `app/audit.py`, `scripts/verify_audit.py`, `scripts/demo_tamper.py` | Hash-chained append-only audit log (`{seq, ts, actor, action, target, detail, prev_hash, hash}`), `verify_chain(path)` -> tampered seq list (edit / deletion / reorder / tail truncation via `.head`), CLI prints `OK` or `TAMPERED at seq N` |
| `app/rbac.py` | Roles admin / city_manager / station_manager / recruiter / auditor scoped by city + station; out-of-scope -> 403 `forbidden_scope` |
| `app/retention.py` | Injectable clock (`Clock` / `FixedClock`), `run_cleanup(now)` anonymises expired records + writes deletion record (`deletions.jsonl` + audit), `withdraw_consent(id)` deletes immediately |
| `DEPENDENCIES.md`, `docs/owasp-self-check.md` | Runtime deps with versions/licenses read from installed metadata; OWASP Top 10 (2021) manual self-check with gaps marked |
| `tests/test_contract.py`, `tests/test_outbox.py`, `tests/test_security.py` | pytest suite (8 contract tests + 3 outbox tests + 7 security/compliance tests) |
| `Dockerfile`, `docker-compose.yml` | Container sketch (app + postgres:16) — **NOT verified**, see below |

## Run

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/uvicorn app.main:app --port 8000
# other terminal
curl -s http://127.0.0.1:8000/health
```

## Test

```bash
.venv/bin/python -m pytest -q
```

## 已在本机实跑 (actually executed on the authoring machine)

- Machine: macOS, Python **3.9.6**, git 2.50.1, **no docker, no node**.
- Installed versions resolved from `requirements.txt`: fastapi 0.128.8, pydantic 2.13.5, uvicorn (bundled), httpx 0.28.1, pytest 8.4.2.
- Test command: `.venv/bin/python -m pytest -q`
- Exact output:

```text
..................                                                       [100%]
18 passed in 0.24s
```

(18 tests = 8 contract + 3 outbox + 7 security/compliance `tests/test_security.py`; earlier run of the base 11 tests was `11 passed in 0.16s`.)

- Live smoke test with the real server: `.venv/bin/uvicorn app.main:app --port 8017` → `curl /health` returned `{"status":"ok"}`; a session message containing a raw phone number came back with `model_context.messages[0].content = "你好，手机 〔手机号_1〕"` (no raw digits in the response); `POST /api/v1/vault/detokenize` without `reason` returned HTTP 400.
- `OPENAI_BASE_URL` / `OPENAI_API_KEY` were not set during tests, so only the deterministic mock path was exercised.

## 未验证 / 不夸大 (NOT verified on this machine)

- **`Dockerfile` and `docker-compose.yml` were never built or run** — docker is not installed on the authoring machine. The compose file is a sketch (app + postgres:16 with healthcheck); the app does **not** read `DATABASE_URL` or persist anything to Postgres yet — all session state and vault mappings are in process memory. Do not cite compose as working until it has been run on a docker host.
- The optional **LLM adapter (`app/llm.py`) live HTTP path was not called** against any real provider; only the fallback/mock behavior is covered by tests.
- `uvicorn` was started only on `127.0.0.1:8017` briefly for the smoke test above, not under a process manager or behind a proxy.
- No auth, rate limiting, persistence, or multi-worker session sharing is implemented.

## Design notes

- **PII**: phone numbers (`1[3-9]\d{9}`) and 18-digit IDs are replaced with vault tokens before the text enters `model_context` or session state. The demo never asks for an ID card or bank card number.
- **Under 18**: a parsed `birth_ym` (accepts `91年5月`, `1991-05`, `1991年5月`, `1991.5`) implies age < 18 → polite refusal, `actions: ["end_minor"]`, session stops asking.
- **Policy Q&A**: only keyword hits in `docs/policy_faq.md` are answered; every answer carries `source: "policy_faq.md v1"` in JSON and `（来源：policy_faq.md v1）` in the reply. No match on a question → `actions: ["handoff"]` and 转人工; never fabricates.
- **Guardrails**: prompt-injection patterns are ignored and the pending question is repeated; templates avoid concrete income promises and discriminatory wording, and LLM output matching those patterns falls back to the safe template.
- **Completion**: once all 7 fields are filled, progress is `7/7` and `actions: ["show_stations"]`. Station listing / booking itself is intentionally out of scope for this skeleton.


## 安全与合规模块（ClawHunt #1804）— Run / Test / real outputs

```bash
# unit tests (one command, includes AC1-AC6 + docs checks)
.venv/bin/python -m pytest -q

# detector evaluation on the labelled synthetic samples (prints recall / FP rate, writes eval/report.json)
.venv/bin/python eval/pii_eval.py

# audit tamper demo: writes 5-row log, tampers line 3 in a copy, runs the CLI on both
.venv/bin/python scripts/demo_tamper.py /tmp/t5-audit-demo
.venv/bin/python scripts/verify_audit.py /tmp/t5-audit-demo/audit.jsonl          # OK
.venv/bin/python scripts/verify_audit.py /tmp/t5-audit-demo/tampered.jsonl       # TAMPERED at seq 3

# server
CLAWHUNT_DATA_DIR=/tmp/t5-smoke .venv/bin/uvicorn app.main:app --port 8018
```

Real outputs on the authoring machine (macOS, Python 3.9.6, 2026-12-21, venv `/Users/liujinjing/rider-recruit-demo/.venv`):

```text
$ .venv/bin/python eval/pii_eval.py
samples=95 (negatives=28) gold_entities=95
type      gold   tp   fn   fp   recall  fp_rate pass
phone       25   25    0    0   100.0%     0.0% OK
idcard      11   11    0    0   100.0%     0.0% OK
name        32   32    0    0   100.0%     0.0% OK
address     27   27    0    0   100.0%     0.0% OK
overall recall=100.0% fp_rate=0.0% negatives_fp_spans=0
report written: eval/report.json
RESULT: PASS
```

```text
$ .venv/bin/python scripts/demo_tamper.py /tmp/t5-audit-demo
original -> exit 0: OK
tampered line 3 -> exit 1: TAMPERED at seq 3: content does not match hash (edited)
```

Live server smoke (`uvicorn --port 8018`, `CLAWHUNT_DATA_DIR=/tmp/t5-smoke`): `/health` -> `{"status":"ok"}`;
`POST /api/v1/candidates` (admin, 310100/S01) -> `{"id":"c0001","name_token":"〔姓名_1〕","phone_token":"〔手机号_1〕","area_text":"〔地址_1〕","area_masked":"上海****",...}`;
`GET /api/v1/candidates/c0001` city_manager 310100 -> 200, city_manager 110100 -> 403 `{"code":"forbidden_scope",...}`;
detokenize as auditor -> 403 `FORBIDDEN_ROLE`; as recruiter without reason -> 400 `REASON_REQUIRED`; as recruiter with reason -> 200 `{"token":"〔手机号_1〕","value":"138-0013-8000"}`;
`POST /api/v1/retention/cleanup` with `{"now":"2027-01-01T00:00:00Z"}` -> `deleted:1` + record in `deletions.jsonl`; `GET /api/v1/audit/verify` -> `{"ok":true,"tampered":[],"rows":8}`; `verify_audit.py` on that file -> `OK`.

### 已在本机实跑（安全模块）

- pytest 18 passed（含 AC1–AC6 与文档检查），eval 脚本，`verify_audit.py` CLI（编辑/删除/乱序/尾部截断），`demo_tamper.py`，以及上面那次 uvicorn 实跑（端口 8018，跑完已停）。

### 未验证 / 不夸大（安全模块）

- **docker / docker-compose 仍未验证**（本机无 docker）。
- 敏感信息识别是**自建的 95 条合成样本**（不是第三方基准）：样本由作者按同一规则体系编写，100% / 0% FP 只代表这 95 条；已知残留误报：`王国的历史很长` 会被识别为姓名 `王国`（二字姓名 + 常见虚词后缀），`长城路不好走` 会被识别为地址 `长城路`。未做真实业务语料评测。
- 未做依赖漏洞扫描（无 pip-audit/safety），`DEPENDENCIES.md` 只有版本与许可证，没有任何 CVE 结论。
- 身份靠自报请求头 `X-Actor-Role` 等，没有 JWT 签名校验；无 TLS、无限流、无持久化（候选人与金库都在进程内存），审计日志落本地文件。
- 姓名/地址检测为规则法，只覆盖大陆手机号、18 位身份证、中文姓名、中文地址；银行卡号、护照、邮箱、人脸等未覆盖。

## AC1 加密保险箱（字段级 AES-256-GCM + 密钥轮换）

`app/fieldvault.py`：`FieldVault(db_path, keys_dir)` —— 明文逐字段 AES-256-GCM 加密写入 SQLite（96-bit 随机 nonce，AAD = `token|type|key_version`），密文与密钥分文件存放；`FileKMS` 每版本一把 32 字节密钥（`key_<版本>.key` + `current`），`rotate()` 后新写入用新密钥、旧行保留 key_version 仍可解密。`VAULT_DB` 环境变量设了就走它，否则沿用内存 vault。

```bash
.venv/bin/python -m pytest -q          # 21 passed in 1.08s（含 tests/test_vault_crypto.py 3 条：密文落盘、轮换后旧数据可解、tokenize/detokenize 契约）
```
