# REPORT — ClawHunt #1804「数据安全与合规模块」可运行成果

日期 2026-12-21（Asia/Shanghai）。机器：macOS，Python 3.9.6（无 docker / node / 浏览器）。
解释器：`/Users/liujinjing/rider-recruit-demo/.venv/bin/python`。仓库：`/Users/liujinjing/rider-build/t5`（**不是 git 仓库，未创建任何 commit，未推送远端**；`eval/samples.jsonl` 已在仓库目录内随仓库交付）。

## 1. 新增 / 修改文件

| 文件 | 行数 | 内容 |
|---|---|---|
| `app/pii.py` | 214 | 规则法检测 phone（含 `138-0013-8000` / `138 0013 8000`）/ idcard（18 位 + X 校验位）/ 中文姓名 / 省市区街道地址；`detect` / `mask` / `tokenize` |
| `eval/samples.jsonl` | 95 条 | 合成标注样本（28 条负例；带空格/连字符手机号、外文姓名、地址混写、非法身份证号等边界） |
| `eval/pii_eval.py` | 98 | 计算逐类 recall / precision / FP 率，打印并写 `eval/report.json` |
| `eval/report.json` | — | 上述实跑结果 |
| `app/audit.py` | 113 | 追加式哈希链审计日志 + `verify_chain(path)`（编辑 / 删除 / 乱序 / 尾部截断 via `.head`） |
| `scripts/verify_audit.py` | 24 | CLI：打印 `OK` 或 `TAMPERED at seq N: <reason>`，篡改时退出码 1 |
| `scripts/demo_tamper.py` | 36 | 复现脚本：写 5 行日志 → 复制 → 改第 3 行 → 两份都跑 CLI |
| `app/rbac.py` | 52 | 5 个角色按 city / station 划范围 |
| `app/retention.py` | 141 | 可注入时钟、`run_cleanup(now)`、`withdraw_consent(id)`、`Store`（只存 token/掩码） |
| `tests/test_security.py` | 213 | AC1–AC6 + 文档检查共 7 个测试 |
| `tests/test_contract.py` | 改 | detokenize 用例加上 `X-Actor-Role: admin` 头（新契约要求角色头）；原 400 断言保留 |
| `app/main.py` | 改 | 新增 `/api/v1/pii/scan`、`/api/v1/candidates`（POST/GET/{id}、withdraw-consent）、`/api/v1/retention/cleanup`、`/api/v1/audit/verify`；detokenize 先验角色（403）再验 reason（400），两种情况都写审计 |
| `DEPENDENCIES.md` | — | 运行时/测试/传递依赖的版本与许可证（来自 venv 已装元数据） |
| `docs/owasp-self-check.md` | — | OWASP Top 10 (2021) 逐项人工自查，明确写缺口 |
| `README.md` | 改 | 新增 Run/Test 命令、真实输出、已实跑/未验证 |
| `.gitignore` | 改 | 加 `data/` |

新增代码约 890 行（含测试与脚本）。

## 2. 真实命令与真实输出

### 2.1 单元测试（AC8）

```text
$ cd /Users/liujinjing/rider-build/t5 && /Users/liujinjing/rider-recruit-demo/.venv/bin/python -m pytest -q
..................                                                       [100%]
18 passed in 0.24s
```

### 2.2 敏感信息识别评测（AC2）

```text
$ /Users/liujinjing/rider-recruit-demo/.venv/bin/python eval/pii_eval.py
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

（过程如实记录：第一版 address recall 92.6% / FP 3 个、name 96.9%；按失败样本改的是**检测规则**——省名前的「为」字停用、村/路成分优先级、路名后接「线」不当地址、二字姓名后接虚词/顿号放宽——**没有改任何标注**。`王五` 那一条是把 NAME2 边界从「前后都不得是汉字」放宽为「后接 都/在/的 等常见虚词或标点可判」，属于规则调整，不是改标签。）

### 2.3 审计篡改检测（AC4）

```text
$ .venv/bin/python scripts/demo_tamper.py /tmp/t5-audit-demo
original -> exit 0: OK
tampered line 3 -> exit 1: TAMPERED at seq 3: content does not match hash (edited)
```

pytest `test_ac4_tamper_detection` 还覆盖：删掉第 2 行 → `[2]`；对调第 4/5 行 → 检出 4；截掉末尾第 5 行（保留 `.head`）→ `[5]`；未改文件 CLI 输出 `OK` 退出码 0。

### 2.4 实跑 uvicorn（端口 8018，跑完已停）

- `GET /health` → `{"status":"ok"}`
- `POST /api/v1/candidates`（admin，310100/S01）→ `{"id":"c0001","name_token":"〔姓名_1〕","phone_token":"〔手机号_1〕","area_text":"〔地址_1〕","area_masked":"上海****",...}`
- `GET /api/v1/candidates/c0001`：city_manager@310100 → 200；city_manager@110100 → 403 `{"code":"forbidden_scope",...}`
- `POST /api/v1/vault/detokenize`：auditor → 403 `FORBIDDEN_ROLE`；recruiter 无 reason → 400 `REASON_REQUIRED`；recruiter 带 reason → 200 `{"token":"〔手机号_1〕","value":"138-0013-8000"}`
- `POST /api/v1/retention/cleanup {"now":"2027-01-01T00:00:00Z"}` → `deleted:1`，`deletions.jsonl` 写入 `{"candidate_id":"c0001","deleted_at":"2027-01-01T00:00:00Z","reason":"retention_expired","method":"anonymize_in_place",...}`
- `GET /api/v1/audit/verify` → `{"ok":true,"tampered":[],"rows":8}`；`verify_audit.py /tmp/t5-smoke/audit.jsonl` → `OK`

### 2.5 依赖许可证（AC7 前半）

用 venv 的 `pip show` 与 `importlib.metadata`（2026-12-21 实读）：fastapi 0.128.8 MIT；pydantic 2.13.5 MIT；starlette 0.49.3 BSD-3-Clause；uvicorn 0.39.0 BSD-3-Clause；httpx 0.28.1 BSD-3-Clause；pytest 8.4.2 MIT。传递依赖中 certifi 为 MPL-2.0（其余 MIT/BSD/PSF），已在 `DEPENDENCIES.md` 写明。注意该 venv 的 `pip show` 对 fastapi/pydantic/starlette/uvicorn 的 `License:` 行是空的，这几项取自同装元数据的 `License` 字段（不是猜的）。

## 3. 逐条对照验收标准（如实）

| AC | 状态 | 证据 / 缺口 |
|---|---|---|
| 0 可运行成果 | 部分 | 源码 + README 启动说明 + 本机实跑；**不是 git 仓库、未提交 commit、未推远端**（机器规则禁止）；docker compose 未验证 |
| 1 脱敏与还原 | 有 | `test_ac1`：`13800138000`/`138-0013-8000` → `138****8000`，`王伟` → `王**`，tokenize/detokenize 往返一致；`/api/v1/pii/scan` 实测 |
| 2 敏感信息识别 | 有（自建样本） | 手机号 25/25=100%、身份证 11/11=100%、姓名 32/32=100%、地址 27/27=100%，FP 0/95=0%；**样本为自建合成集**，已知残留误报（见 §4） |
| 3 detokenize 拒绝 + 审计 | 有 | 无权限 → 403 + `detokenize_denied no_permission` 行；无 reason → 400 + `detokenize_denied missing_reason` 行；成功 → `detokenize` 行 |
| 4 篡改定位 | 有 | `verify_chain` 返回被篡改 seq；CLI 打印 `TAMPERED at seq 3`；编辑/删除/乱序/尾部截断均有测试 |
| 5 清理与撤回 | 有 | `FixedClock.advance(days=20)` → cleanup 删除到期 1 条（原地匿名化：token 字段置 null、status=deleted）、保留未到期；`deletions.jsonl` + 审计行；撤回同意立即删除 |
| 6 越权拒绝 | 有 | 5 角色各有用例：admin 全域；city_manager 跨市 403；station_manager 同市跨站 403；recruiter 跨市 403 + 无写权 403；auditor 只读、detokenize 403。**admin 无「拒绝」用例**（设计上全域），以「无角色头 / 未知角色 → 403」代替 |
| 7 依赖扫描 + OWASP | 仅一半 | `DEPENDENCIES.md` 版本/许可证已实读；`docs/owasp-self-check.md` 为人工自查并写明缺口。**未跑任何漏洞扫描工具**（venv 无 pip-audit/safety，无外网安装），不声称「无未处理高危项」 |
| 8 单测一条命令全绿 | 有 | `python -m pytest -q` → `18 passed in 0.24s`，本文件与 README 附输出 |

## 4. 直说的缺口 / 风险

1. **样本自建**：95 条合成样本由作者按同一规则体系编写，100%/0% 只代表这 95 条，不等于真实语料表现。实测已知误报：`王国的历史很长` → 姓名 `王国`；`长城路不好走` → 地址 `长城路`；`朝阳区望京SOHO塔1 2201室` 只识别到 `朝阳区`（漏掉后半段门牌）；`客户住万科城市花园` 未识别。银行卡号、邮箱、护照、人脸均未覆盖。
2. **无依赖漏洞扫描**：AC7 的「依赖扫描」没有跑工具，只有版本与许可证清单；「无未处理的高危项」目前**无法证明**。
3. **身份是自报请求头**：`X-Actor-Role` / `X-Actor-City` / `X-Actor-Station`，无 JWT 验签；`/api/v1/pii/scan`、`/api/v1/vault/tokenize` 未鉴权。
4. **无 TLS、无限流、无持久化**：候选人与金库在进程内存，审计与删除记录是本地 jsonl；`.head` 与审计文件同目录，能同时改写两者的人可重算整条链（无 HMAC 签名密钥）。生产应放 WORM 存储或用签名密钥。
5. **docker compose 未验证**（本机无 docker），沿用原 README 的声明。
6. **非 git 仓库**：未 commit、未 push（按机器规则）。
7. 撤回同意/清理为「原地匿名化」（PII 字段置空 + status=deleted），记录行本身保留 id/city/station 作为删除凭证；如需物理删除整行需另改。
