# 依赖漏洞扫描（AC7）— rider-compliance-vault

扫描时间：2026-12-21（Asia/Shanghai）。被测环境：本机 venv（Python 3.9.6，`pip freeze` 23 个包）。
扫描方式：把 `pip freeze` 的每个包（PyPI 生态，名称+精确版本）POST 到 OSV.dev `https://api.osv.dev/v1/querybatch`，逐条对 `https://api.osv.dev/v1/vulns/{id}` 取严重级别与 fixed 版本。
（本机无 pip-audit / safety，离线环境装不上；OSV 是 pip-audit 的上游库，等价于一次在线依赖扫描。）

## 结果（23 个包，3 个包命中，共 16 条公告）

| 包 | 已装版本 | 命中 | 级别 | fixed | 交付镜像里的处置 |
|---|---|---|---|---|---|
| anyio | 4.12.1 | GHSA-82r6-8w77-94w6（TLSStream IDNA 2003 主机名编码 → 证书欺骗） | CRITICAL | 4.14.2 | W1 升级到 >=4.14.2 后复扫 |
| anyio | 4.12.1 | GHSA-5p39-cfhj-2xmp（process-pool worker stderr 不排空阻塞） | MODERATE | 4.14.2 | 同上 |
| anyio | 4.12.1 | PYSEC-2026-4024 / PYSEC-2026-4025 | — | 4.14.2 | 同上 |
| starlette | 0.49.3 | GHSA-82w8-qh3p-5jfq（request.form() 的 max_fields/max_part_size 对 urlencoded 被忽略 → DoS） | HIGH | 1.3.1 | W1 升级到 >=1.3.1 后复扫 |
| starlette | 0.49.3 | GHSA-wqp7-x3pw-xc5r（Windows 下 StaticFiles 的 UNC 路径 → SSRF/NTLM 凭据泄露） | HIGH | 1.1.0 | 同上 |
| starlette | 0.49.3 | GHSA-86qp-5c8j-p5mr / GHSA-x746-7m8f-x49c / GHSA-jp82-jpqv-5vv3 + PYSEC-2026-161/2280/2281/248/249 | LOW/MODERATE | 1.0.1 / 1.1.0 / 1.3.0 / 1.3.1 | 同上 |
| pytest | 8.4.2 | GHSA-6w46-j5rx-g56g、PYSEC-2026-1845（/tmp/pytest-of-{user} 目录处理） | MODERATE | 9.0.3 | 仅开发/测试依赖，不进运行时镜像；W1 升级后复扫 |

其余 20 个包（fastapi 0.128.8、pydantic 2.13.5、httpx 0.28.1、uvicorn 0.39.0、h11、httpcore、idna、certifi 等）OSV 无命中。

## 说明与局限（如实写）

1. 本机 PyPI 索引目前最高只到 anyio 4.12.1 / pytest 8.x：`pip download anyio==4.14.2` 返回 `No matching distribution found`，所以这次没有在本机升级后复扫。「升级到 fixed 版本并复扫 0 高危」写在交付期第 1 周（Docker 镜像里做，镜像内跑同一条 OSV 查询出报告）。
2. 当前 demo 暴露面与命中项的关系：
   - 全部接口是 JSON，没有 `request.form()` 与文件上传，也没有挂载 StaticFiles → 两条 starlette HIGH 在 demo 中不可达；
   - 服务本身是服务端，不外拨 IDN 主机名（模型 base_url 为 ASCII 域名或 mock）→ anyio CRITICAL 在 demo 中不可达；
   - pytest 不装进运行时镜像。
3. 交付期复扫命令（可复跑）：`pip freeze` → OSV `querybatch`，把结果写入 `docs/dependency-scan-delivery.md`，任何 HIGH/CRITICAL 未清零不交付。
