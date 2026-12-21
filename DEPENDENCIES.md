# Dependencies and licenses

Source: installed package metadata in the venv `/Users/liujinjing/rider-recruit-demo/.venv`
(Python 3.9.6), read on 2026-12-21 with `pip show <pkg>` and `importlib.metadata.metadata(<pkg>)`
(`License-Expression` / `License` field + `Classifier: License :: ...`).
Note: this venv's `pip show` prints an empty `License:` line for fastapi / pydantic / starlette /
uvicorn; the license values below for those come from the same installed metadata's `License`
field via `importlib.metadata` (not guessed). `pip show httpx` and `pip show pytest` print the
license directly.

## Runtime dependencies (imported by app/ when serving)

| Package | Version | License | Verified from | Used for |
|---|---|---|---|---|
| fastapi | 0.128.8 | MIT | metadata `License: MIT` | HTTP API framework |
| pydantic | 2.13.5 | MIT | metadata `License: MIT` | request/response models |
| starlette | 0.49.3 | BSD-3-Clause | metadata `License: BSD-3-Clause` | ASGI toolkit under FastAPI (Request, responses) |
| uvicorn | 0.39.0 | BSD-3-Clause | metadata `License: BSD-3-Clause` | ASGI server (`uvicorn app.main:app`) |
| httpx | 0.28.1 | BSD-3-Clause | `pip show httpx` + metadata | HTTP client used by app/llm.py and tests |

## Test-only dependency

| Package | Version | License | Verified from | Used for |
|---|---|---|---|---|
| pytest | 8.4.2 | MIT | `pip show pytest` + metadata | `python -m pytest -q` |

## Transitive dependencies present in the venv (not imported directly by our code)

| Package | Version | License | Verified from |
|---|---|---|---|
| pydantic-core | 2.46.5 | MIT | metadata `License: MIT` |
| annotated-types | 0.7.0 | MIT | classifier `MIT License` (License field empty) |
| typing-extensions | 4.16.0 | PSF-2.0 | metadata `License: PSF-2.0` |
| typing-inspection | 0.4.2 | MIT | metadata `License: MIT` |
| anyio | 4.12.1 | MIT | metadata `License: MIT` |
| h11 | 0.16.0 | MIT | metadata `License: MIT` |
| click | 8.1.8 | BSD-3-Clause | classifier `BSD License` (License field empty) |
| httpcore | 1.0.9 | BSD-3-Clause | metadata `License: BSD-3-Clause` |
| idna | 3.20 | BSD-3-Clause | metadata `License: BSD-3-Clause` |
| certifi | 2026.11.20 | MPL-2.0 | metadata `License: MPL-2.0` + classifier |

Licence note: all direct dependencies are MIT / BSD-3-Clause (permissive). The only non-permissive
transitive package is certifi (MPL-2.0, file-level copyleft, used only as the CA bundle by httpx);
it is not modified or redistributed by this repo's source.

## Not done here (honest gaps)

- No automated vulnerability/dependency scan (no `pip-audit` / `safety` / `npm audit` / SCA tool)
  was run, because those tools are not installed in this environment and there is no network
  install step in this task. **No CVE scan result is claimed.** Running
  `pip install pip-audit && pip-audit -r requirements.txt` on a networked machine is the next step.
- `requirements.txt` pins nothing (plain package names); a lock file is not included.
