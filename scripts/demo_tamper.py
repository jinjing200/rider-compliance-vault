#!/usr/bin/env python3
"""Write a small sample audit log, copy it, tamper line 3, and run verify_audit.py on both copies.
Usage: python scripts/demo_tamper.py [workdir]   (default: a temp dir)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.audit import AuditLog  # noqa: E402

work = sys.argv[1] if len(sys.argv) > 1 else tempfile.mkdtemp(prefix="audit-demo-")
os.makedirs(work, exist_ok=True)
good = os.path.join(work, "audit.jsonl")
for p in (good, good + ".head", os.path.join(work, "tampered.jsonl")):
    if os.path.exists(p):
        os.remove(p)
log = AuditLog(good)
for i in range(1, 6):
    log.append("demo", "action_%d" % i, "target_%d" % i, "detail %d" % i)
bad = os.path.join(work, "tampered.jsonl")
shutil.copy(good, bad)
shutil.copy(good + ".head", bad + ".head")
lines = open(bad, encoding="utf-8").read().splitlines()
row = json.loads(lines[2])
row["detail"] = "detail 3 (edited by attacker)"
lines[2] = json.dumps(row, ensure_ascii=False)
open(bad, "w", encoding="utf-8").write("\n".join(lines) + "\n")
cli = os.path.join(ROOT, "scripts", "verify_audit.py")
for name, path in (("original", good), ("tampered line 3", bad)):
    out = subprocess.run([sys.executable, cli, path], capture_output=True, text=True)
    print("%s -> exit %d: %s" % (name, out.returncode, out.stdout.strip()))
