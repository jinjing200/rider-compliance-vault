#!/usr/bin/env python3
"""CLI: print OK, or TAMPERED at seq N (one line per tampered seq). Exit 1 if tampered."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from app.audit import verify_chain_report  # noqa: E402


def main(argv):
    if len(argv) != 2:
        print("usage: verify_audit.py <audit.jsonl>")
        return 2
    rep = verify_chain_report(argv[1])
    if rep["ok"]:
        print("OK")
        return 0
    for r in rep["reasons"]:
        print("TAMPERED at seq %d: %s" % (r["seq"], r["reason"]))
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
