"""Evaluate app.pii detectors on eval/samples.jsonl (synthetic, labelled).

Run:  python eval/pii_eval.py        (from the repo root)
Prints per-type recall / precision / false-positive rate and writes eval/report.json.
Exit code 1 if phone/idcard recall < 100% or name/address recall < 95%.
"""
import json
import os
import sys
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app import pii  # noqa: E402

TYPES = ["phone", "idcard", "name", "address"]
THRESHOLDS = {"phone": 1.0, "idcard": 1.0, "name": 0.95, "address": 0.95}


def norm(type_, value):
    if type_ == "phone":
        return "".join(ch for ch in value if ch.isdigit())
    if type_ == "idcard":
        return value.upper()
    return value


def evaluate(samples):
    stats = {t: {"gold": 0, "tp": 0, "fp": 0, "fn": 0} for t in TYPES}
    missed, spurious, negatives_fp = [], [], 0
    for s in samples:
        gold = [(e["type"], norm(e["type"], e["value"])) for e in s["entities"]]
        det = [(h["type"], norm(h["type"], h["value"])) for h in pii.detect(s["text"])]
        used = [False] * len(det)
        for g in gold:
            stats[g[0]]["gold"] += 1
            hit = next((i for i, d in enumerate(det) if not used[i] and d == g), None)
            if hit is None:
                stats[g[0]]["fn"] += 1
                missed.append({"id": s["id"], "type": g[0], "value": g[1], "text": s["text"]})
            else:
                used[hit] = True
                stats[g[0]]["tp"] += 1
        for i, d in enumerate(det):
            if not used[i]:
                stats[d[0]]["fp"] += 1
                spurious.append({"id": s["id"], "type": d[0], "value": d[1], "text": s["text"]})
                if not gold:
                    negatives_fp += 1
    report = {"generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
              "samples": len(samples), "negatives": sum(1 for s in samples if not s["entities"]),
              "types": {}, "missed": missed, "spurious": spurious, "negatives_false_positive_spans": negatives_fp}
    ok = True
    for t in TYPES:
        st = stats[t]
        recall = st["tp"] / st["gold"] if st["gold"] else 1.0
        fp_rate = st["fp"] / (st["tp"] + st["fp"]) if (st["tp"] + st["fp"]) else 0.0
        report["types"][t] = {"gold": st["gold"], "tp": st["tp"], "fn": st["fn"], "fp": st["fp"],
                              "recall": round(recall, 4), "fp_rate": round(fp_rate, 4),
                              "threshold_recall": THRESHOLDS[t], "pass": recall >= THRESHOLDS[t]}
        ok = ok and recall >= THRESHOLDS[t]
    tot_tp = sum(stats[t]["tp"] for t in TYPES)
    tot_fp = sum(stats[t]["fp"] for t in TYPES)
    tot_gold = sum(stats[t]["gold"] for t in TYPES)
    report["overall"] = {"gold": tot_gold, "tp": tot_tp, "fp": tot_fp,
                         "recall": round(tot_tp / tot_gold, 4) if tot_gold else 1.0,
                         "fp_rate": round(tot_fp / (tot_tp + tot_fp), 4) if (tot_tp + tot_fp) else 0.0}
    report["pass"] = ok
    return report


def main():
    path = os.path.join(ROOT, "eval", "samples.jsonl")
    samples = [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]
    rep = evaluate(samples)
    out = os.path.join(ROOT, "eval", "report.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(rep, f, ensure_ascii=False, indent=2)
    print("samples=%d (negatives=%d) gold_entities=%d" % (rep["samples"], rep["negatives"], rep["overall"]["gold"]))
    print("%-8s %5s %4s %4s %4s %8s %8s %s" % ("type", "gold", "tp", "fn", "fp", "recall", "fp_rate", "pass"))
    for t in TYPES:
        r = rep["types"][t]
        print("%-8s %5d %4d %4d %4d %7.1f%% %7.1f%% %s" % (
            t, r["gold"], r["tp"], r["fn"], r["fp"], r["recall"] * 100, r["fp_rate"] * 100,
            "OK" if r["pass"] else "FAIL"))
    print("overall recall=%.1f%% fp_rate=%.1f%% negatives_fp_spans=%d" % (
        rep["overall"]["recall"] * 100, rep["overall"]["fp_rate"] * 100, rep["negatives_false_positive_spans"]))
    for m in rep["missed"]:
        print("MISSED  %s %s %r | %s" % (m["id"], m["type"], m["value"], m["text"]))
    for m in rep["spurious"]:
        print("SPURIOUS %s %s %r | %s" % (m["id"], m["type"], m["value"], m["text"]))
    print("report written:", os.path.relpath(out, ROOT))
    print("RESULT:", "PASS" if rep["pass"] else "FAIL")
    return 0 if rep["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
