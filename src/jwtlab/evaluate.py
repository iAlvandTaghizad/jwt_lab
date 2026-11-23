"""Run every adapter x config over the labeled corpus.

Usage:  python -m jwtlab.evaluate          (from src/, or with PYTHONPATH=src)

Writes:
    results/corpus.jsonl        the exact tokens used in this run
    results/decisions.csv       one row per (library, config, case)
    results/summary.csv         confusion counts per (library, config)
    results/by_class.csv        correct/incorrect per failure class
and prints a markdown summary.

Terminology (positive = "should be rejected", i.e. an attack/bad token):
    TP  bad token rejected          FN  bad token ACCEPTED  (security failure)
    TN  valid token accepted        FP  valid token REJECTED (false rejection)
"""
from __future__ import annotations

import csv
import platform
from collections import defaultdict
from pathlib import Path

import cryptography
import jwt as pyjwt

from .adapters import ALL
from .corpus import REVOKED_JTIS, build_corpus, dump_jsonl
from .interface import Policy, ValidationContext
from .keys import load_keys

RESULTS = Path(__file__).resolve().parents[2] / "results"


def outcome(expected: str, accepted: bool) -> str:
    if expected == "reject":
        return "FN" if accepted else "TP"
    return "TN" if accepted else "FP"


def main() -> None:
    RESULTS.mkdir(exist_ok=True)
    ctx = ValidationContext(Policy(), load_keys(), set(REVOKED_JTIS))
    cases = build_corpus(ctx)
    dump_jsonl(cases, RESULTS / "corpus.jsonl")

    rows = []
    for adapter in ALL:
        for cfg, validate in adapter.CONFIGS.items():
            for c in cases:
                r = validate(c.token, ctx)
                rows.append({
                    "library": adapter.LIBRARY, "config": cfg, "case": c.id,
                    "failure_class": c.failure_class, "expected": c.expected,
                    "accepted": r.accepted, "error": r.error or "",
                    "outcome": outcome(c.expected, r.accepted),
                })

    with open(RESULTS / "decisions.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)

    summary = defaultdict(lambda: defaultdict(int))
    by_class = defaultdict(dict)
    for r in rows:
        key = (r["library"], r["config"])
        summary[key][r["outcome"]] += 1
        by_class[(r["case"], r["failure_class"], r["expected"])][key] = (
            "ok" if r["outcome"] in ("TP", "TN") else r["outcome"])

    with open(RESULTS / "summary.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["library", "config", "TP", "FN", "TN", "FP", "accuracy"])
        for (lib, cfg), s in summary.items():
            n = sum(s.values())
            w.writerow([lib, cfg, s["TP"], s["FN"], s["TN"], s["FP"],
                        f"{(s['TP'] + s['TN']) / n:.3f}"])

    cols = list(summary.keys())
    with open(RESULTS / "by_class.csv", "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["case", "failure_class", "expected"] + [f"{l}:{c}" for l, c in cols])
        for (cid, cls, exp), res in by_class.items():
            w.writerow([cid, cls, exp] + [res.get(k, "") for k in cols])

    print(f"Python {platform.python_version()} | PyJWT {pyjwt.__version__} | "
          f"cryptography {cryptography.__version__}\n")
    print("| library | config | TP | FN (false accept) | TN | FP (false reject) |")
    print("|---|---|---|---|---|---|")
    for (lib, cfg), s in summary.items():
        print(f"| {lib} | {cfg} | {s['TP']} | {s['FN']} | {s['TN']} | {s['FP']} |")
    print("\nPer case (ok = correct; FN = accepted a bad token; FP = rejected a valid one):\n")
    print("| case | class | " + " | ".join(c for _, c in cols) + " |")
    print("|---|---|" + "---|" * len(cols))
    for (cid, cls, exp), res in by_class.items():
        print(f"| {cid} | {cls} | " + " | ".join(res.get(k, "") for k in cols) + " |")


if __name__ == "__main__":
    main()
