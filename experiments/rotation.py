"""Key rotation experiment: JWKS cache lifespan vs. new-key gap and old-key window.

Method: see src/jwtlab/rotation.py and docs/lifecycle_experiments.md.

Run:  PYTHONPATH=src python experiments/rotation.py

Writes:
    results/rotation_runs.csv     one row per (library, scenario, phase)
    results/rotation_summary.csv  mean / max per (library, scenario)
"""
from __future__ import annotations

import argparse
import csv
import platform
import statistics
from importlib import metadata
from pathlib import Path

from jwtlab.adapters import ALL
from jwtlab.interface import Policy, ValidationContext
from jwtlab.keys import load_keys
from jwtlab.rotation import Decider, Scenario, phases, simulate

RESULTS = Path(__file__).resolve().parents[1] / "results"
CACHE_S = (0, 60, 300, 3600)
T0 = 100_000          # arbitrary simulated second of the rotation


def scenarios() -> list[Scenario]:
    out = []
    for L in CACHE_S:
        out.append(Scenario("fixed", L))
        out.append(Scenario("refetch_unknown", L))
        if L > 0:
            out.append(Scenario("fixed", L, prepublish_s=L))
    # fetch-flood: attacker sends an unknown kid every second
    out.append(Scenario("fixed", 300, flood=True))
    out.append(Scenario("refetch_unknown", 300, flood=True))
    out.append(Scenario("refetch_unknown", 300, min_refetch_s=60, flood=True))
    return out


def label(sc: Scenario) -> str:
    parts = [sc.behaviour]
    if sc.prepublish_s:
        parts.append(f"prepublish={sc.prepublish_s}s")
    if sc.min_refetch_s:
        parts.append(f"min_refetch={sc.min_refetch_s}s")
    if sc.flood:
        parts.append("unknown-kid flood")
    return ", ".join(parts)


def write(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser(description="Key rotation experiment")
    ap.add_argument("--out", type=Path, default=RESULTS)
    a = ap.parse_args()
    v = metadata.version
    print(f"Python {platform.python_version()} | PyJWT {v('PyJWT')} | joserfc {v('joserfc')} | "
          f"{platform.platform()}\n")

    ctx = ValidationContext(Policy(), load_keys(), set())
    runs, summary = [], []
    for adapter in ALL:
        decide = Decider(adapter.CONFIGS["D_hardened"], ctx)
        for sc in scenarios():
            res = []
            for ph in phases(sc.cache_s):
                r = simulate(sc, decide, T0, ph)
                if not r["old_ok_before_t0"]:
                    raise RuntimeError(f"old token rejected before rotation: {sc}")
                res.append(r)
                runs.append({"library": adapter.LIBRARY, "scenario": label(sc), "cache_s": sc.cache_s,
                             "phase_s": ph, "new_key_gap_s": r["new_key_gap_s"],
                             "old_key_window_s": r["old_key_window_s"],
                             "fetches_per_h": r["fetches_per_h"]})
            gaps = [r["new_key_gap_s"] for r in res]
            wins = [r["old_key_window_s"] for r in res]
            summary.append({"library": adapter.LIBRARY, "scenario": label(sc), "cache_s": sc.cache_s,
                            "runs": len(res),
                            "mean_new_key_gap_s": round(statistics.mean(gaps), 1), "max_new_key_gap_s": max(gaps),
                            "mean_old_key_window_s": round(statistics.mean(wins), 1),
                            "max_old_key_window_s": max(wins),
                            "mean_fetches_per_h": round(statistics.mean(r["fetches_per_h"] for r in res), 1)})

    a.out.mkdir(exist_ok=True)
    write(a.out / "rotation_runs.csv", runs)
    write(a.out / "rotation_summary.csv", summary)

    print("| library | scenario | cache L (s) | new-key gap mean / max (s) | old-key window mean / max (s) | JWKS fetches/h |")
    print("|---|---|---|---|---|---|")
    for s in summary:
        print(f"| {s['library']} | {s['scenario']} | {s['cache_s']} | "
              f"{s['mean_new_key_gap_s']} / {s['max_new_key_gap_s']} | "
              f"{s['mean_old_key_window_s']} / {s['max_old_key_window_s']} | {s['mean_fetches_per_h']} |")
    print(f"\nWrote {a.out / 'rotation_runs.csv'} and rotation_summary.csv")


if __name__ == "__main__":
    main()
