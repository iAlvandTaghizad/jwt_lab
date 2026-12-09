"""Latency benchmark: how long does one token validation take?

For every (library, config) it times one validation of
    V01  a valid token       (accepted)
    S01  a tampered token    (rejected, so the exception path is measured too)

Method (docs/TASK_teammate1.md, Task 2):
    1. warm-up: 200 calls per (library, config, case), not measured
    2. measure N = 5000 calls, each timed with time.perf_counter_ns()
    3. repeat the whole measurement R = 5 times
    4. per repetition, and pooled over all repetitions: median and p95 in microseconds

The repetitions are the OUTER loop and the (library, config, case) combinations
the inner loop, so slow drift of the machine (heat, background work) is spread
over all combinations instead of hitting the last one only.
The garbage collector is switched off during timing, so a collection pause
does not land in the middle of a measurement.

Output:
    results/latency.csv   columns: library, config, case, repetition, median_us, p95_us, n
                          repetition = 1..R, plus one row per combination with
                          repetition = "all" (all R x N timings pooled; n = R x N)
    stdout                Python, library, OS and CPU details for the report

Run:  PYTHONPATH=src python bench/latency.py
"""
from __future__ import annotations

import argparse
import csv
import gc
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from importlib import metadata
from pathlib import Path

from jwtlab.adapters import ALL
from jwtlab.corpus import REVOKED_JTIS, build_corpus
from jwtlab.interface import Policy, ValidationContext
from jwtlab.keys import load_keys

RESULTS = Path(__file__).resolve().parents[1] / "results"
CASES = ("V01", "S01")          # valid token, rejected (tampered) token
WARMUP, N, REPS = 200, 5000, 5


def cpu_model() -> str:
    """Best-effort CPU name; platform.processor() alone says only 'arm' on a Mac."""
    try:
        if sys.platform == "darwin":
            return subprocess.check_output(
                ["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip()
        if sys.platform.startswith("linux"):
            with open("/proc/cpuinfo") as f:
                for line in f:
                    if line.startswith("model name"):
                        return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or platform.machine() or "unknown"


def print_environment() -> None:
    def version(pkg: str) -> str:
        try:
            return metadata.version(pkg)
        except metadata.PackageNotFoundError:
            return "not installed"

    print("Environment")
    print(f"  Python        {platform.python_version()} ({platform.python_implementation()})")
    print(f"  PyJWT         {version('PyJWT')}")
    print(f"  joserfc       {version('joserfc')}")
    print(f"  cryptography  {version('cryptography')}")
    print(f"  OS            {platform.platform()}")
    print(f"  CPU           {cpu_model()}")
    print(f"  CPU cores     {os.cpu_count()}")
    print()


def percentile(sorted_values: list[float], q: float) -> float:
    """Nearest-rank percentile of an already sorted list."""
    return sorted_values[max(0, math.ceil(q * len(sorted_values)) - 1)]


def summarize(samples_ns: list[int]) -> tuple[float, float]:
    """(median, p95) in microseconds."""
    us = sorted(s / 1000 for s in samples_ns)
    return statistics.median(us), percentile(us, 0.95)


def measure(validate, token: str, ctx: ValidationContext, n: int) -> list[int]:
    perf = time.perf_counter_ns
    samples = []
    for _ in range(n):
        t0 = perf()
        validate(token, ctx)
        samples.append(perf() - t0)
    return samples


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--n", type=int, default=N, help=f"timed calls per repetition (default {N})")
    ap.add_argument("--reps", type=int, default=REPS, help=f"repetitions (default {REPS})")
    ap.add_argument("--warmup", type=int, default=WARMUP, help=f"warm-up calls (default {WARMUP})")
    ap.add_argument("--out", type=Path, default=RESULTS / "latency.csv", help="output CSV path")
    args = ap.parse_args()

    print_environment()

    ctx = ValidationContext(Policy(), load_keys(), set(REVOKED_JTIS))
    tokens = {c.id: c.token for c in build_corpus(ctx)}
    combos = [(a.LIBRARY, cfg, case, fn)
              for a in ALL for cfg, fn in a.CONFIGS.items() for case in CASES]

    # 1. warm-up (not measured)
    for _, _, case, fn in combos:
        for _ in range(args.warmup):
            fn(tokens[case], ctx)

    # 2.-3. measurement, R repetitions of N calls per combination
    pooled = {(lib, cfg, case): [] for lib, cfg, case, _ in combos}
    rows = []
    gc.collect()
    gc.disable()
    try:
        for rep in range(1, args.reps + 1):
            for lib, cfg, case, fn in combos:
                samples = measure(fn, tokens[case], ctx, args.n)
                pooled[(lib, cfg, case)].extend(samples)
                med, p95 = summarize(samples)
                rows.append([lib, cfg, case, rep, f"{med:.2f}", f"{p95:.2f}", len(samples)])
            print(f"repetition {rep}/{args.reps} done", flush=True)
    finally:
        gc.enable()

    # 4. pooled numbers over all repetitions
    for (lib, cfg, case), samples in pooled.items():
        med, p95 = summarize(samples)
        rows.append([lib, cfg, case, "all", f"{med:.2f}", f"{p95:.2f}", len(samples)])

    args.out.parent.mkdir(exist_ok=True)
    with open(args.out, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["library", "config", "case", "repetition", "median_us", "p95_us", "n"])
        w.writerows(rows)

    print(f"\nWrote {args.out}\n")
    print("| library | config | case | median (us) | p95 (us) |")
    print("|---|---|---|---|---|")
    for r in rows:
        if r[3] == "all":
            print(f"| {r[0]} | {r[1]} | {r[2]} | {r[4]} | {r[5]} |")


if __name__ == "__main__":
    main()
