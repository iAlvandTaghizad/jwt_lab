"""Revocation experiment: delay until a revoked token is rejected, and the cost.

Method: see src/jwtlab/revocation.py and docs/lifecycle_experiments.md.

Run:  PYTHONPATH=src python experiments/revocation.py
      (--quick for a smoke run: fewer samples and calls)

Writes:
    results/revocation_delay.csv    one row per (library, strategy, param, t0)
    results/revocation_summary.csv  delay statistics per (library, strategy, param)
    results/revocation_latency.csv  per-request cost of each mechanism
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
from jwtlab.revocation import (IntrospectionClient, IntrospectionServer, Strategy,
                               denylist_of_size, first_rejection, mint, revocation_times,
                               time_calls, with_cache_hit, with_introspection)

RESULTS = Path(__file__).resolve().parents[1] / "results"
SEED = 8725
LIFETIMES_S = (60, 300, 900, 3600)      # strategy "lifetime": 1, 5, 15, 60 min
SYNC_S = (0, 10, 60)                    # strategy "denylist"
TTL_S = (0, 10, 60)                     # strategy "introspection"
TOKEN_LIFETIME_S = 900                  # token lifetime for denylist / introspection
DENYLIST_SIZE = 10_000                  # entries in the denylist for the latency test

STATE = {
    "lifetime": "none",
    "denylist": "set of revoked jtis (until each token expires); periodic sync",
    "introspection": "one cached answer per active token; issuer must be reachable",
}


def p95(values: list[float]) -> float:
    v = sorted(values)
    return v[max(0, -(-95 * len(v) // 100) - 1)]


def environment() -> str:
    v = metadata.version
    return (f"Python {platform.python_version()} | PyJWT {v('PyJWT')} | joserfc {v('joserfc')} | "
            f"cryptography {v('cryptography')} | {platform.platform()} | {platform.processor()}")


def strategies() -> list[Strategy]:
    return ([Strategy("lifetime", L, L) for L in LIFETIMES_S]
            + [Strategy("denylist", s, TOKEN_LIFETIME_S) for s in SYNC_S]
            + [Strategy("introspection", s, TOKEN_LIFETIME_S) for s in TTL_S])


def delay_runs(ctx: ValidationContext, samples: int) -> list[dict]:
    rows = []
    for adapter in ALL:
        validate = adapter.CONFIGS["D_hardened"]
        for st in strategies():
            for t0 in revocation_times(st.lifetime_s, samples, SEED):
                first, err = first_rejection(st, validate, ctx, t0)
                rows.append({"library": adapter.LIBRARY, "strategy": st.name,
                             "param_s": st.param_s, "token_lifetime_s": st.lifetime_s,
                             "t0_s": t0, "first_reject_s": first,
                             "delay_s": first - t0, "reject_reason": err})
    return rows


def summarize(rows: list[dict]) -> list[dict]:
    groups: dict[tuple, list[dict]] = {}
    for r in rows:
        groups.setdefault((r["library"], r["strategy"], r["param_s"], r["token_lifetime_s"]), []).append(r)
    out = []
    for (lib, st, param, life), rs in groups.items():
        d = [r["delay_s"] for r in rs]
        out.append({"library": lib, "strategy": st, "param_s": param, "token_lifetime_s": life,
                    "n": len(d), "mean_delay_s": round(statistics.mean(d), 1),
                    "median_delay_s": statistics.median(d), "p95_delay_s": p95(d),
                    "max_delay_s": max(d),
                    "reasons": ";".join(sorted({r["reject_reason"] for r in rs}))})
    return out


def latency_runs(ctx: ValidationContext, n: int, warmup: int) -> list[dict]:
    rows = []
    big = denylist_of_size(DENYLIST_SIZE)
    with IntrospectionServer(revoked=big) as srv:
        client = IntrospectionClient(srv.port)
        try:
            for adapter in ALL:
                d = adapter.CONFIGS["D_hardened"]
                token, _ = mint(ctx, 0, TOKEN_LIFETIME_S, "j-latency")
                plain = ctx.__class__(ctx.policy, ctx.keys, set())
                listed = ctx.__class__(ctx.policy, ctx.keys, big)
                cases = [
                    ("lifetime", "D_hardened, empty denylist", d, plain),
                    ("denylist", f"D_hardened, denylist of {DENYLIST_SIZE} jtis", d, listed),
                    ("introspection", "cache hit (local lookup)", with_cache_hit(d, {token: True}), plain),
                    ("introspection", "cache miss (HTTP POST to 127.0.0.1)", with_introspection(d, client), plain),
                ]
                for strategy, variant, fn, c in cases:
                    assert fn(token, c).accepted, (strategy, variant)
                    med, q95 = time_calls(fn, token, c, n, warmup)
                    rows.append({"library": adapter.LIBRARY, "strategy": strategy, "variant": variant,
                                 "median_us": f"{med:.1f}", "p95_us": f"{q95:.1f}", "n": n})
        finally:
            client.close()
    return rows


def write(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def main() -> None:
    ap = argparse.ArgumentParser(description="Revocation delay and cost")
    ap.add_argument("--quick", action="store_true", help="smoke run (few samples, short timing)")
    ap.add_argument("--out", type=Path, default=RESULTS)
    a = ap.parse_args()
    samples, n, warmup = (3, 200, 20) if a.quick else (20, 3000, 200)

    print(environment(), "\n")
    ctx = ValidationContext(Policy(), load_keys(), set())
    a.out.mkdir(exist_ok=True)

    rows = delay_runs(ctx, samples)
    summary = summarize(rows)
    lat = latency_runs(ctx, n, warmup)
    write(a.out / "revocation_delay.csv", rows)
    write(a.out / "revocation_summary.csv", summary)
    write(a.out / "revocation_latency.csv", lat)

    print(f"Revocation delay (s), {samples} revocation times per row, requests every 1 s\n")
    print("| library | strategy | param (s) | token lifetime (s) | mean | median | p95 | max | rejected by |")
    print("|---|---|---|---|---|---|---|---|---|")
    for s in summary:
        print(f"| {s['library']} | {s['strategy']} | {s['param_s']} | {s['token_lifetime_s']} | "
              f"{s['mean_delay_s']} | {s['median_delay_s']} | {s['p95_delay_s']} | {s['max_delay_s']} | {s['reasons']} |")
    print(f"\nPer-request cost (us), {n} calls after {warmup} warm-up\n")
    print("| library | strategy | variant | median | p95 |")
    print("|---|---|---|---|---|")
    for r in lat:
        print(f"| {r['library']} | {r['strategy']} | {r['variant']} | {r['median_us']} | {r['p95_us']} |")
    print("\nState the validator must hold:")
    for k, v in STATE.items():
        print(f"  {k:14s} {v}")
    print(f"\nWrote {a.out / 'revocation_delay.csv'}, revocation_summary.csv, revocation_latency.csv")


if __name__ == "__main__":
    main()
