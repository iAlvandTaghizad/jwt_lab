"""joserfc used with decode() only, without JWTClaimsRegistry.validate().

joserfc's jwt.decode() verifies the signature only (its 1.8.0 docstring says it
also validates claims, which is easy to misread). This script measures what a
developer gets who stops after decode(): it is not one of the fixed configs
A..D, so it is kept separate from evaluate.py (see docs/joserfc_adapter.md).

Run:  PYTHONPATH=src python experiments/joserfc_decode_only.py
Writes results/joserfc_decode_only.csv
"""
from __future__ import annotations

import csv
from pathlib import Path

from joserfc import jwt
from joserfc.jwk import RSAKey

from jwtlab.corpus import REVOKED_JTIS, build_corpus
from jwtlab.evaluate import outcome
from jwtlab.interface import Result, ValidationContext, Policy
from jwtlab.keys import load_keys

RESULTS = Path(__file__).resolve().parents[1] / "results"


def decode_only(token: str, ctx: ValidationContext) -> Result:
    try:
        tok = jwt.decode(token, RSAKey.import_key(ctx.current_key.public_pem),
                         algorithms=list(ctx.policy.algorithms))
        return Result(True, None, dict(tok.claims))
    except Exception as e:
        return Result(False, type(e).__name__)


def main() -> None:
    ctx = ValidationContext(Policy(), load_keys(), set(REVOKED_JTIS))
    rows = []
    for c in build_corpus(ctx):
        r = decode_only(c.token, ctx)
        rows.append({"case": c.id, "failure_class": c.failure_class, "expected": c.expected,
                     "accepted": r.accepted, "error": r.error or "",
                     "outcome": outcome(c.expected, r.accepted)})
    RESULTS.mkdir(exist_ok=True)
    with open(RESULTS / "joserfc_decode_only.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)

    bad = [r for r in rows if r["expected"] == "reject"]
    fn = [r["case"] for r in bad if r["accepted"]]
    print(f"joserfc decode() only: accepted {len(fn)} of {len(bad)} bad tokens: {', '.join(fn)}")
    print(f"valid tokens accepted: {sum(r['accepted'] for r in rows if r['expected'] == 'accept')} of "
          f"{len(rows) - len(bad)}")
    print(f"Wrote {RESULTS / 'joserfc_decode_only.csv'}")


if __name__ == "__main__":
    main()
