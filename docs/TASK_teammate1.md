# Teammate 1 — second library (joserfc) + latency benchmark

You own the joserfc results and the latency numbers. You will present these
parts and answer questions about them, so make sure you understand every line.

## Before you start (1–2 h)
1. Set up the repo (README → Setup) and run `PYTHONPATH=src python -m jwtlab.evaluate`. You should see the PyJWT table.
2. Read `src/jwtlab/interface.py`, then `src/jwtlab/adapters/pyjwt_adapter.py`. Every function there has a joserfc twin you will write.
3. Read `docs/policy.md` so you know why each token should be accepted or rejected.
4. Skim the joserfc docs for version 1.8.0: `jwt.decode`, `JWTClaimsRegistry`, `RSAKey.import_key`.

## Task 1 — joserfc adapter  (checkpoint: **Dec 3**)
File: `src/jwtlab/adapters/joserfc_adapter.py`

Write `a_misused`, `b_defaults`, `c_explicit` so they make the same mistakes /
settings as the PyJWT versions, then register them (plus `harden(c_explicit)`)
in `CONFIGS`.

Rules:
- A validator **never raises**: catch exceptions and return `Result(False, <ExceptionName>)` (use `_run`, as in PyJWT).
- On success return `Result(True, None, dict(token.claims))`.
- Write your definition of joserfc B_defaults in `docs/policy.md` (section "joserfc-specific decisions").

**Done when:**
- `pytest -q` passes (in particular `test_hardened_matches_policy[joserfc-…]` for all cases)
- `python -m jwtlab.evaluate` shows joserfc rows
- you can explain every case where joserfc and PyJWT give different results

## Task 2 — latency benchmark  (checkpoint: **Dec 6**)
File: `bench/latency.py` (requirements are in the file's docstring).

**Done when:** `results/latency.csv` exists, two runs give similar numbers, and the
script prints the hardware and software versions.

## Task 3 — report & slides
- Report section (~1 page): "joserfc results and comparison with PyJWT" + latency results with one table/figure.
- 2–3 slides on the same.

## How to hand in
- Work on a branch, open a pull request; Ali reviews and merges. Don't push to `main`.
- Small PRs are better than one big one.
- Stuck for more than an hour? Ask; don't guess.
- If you use AI tools, note the tool, date and what you used it for in `docs/ai_use.md`. The course requires this.
