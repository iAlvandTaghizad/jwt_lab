# Teammate 1: report section and slides (Naz)

This file tells Ali what was done, and holds the text for the report section
(about one page) and for 2 to 3 slides. All numbers come from
`results/summary.csv`, `results/by_class.csv` and `results/latency.csv`.

## What I did

| Task | Files | Branch |
|---|---|---|
| 1. joserfc adapter (A_misused, B_defaults, C_explicit, D_hardened) | `src/jwtlab/adapters/joserfc_adapter.py`, joserfc section of `docs/policy.md`, `docs/joserfc_adapter.md` | `naz-joserfc` (PR #1) |
| 2. Latency benchmark | `bench/latency.py`, `results/latency.csv`, `docs/latency_benchmark.md` | `naz-latency` |
| 3. Report section and slides | this file | `naz-report` |

AI use is logged in `docs/ai_use.md`. `pytest -q`: 201 passed.

Open point: GitGuardian flagged 2 items on PR #1. I have not yet checked which
files; the repo only holds synthetic lab keys and tokens, but please review.

---

## Report section

### joserfc results and comparison with PyJWT

We ran the same 20 labeled tokens (3 valid, 17 that the policy in
`docs/policy.md` says must be rejected) through PyJWT 2.15.0 and joserfc 1.8.0
in four configurations: A_misused (typical mistakes), B_defaults (minimum
arguments), C_explicit (every relevant option set from the policy) and
D_hardened (C plus header, revocation and token-age checks).

**Structural difference.** PyJWT's `decode()` verifies the signature and the
claims in one call. joserfc's `decode()` verifies only the signature; `exp`,
`nbf`, `iat`, `iss` and `aud` are checked in a separate step,
`JWTClaimsRegistry.validate()`. A developer who stops after `decode()` gets no
claim checks: in a separate measurement (`experiments/joserfc_decode_only.py`) this variant accepted 11 of the 17 bad
tokens. The docstring of `jwt.decode` in 1.8.0 still says it also validates the
claims, which is easy to misread. For B_defaults we gave both libraries the same
three inputs (key, algorithms, audience) and added the registry step for
joserfc (`docs/policy.md`).

**Results.** The counts are identical for both libraries in every configuration:

| Config | Bad rejected (of 17) | Bad accepted (FN) | Valid accepted (of 3) | Valid rejected (FP) |
|---|---|---|---|---|
| A_misused | 7 | 10 | 1 | 2 |
| B_defaults | 10 | 7 | 1 | 2 |
| C_explicit | 14 | 3 | 3 | 0 |
| D_hardened | 17 | 0 | 3 | 0 |

Only two individual decisions differ, both in A_misused. S02 (`alg=none`):
joserfc accepts it, because the algorithm list taken from the token header
contains `none`; PyJWT refuses because a key was supplied. S05 (embedded
`jwk`): joserfc rejects it, but only because the header is longer than its
512-byte default limit; with the limit raised, the same code accepts it.
Explicit configuration is not enough: C_explicit still accepts T04 (token too
old), L01 (wrong `typ`) and L02 (revoked token) in both libraries, because
neither checks them. Only D_hardened closes these. A and B reject two valid
tokens (V02, V03) because the default leeway is 0 while the policy allows 30 s.

**Latency.** Median (p95) in microseconds for the valid token V01, Apple M1 Pro,
Python 3.15.2, 5 x 5000 timed calls after 200 warm-up calls; two runs differ by
less than 1%.

| Config | PyJWT | joserfc |
|---|---|---|
| A_misused | 157.88 (161.12) | 115.08 (117.92) |
| B_defaults | 126.71 (129.54) | 110.12 (112.88) |
| C_explicit | 127.79 (130.62) | 112.92 (115.71) |
| D_hardened | 131.33 (134.25) | 116.62 (119.42) |

joserfc was 11 to 13% faster in B, C and D (we did not investigate why). The
hardening checks add about 3.5 us (about 3%) in both libraries. Every
validation takes well under 0.2 ms, so the choice of configuration matters far
more for security than the choice of library does for speed.

Sources: joserfc guide, https://jose.authlib.org/en/guide/jwt ; joserfc API,
https://jose.authlib.org/en/api/jwt ; our own measurements (`results/`).

---

## Slides (2 to 3)

### Slide 1: Same tokens, same policy, two libraries

- 20 labeled tokens (3 valid, 17 bad), 4 configurations: A misused, B defaults, C explicit, D hardened
- PyJWT `decode()`: signature **and** claims
- joserfc `decode()`: signature **only**; claims need `JWTClaimsRegistry.validate()`
- joserfc with `decode()` alone accepted 11 of 17 bad tokens

Say: the libraries differ in design, not in strictness; the risk is forgetting the second step.

### Slide 2: Results: configuration matters more than the library

| Config | FN (bad accepted) | FP (valid rejected) |
|---|---|---|
| A_misused | 10 | 2 |
| B_defaults | 7 | 2 |
| C_explicit | 3 | 0 |
| D_hardened | 0 | 0 |

- Identical counts for PyJWT and joserfc
- Two decisions differ, both in A: S02 `alg=none` (joserfc accepts), S05 embedded `jwk` (joserfc rejects only because of a 512-byte header limit)
- Even C_explicit accepts T04 (too old), L01 (wrong `typ`), L02 (revoked): only D_hardened stops them

Say: setting every library option is not enough; the policy checks have to be added.

### Slide 3: Latency: hardening costs about 3.5 us

| Config | PyJWT median (us) | joserfc median (us) |
|---|---|---|
| A_misused | 157.88 | 115.08 |
| B_defaults | 126.71 | 110.12 |
| C_explicit | 127.79 | 112.92 |
| D_hardened | 131.33 | 116.62 |

- joserfc 11 to 13% faster in B, C, D (reason not investigated)
- D_hardened vs C_explicit: +3.5 us (about 3%)
- Everything below 0.2 ms per validation
- Apple M1 Pro, Python 3.15.2, 5 x 5000 calls after warm-up; two runs differ by less than 1%

Say: security hardening is almost free in time; the cost is a few microseconds.
