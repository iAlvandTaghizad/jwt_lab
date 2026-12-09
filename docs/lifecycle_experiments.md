# Lifecycle experiments: revocation and key rotation

Owner: Ali. Code: `src/jwtlab/revocation.py`, `src/jwtlab/rotation.py`,
scripts in `experiments/`. Tests: `tests/test_lifecycle.py`.

## Questions

1. After a token is revoked, how long is it still accepted, and what does each
   revocation mechanism cost per request?
2. During a signing-key rotation, how long are valid tokens rejected (new key
   not yet known) and how long does the retired key still work, depending on
   the validator's JWKS cache?

## Method common to both

- Every accept/reject decision is made by the **real `D_hardened` validator** of
  PyJWT and of joserfc (the same function the main evaluation tests). Nothing is
  re-implemented for the experiment except the revocation store and the JWKS
  cache around the validator.
- **Simulated time.** PyJWT and joserfc read the real clock and cannot be given
  a `now`. A decision depends only on (now − claim times), so instead of moving
  the clock we move the token: "the token at simulated second T" is signed with
  `iat` = real now − T. If the real clock ticks to the next second between
  signing and validating, the call is repeated, so results are exact to 1 s.
- **Traffic model.** A client presents the token once per second. Delays
  therefore have a resolution of 1 s.
- Revocation times are drawn from a seeded random generator (seed 8725), so
  every run gives the same delays. Only the latency numbers change between runs.

## Experiment 1: revocation delay

A token is issued at second 0 and revoked at second t0 (20 values of t0, uniform
over the token's lifetime). **Delay** = first second at which the token is
rejected − t0. Rejection only ever moves from "accepted" to "rejected", so
the first rejected second is found by bisection (`test_rejection_is_monotone`
checks this).

| Strategy | Parameter | How the validator learns of the revocation |
|---|---|---|
| lifetime | token lifetime 60 / 300 / 900 / 3600 s | it doesn't: the token dies at `exp` + 30 s leeway, or when the max-age rule (3600 s) fires |
| denylist | sync interval 0 / 10 / 60 s, token lifetime 900 s | a copy of the central jti denylist, refreshed every *sync* seconds (0 = on every request) |
| introspection | cache TTL 0 / 10 / 60 s, token lifetime 900 s | RFC 7662-style "is this token active?" call to the issuer, answer cached for *ttl* seconds |

**Per-request cost** is measured separately in real time (3000 calls after 200
warm-up, median and p95, like `bench/latency.py`): D_hardened alone; with a
denylist of 10 000 jtis; with an introspection cache hit; and with a cache miss,
which is a real HTTP POST to a local introspection server on 127.0.0.1
(keep-alive connection).

### Results

Delay in seconds over 20 revocation times. PyJWT and joserfc give **identical
delays** in every row (only the error names differ), so one table is shown.

| Strategy | Parameter (s) | Mean | Median | p95 | Max | Rejected by |
|---|---|---|---|---|---|---|
| lifetime | 60 | 59.2 | 55.5 | 86 | 90 | exp |
| lifetime | 300 | 183.2 | 206.5 | 310 | 327 | exp |
| lifetime | 900 | 431.4 | 371.5 | 860 | 923 | exp |
| lifetime | 3600 | 1603.6 | 1364.5 | 3318 | 3569 | **max age** (`TooOld`) |
| denylist | sync 0 | 0 | 0 | 0 | 0 | denylist |
| denylist | sync 10 | 2.9 | 2.5 | 6 | 9 | denylist |
| denylist | sync 60 | 35.4 | 42.0 | 56 | 56 | denylist |
| introspection | TTL 0 | 0 | 0 | 0 | 0 | introspection |
| introspection | TTL 10 | 2.9 | 2.5 | 6 | 9 | introspection |
| introspection | TTL 60 | 35.4 | 42.0 | 56 | 56 | introspection |

Per-request cost in microseconds (Windows 10, AMD 8-core, Python 3.14.7):

| Mechanism | PyJWT median (p95) | joserfc median (p95) |
|---|---|---|
| D_hardened only (lifetime strategy) | 182.4 (328.5) | 176.3 (328.3) |
| + denylist of 10 000 jtis | 181.9 (344.7) | 176.6 (324.4) |
| + introspection, cache hit | 182.8 (341.9) | 176.5 (332.2) |
| + introspection, cache miss (local HTTP) | 701.8 (1344.5) | 693.6 (1246.9) |

### Observations

1. **Without a revocation mechanism, the delay is the rest of the token's
   life plus the leeway.** The worst case is lifetime + 30 s (90 s for a 1-min
   token, 923 s for a 15-min token). Short lifetimes are the only lever.
2. **The max-age rule caps long-lived tokens.** For the 60-min token, the
   `TooOld` check in `hardening.py` rejects it at 3600 s, 30 s before `exp` +
   leeway would. This shows the max-age rule also limits revocation delay.
3. **Denylist and introspection have the same delay** under steady traffic:
   at most one sync interval / TTL, about half of it on average. With interval
   or TTL 0 the revocation takes effect on the next request.
4. **They differ in cost and state.** A denylist lookup costs nothing
   measurable, even with 10 000 entries, but every validator must hold and sync
   the list (each entry until its token would expire anyway). An introspection
   cache miss adds about 520 µs per request **even over localhost**. Over a real
   network it would add a round trip, and the issuer must be reachable for
   every miss. A cache hit costs as little as a denylist lookup, but then the
   delay is the TTL again.
5. **The library makes no difference here.** Revocation and max age are
   enforced by `hardening.py`, not by PyJWT or joserfc. The libraries only
   contribute `exp`, where they behave identically (both reject at exactly
   `exp` + 30 s).

## Experiment 2: key rotation

The issuer rotates from k0 to k1 at second t0 and removes k0 from its JWKS at
the same moment. The validator fetches the JWKS and keeps it for *L* seconds.
Every second an "old" client presents a k0 token and, from t0 on, a "new" client
presents a k1 token. Both are signed once with real, unexpired claims; only the
cache moves along the simulated clock. The decision is the real D_hardened with
`trusted_kids` set to the token's kid when that kid is in the cache.

- **new-key gap**: seconds after t0 until the first k1 token is accepted
  (valid users rejected meanwhile).
- **old-key window**: seconds after t0 until the first k0 token is rejected
  (if k0 was rotated because it leaked, an attacker can still use it meanwhile).
- **JWKS fetches per hour** after t0: load on the issuer.

Cache behaviours: **fixed** (refetch when older than L); **refetch_unknown**
(also refetch immediately when a token's kid is not in the cache, optionally at
most once per `min_refetch` s); **pre-publish** (k1 appears in the JWKS L
seconds before the issuer starts signing with it). The position of t0 inside the
cache cycle is varied over 10 evenly spaced phases. Within one second the old
client is served first (the conservative choice for the old-key window).
**Flood**: an attacker additionally sends a token with an unknown kid every second.

### Results

Mean / max over 10 phases (1 phase for L = 0). Identical for PyJWT and joserfc.

| Cache behaviour | L (s) | New-key gap (s) | Old-key window (s) | JWKS fetches/h |
|---|---|---|---|---|
| fixed | 0 | 0 / 0 | 0 / 0 | 7200 |
| fixed | 60 | 30 / 57 | 30 / 57 | 60 |
| fixed | 300 | 150 / 285 | 150 / 285 | 12 |
| fixed | 3600 | 1800 / 3420 | 1800 / 3420 | 1 |
| fixed + pre-publish L | 60 | 0 / 0 | 30 / 57 | 60 |
| fixed + pre-publish L | 300 | 0 / 0 | 150 / 285 | 12 |
| fixed + pre-publish L | 3600 | 0 / 0 | 1800 / 3420 | 1 |
| refetch_unknown | 60 / 300 / 3600 | 0 / 0 | 1 / 1 | 3600 |
| fixed, unknown-kid flood | 300 | 150 / 285 | 150 / 285 | 12 |
| refetch_unknown, unknown-kid flood | 300 | 0 / 0 | 1 / 1 | 7200 |
| refetch_unknown, min 60 s, flood | 300 | 30 / 45 | 31 / 46 | 60 |

(L = 0 means fetching on every request: 2 requests per second, so 7200 fetches/h.)

### Observations

1. **With a fixed cache, both windows equal the rest of the cache cycle:**
   on average L/2, at worst almost L. A 1-hour cache means valid users can be
   locked out for up to 57 minutes, and the retired key works just as long.
2. **Pre-publishing the new key for at least L seconds removes the new-key gap
   completely** and costs nothing extra. It does **not** shorten the old-key
   window. The window only closes when every cache has dropped k0, so after an
   emergency rotation (leaked key) the only fixes are a short L or invalidating
   caches actively.
3. **Refetch on unknown kid removes the gap and almost removes the old-key
   window**, because the first k1 token makes the cache drop k0. But it lets
   the *client* trigger fetches. After rotation, every leftover k0 token causes
   a refetch (3600/h here, even without an attacker), and an attacker sending
   random kids causes one fetch per request (7200/h).
4. **A refetch rate limit restores the bound:** with at most one refetch per
   60 s the fetch load drops to 60/h under the flood, at the price of a gap and
   window of up to 60 s (≤ 45 s with the phases measured here). This is the
   trade-off a JWKS client has to make explicitly.

## Reproduce

```bash
PYTHONPATH=src python experiments/revocation.py      # ~1-2 min, writes results/revocation_*.csv
PYTHONPATH=src python experiments/rotation.py        # seconds, writes results/rotation_*.csv
PYTHONPATH=src python -m pytest -q tests/test_lifecycle.py
```

The delay and rotation numbers are deterministic. The latency table changes
between runs and machines; only the relative picture should be compared.

## Limitations

- **Simulation, not a deployment.** Revocation store, sync and JWKS cache are
  in-process models. The only network in the experiment is the local HTTP
  introspection call used to measure cost. A real network adds latency and
  failure modes (issuer unreachable: fail open or fail closed?) that are not
  measured.
- **Steady traffic** (one request per second per client). With sparse traffic
  an introspection cache refreshes less regularly than a periodic denylist sync,
  so their delays would differ.
- **One rotation pattern** (k0 removed at t0). Keeping k0 published until all
  k0 tokens expire is common in practice. It removes the need for rotation-time
  refetches but makes the old-key window as long as the token lifetime.
- The `refetch_unknown` model has no fetch deduplication or back-off beyond the
  optional minimum interval. Real JWKS clients vary.
