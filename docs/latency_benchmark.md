# Latency benchmark: method and results

Owner: Naz (teammate 1). Script: `bench/latency.py`. Output: `results/latency.csv`.

## Question

How long does one token validation take, per library (PyJWT, joserfc) and per
configuration (A_misused, B_defaults, C_explicit, D_hardened)? In particular:
what does the extra work of the hardened validator cost?

## What is measured

One call of the validator, `validate(token, ctx)`, on two tokens from the corpus:

| Case | Token | Result |
|---|---|---|
| V01 | well-formed valid token | accepted |
| S01 | payload changed after signing | rejected (bad signature) |

S01 is included because a rejected token takes a different path: the validator
raises and catches an exception.

Token creation is not measured (tokens are built once, before timing). Key
loading is not measured either.

## Method

1. Build the corpus and the validation context once.
2. **Warm-up:** 200 unmeasured calls for every (library, config, case).
3. **Measurement:** 5000 calls, each timed with `time.perf_counter_ns()`.
4. **Repetitions:** the whole measurement is repeated 5 times. The repetition
   loop is the outer loop and the combinations are the inner loop, so slow drift
   of the machine is spread over all combinations.
5. The garbage collector is switched off while timing, so a collection pause
   does not land inside a measurement.
6. For every repetition and for all repetitions pooled, the script reports the
   **median** and the **p95** (95% of the calls were faster) in microseconds (us).
   p95 uses the nearest-rank rule.

`results/latency.csv` has the columns
`library, config, case, repetition, median_us, p95_us, n`.
`repetition` is 1 to 5, plus one row per combination with `repetition = all`
(25000 pooled timings). The file has 96 rows: 16 combinations x (5 + 1).

Run it with:

```bash
PYTHONPATH=src python bench/latency.py
```

The script prints the Python, library, OS and CPU details first, so they can be
copied into the report.

Note: these timings were measured before the `client_id` claim and case C06
were added (2026-12-09). The token grew by one short claim; the timings have
not been re-measured on the M1 Pro since.

## Environment

| Item | Value |
|---|---|
| Python | 3.15.2 (CPython) |
| PyJWT | 2.15.0 |
| joserfc | 1.8.0 |
| cryptography | 50.0.1 |
| OS | macOS 27.0.1, arm64 |
| CPU | Apple M1 Pro, 10 cores |

## Results

Pooled over 5 x 5000 = 25000 calls per row (`repetition = all` in the CSV).
Times in microseconds.

| Library | Config | V01 median | V01 p95 | S01 median | S01 p95 |
|---|---|---|---|---|---|
| pyjwt | A_misused | 157.88 | 161.12 | 156.12 | 159.25 |
| pyjwt | B_defaults | 126.71 | 129.54 | 124.25 | 127.08 |
| pyjwt | C_explicit | 127.79 | 130.62 | 125.00 | 127.88 |
| pyjwt | D_hardened | 131.33 | 134.25 | 128.17 | 131.00 |
| joserfc | A_misused | 115.08 | 117.92 | 112.04 | 114.83 |
| joserfc | B_defaults | 110.12 | 112.88 | 106.21 | 109.00 |
| joserfc | C_explicit | 112.92 | 115.71 | 106.25 | 109.04 |
| joserfc | D_hardened | 116.62 | 119.42 | 109.54 | 112.33 |

### Are two runs similar?

- Inside the saved run, the five repetition medians of one combination differ by
  at most 0.48% (largest spread over all 16 combinations).
- The script was run twice. The pooled medians of the two runs differ by less
  than 1% in every row. The first run was read from the terminal output and was
  overwritten by the second, so only the second run is stored in the CSV.
- In the saved run, p95 is within 3% of the median in every row.

## Observations

1. **joserfc was faster than PyJWT on this machine.** On the valid token V01 the
   joserfc median is 13% lower in B_defaults, 12% lower in C_explicit and 11%
   lower in D_hardened. We did not investigate why.
2. **The hardened validator is cheap.** D_hardened costs 3.5 us more than
   C_explicit in PyJWT (131.33 vs 127.79) and 3.7 us more in joserfc (116.62 vs
   112.92), about 3% on the valid token.
3. **A_misused is the slowest configuration.** It reads the token header in an
   extra step before verifying. On the M1 Pro, PyJWT A_misused is 31 us (25%)
   slower than B_defaults. A separate check on a second machine (Windows 10,
   AMD 8-core, Python 3.14.7, `timeit`, median of 7 repeats) found that
   `jwt.get_unverified_header` alone takes 27 to 35% of the time of a full
   B_defaults `jwt.decode`, which fits that explanation. The absolute numbers
   of the two machines are not comparable.
4. **Rejected tokens are slightly faster than valid ones** (1 to 2% in PyJWT,
   4 to 6% in joserfc for B, C and D). S01 fails at the signature check, so
   the claim checks are probably skipped.
5. **Size of the differences.** Every validation takes well under 0.2 ms. The
   differences between configurations (a few to a few tens of microseconds) are
   small compared with, for example, a network round trip. The security
   difference between the configurations (see `results/summary.csv`) is far
   larger than the speed difference.

## Limitations

- One machine, one run pair, Python 3.15.2. Numbers will differ on other
  hardware or Python versions; only the relative picture should be compared.
- Tokens are small (one RSA-2048 signature, six claims). Larger tokens or other
  key sizes would change the absolute numbers.
- Calls are measured one after another in one process (warm caches). This is
  steady-state latency, not cold-start latency.
- The benchmark measures validation only, not revocation lookups against a real
  store or key retrieval over the network.
