# joserfc adapter: what it does and how it works

Owner: Naz (teammate 1). File: `src/jwtlab/adapters/joserfc_adapter.py`.
Library under test: joserfc 1.8.0 (pinned in `requirements.txt`).

## Purpose

The adapter lets the evaluator run the same labeled tokens (`corpus.py`) through
joserfc in the four configurations used for every library, so its decisions can be
compared with PyJWT's. It follows `interface.py`: the module exposes `LIBRARY` and
`CONFIGS`, and every validator takes `(token, ctx)` and returns a `Result`
without ever raising.

## How a validator works

Unlike PyJWT, joserfc checks a token in two separate stages:

1. `jwt.decode(token, key, algorithms=[...])` verifies the **signature** with the
   given key and algorithm list. It does not look at `exp`, `nbf`, `iat`, `iss` or
   `aud`.
2. `jwt.JWTClaimsRegistry(...).validate(claims)` checks the **claims**. Only the
   options passed to the registry are enforced; time claims (`exp`, `nbf`, `iat`)
   are checked automatically when they are present in the token.

If stage 2 is left out, no claim is checked at all.

`_run(fn)` wraps both stages. If anything raises, it returns
`Result(False, <ExceptionName>)`. If both stages pass it returns
`Result(True, None, dict(token.claims))`.

## The four configurations

| Config | Stage 1 (`decode`) | Stage 2 (claims registry) |
|---|---|---|
| `A_misused` | algorithm from the token header; key from the embedded `jwk` header if present, else the current key | empty registry: time claims only, no `aud`, no `iss` |
| `B_defaults` | key + `algorithms=["RS256"]` | `aud` essential with the policy audience; leeway 0; nothing else |
| `C_explicit` | key + `algorithms` from the policy | leeway 30; all seven required claims `essential`; `iss` and `aud` with their expected values |
| `D_hardened` | `harden(c_explicit)` | adds the checks from `hardening.py`: key-carrying headers, `typ`, `kid`, revocation, max token age |

The reasoning for `B_defaults` is in `docs/policy.md`, section
"joserfc-specific decisions".

## Helper functions used

- `extract_compact(token.encode()).headers()`: reads the token header without
  verifying anything (used only in `A_misused`, to copy the mistake of trusting
  the header).
- `RSAKey.import_key(...)`: turns a PEM public key (or a JWK dictionary) into a
  key object. joserfc needs a key object, not raw PEM text.

## Results

Run `PYTHONPATH=src python -m jwtlab.evaluate` and read the `joserfc` rows in
`results/summary.csv`. On the lab corpus (21 cases) the counts are identical to
PyJWT in every config:

| config | TP | FN | TN | FP |
|---|---|---|---|---|
| A_misused | 7 | 11 | 1 | 2 |
| B_defaults | 10 | 8 | 1 | 2 |
| C_explicit | 15 | 3 | 3 | 0 |
| D_hardened | 18 | 0 | 3 | 0 |

The totals match, but two individual decisions differ, both in `A_misused`:

| Case | PyJWT | joserfc | Why |
|---|---|---|---|
| S02 `alg_none` | rejected | **accepted** | A_misused takes `algorithms` from the header, so the list is `["none"]`. joserfc allows `none` when it is listed explicitly (with a `SecurityWarning`) and ignores the key, so the unsigned token passes. PyJWT refuses because a key was supplied (`InvalidKeyError`). |
| S05 `embedded_jwk` | **accepted** | rejected | The header with an embedded RSA key is 570 bytes; joserfc's default limit is 512 (`ExceededSizeError`). The rejection is accidental: with `max_header_length` raised to 4096 the same code accepts the token. |

In B, C and D every decision is the same as PyJWT; only the exception names
differ, because the two libraries name their errors differently.

### decode-only variant (not a registered config)

If a developer calls only `jwt.decode(token, key, algorithms=["RS256"])` and
never runs the registry, joserfc accepts 12 of the 18 bad tokens (T01 to T04,
C01 to C06, L01, L02): expired, not yet valid, wrong issuer, wrong audience and
others. Reproduce with `PYTHONPATH=src python experiments/joserfc_decode_only.py`
(writes `results/joserfc_decode_only.csv`). It is not part of `CONFIGS`, because the
config names are fixed across libraries.

## Limitations

- Results depend on the 21-case lab corpus and on joserfc 1.8.0 and PyJWT 2.15.0.
- `max_age` (token age), `typ`, `kid` and revocation are not checked by either
  library; only `D_hardened` covers them.
- The corpus is synthetic; the keys under `fixtures/keys` protect nothing real.
