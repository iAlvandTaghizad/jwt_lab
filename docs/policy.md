# Validation policy (the decision oracle)

The expected label (`accept` / `reject`) of every test token follows from this
policy, defined in `src/jwtlab/interface.py::Policy`. A validator is correct
when its decision matches the label.

| Rule | Value | Source |
|---|---|---|
| Allowed algorithms | RS256 only | RFC 8725 §3.1 |
| Trusted signing keys | kid `k1` only (`k0` retired) | RFC 8725 §3.1, §3.10 |
| Key-carrying headers (`jwk`, `jku`, `x5u`, `x5c`) | ignored / rejected | RFC 8725 §3.10 |
| Issuer | `https://idp.lab.local`, required | RFC 7519 §4.1.1, RFC 8725 §3.8 |
| Audience | `api://orders`, required | RFC 7519 §4.1.3, RFC 8725 §3.9 |
| Required claims | exp, iat, iss, aud, sub, client_id, jti | RFC 9068 §2.2 |
| Clock skew leeway | 30 s | RFC 7519 §4.1.4 ("small leeway") |
| Max token age (now − iat) | 3600 s | local policy |
| `typ` header | `at+jwt` | RFC 9068 §2.1, RFC 8725 §3.11 |
| Revocation | jti on the denylist ⇒ reject | local policy |

## Configuration definitions

- **A_misused:** algorithm taken from the token header; key from an embedded `jwk` header if present; audience check disabled; issuer not checked.
- **B_defaults:** the minimum arguments needed for a valid token to pass (key, algorithms, audience); every other option left at its default.
- **C_explicit:** every relevant library option set from the policy.
- **D_hardened:** C_explicit + `hardening.py` (header pre-checks, revocation, max age).

### joserfc-specific decisions

**Main difference to PyJWT.** `joserfc.jwt.decode()` verifies the signature only.
It does not check `exp`, `nbf`, `iat`, `iss` or `aud`. Claims are checked in a
second, separate step: `JWTClaimsRegistry(...).validate(claims)`. So every joserfc
config has two stages: (1) `decode` = signature, algorithm, key; (2) the claims
registry = time, issuer, audience and required claims.

**B_defaults for joserfc** = `jwt.decode(token, key, algorithms=["RS256"])`
followed by `JWTClaimsRegistry(aud={"essential": True, "value": <audience>})`
and `validate()`. Everything else is left at the joserfc default: leeway 0, no
required claims, no issuer check, `exp`/`nbf`/`iat` checked only if present.

Why this definition:
- It uses the same three inputs as PyJWT's B_defaults (key, algorithms,
  audience), so a difference in the results comes from the library defaults and
  not from us giving one library more or less information.
- The registry step is included because the joserfc documentation presents it as
  the way to check claims. A developer who stops after `decode()` gets no claim
  checks at all. We measured that variant separately (`experiments/joserfc_decode_only.py`, see
  `docs/joserfc_adapter.md`, "decode-only variant") but it is not a registered
  config, because the config names are fixed across libraries.

**A_misused for joserfc**: algorithm from the token header, key from an embedded
`jwk` header if present, no `aud`/`iss` check. The claims registry is still run
with no options, because PyJWT's `decode()` checks `exp`/`nbf`/`iat` by default,
so the equivalent code in joserfc does too.

**C_explicit for joserfc**: `algorithms` from the policy; registry with
`leeway = 30`, every policy-required claim marked `essential`, `iss` and `aud`
with their expected `value`.

**joserfc defaults that affect results**
- `algorithms=None` allows HS256, RS256 and ES256; we always pass `["RS256"]`
  except in A_misused.
- `alg=none` is accepted only if `"none"` is explicitly in `algorithms` (with a
  `SecurityWarning`). A_misused does exactly that, because the list comes from
  the token header.
- The header may not be longer than 512 bytes (`ExceededSizeError`). The
  embedded-jwk token S05 exceeds this, so joserfc rejects it for a reason that
  has nothing to do with the policy.

## Cases
See `src/jwtlab/corpus.py`; each case has an id, failure class, label and note.
`results/corpus.jsonl` stores the exact tokens of each run.
