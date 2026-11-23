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
| Required claims | exp, iat, iss, aud, sub, jti | RFC 9068 §2.2 |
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
_TODO (teammate 1): write down what B_defaults means for joserfc and why._

## Cases
See `src/jwtlab/corpus.py`; each case has an id, failure class, label and note.
`results/corpus.jsonl` stores the exact tokens of each run.
