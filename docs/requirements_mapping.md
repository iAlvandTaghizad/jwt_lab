# Requirement → test mapping (owner: teammate 2)

| Requirement | RFC § | Test case(s) | Covered? |
|---|---|---|---|
| Validate the algorithm; allow only expected algorithms | RFC 8725 §3.1 | S02, S03 | yes |
| Allow only cryptographically current algorithms; do not accept `none` unless explicitly requested | RFC 8725 §3.2 | S02, S03 | partly |
| Validate the issuer | RFC 8725 §3.8 | C01, C02 | yes |
| Validate the audience | RFC 8725 §3.9 | C03, C04 | yes |
| Use explicit typing (`typ`) | RFC 8725 §3.11 | L01 | yes |
| Access token MUST contain `client_id` | RFC 9068 §2.2 | C06 | yes |
| Perform cryptographic verification before trusting claims | RFC 8725 §3.3 | V01, S01, S04, S06 | yes |
| Validate cryptographic inputs (e.g. ECDH-ES points on the curve) | RFC 8725 §3.4 | — | n/a (no ECDH or JWE: tokens are only signed, with RSA keys) |
| Use asymmetric algorithms when multiple parties verify tokens | RFC 7515 §10.5 | V01, S03 | partly |
| Use strong entropy for symmetric HMAC keys (≥256 bits) | RFC 8725 §3.5 | — | no |
| Do not compress data before encryption | RFC 8725 §3.6 | — | n/a (no encrypted tokens, JWE) |
| Use only UTF-8 for the JSON in headers and claims | RFC 8725 §3.7 | — | no |
| Validate `exp` (expiration time) and reject expired tokens | RFC 7519 §4.1.4 | V01, V03, T01, T02 | yes |
| Validate `nbf` (not before) and reject tokens not yet valid | RFC 7519 §4.1.5 | T03 | yes |
| Validate `iat` (issued at) for clock skew and maximum token age | RFC 7519 §4.1.6, RFC 9068 §2.2 | V02, T04 | yes |
| Avoid sensitive PII in unencrypted JWT payloads (or use JWE) | RFC 7519 §12 | — | no |
| Enforce TLS / HTTPS on transport channels carrying JWTs | RFC 7519 §12 | — | no |
| Separate keys across distinct uses and security domains | RFC 8725 §3.12 | S06 (rotation only) | partly |
| Validate `sub` (subject) presence and expected principal | RFC 8725 §3.8, RFC 7519 §4.1.2, RFC 9068 §2.2 | V01 (present only) | partly |
| Validate `jti` (JWT ID) uniqueness and revocation status | RFC 7519 §4.1.7, RFC 9068 §2.2 | C05, L02 | yes |
| Verify `kid` and reject untrusted embedded/remote keys (`jwk`/`jku`/`x5u`) | RFC 8725 §3.10 | S04, S05, S06 | partly |

## Not covered and partly covered

Requirements marked "no" or "partly" in the table, and why. They are listed as limitations in the report.

**Not covered (no):**

- **HMAC key entropy (RFC 8725 §3.5).** Our policy accepts only RS256, so no HMAC key is ever trusted and key strength is not tested. S03 only checks that an HMAC token is refused.
- **UTF-8 only (RFC 8725 §3.7).** No test token uses another text encoding; we rely on the libraries' JSON decoding.
- **Sensitive data in the payload (RFC 7519 §12).** This is a rule for the issuer, not for validation; our tokens contain only synthetic identifiers.
- **TLS on the transport (RFC 7519 §12).** TLS protects the connection, not the token. The lab runs on one machine, and the introspection experiment uses local HTTP.

**Partly covered:**

- **Current algorithms only (RFC 8725 §3.2).** S02 and S03 show that `none` and HS256 are refused when the policy allows only RS256. Changing algorithms over time (cryptographic agility) and the advice on specific algorithms (RSA1_5, ECDSA) are not tested.
- **Asymmetric algorithms when several parties verify (RFC 7515 §10.5).** All tokens use RS256, and S03 shows that an HMAC token keyed with the public key is refused. A setup where several parties share one MAC key is not tested.
- **Separate validation rules per kind of token (RFC 8725 §3.12).** L01 tests the `typ` part and S06 a retired key. Using different keys or audiences for different kinds of tokens is not tested.
- **Subject (`sub`) validation (RFC 8725 §3.8, RFC 7519 §4.1.2, RFC 9068 §2.2).** `sub` must be present, but whether it names an allowed user is an application decision and is not tested.
- **Untrusted keys via `kid`, `jwk`, `jku`, `x5u` (RFC 8725 §3.10).** S04 (unknown `kid`), S05 (embedded `jwk`) and S06 (retired key) are tested. The hardened validator also rejects `jku`, `x5u` and `x5c` headers, but no test token uses them, and injection through the `kid` value is not tested.
