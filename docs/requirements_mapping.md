# Requirement → test mapping (owner: teammate 2)

| Requirement | RFC § | Test case(s) | Covered? |
|---|---|---|---|
| Validate the algorithm; allow only expected algorithms | RFC 8725 §3.1 | S02, S03 | yes |
| Validate the issuer | RFC 8725 §3.8 | C01, C02 | yes |
| Validate the audience | RFC 8725 §3.9 | C03, C04 | yes |
| Use explicit typing (`typ`) | RFC 8725 §3.11 | L01 | yes |
| Access token MUST contain `client_id` | RFC 9068 §2.2 | C06 | yes |
| Perform cryptographic verification before trusting claims | RFC 8725 §3.1 | V01, S01, S04, S06 | yes |
| Use asymmetric algorithms when multiple parties verify tokens | RFC 8725 §3.1 | V01, S03 | partly |
| Use strong entropy for symmetric HMAC keys (≥256 bits) | RFC 8725 §3.2 | — | no |
| Validate `exp` (expiration time) and reject expired tokens | RFC 8725 §3.3, RFC 7519 §4.1.4 | V01, V03, T01, T02 | yes |
| Validate `nbf` (not before) and reject tokens not yet valid | RFC 8725 §3.3, RFC 7519 §4.1.5 | T03 | yes |
| Validate `iat` (issued at) for clock skew and maximum token age | RFC 7519 §4.1.6, RFC 9068 §2.2 | V02, T04 | yes |
| Avoid sensitive PII in unencrypted JWT payloads (or use JWE) | RFC 8725 §3.4 | — | no |
| Enforce TLS / HTTPS on transport channels carrying JWTs | RFC 8725 §3.5 | — | no |
| Separate keys across distinct uses and security domains | RFC 8725 §3.6, §3.7 | S06 (rotation only) | partly |
| Validate `sub` (subject) presence and expected principal | RFC 7519 §4.1.2, RFC 9068 §2.2 | V01 (present only) | partly |
| Validate `jti` (JWT ID) uniqueness and revocation status | RFC 7519 §4.1.7, RFC 9068 §2.2 | C05, L02 | yes |
| Verify `kid` and reject untrusted embedded/remote keys (`jwk`/`jku`/`x5u`) | RFC 8725 §3.10 | S04, S05, S06 | partly |
