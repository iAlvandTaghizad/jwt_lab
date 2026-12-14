# Nazrin: report sections and slides

This file holds the text for my report sections (ethics and data statement,
requirement coverage, and related work) and for 3 related-work slides. All
requirement counts come from `docs/requirements_mapping.md`, and all cited
literature comes from `docs/sources.md`.

## What I did

| Task | Files | Branch |
|---|---|---|
| 1. Sources, requirement mapping & reproduction check | `docs/sources.md`, `docs/requirements_mapping.md`, `docs/reproduction_check.md` | `nazrin` (PR #11, merged) |
| 2. AI-use row and group declaration | `docs/ai_use.md` | `nazrinah-ai-use` (merged into `nazrinah-report`, PR #12) |
| 3. Report sections and slides | this file | `nazrinah-report` |

---

## Ethics and data statement

All keys, tokens, users, and services in this project are synthetic and were generated locally for the lab; the private keys under `fixtures/keys` protect nothing real. No real credentials, personal data, or third-party systems were used, and no system other than our own validators was tested. The attack tokens reproduce publicly documented vulnerability classes and are used strictly against our own local implementations. All generative AI tools used during the project are documented in `docs/ai_use.md`.

## Requirement coverage

We mapped 21 MUST and SHOULD requirements against the test corpus: those of RFC 8725 §3, the registered-claim checks of RFC 7519 §4.1 and its security notes (§12), the JWT access-token rules of RFC 9068 §2, and the signature-versus-MAC advice of RFC 7515 §10.5.

| Coverage status | Count |
|---|---|
| Covered (Yes) | 10 |
| Partly covered | 5 |
| Not covered (No) | 4 |
| Not applicable | 2 |
| **Total** | **21** |

Ten requirements are fully covered by dedicated test cases, while two encryption-related requirements (RFC 8725 §3.4 and §3.6) are not applicable because the lab uses only signed RSA tokens. Five requirements are partly covered: our tests check the core behaviour (rejecting `none` and HS256 tokens, unknown or retired `kid` values and embedded `jwk` headers) but not multi-party MAC sharing, cryptographic algorithm agility, key separation per token type, `sub` (the policy requires it, but no test token omits it, and whether it names an allowed user is an application decision), or remote key headers (`jku`/`x5u`/`x5c`, which the hardened validator rejects but no test token uses) and injection through the `kid` value. Four requirements are not covered: HMAC key entropy (RFC 8725 §3.5) is untested because our policy accepts only RS256, non-UTF-8 encodings (RFC 8725 §3.7) rely on standard library parsing, payload PII avoidance (RFC 7519 §12) is an issuer responsibility, and transport TLS (RFC 7519 §12) falls outside local single-machine validator tests. See `docs/requirements_mapping.md` for the full mapping table.

## Related work

### JWT and JOSE attacks and hardening standards

JSON Web Tokens (JWT) `[RFC7519]` and JSON Web Signatures (JWS) `[RFC7515]` encode algorithm and key metadata inside an unauthenticated JOSE header, which has enabled recurring signature-bypass vulnerabilities in real-world validators. Early attacks exploited the `alg=none` header value to strip signature verification entirely, or performed algorithm (key) confusion by switching asymmetric RS256 tokens to symmetric HS256 and signing with the server's public key `[RFC8725]`, `[OWASP]`. Similarly, untrusted key-header parameters such as `jwk`, `jku`, and `x5u` `[RFC7517]` allow attackers to supply their own verification keys, a flaw exemplified by CVE-2018-0114 in the `node-jose` library, where an embedded `jwk` header caused the validator to trust an attacker-controlled key `[CVE-2018-0114]`. Penetration-testing evaluations of JWKS-based authentication confirm that signature bypass, algorithm confusion, and key-injection vectors remain prevalent when endpoints fail to enforce strict key provenance `[Pratama2026]`, `[Kolhar2026]`. To counter these weaknesses, RFC 8725 establishes normative best current practices requiring explicit algorithm allowlisting, cryptographic verification prior to trusting claims, strict validation of issuer (`iss`), audience (`aud`), and explicit typing (`typ`), and rejection of untrusted embedded or remote key headers `[RFC8725]`.

### Cryptographic API misuse and configuration errors

Empirical security research shows that cryptographic failures frequently stem not from broken primitives, but from developers misusing secure libraries. In a large-scale analysis of 11,748 Android applications using cryptographic APIs, Egele et al. found that 10,327 applications (88%) made at least one cryptographic misuse mistake, such as using ECB mode (often the provider's default), a constant key or IV, or a static seed for random numbers `[Egele2013]`. Subsequent studies on cloud-native systems demonstrate that insecure default settings and subtle misconfigurations routinely undermine otherwise sound security components `[Mitchell2024]`. Specific to JWT ecosystems, differential testing across real-world JWT libraries reveals systemic validation flaws and inconsistent default behaviors when libraries parse malformed headers or optional claims `[Yang2026]`. These findings directly motivate why our benchmark evaluates distinct configuration profiles—comparing misused setups (`A_misused`) and minimal library defaults (`B_defaults`) against explicit policy settings (`C_explicit`)—rather than testing library implementations in isolation.

### OAuth 2.0 access token security analyses

Within OAuth 2.0 deployments, bearer access tokens carry authorization grants across clients and resource servers, making token binding and claim validation critical. A formal security analysis of OAuth 2.0 by Fett et al. found previously unknown attacks, among them the IdP mix-up attack, in which a client is confused about which authorization server it is talking to, and proved the protocol secure in their model once fixes were applied `[Fett2016]`. Mix-up is a protocol-level form of the issuer and audience confusion that `iss` and `aud` checks prevent for tokens. To standardize protection against such threats, RFC 9068 defines a dedicated JWT profile for OAuth 2.0 access tokens requiring explicit `at+jwt` typing, mandatory `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, and `jti` claims, and strict validation rules at the resource server `[RFC9068]`.

### Token revocation and lifecycle trade-offs

Because standard JWTs are self-contained and stateless, revoking an active token before its `exp` timestamp introduces architectural trade-offs between latency and statefulness. RFC 7009 specifies an endpoint for clients to notify authorization servers when a token is no longer needed `[RFC7009]`, while RFC 7662 defines token introspection so resource servers can query the authorization server for real-time active state and metadata `[RFC7662]`. However, requiring per-request remote introspection or centralized revocation lookups erodes the stateless scalability of JWTs and adds network and storage overhead, leading modern architectures to balance short-lived access tokens and refresh-token rotation against targeted deny-list checks `[Andrushchak2026]`.

### What our project adds

While prior standards define normative JWT rules `[RFC8725]`, `[RFC9068]` and empirical studies highlight library vulnerabilities and API misuse `[Egele2013]`, `[Yang2026]`, in the sources we reviewed we found no controlled benchmark quantifying how configuration choices affect both security and runtime cost across libraries. Our project addresses this gap through a reproducible, policy-labeled evaluation comparing PyJWT and joserfc across four progressive configurations—misused (`A_misused`), library defaults (`B_defaults`), explicit policy configuration (`C_explicit`), and a hardened wrapper (`D_hardened`)—against a 21-token corpus mapped directly to RFC requirements. In addition, we measure the concrete latency and operational trade-offs of adding stateful `jti` revocation checks and key rotation (`kid`) on top of standard library validation.

### References

* [CVE-2018-0114] NIST National Vulnerability Database. *CVE-2018-0114 (Cisco node-jose before 0.11.0)*. Accessed 2026-12-14. https://nvd.nist.gov/vuln/detail/CVE-2018-0114
* [Andrushchak2026] I. Andrushchak, B. Kupyra. "Authentication and session management in modern web applications using JWT with rotating refresh tokens." *Int. Science J. Engineering & Agriculture*, vol. 5, no. 3, pp. 93–106, 2026. https://doi.org/10.46299/j.isjea.20260503.09
* [Egele2013] M. Egele, D. Brumley, Y. Fratantonio, C. Kruegel. "An Empirical Study of Cryptographic Misuse in Android Applications." *Proc. 2013 ACM SIGSAC Conf. Computer and Communications Security (CCS '13)*, pp. 73–84, 2013. https://doi.org/10.1145/2508859.2516693
* [Fett2016] D. Fett, R. Küsters, G. Schmitz. "A Comprehensive Formal Security Analysis of OAuth 2.0." *Proc. 2016 ACM SIGSAC Conf. Computer and Communications Security (CCS '16)*, pp. 1204–1215, 2016. https://doi.org/10.1145/2976749.2978385
* [Kolhar2026] A. Kolhar, T. K. Gundoor. "API Security Testing and Exploitation Techniques." In *Advanced Cybersecurity for Threats Exploitation and Digital Risk* (Ch. 4), IGI Global Scientific Publishing, pp. 87–116, 2026. https://doi.org/10.4018/979-8-2600-0747-1.ch004
* [Mitchell2024] B. S. Mitchell, S. Mancoridis, J. Kashyap. "On the Automatic Identification of Misconfiguration Errors in Cloud Native Systems." *Proc. 2024 7th Artificial Intelligence and Cloud Computing Conf. (AICCC '24)*, pp. 539–548, 2024. https://doi.org/10.1145/3719384.3719463
* [OWASP] OWASP Foundation. *JSON Web Token Cheat Sheet*. OWASP Cheat Sheet Series. Accessed 2026-12-12. https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html
* [Pratama2026] F. A. Pratama, A. Hermanto, G. Kusnanto. "Security Assessment of JWKS-Based Authentication: Mitigating JWT Attack Vectors Through Penetration Testing." *Jurnal Teknik Informatika (JUTIF)*, vol. 7, no. 2, pp. 1834–1852, 2026. https://doi.org/10.52436/1.jutif.2026.7.2.5662
* [RFC7009] T. Lodderstedt, Ed., S. Dronia, M. Scurtescu. *OAuth 2.0 Token Revocation*. RFC 7009, IETF, Aug. 2013. https://www.rfc-editor.org/rfc/rfc7009
* [RFC7515] M. Jones, J. Bradley, N. Sakimura. *JSON Web Signature (JWS)*. RFC 7515, IETF, May 2015. https://www.rfc-editor.org/rfc/rfc7515
* [RFC7517] M. Jones. *JSON Web Key (JWK)*. RFC 7517, IETF, May 2015. https://www.rfc-editor.org/rfc/rfc7517
* [RFC7519] M. Jones, J. Bradley, N. Sakimura. *JSON Web Token (JWT)*. RFC 7519, IETF, May 2015. https://www.rfc-editor.org/rfc/rfc7519
* [RFC7662] J. Richer, Ed. *OAuth 2.0 Token Introspection*. RFC 7662, IETF, Oct. 2015. https://www.rfc-editor.org/rfc/rfc7662
* [RFC8725] Y. Sheffer, D. Hardt, M. Jones. *JSON Web Token Best Current Practices*. RFC 8725, IETF, Feb. 2020. https://www.rfc-editor.org/rfc/rfc8725
* [RFC9068] V. Bertocci. *JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens*. RFC 9068, IETF, Oct. 2021. https://www.rfc-editor.org/rfc/rfc9068
* [Yang2026] J. Yang, E. Wang, J. Chen, Q. Wang, Y. Zhang, H. Duan, W. Xie, B. Wang. "Token Time Bomb: Evaluating JWT Implementations for Vulnerability Discovery." *Proc. Network and Distributed System Security (NDSS) Symp.*, 2026. https://doi.org/10.14722/ndss.2026.240697

---

## Slides (2 to 3)

### Slide 1: Known JWT attacks and RFC 8725 defenses

- **Signature bypass (`alg=none`):** attackers strip signature verification by setting an unsigned algorithm header
- **Algorithm confusion:** asymmetric RS256 tokens re-signed as symmetric HS256 using the server's public key
- **Untrusted key headers:** embedded `jwk` or remote `jku`/`x5u` headers inject attacker keys (e.g., CVE-2018-0114)
- **RFC 8725 & RFC 9068 rules:** enforce explicit algorithm allowlists, verify signatures before trusting claims, reject untrusted key headers, and check `iss`, `aud`, `typ`, and `client_id`

Say: JWT headers are unauthenticated until verified, so RFC 8725 requires strict algorithm allowlists and key provenance checks before trusting any claim.

### Slide 2: Secure libraries, insecure configurations

- **Cryptographic API misuse:** Egele et al. (CCS 2013) found 88% of Android apps using crypto APIs (10,327 of 11,748) made at least one misuse error
- **Misconfiguration & library gaps:** cloud-native misconfigurations (Mitchell et al., 2024) and differential JWT flaws (Yang et al., NDSS 2026) show insecure defaults undermine strong primitives
- **Why we test configurations:** evaluating libraries alone misses developer mistakes—we compare misused (`A_misused`), default (`B_defaults`), explicit (`C_explicit`), and hardened (`D_hardened`) setups

Say: strong cryptographic libraries still fail when configured with insecure defaults, which is why our benchmark tests four progressive configurations rather than libraries alone.

### Slide 3: Revocation trade-offs and what our project adds

- **Stateless vs. revocable:** RFC 7009 (revocation) and RFC 7662 (introspection) enable early token invalidation, but per-request state checks add latency and operational overhead
- **Gap in prior work:** standards specify rules and studies find bugs, but in the sources we reviewed we found no reproducible cross-library measurement of configuration security vs. runtime cost
- **Our contribution:** policy-labeled comparison of PyJWT and joserfc across 21 RFC-mapped tokens, plus latency measurements for `jti` revocation and `kid` key rotation

Say: our work bridges the gap between RFC rules and practice by measuring the security and latency trade-offs of hardening, revocation, and key rotation.

---

*Review fixes by Ali (2026-12-14), made by Ali because of the deadline:
file renamed to `.md` and two broken headings fixed; the coverage paragraph
corrected (no test token omits `sub`); the Egele et al. and Fett et al. summaries
corrected to match the papers; `jti` added to the RFC 9068 claim list; the
"gap" claim narrowed to the sources we reviewed; missing RFC and CVE-2018-0114
entries added to the references (CVE also added to `docs/sources.md`).*
