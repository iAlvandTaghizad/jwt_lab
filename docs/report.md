# JWT Validation and Token Lifecycle Testing

CYS5021 Cybersecurity, term project, topic 16
Group: Ali, Mehrnaz, Nazrin. Date: Dec 14th, 2026

> Every number in this report comes from a file in `results/` or from a
> write-up in `docs/`; the source is named next to each table.

---

## Abstract

JSON Web Tokens (JWTs) are only as safe as the code that validates them. We
asked how often two Python JWT libraries, PyJWT 2.15.0 and joserfc 1.8.0,
accept tokens that a validation policy based on RFC 8725 says must be rejected,
and how that changes from a misused configuration (A), through library
defaults (B) and explicit configuration (C), to a hardened validator (D) that
adds header, token-age and revocation checks. On a labeled corpus of 21 tokens
(3 valid, 18 bad), library defaults accepted 8 of the 18 bad tokens, explicit
configuration 3 and the hardened validator none, with identical counts for both
libraries. All six signature and algorithm attacks were rejected as soon as the
allowed algorithm was fixed; the failures were in claim and policy checks
(missing `exp`, wrong or missing issuer, missing `client_id` or `jti`, token age, `typ`,
revocation). Hardening added about 3.8 µs (3%) per validation. In two
lifecycle experiments we measured that, without a revocation mechanism, a
revoked token stays usable for the rest of its lifetime plus the clock-skew
leeway, while a denylist or introspection bounds the delay by its sync interval
or cache TTL; and that a JWKS cache of lifespan L leaves both a lockout window
for the new key and a usage window for the retired key of up to L, unless keys
are pre-published or refetched on demand with a rate limit.

## 1. Introduction

A JWT carries claims (who the user is, which service the token is for, when it
expires) and a signature. A resource server that receives a JWT has to check
the signature with the right key and algorithm, and then check the claims
against its own policy. RFC 8725, the JWT Best Current Practices [RFC8725],
exists because many real systems got these checks wrong: accepting
`alg: none`, letting the token choose its own algorithm or key, or not checking
issuer and audience.

Libraries do part of this work for the developer. Which part they do by
default, and what is left to the application, is what this project measures.
Tokens also have a lifecycle: they may need to be revoked before they expire,
and the issuer's signing key is rotated from time to time. Both are hard to do
with self-contained tokens, and we measure the trade-offs of common strategies.

**Research questions.**

- **RQ1.** How often do JWT libraries, used with default settings, accept
  tokens that a policy based on RFC 8725 should reject, compared with misuse,
  explicit configuration and a hardened validator?
- **RQ2.** What does validation cost in time per configuration and library?
- **RQ3.** What do revocation and key-rotation strategies cost in delay (how long
  a revoked token or retired key keeps working) and in latency or load?

**Contributions.** (1) A policy oracle and a labeled 21-token corpus built with an
issuer independent of the libraries under test; (2) four comparable configurations
for PyJWT and joserfc and their measured accept/reject decisions; (3) a latency
benchmark; (4) two lifecycle simulations that use the real validators; (5) all
of it as a reproducible repository with regression tests.

## 2. Background

- **JWT, JWS, JWK.** A JWT [RFC7519] is a set of claims (`iss`, `sub`, `aud`,
  `exp`, `nbf`, `iat`, `jti`) carried in a JWS [RFC7515], whose header names the
  signature algorithm (`alg`) and optionally the key (`kid`, or key-carrying
  parameters such as `jwk`, `jku`, `x5c`). Keys are published as a JWK Set
  [RFC7517].
- **RFC 8725** requires, among others, that validators only accept the
  algorithms they expect (§3.1), validate issuer and audience (§3.8, §3.9),
  not trust key material carried in the token (§3.10) and use explicit typing
  to keep different token kinds apart (§3.11).
- **RFC 9068** profiles JWTs as OAuth 2.0 access tokens: `typ` must be
  `at+jwt`, and `iss`, `exp`, `aud`, `sub`, `client_id`, `iat` and `jti` are
  required.
- **Revocation.** A self-contained JWT stays valid until `exp`. OAuth defines
  a revocation endpoint [RFC7009] and token introspection [RFC7662], with which a
  resource server can ask the issuer whether a token is still active.

## 3. Related work

### 3.1 JWT and JOSE attacks and hardening standards

JSON Web Tokens (JWT) [RFC7519] and JSON Web Signatures (JWS) [RFC7515] encode algorithm and key metadata inside an unauthenticated JOSE header, which has enabled recurring signature-bypass vulnerabilities in real-world validators. Early attacks exploited the `alg=none` header value to strip signature verification entirely, or performed algorithm (key) confusion by switching asymmetric RS256 tokens to symmetric HS256 and signing with the server's public key [RFC8725], [OWASP]. Similarly, untrusted key-header parameters such as `jwk`, `jku`, and `x5u` [RFC7517] allow attackers to supply their own verification keys, a flaw exemplified by CVE-2018-0114 in the `node-jose` library, where an embedded `jwk` header caused the validator to trust an attacker-controlled key [CVE-2018-0114]. Penetration-testing evaluations of JWKS-based authentication confirm that signature bypass, algorithm confusion, and key-injection vectors remain prevalent when endpoints fail to enforce strict key provenance [Pratama2026], [Kolhar2026]. To counter these weaknesses, RFC 8725 establishes normative best current practices requiring explicit algorithm allowlisting, cryptographic verification prior to trusting claims, strict validation of issuer (`iss`), audience (`aud`), and explicit typing (`typ`), and rejection of untrusted embedded or remote key headers [RFC8725].

### 3.2 Cryptographic API misuse and configuration errors

Empirical security research shows that cryptographic failures frequently stem not from broken primitives, but from developers misusing secure libraries. In a large-scale analysis of 11,748 Android applications using cryptographic APIs, Egele et al. found that 10,327 applications (88%) made at least one cryptographic misuse mistake, such as using ECB mode (often the provider's default), a constant key or IV, or a static seed for random numbers [Egele2013]. Subsequent studies on cloud-native systems demonstrate that insecure default settings and subtle misconfigurations routinely undermine otherwise sound security components [Mitchell2024]. Specific to JWT ecosystems, differential testing across real-world JWT libraries reveals systemic validation flaws and inconsistent default behaviors when libraries parse malformed headers or optional claims [Yang2026]. These findings directly motivate why our benchmark evaluates distinct configuration profiles—comparing misused setups (`A_misused`) and minimal library defaults (`B_defaults`) against explicit policy settings (`C_explicit`)—rather than testing library implementations in isolation.

### 3.3 OAuth 2.0 access token security analyses

Within OAuth 2.0 deployments, bearer access tokens carry authorization grants across clients and resource servers, making token binding and claim validation critical. A formal security analysis of OAuth 2.0 by Fett et al. found previously unknown attacks, among them the IdP mix-up attack, in which a client is confused about which authorization server it is talking to, and proved the protocol secure in their model once fixes were applied [Fett2016]. Mix-up is a protocol-level form of the issuer and audience confusion that `iss` and `aud` checks prevent for tokens. To standardize protection against such threats, RFC 9068 defines a dedicated JWT profile for OAuth 2.0 access tokens requiring explicit `at+jwt` typing, mandatory `iss`, `exp`, `aud`, `sub`, `client_id`, `iat`, and `jti` claims, and strict validation rules at the resource server [RFC9068].

### 3.4 Token revocation and lifecycle trade-offs

Because standard JWTs are self-contained and stateless, revoking an active token before its `exp` timestamp introduces architectural trade-offs between latency and statefulness. RFC 7009 specifies an endpoint for clients to notify authorization servers when a token is no longer needed [RFC7009], while RFC 7662 defines token introspection so resource servers can query the authorization server for real-time active state and metadata [RFC7662]. However, requiring per-request remote introspection or centralized revocation lookups erodes the stateless scalability of JWTs and adds network and storage overhead, leading modern architectures to balance short-lived access tokens and refresh-token rotation against targeted deny-list checks [Andrushchak2026].

### 3.5 What our project adds

While prior standards define normative JWT rules [RFC8725], [RFC9068] and empirical studies highlight library vulnerabilities and API misuse [Egele2013], [Yang2026], in the sources we reviewed we found no controlled benchmark quantifying how configuration choices affect both security and runtime cost across libraries. Our project addresses this gap through a reproducible, policy-labeled evaluation comparing PyJWT and joserfc across four progressive configurations—misused (`A_misused`), library defaults (`B_defaults`), explicit policy configuration (`C_explicit`), and a hardened wrapper (`D_hardened`)—against a 21-token corpus mapped directly to RFC requirements. In addition, we measure the concrete latency and operational trade-offs of adding stateful `jti` revocation checks and key rotation (`kid`) on top of standard library validation.

## 4. Method

### 4.1 Policy (the oracle)

Every token's expected label follows from one policy (`docs/policy.md`,
`src/jwtlab/interface.py`):

| Rule | Value | Source |
|---|---|---|
| Allowed algorithms | RS256 only | RFC 8725 §3.1 |
| Trusted signing key | `kid` k1 only (k0 retired) | RFC 8725 §3.1, §3.10 |
| Key-carrying headers (`jwk`, `jku`, `x5u`, `x5c`) | rejected | RFC 8725 §3.10 |
| Issuer / audience | `https://idp.lab.local` / `api://orders`, required | RFC 7519 §4.1, RFC 8725 §3.8–3.9 |
| Required claims | exp, iat, iss, aud, sub, client_id, jti | RFC 9068 §2.2 |
| Clock-skew leeway | 30 s | RFC 7519 §4.1.4 |
| Max token age (now − iat) | 3600 s | local policy |
| `typ` header | `at+jwt` | RFC 9068 §2.1, RFC 8725 §3.11 |
| Revocation | jti on the denylist ⇒ reject | local policy |

### 4.2 Token corpus

The corpus (`src/jwtlab/corpus.py`) has 21 cases: 3 valid tokens (one plain,
one with `iat` 20 s in the future, one expired 10 s ago, both inside the
leeway) and 18 bad tokens in four groups: time (expired, no `exp`, not yet
valid, too old), claims (wrong/missing `iss`, wrong/missing `aud`, missing
`client_id`, missing `jti`), signature and algorithm (tampered payload, `alg: none`, RS256→HS256 key
confusion, attacker key, embedded `jwk`, retired key) and lifecycle/type (wrong
`typ`, revoked `jti`). The tokens are signed by our own minimal issuer built
directly on `cryptography` (`src/jwtlab/issuer.py`), not by the libraries under
test, so that malformed tokens can be produced and the labels do not depend on
either library. Token times are relative to the moment of evaluation; the
exact tokens of a run are saved in `results/corpus.jsonl`.

### 4.3 Configurations

Each library is used in four configurations with the same names (`docs/policy.md`):

- **A_misused**: mistakes seen in public code: algorithm taken from the token
  header, key taken from an embedded `jwk` if present, audience and issuer
  checks off.
- **B_defaults**: the minimum arguments a valid token needs to pass (key,
  allowed algorithms, audience); everything else at the library default.
- **C_explicit**: every relevant library option set from the policy (required
  claims, issuer, audience, leeway).
- **D_hardened**: C plus a library-independent wrapper (`src/jwtlab/hardening.py`)
  that rejects key-carrying headers, checks `typ` and `kid` before decoding, and
  checks revocation and maximum age after decoding.

joserfc's `jwt.decode()` checks only the signature; claims are checked in a
separate `JWTClaimsRegistry.validate()` step. To keep B comparable, joserfc's B
gets the same three inputs as PyJWT's B and includes the registry step with the
audience (`docs/policy.md`, "joserfc-specific decisions"). The variant without
the registry step was measured separately (§5.1).

### 4.4 Evaluation

`python -m jwtlab.evaluate` runs every library × configuration × case. A bad
token that is accepted is a **false accept (FN)**, a security failure; a valid
token that is rejected is a **false reject (FP)**. The regression tests
(`tests/`) require D_hardened to match the policy on every case for both
libraries, and every validator to return a result instead of raising.

### 4.5 Latency benchmark

`bench/latency.py` times one validation per library × configuration on a valid
token (V01) and a rejected one (S01): 200 warm-up calls, then 5 repetitions ×
5000 calls, each timed with `perf_counter_ns`, garbage collector off;
median and p95 (`docs/latency_benchmark.md`).

### 4.6 Lifecycle experiments

Both experiments (`docs/lifecycle_experiments.md`) use the real D_hardened
validators of both libraries with **simulated time**: since neither library
accepts a custom clock, the token's timestamps are shifted instead of the
clock. A client sends a request every second.

- **Revocation.** A token is revoked at a random moment t0 (20 seeded samples
  per setting); the delay is the time until the first rejection. Strategies:
  lifetime only (token lifetime 1/5/15/60 min), jti denylist synced every
  0/10/60 s, and RFC 7662 introspection cached for 0/10/60 s. The cost per
  request is measured in real time, with a real HTTP introspection server on
  127.0.0.1 for cache misses.
- **Key rotation.** The issuer switches from k0 to k1 at t0 and removes k0 from
  its JWKS. The validator caches the JWKS for L = 0/60/300/3600 s. Measured: the
  **new-key gap** (valid k1 tokens rejected) and the **old-key window** (k0 tokens
  still accepted), plus JWKS fetches per hour, for a fixed cache, refetch on
  unknown `kid` (with and without a 60 s rate limit) and pre-publishing k1 L
  seconds early; also under an attacker who sends unknown `kid`s every second.

### 4.7 Environment

Correctness and lifecycle delays do not depend on the machine. Timings do:
the latency benchmark ran on an Apple M1 Pro (macOS, Python 3.15.2); the
lifecycle cost measurements on a Windows 10 PC (AMD, 8 cores, Python 3.14.7).
Library versions are pinned in `requirements.txt`: PyJWT 2.15.0, joserfc
1.8.0, cryptography 50.0.1.

## 5. Results

### 5.1 RQ1: accepted bad tokens per configuration

Source: `results/summary.csv`, `results/by_class.csv`.

| Config | Bad tokens accepted (FN, of 18) | Valid tokens rejected (FP, of 3) | Accuracy |
|---|---|---|---|
| A_misused | 11 (61%) | 2 | 0.38 |
| B_defaults | 8 (44%) | 2 | 0.52 |
| C_explicit | 3 (17%) | 0 | 0.86 |
| D_hardened | 0 | 0 | 1.00 |

The counts are **identical for PyJWT and joserfc** in every configuration.

Per case (FN = bad token accepted, FP = valid token rejected; "=" means the
same in both libraries):

| Case | A | B | C | D |
|---|---|---|---|---|
| V02 iat in future (in leeway), V03 just expired (in leeway) | FP = | FP = | ok | ok |
| T02 no `exp` | FN = | FN = | ok | ok |
| T04 too old (iat 2 days ago) | FN = | FN = | FN = | ok |
| C01 / C02 wrong / missing issuer | FN = | FN = | ok | ok |
| C03 / C04 wrong / missing audience | FN = | ok | ok | ok |
| C05 / C06 no `jti` / no `client_id` | FN = | FN = | ok | ok |
| S02 `alg: none` | joserfc FN, PyJWT ok | ok | ok | ok |
| S05 embedded `jwk` | PyJWT FN, joserfc ok* | ok | ok | ok |
| L01 wrong `typ`, L02 revoked | FN = | FN = | FN = | ok |
| T01, T03, S01, S03, S04, S06 | ok | ok | ok | ok |

\* joserfc rejects S05 only because the header (570 bytes) exceeds its default
512-byte header limit; with the limit raised, the same code accepts the
attacker's token (`docs/joserfc_adapter.md`).

**joserfc without the claims step.** A developer who calls only
`jwt.decode()` and never runs `JWTClaimsRegistry.validate()` accepts **12 of
the 18** bad tokens (all time, claim and lifecycle cases), while still rejecting
all six signature/algorithm attacks (`experiments/joserfc_decode_only.py`,
`results/joserfc_decode_only.csv`). The docstring of `jwt.decode` in 1.8.0
says it also validates the claims, which makes this mistake easy to make.

### 5.2 RQ2: validation latency

Source: `results/latency.csv` (pooled 25 000 calls per cell; Apple M1 Pro).
Median (p95) in µs for the valid token V01:

| Config | PyJWT | joserfc |
|---|---|---|
| A_misused | 161.12 (163.79) | 116.00 (118.79) |
| B_defaults | 128.75 (130.17) | 110.92 (113.25) |
| C_explicit | 129.79 (132.92) | 114.25 (115.71) |
| D_hardened | 133.46 (137.54) | 118.12 (124.58) |

The five repetitions of each cell differ by at most 0.49%, except joserfc
D_hardened on V01 (4.85%, one slower repetition), and two complete runs by
less than 1%. D_hardened costs 3.7 µs (PyJWT) and 3.9 µs (joserfc)
more than C_explicit, about 3%. joserfc was 11–14% faster in B, C and D on
this machine; we did not investigate why. Rejected tokens (S01) were
slightly faster than valid ones, because claim checks are skipped after a
failed signature.

### 5.3 RQ3: revocation delay and cost

Source: `results/revocation_summary.csv`, `results/revocation_latency.csv`.
Delay in seconds over 20 revocation moments; identical for both libraries.

| Strategy | Setting | Mean delay | Max delay |
|---|---|---|---|
| Lifetime only | 1 / 5 / 15 min token | 59 / 183 / 431 | 90 / 327 / 923 |
| Lifetime only | 60 min token | 1604 | 3569 (cut off by max age) |
| Denylist | sync 0 / 10 / 60 s | 0 / 2.9 / 35.4 | 0 / 9 / 56 |
| Introspection | cache TTL 0 / 10 / 60 s | 0 / 2.9 / 35.4 | 0 / 9 / 56 |

Cost per request (Windows PC, median µs, PyJWT / joserfc): D_hardened alone
186 / 182; with a 10 000-entry denylist 187 / 181; introspection cache hit
186 / 186; **introspection cache miss over local HTTP 733 / 730**.

### 5.4 RQ3: key rotation

Source: `results/rotation_summary.csv`. Mean / max over 10 positions of the
rotation inside the cache cycle; identical for both libraries.

| JWKS cache | L (s) | New-key gap (s) | Old-key window (s) | Fetches/h |
|---|---|---|---|---|
| Fixed | 60 / 300 / 3600 | 30 / 150 / 1800 (max 57 / 285 / 3420) | same as gap | 60 / 12 / 1 |
| Fixed + pre-publish k1 L s early | 60 / 300 / 3600 | 0 | 30 / 150 / 1800 | 60 / 12 / 1 |
| Refetch on unknown kid | any | 0 | 1 | 3600 |
| Refetch on unknown kid, attacker flood | 300 | 0 | 1 | 7200 |
| Refetch, max once per 60 s, attacker flood | 300 | 30 (max 45) | 31 (max 46) | 60 |

## 6. Discussion

**Defaults stop the classic attacks but not the policy failures.** As soon as
the allowed algorithm list was fixed (B), both libraries rejected all six
signature and algorithm attacks: tampering, `alg: none`, key confusion,
attacker key, embedded key, retired key. The well-known JWT attacks are
therefore largely solved at library level, provided the developer passes the
algorithm list. What defaults did *not* enforce is the policy: a token without
`exp` (which never expires), a token from a foreign issuer, a token without
`client_id` or `jti`. These are accepted because the library cannot know the policy, and
nothing forces the developer to state it.

**Explicit configuration is necessary but not sufficient.** Setting every
library option removed 5 of the 8 default failures, but three remained in both
libraries: maximum token age, explicit typing (RFC 9068 `typ`) and revocation.
These need application-level checks. Our hardening wrapper closed them for
about 3.8 µs per request, so cost is no argument against it.

**Misuse is where the libraries differ, and the protection is partly
accidental.** In A_misused the totals matched, but the libraries failed on
different attacks: joserfc accepted `alg: none` because the algorithm list
came from the attacker's header, and PyJWT accepted the attacker's embedded
key. joserfc's rejection of the embedded key came from a size limit, not from
a security check. Taking the algorithm or the key from the token header is
unsafe in both.

**API design matters.** The libraries reach identical results when used
correctly, but joserfc splits signature and claim validation into two calls.
Skipping the second call accepted 12 of 18 bad tokens. A one-call API that
validates claims by default (PyJWT) is harder to misuse in this specific way.

**Strict defaults cause false rejects that invite weakening.** With the default
leeway of 0, A and B rejected both valid tokens with small clock skew. In
practice this is the kind of failure that leads developers to switch checks
off (our A_misused models "audience check off because it kept failing").

**Lifecycle trade-offs.** Without a revocation mechanism, the only way to limit
how long a stolen or revoked token works is a short lifetime: the worst case is
lifetime + leeway. A denylist bounds the delay by its sync interval at almost
no per-request cost, but every validator must hold the list. Introspection
gives the same bound with a cache, but every cache miss is a network call to the
issuer (about 550 µs extra even over localhost) and creates a runtime dependency on
it. For key rotation, a JWKS cache of lifespan L means valid users with new
tokens can be locked out for up to L, and a retired key keeps working for up to
L. Pre-publishing the new key for at least L removes the lockout for free, but
**only a short L, active cache invalidation, or refetching on unknown kids
shortens the window of a retired (possibly leaked) key.** Refetching lets
clients trigger fetches, so it needs a rate limit, which again trades load
against a window of up to the limit.

## 7. Requirement coverage

We mapped 21 MUST and SHOULD requirements against the test corpus: those of RFC 8725 §3, the registered-claim checks of RFC 7519 §4.1 and its security notes (§12), the JWT access-token rules of RFC 9068 §2, and the signature-versus-MAC advice of RFC 7515 §10.5.

| Coverage status | Count |
|---|---|
| Covered (Yes) | 10 |
| Partly covered | 5 |
| Not covered (No) | 4 |
| Not applicable | 2 |
| **Total** | **21** |

Ten requirements are fully covered by dedicated test cases, while two encryption-related requirements (RFC 8725 §3.4 and §3.6) are not applicable because the lab uses only signed RSA tokens. Five requirements are partly covered: our tests check the core behaviour (rejecting `none` and HS256 tokens, unknown or retired `kid` values and embedded `jwk` headers) but not multi-party MAC sharing, cryptographic algorithm agility, key separation per token type, `sub` (the policy requires it, but no test token omits it, and whether it names an allowed user is an application decision), or remote key headers (`jku`/`x5u`/`x5c`, which the hardened validator rejects but no test token uses) and injection through the `kid` value. Four requirements are not covered: HMAC key entropy (RFC 8725 §3.5) is untested because our policy accepts only RS256, non-UTF-8 encodings (RFC 8725 §3.7) rely on standard library parsing, payload PII avoidance (RFC 7519 §12) is an issuer responsibility, and transport TLS (RFC 7519 §12) falls outside local single-machine validator tests. The full table is in `docs/requirements_mapping.md`.

Requirements not covered or only partly covered are limitations of this study:

- **Not covered:** HMAC key entropy (RFC 8725 §3.5), UTF-8-only JSON (§3.7), no sensitive data in unencrypted payloads and TLS on the transport (RFC 7519 §12).
- **Partly covered:** cryptographic agility and per-algorithm advice (RFC 8725 §3.2); MAC keys shared by several verifiers (RFC 7515 §10.5); separate keys or audiences per kind of token (RFC 8725 §3.12); a missing `sub` and whether `sub` names an allowed user; `jku`/`x5u`/`x5c` headers and injection through the `kid` value (RFC 8725 §3.10).

## 8. Threats to validity and limitations

- **The corpus is ours.** "8 of 18" is a fraction of the failure classes we
  chose, one token per class, not a frequency in real systems. Different or
  more cases would change the percentages; the per-class results are the
  more robust finding.
- **Two libraries, one version each, one language.** Results hold for PyJWT
  2.15.0 and joserfc 1.8.0; other libraries and versions may differ.
- **Configuration definitions are judgment calls,** especially B_defaults for
  joserfc (§4.3). We documented each choice; the decode-only variant shows how
  much the definition matters.
- **Timing** comes from single machines with warm caches; absolute numbers
  differ between machines, so only relative results should be compared.
- **The lifecycle experiments are simulations** with steady traffic and
  in-process stores and caches; network failures (issuer unreachable: fail
  open or closed?) and sparse traffic are not modelled.
- **Reproduction from a clean setup.** On Dec 10, Nazrin followed
  `README.md` from a fresh ZIP download of `main` and a new virtual environment
  (Windows 11, Python 3.11.9, `cmd.exe`; a different OS and Python version from
  the benchmark machine; details in `docs/reproduction_check.md`). All nine steps
  succeeded: `pytest -q` gave 259 passed, and every deterministic result file
  (the evaluation, decode-only, revocation and rotation CSVs) matched the
  committed one exactly. D_hardened again accepted none of the 18 bad tokens
  and rejected none of the 3 valid ones in both libraries. Only the timing
  outputs differed, as expected. The check found three gaps in `README.md`: it
  gives no `cmd.exe` syntax for setting `PYTHONPATH` (`set PYTHONPATH=src`),
  it does not say that the commands must be run from the repository root, and
  it does not warn that latency numbers depend on the hardware and will not
  match the committed CSVs. All three have since been fixed in `README.md`.

## 9. Ethics and data statement

All keys, tokens, users, and services in this project are synthetic and were generated locally for the lab; the private keys under `fixtures/keys` protect nothing real. No real credentials, personal data, or third-party systems were used, and no system other than our own validators was tested. The attack tokens reproduce publicly documented vulnerability classes and are used strictly against our own local implementations. All generative AI tools used during the project are documented in `docs/ai_use.md`.

## 10. Use of AI tools

All three members used generative AI tools; every use is recorded in
`docs/ai_use.md` with what a human checked or changed.

- **Ali** used Claude and Claude Code (Anthropic) for the initial repository
  skeleton, the lifecycle experiments, reviewing teammates' work and
  correcting citations and report text.
- **Mehrnaz** used Claude and Claude Code (Anthropic) to draft the joserfc
  adapter and the latency benchmark, and to re-run the benchmark.
- **Nazrin** used Google Gemini to organize the literature table, summarize
  the RFCs, structure the reproduction check and outline her report sections
  and slides.

All results in this report were produced by running the code, and all numbers
were checked against the result files. Every paper's DOI was checked to
resolve to the cited paper (`docs/sources.md`).

## 11. Reproducibility

```bash
pip install -r requirements.txt
pytest -q                                            # 259 tests
PYTHONPATH=src python -m jwtlab.evaluate             # RQ1
PYTHONPATH=src python bench/latency.py               # RQ2
PYTHONPATH=src python experiments/revocation.py      # RQ3 revocation
PYTHONPATH=src python experiments/rotation.py        # RQ3 rotation
PYTHONPATH=src python experiments/joserfc_decode_only.py
```

Correctness, revocation delays and rotation results are deterministic; timings
vary by machine.

## 12. Conclusion

With both libraries we tested, JWT security failures came from configuration
and policy gaps, not from cryptography. Library defaults rejected every
signature and algorithm attack once the algorithm was pinned, but still
accepted 8 of 18 bad tokens; explicit configuration left 3 that no library
option covered, and a small policy wrapper closed them at a cost of about 3%.
For the lifecycle, revocation delay is bounded by lifetime + leeway unless a
denylist or introspection is added, and key rotation needs pre-publication for
availability and short caches or on-demand refetch with a rate limit to retire
a key quickly. **The choice of configuration mattered far more for security
than the choice of library did for speed.**

## Group contributions

| Member | Contribution |
|---|---|
| Ali | Project design, policy and corpus, PyJWT adapter, evaluator, hardening, lifecycle experiments, report integration |
| Mehrnaz | joserfc adapter and its analysis, latency benchmark, joserfc/latency report section and slides |
| Nazrin | Literature and sources (`docs/sources.md`), related work, requirement mapping and coverage, reproduction check, ethics statement, AI-use rows, related-work slides |

## References

Standards, specifications and other sources (checked):

- [RFC7515] M. Jones, J. Bradley, N. Sakimura. *JSON Web Signature (JWS).* RFC 7515, IETF, May 2015.
- [RFC7517] M. Jones. *JSON Web Key (JWK).* RFC 7517, IETF, May 2015.
- [RFC7519] M. Jones, J. Bradley, N. Sakimura. *JSON Web Token (JWT).* RFC 7519, IETF, May 2015.
- [RFC8725] Y. Sheffer, D. Hardt, M. Jones. *JSON Web Token Best Current Practices.* RFC 8725 (BCP 225), IETF, February 2020.
- [RFC9068] V. Bertocci. *JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens.* RFC 9068, IETF, October 2021.
- [RFC7009] T. Lodderstedt, S. Dronia, M. Scurtescu. *OAuth 2.0 Token Revocation.* RFC 7009, IETF, August 2013.
- [RFC7662] J. Richer. *OAuth 2.0 Token Introspection.* RFC 7662, IETF, October 2015.
- [CVE-2018-0114] NIST National Vulnerability Database. *CVE-2018-0114 (Cisco node-jose before 0.11.0).* 2018. https://nvd.nist.gov/vuln/detail/CVE-2018-0114
- [OWASP] OWASP Foundation. *JSON Web Token Cheat Sheet.* OWASP Cheat Sheet Series. Accessed 2026-12-12. https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html

Software:

- PyJWT 2.15.0, https://pyjwt.readthedocs.io
- joserfc 1.8.0, https://jose.authlib.org (guide: /en/guide/jwt, API: /en/api/jwt)

Research literature (peer-reviewed unless marked):

- [Andrushchak2026] I. Andrushchak, B. Kupyra. "Authentication and session management in modern web applications using JWT with rotating refresh tokens." *Int. Science J. Engineering & Agriculture*, vol. 5, no. 3, pp. 93–106, 2026. https://doi.org/10.46299/j.isjea.20260503.09
- [Egele2013] M. Egele, D. Brumley, Y. Fratantonio, C. Kruegel. "An Empirical Study of Cryptographic Misuse in Android Applications." *Proc. 2013 ACM SIGSAC Conf. Computer and Communications Security (CCS '13)*, pp. 73–84, 2013. https://doi.org/10.1145/2508859.2516693
- [Fett2016] D. Fett, R. Küsters, G. Schmitz. "A Comprehensive Formal Security Analysis of OAuth 2.0." *Proc. 2016 ACM SIGSAC Conf. Computer and Communications Security (CCS '16)*, pp. 1204–1215, 2016. https://doi.org/10.1145/2976749.2978385
- [Kolhar2026] A. Kolhar, T. K. Gundoor. "API Security Testing and Exploitation Techniques." In *Advanced Cybersecurity for Threats Exploitation and Digital Risk* (Ch. 4), IGI Global Scientific Publishing, pp. 87–116, 2026. https://doi.org/10.4018/979-8-2600-0747-1.ch004 (book chapter, not peer-reviewed)
- [Mitchell2024] B. S. Mitchell, S. Mancoridis, J. Kashyap. "On the Automatic Identification of Misconfiguration Errors in Cloud Native Systems." *Proc. 2024 7th Artificial Intelligence and Cloud Computing Conf. (AICCC '24)*, pp. 539–548, 2024. https://doi.org/10.1145/3719384.3719463
- [Pratama2026] F. A. Pratama, A. Hermanto, G. Kusnanto. "Security Assessment of JWKS-Based Authentication: Mitigating JWT Attack Vectors Through Penetration Testing." *Jurnal Teknik Informatika (JUTIF)*, vol. 7, no. 2, pp. 1834–1852, 2026. https://doi.org/10.52436/1.jutif.2026.7.2.5662
- [Yang2026] J. Yang, E. Wang, J. Chen, Q. Wang, Y. Zhang, H. Duan, W. Xie, B. Wang. "Token Time Bomb: Evaluating JWT Implementations for Vulnerability Discovery." *Proc. Network and Distributed System Security (NDSS) Symp.*, 2026. https://doi.org/10.14722/ndss.2026.240697
