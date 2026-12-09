"""Key rotation: what does a validator-side JWKS cache do during a rotation?

The issuer rotates its signing key from k0 to k1 at simulated second t0 and
removes k0 from its published JWKS at the same moment. The validator fetches
the JWKS and keeps it for `cache_s` seconds (its lifespan, L).

Every second, from well before t0:
    an "old" client presents a token signed with k0 (issued before t0, unexpired)
    a  "new" client presents a token signed with k1 (only from t0 on)
    optionally an attacker presents tokens with an unknown kid (fetch-flood test)

Measured per run:
    new_key_gap_s     seconds after t0 until the first k1 token is accepted
                      (valid users rejected meanwhile)
    old_key_window_s  seconds after t0 until the first k0 token is rejected
                      (a retired, possibly compromised key still works meanwhile)
    fetches_per_h     JWKS fetches per hour after t0 (load on the issuer)

Cache behaviours:
    fixed            refetch only when the cached copy is older than cache_s
    refetch_unknown  also refetch at once when a token's kid is not cached
                     (what PyJWKClient-style clients do), at most once per
                     `min_refetch_s` seconds
Optional pre-publication: k1 appears in the JWKS `prepublish_s` seconds before
the issuer starts signing with it (k0 is still removed at t0).

Simulated time: tokens are signed once with real, unexpired claims, and only
the JWKS cache moves along the simulated clock. The accept/reject decision is
the real D_hardened validator of each library, with policy.trusted_kids set to
the kid when that kid is in the cache. Because the decision depends only on
(token, cached kids), it is computed once per combination and reused.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, replace

from . import issuer
from .interface import Result, ValidationContext, Validator

OLD, NEW, ATTACKER = "k0", "k1", "attacker"


@dataclass(frozen=True)
class Scenario:
    behaviour: str          # fixed | refetch_unknown
    cache_s: int            # JWKS cache lifespan L
    prepublish_s: int = 0   # k1 published this long before t0
    min_refetch_s: int = 0  # rate limit for refetch_unknown
    flood: bool = False     # attacker sends an unknown kid every second


def published_kids(sim_t: int, t0: int, prepublish_s: int) -> frozenset[str]:
    if sim_t >= t0:
        return frozenset({NEW})
    if sim_t >= t0 - prepublish_s:
        return frozenset({OLD, NEW})
    return frozenset({OLD})


def make_tokens(ctx: ValidationContext) -> dict[str, str]:
    """One real, currently valid token per signing key."""
    p = ctx.policy
    now = int(time.time())
    claims = {"iss": p.issuer, "aud": p.audience, "sub": "user-1001", "client_id": p.client_id,
              "iat": now - 60, "exp": now + 1800}
    return {kid: issuer.sign_rs256({"alg": "RS256", "typ": p.expected_typ, "kid": kid},
                                   {**claims, "jti": f"j-rot-{kid}"},
                                   ctx.keys[kid].private_pem)
            for kid in (OLD, NEW, ATTACKER)}


class Decider:
    """Real-validator decision for (token kid, cached kids), memoized."""

    def __init__(self, validate: Validator, ctx: ValidationContext):
        self.validate, self.ctx = validate, ctx
        self.tokens = make_tokens(ctx)
        self.memo: dict[tuple[str, frozenset], Result] = {}

    def __call__(self, kid: str, cached: frozenset[str]) -> Result:
        key = (kid, cached)
        if key not in self.memo:
            if kid not in cached:
                self.memo[key] = Result(False, "UnknownKid")
            else:
                local = replace(self.ctx, policy=replace(self.ctx.policy, trusted_kids=(kid,)))
                self.memo[key] = self.validate(self.tokens[kid], local)
        return self.memo[key]


def simulate(sc: Scenario, decide: Decider, t0: int, phase_s: int,
             horizon_s: int = 600) -> dict:
    """One rotation run. phase_s = how long before t0 the cache was last filled
    on its regular schedule (0 <= phase_s < cache_s)."""
    L, P = sc.cache_s, sc.prepublish_s
    if L > 0:
        cycles = math.ceil((P + 1) / L) + 1
        start = t0 - phase_s - cycles * L
    else:
        start = t0 - P - 1
    end = t0 + max(L + P + 5, horizon_s)

    cached: frozenset[str] = frozenset()
    fetched_at = None
    fetches_after_t0 = 0
    gap = window = None
    old_ok_before = True

    def fetch(t):
        nonlocal cached, fetched_at, fetches_after_t0
        cached, fetched_at = published_kids(t, t0, P), t
        if t >= t0:
            fetches_after_t0 += 1

    for t in range(start, end):
        requests = [OLD] + ([NEW] if t >= t0 else []) + ([ATTACKER] if sc.flood else [])
        for kid in requests:
            if fetched_at is None or t - fetched_at >= L:
                fetch(t)
            elif (sc.behaviour == "refetch_unknown" and kid not in cached
                  and t - fetched_at >= sc.min_refetch_s):
                fetch(t)
            ok = decide(kid, cached).accepted
            if kid == OLD:
                if t < t0 and not ok:
                    old_ok_before = False
                if t >= t0 and window is None and not ok:
                    window = t - t0
            elif kid == NEW and gap is None and ok:
                gap = t - t0
    span_h = (end - t0) / 3600
    return {"new_key_gap_s": gap, "old_key_window_s": window,
            "fetches_per_h": round(fetches_after_t0 / span_h, 1),
            "old_ok_before_t0": old_ok_before}


def phases(cache_s: int, n: int = 10) -> list[int]:
    """n evenly spread positions of t0 inside one cache cycle."""
    if cache_s <= 0:
        return [0]
    return sorted({int((k + 0.5) * cache_s / n) for k in range(n)})
