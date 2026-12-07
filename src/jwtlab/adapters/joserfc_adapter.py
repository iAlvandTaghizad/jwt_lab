"""joserfc adapter: mirrors pyjwt_adapter.py configuration by configuration.

Key difference to PyJWT (this drives most of our findings):

  * PyJWT's jwt.decode() verifies the signature AND the time/aud/iss claims.
  * joserfc's jwt.decode() verifies the signature ONLY. Claims are checked in
    a separate step, JWTClaimsRegistry.validate(). If a developer forgets that
    step, no claim is checked at all.

Every config below therefore has two stages:
    1. jwt.decode(...)            -> signature + algorithm + key
    2. JWTClaimsRegistry.validate -> exp / nbf / iat / iss / aud / required claims

See docs/policy.md ("joserfc-specific decisions") and docs/joserfc_adapter.md.
"""
from __future__ import annotations

from joserfc import jwt
from joserfc.jwk import RSAKey
from joserfc.jws import extract_compact

from ..hardening import harden
from ..interface import Result, ValidationContext

LIBRARY = "joserfc"


def _run(fn) -> Result:
    try:
        return Result(True, None, fn())
    except Exception as e:  # validators must never raise
        return Result(False, type(e).__name__)


def a_misused(token: str, ctx: ValidationContext) -> Result:
    """Same mistakes as the PyJWT version:
    - algorithm taken from the (attacker-controlled) token header
    - key taken from an embedded jwk header when present
    - audience check switched off, issuer not checked

    The claim step is still run with an empty registry. PyJWT's decode() checks
    exp/nbf/iat by default, so the equivalent joserfc code does the same and
    only the aud/iss checks are missing.

    Two results differ from PyJWT (see docs/joserfc_adapter.md):
    - S02 alg=none: joserfc ACCEPTS it, because algorithms=["none"] is allowed
      when it comes from the header (PyJWT refuses because a key was given).
    - S05 embedded jwk: joserfc REJECTS it, but only by accident: the header is
      longer than joserfc's default 512-byte limit (ExceededSizeError), so the
      embedded-jwk branch is never really tested.
    """
    def go():
        header = extract_compact(token.encode()).headers()   # NOT verified yet
        key = RSAKey.import_key(ctx.current_key.public_pem)
        if "jwk" in header:
            key = RSAKey.import_key(header["jwk"])
        decoded = jwt.decode(token, key, algorithms=[header.get("alg")])
        jwt.JWTClaimsRegistry().validate(decoded.claims)
        return dict(decoded.claims)
    return _run(go)


def b_defaults(token: str, ctx: ValidationContext) -> Result:
    """Same inputs as PyJWT's B_defaults: key, algorithms, audience.
    Everything else is left at the joserfc default (leeway 0, no required
    claims, no issuer check, time claims checked only if present).
    """
    def go():
        decoded = jwt.decode(
            token,
            RSAKey.import_key(ctx.current_key.public_pem),
            algorithms=list(ctx.policy.algorithms),
        )
        registry = jwt.JWTClaimsRegistry(
            aud={"essential": True, "value": ctx.policy.audience},
        )
        registry.validate(decoded.claims)
        return dict(decoded.claims)
    return _run(go)


def c_explicit(token: str, ctx: ValidationContext) -> Result:
    """Every relevant joserfc option set from the policy."""
    p = ctx.policy

    def go():
        decoded = jwt.decode(
            token,
            RSAKey.import_key(ctx.current_key.public_pem),
            algorithms=list(p.algorithms),
        )
        options = {name: {"essential": True} for name in p.required_claims}
        options["iss"] = {"essential": True, "value": p.issuer}
        options["aud"] = {"essential": True, "value": p.audience}
        registry = jwt.JWTClaimsRegistry(leeway=p.leeway_s, **options)
        registry.validate(decoded.claims)
        return dict(decoded.claims)
    return _run(go)


CONFIGS = {
    "A_misused": a_misused,
    "B_defaults": b_defaults,
    "C_explicit": c_explicit,
    "D_hardened": harden(c_explicit),
}
