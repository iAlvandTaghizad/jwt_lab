"""PyJWT adapter: the reference implementation of the four configurations.

The joserfc adapter must mirror this file config by config.
"""
from __future__ import annotations

import jwt

from ..hardening import harden
from ..interface import Result, ValidationContext

LIBRARY = "pyjwt"


def _run(fn) -> Result:
    try:
        return Result(True, None, fn())
    except Exception as e:  # validators must never raise
        return Result(False, type(e).__name__)


def a_misused(token: str, ctx: ValidationContext) -> Result:
    """Realistic mistakes, each seen in public code:
    - algorithm taken from the (attacker-controlled) token header
    - key taken from an embedded jwk header when present
    - audience check switched off because 'it kept failing'
    - issuer not checked
    """
    def go():
        header = jwt.get_unverified_header(token)
        key = ctx.current_key.public_pem
        if "jwk" in header:
            key = jwt.PyJWK(header["jwk"]).key
        return jwt.decode(token, key=key, algorithms=[header.get("alg")],
                          options={"verify_aud": False})
    return _run(go)


def b_defaults(token: str, ctx: ValidationContext) -> Result:
    """Minimum arguments required for a valid token to pass; everything else default."""
    return _run(lambda: jwt.decode(
        token,
        key=ctx.current_key.public_pem,
        algorithms=list(ctx.policy.algorithms),
        audience=ctx.policy.audience,
    ))


def c_explicit(token: str, ctx: ValidationContext) -> Result:
    """Every relevant PyJWT option set explicitly."""
    p = ctx.policy
    return _run(lambda: jwt.decode(
        token,
        key=ctx.current_key.public_pem,
        algorithms=list(p.algorithms),
        audience=p.audience,
        issuer=p.issuer,
        leeway=p.leeway_s,
        options={
            "require": list(p.required_claims),
            "verify_signature": True,
            "verify_exp": True,
            "verify_nbf": True,
            "verify_iat": True,
            "verify_aud": True,
            "verify_iss": True,
        },
    ))


CONFIGS = {
    "A_misused": a_misused,
    "B_defaults": b_defaults,
    "C_explicit": c_explicit,
    "D_hardened": harden(c_explicit),
}
