"""Policy checks that JWT libraries do not perform on their own.

Library-independent: both adapters wrap their C_explicit validator with
`harden(...)` to build D_hardened.

pre-decode  (header only, before any signature work)
    - reject key-carrying headers: jwk, jku, x5u, x5c
    - typ must equal policy.expected_typ (RFC 9068 / RFC 8725 sec 3.11)
    - kid must be in policy.trusted_kids
post-decode (on verified claims)
    - jti must not be revoked
    - token age (now - iat) must not exceed policy.max_age_s
"""
from __future__ import annotations

import base64
import json
import time

from .interface import Result, ValidationContext, Validator

FORBIDDEN_HEADERS = ("jwk", "jku", "x5u", "x5c")


def unverified_header(token: str) -> dict:
    seg = token.split(".")[0]
    seg += "=" * (-len(seg) % 4)
    return json.loads(base64.urlsafe_b64decode(seg))


def precheck(token: str, ctx: ValidationContext) -> str | None:
    """Return an error name, or None if the header is acceptable."""
    try:
        h = unverified_header(token)
    except Exception:
        return "MalformedHeader"
    if any(k in h for k in FORBIDDEN_HEADERS):
        return "ForbiddenKeyHeader"
    if h.get("typ") != ctx.policy.expected_typ:
        return "WrongTyp"
    if h.get("kid") not in ctx.policy.trusted_kids:
        return "UntrustedKid"
    return None


def postcheck(claims: dict, ctx: ValidationContext) -> str | None:
    if claims.get("jti") in ctx.revoked_jtis:
        return "Revoked"
    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and time.time() - iat > ctx.policy.max_age_s:
        return "TooOld"
    return None


def harden(inner: Validator) -> Validator:
    """Wrap an explicit validator with the policy checks above."""
    def validator(token: str, ctx: ValidationContext) -> Result:
        err = precheck(token, ctx)
        if err:
            return Result(False, err)
        res = inner(token, ctx)
        if not res.accepted:
            return res
        err = postcheck(res.claims or {}, ctx)
        if err:
            return Result(False, err)
        return res
    return validator
