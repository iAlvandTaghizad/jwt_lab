"""joserfc adapter: TEAMMATE 1 TASK (see docs/TASK_teammate1.md).

Mirror pyjwt_adapter.py config by config. Add each finished function to
CONFIGS; the evaluator skips configs that are not registered yet.

Useful joserfc API (check the docs for the pinned version, 1.8.0):

    from joserfc import jwt
    from joserfc.jwk import RSAKey

    key = RSAKey.import_key(ctx.current_key.public_pem)
    token = jwt.decode(value, key, algorithms=["RS256"])   # verifies the signature only
    token.header, token.claims

    registry = jwt.JWTClaimsRegistry(
        leeway=30,
        iss={"essential": True, "value": "https://idp.lab.local"},
        aud={"essential": True, "value": "api://orders"},
        exp={"essential": True},
        ...
    )
    registry.validate(token.claims)                        # checks the claims

IMPORTANT difference to PyJWT: in joserfc, decode() does NOT check exp/nbf/
iss/aud by itself; claim checks happen only in JWTClaimsRegistry.validate().
Decide what "B_defaults" means for joserfc (the minimum code a developer
following the docs' first example would write) and write that decision in
docs/policy.md. Expect this to give different results from PyJWT: that
difference is one of our findings.
"""
from __future__ import annotations

from ..hardening import harden  # noqa: F401  (used once c_explicit exists)
from ..interface import Result, ValidationContext

LIBRARY = "joserfc"


def _run(fn) -> Result:
    try:
        return Result(True, None, fn())
    except Exception as e:  # validators must never raise
        return Result(False, type(e).__name__)


# TODO a_misused: algorithm from the header, key from an embedded jwk if present,
#                 no aud/iss checks (same mistakes as the PyJWT version)

# TODO b_defaults: decode with the current key and algorithms=["RS256"], plus the
#                  minimum claim validation a developer following the docs would write

# TODO c_explicit: decode + JWTClaimsRegistry with every policy value from
#                  ctx.policy (required claims essential, iss, aud, leeway)
#                  Return Result(True, None, dict(token.claims)) on success.


CONFIGS: dict = {
    # "A_misused": a_misused,
    # "B_defaults": b_defaults,
    # "C_explicit": c_explicit,
    # "D_hardened": harden(c_explicit),
}
