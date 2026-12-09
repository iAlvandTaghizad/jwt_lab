"""Shared interface every library adapter must implement.

An adapter is a module exposing:

    LIBRARY: str                      e.g. "pyjwt"
    CONFIGS: dict[str, Validator]     config name -> validator function

where a Validator is   (token: str, ctx: ValidationContext) -> Result

Config names are fixed across libraries so results line up:
    "A_misused"   realistic mistakes seen in real code
    "B_defaults"  the minimum arguments needed for a valid token to pass
    "C_explicit"  every relevant library option set explicitly
    "D_hardened"  C_explicit + the policy wrapper in hardening.py

A validator must NEVER raise. Catch the library's exceptions and return
Result(accepted=False, error=<exception class name>).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .keys import KeyPair


@dataclass(frozen=True)
class Policy:
    """The validation policy the system is supposed to enforce (the oracle).

    See docs/policy.md. The expected label of every test token follows from this.
    """
    issuer: str = "https://idp.lab.local"
    audience: str = "api://orders"
    algorithms: tuple[str, ...] = ("RS256",)
    required_claims: tuple[str, ...] = ("exp", "iat", "iss", "aud", "sub", "client_id", "jti")
    leeway_s: int = 30            # tolerated clock skew
    max_age_s: int = 3600         # max token age based on iat
    expected_typ: str = "at+jwt"  # RFC 9068 access-token type
    trusted_kids: tuple[str, ...] = ("k1",)
    client_id: str = "orders-web"  # OAuth client the lab tokens are issued to


@dataclass
class ValidationContext:
    policy: Policy
    keys: dict[str, KeyPair]                      # all fixture keys, by kid
    revoked_jtis: set[str] = field(default_factory=set)

    @property
    def current_key(self) -> KeyPair:
        return self.keys[self.policy.trusted_kids[0]]


@dataclass
class Result:
    accepted: bool
    error: str | None = None
    claims: dict | None = None


Validator = Callable[[str, ValidationContext], Result]
