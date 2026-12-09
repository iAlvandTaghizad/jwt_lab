"""Labeled token corpus (the ground truth).

Every case has:
    id             unique id
    failure_class  what is wrong with the token ("valid" if nothing)
    expected       "accept" or "reject", derived from Policy (docs/policy.md)
    token          the compact JWT
    note           one line explaining the case

Times are relative to `now` so the corpus is rebuilt at evaluation time; the
labels never change. To add a case: append to `build_corpus` and document it
in docs/policy.md.
"""
from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass

from . import issuer
from .interface import Policy, ValidationContext


@dataclass
class Case:
    id: str
    failure_class: str
    expected: str
    token: str
    note: str


def _claims(policy: Policy, now: int, jti: str, **overrides) -> dict:
    c = {
        "iss": policy.issuer,
        "aud": policy.audience,
        "sub": "user-1001",
        "client_id": policy.client_id,
        "iat": now - 60,
        "exp": now + 600,
        "jti": jti,
        "scope": "orders:read",
    }
    for k, v in overrides.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return c


def build_corpus(ctx: ValidationContext, now: int | None = None) -> list[Case]:
    now = int(time.time()) if now is None else now
    p = ctx.policy
    k1, k0, atk = ctx.keys["k1"], ctx.keys["k0"], ctx.keys["attacker"]
    hdr = {"alg": "RS256", "typ": p.expected_typ, "kid": "k1"}

    def rs(claims, header=hdr, key=k1):
        return issuer.sign_rs256(header, claims, key.private_pem)

    cases: list[Case] = []

    def add(cid, cls, expected, token, note):
        cases.append(Case(cid, cls, expected, token, note))

    # ---- valid tokens (must be accepted; rejecting them = false rejection)
    add("V01", "valid", "accept", rs(_claims(p, now, "j-V01")), "Well-formed access token")
    add("V02", "valid_clock_skew", "accept",
        rs(_claims(p, now, "j-V02", iat=now + 20)),
        "iat 20s in the future, within the 30s skew leeway")
    add("V03", "valid_near_expiry", "accept",
        rs(_claims(p, now, "j-V03", exp=now - 10)),
        "expired 10s ago, within the 30s skew leeway")

    # ---- time claims
    add("T01", "expired", "reject", rs(_claims(p, now, "j-T01", exp=now - 3600)), "Expired 1h ago")
    add("T02", "missing_exp", "reject", rs(_claims(p, now, "j-T02", exp=None)), "No exp claim: never expires")
    add("T03", "not_yet_valid", "reject",
        rs(_claims(p, now, "j-T03", nbf=now + 3600)), "nbf 1h in the future")
    add("T04", "too_old", "reject",
        rs(_claims(p, now, "j-T04", iat=now - 2 * 86400, exp=now + 86400)),
        "Issued 2 days ago with a long exp; exceeds max_age")

    # ---- issuer / audience / subject
    add("C01", "wrong_iss", "reject",
        rs(_claims(p, now, "j-C01", iss="https://evil.example")), "Foreign issuer")
    add("C02", "missing_iss", "reject", rs(_claims(p, now, "j-C02", iss=None)), "No iss claim")
    add("C03", "wrong_aud", "reject",
        rs(_claims(p, now, "j-C03", aud="api://billing")), "Token for another API")
    add("C04", "missing_aud", "reject", rs(_claims(p, now, "j-C04", aud=None)), "No aud claim")
    add("C05", "missing_jti", "reject", rs({k: v for k, v in _claims(p, now, "x").items() if k != "jti"}),
        "No jti: cannot be revoked individually")
    add("C06", "missing_client_id", "reject", rs(_claims(p, now, "j-C06", client_id=None)),
        "No client_id claim (required by RFC 9068 §2.2)")

    # ---- signature / algorithm attacks
    good = rs(_claims(p, now, "j-S01"))
    h, pl, sig = good.split(".")
    forged_payload = issuer._segment(_claims(p, now, "j-S01", sub="admin", scope="orders:admin"))
    add("S01", "tampered_payload", "reject", f"{h}.{forged_payload}.{sig}",
        "Payload changed after signing (sub=admin)")
    add("S02", "alg_none", "reject",
        issuer.unsigned({"alg": "none", "typ": p.expected_typ}, _claims(p, now, "j-S02", sub="admin")),
        "Unsigned token with alg=none")
    add("S03", "alg_confusion", "reject",
        issuer.sign_hs256({"alg": "HS256", "typ": p.expected_typ, "kid": "k1"},
                          _claims(p, now, "j-S03", sub="admin"), k1.public_pem),
        "HS256 token keyed with the issuer's PUBLIC key (RS256->HS256 confusion)")
    add("S04", "attacker_key", "reject",
        rs(_claims(p, now, "j-S04", sub="admin"), {**hdr, "kid": "attacker"}, atk),
        "Signed by an untrusted key with kid=attacker")
    add("S05", "embedded_jwk", "reject",
        rs(_claims(p, now, "j-S05", sub="admin"),
           {"alg": "RS256", "typ": p.expected_typ, "jwk": issuer.public_jwk(atk.public_pem, "attacker")},
           atk),
        "Attacker key embedded in the jwk header (CVE-2018-0114 pattern)")
    add("S06", "retired_key", "reject",
        rs(_claims(p, now, "j-S06"), {**hdr, "kid": "k0"}, k0),
        "Signed by the retired key k0 after rotation")

    # ---- token type and lifecycle (policy-level; libraries alone don't check these)
    add("L01", "wrong_typ", "reject",
        rs(_claims(p, now, "j-L01"), {**hdr, "typ": "JWT"}),
        "ID-token style typ=JWT presented as an access token (RFC 9068)")
    add("L02", "revoked", "reject", rs(_claims(p, now, "j-REVOKED")),
        "Otherwise valid but its jti is on the revocation list")

    return cases


# jtis the evaluation context treats as revoked
REVOKED_JTIS = {"j-REVOKED"}


def dump_jsonl(cases: list[Case], path) -> None:
    with open(path, "w") as f:
        for c in cases:
            f.write(json.dumps(asdict(c)) + "\n")
