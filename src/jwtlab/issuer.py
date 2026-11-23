"""Minimal synthetic token issuer.

Deliberately built on `cryptography` directly and NOT on PyJWT or joserfc,
so the test tokens are independent of the libraries under test. This lets us
forge malformed tokens (alg none, key confusion, embedded jwk) that a
well-behaved library would refuse to create.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _segment(obj: dict) -> str:
    return b64url(json.dumps(obj, separators=(",", ":")).encode())


def sign_rs256(header: dict, payload: dict, private_pem: bytes) -> str:
    key = serialization.load_pem_private_key(private_pem, password=None)
    signing_input = f"{_segment(header)}.{_segment(payload)}"
    sig = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{signing_input}.{b64url(sig)}"


def sign_hs256(header: dict, payload: dict, secret: bytes) -> str:
    signing_input = f"{_segment(header)}.{_segment(payload)}"
    sig = hmac.new(secret, signing_input.encode(), hashlib.sha256).digest()
    return f"{signing_input}.{b64url(sig)}"


def unsigned(header: dict, payload: dict) -> str:
    return f"{_segment(header)}.{_segment(payload)}."


def public_jwk(public_pem: bytes, kid: str) -> dict:
    pub = serialization.load_pem_public_key(public_pem)
    nums = pub.public_numbers()

    def enc(n: int) -> str:
        return b64url(n.to_bytes((n.bit_length() + 7) // 8, "big"))

    return {"kty": "RSA", "kid": kid, "n": enc(nums.n), "e": enc(nums.e)}
