"""Synthetic key material.

All keys are generated locally for the lab and are committed under fixtures/keys
so every run uses the same keys. None of them protect anything real.

kid "k1"       current issuer signing key (trusted)
kid "k0"       retired issuer key (was trusted before rotation)
kid "attacker" key controlled by the attacker (never trusted)
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

KEY_DIR = Path(__file__).resolve().parents[2] / "fixtures" / "keys"
KIDS = ("k1", "k0", "attacker")


@dataclass(frozen=True)
class KeyPair:
    kid: str
    private_pem: bytes
    public_pem: bytes


def _generate(kid: str) -> KeyPair:
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return KeyPair(kid, private_pem, public_pem)


def load_keys() -> dict[str, KeyPair]:
    """Load the fixture keys, generating them on first run."""
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    keys = {}
    for kid in KIDS:
        priv_path = KEY_DIR / f"{kid}.private.pem"
        pub_path = KEY_DIR / f"{kid}.public.pem"
        if not priv_path.exists():
            kp = _generate(kid)
            priv_path.write_bytes(kp.private_pem)
            pub_path.write_bytes(kp.public_pem)
        keys[kid] = KeyPair(kid, priv_path.read_bytes(), pub_path.read_bytes())
    return keys
