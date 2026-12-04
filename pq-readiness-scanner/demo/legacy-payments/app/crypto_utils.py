"""Card-token vault helpers."""
import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

VAULT_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def seal_card_token(token: bytes) -> bytes:
    # Card tokens are retained for 7 years for chargeback disputes.
    return VAULT_KEY.public_key().encrypt(
        token,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def session_secret(peer_public: ec.EllipticCurvePublicKey) -> bytes:
    mine = ec.generate_private_key(ec.SECP256R1())
    return mine.exchange(ec.ECDH(), peer_public)


def cache_key(merchant_id: str) -> str:
    return hashlib.md5(merchant_id.encode()).hexdigest()
