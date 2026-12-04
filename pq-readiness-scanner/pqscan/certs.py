"""X.509 parsing shared by the TLS scanner (served chains) and the code
scanner (PEM files and embedded certificates)."""

from __future__ import annotations

import datetime as dt
import hashlib

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding

from . import algorithms as alg
from .models import CertInfo, Finding

CURVE_NAMES = {
    "secp256r1": "P-256",
    "secp384r1": "P-384",
    "secp521r1": "P-521",
    "secp256k1": "secp256k1",
}


def describe_public_key(key) -> tuple[str, str]:
    """Return (algorithm key, human detail) for a loaded public key."""
    if isinstance(key, rsa.RSAPublicKey):
        return "rsa-sig", f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ecdsa", f"EC {CURVE_NAMES.get(key.curve.name, key.curve.name)}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "ed25519", "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "ed448", "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return "dsa", f"DSA {key.key_size}"
    return "", type(key).__name__


def _signature_key(cert: x509.Certificate) -> tuple[str, str]:
    oid = cert.signature_algorithm_oid
    name = getattr(oid, "_name", "") or oid.dotted_string
    if oid.dotted_string in alg.PUBLIC_KEY_OIDS:  # ML-DSA / SLH-DSA share key & sig OIDs
        return alg.PUBLIC_KEY_OIDS[oid.dotted_string], alg.get(
            alg.PUBLIC_KEY_OIDS[oid.dotted_string]).name
    low = name.lower()
    if "pss" in low:
        return "rsa-pss", name
    if "ecdsa" in low:
        return "ecdsa", name
    if "rsa" in low:
        return "rsa-sig", name
    if "ed25519" in low:
        return "ed25519", name
    if "ed448" in low:
        return "ed448", name
    if "dsa" in low:
        return "dsa", name
    return "", name


def parse_certificate(cert: x509.Certificate, position: int = 0) -> CertInfo:
    try:
        key_alg, key_detail = describe_public_key(cert.public_key())
    except (UnsupportedAlgorithm, ValueError):
        key_alg, key_detail = "", ""
    if not key_alg:
        oid = cert.public_key_algorithm_oid.dotted_string
        key_alg = alg.PUBLIC_KEY_OIDS.get(oid, "")
        key_detail = alg.get(key_alg).name if key_alg else f"unknown key ({oid})"

    sig_key, sig_name = _signature_key(cert)
    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca = bc.ca
    except x509.ExtensionNotFound:
        is_ca = False

    not_after = cert.not_valid_after_utc
    days_left = (not_after - dt.datetime.now(dt.timezone.utc)).days
    return CertInfo(
        position=position,
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=cert.not_valid_before_utc.date().isoformat(),
        not_after=not_after.date().isoformat(),
        days_left=days_left,
        key_algorithm=key_alg,
        key_detail=key_detail,
        signature_algorithm=sig_name,
        signature_key=sig_key,
        self_signed=cert.subject == cert.issuer,
        is_ca=is_ca,
        sha256=hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest(),
        not_before_ts=cert.not_valid_before_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
        not_after_ts=not_after.strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def parse_der(der: bytes, position: int = 0) -> CertInfo:
    return parse_certificate(x509.load_der_x509_certificate(der), position)


def role_of(info: CertInfo) -> str:
    if info.position == 0 and not info.is_ca:
        return "leaf"
    if info.self_signed:
        return "root CA"
    return "intermediate CA"


def certificate_findings(info: CertInfo, location: str, source: str,
                         line: int | None = None) -> list[Finding]:
    """Turn one parsed certificate into findings (its key, plus a weak-hash
    signature if present)."""
    out: list[Finding] = []
    role = role_of(info)
    Role = role[0].upper() + role[1:]
    ctx = {
        "subject": info.subject,
        "issuer": info.issuer,
        "not_after": info.not_after,
        "days_left": info.days_left,
        "role": role,
        "key_detail": info.key_detail,
        "signature_algorithm": info.signature_algorithm,
        "fingerprint_sha256": info.sha256,
        "position": info.position,
        "key_algorithm": info.key_algorithm,
        "signature_key": info.signature_key,
        "not_before_ts": info.not_before_ts,
        "not_after_ts": info.not_after_ts,
    }
    if info.key_algorithm:
        out.append(Finding(
            source=source,
            location=location,
            line=line,
            algorithm=info.key_algorithm,
            asset_kind="certificate",
            title=f"{Role} certificate key: {info.key_detail}",
            detail=f"{info.subject} (expires {info.not_after})",
            evidence=f"signed with {info.signature_algorithm}",
            context=ctx,
        ))
    sig = info.signature_algorithm.lower()
    weak = "md5" if "md5" in sig else "sha1" if ("sha1" in sig or "sha-1" in sig) else None
    # A self-signed root's own signature is never checked by clients, so skip it.
    if weak and not info.self_signed:
        out.append(Finding(
            source=source,
            location=location,
            line=line,
            algorithm=weak,
            title=f"{Role} certificate signed with {alg.get(weak).name}",
            detail=info.subject,
            evidence=info.signature_algorithm,
            context=ctx,
        ))
    return out
