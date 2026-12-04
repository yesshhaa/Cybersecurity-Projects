"""Knowledge base: what each algorithm is, how quantum computing affects it,
and what to migrate to.

Threat classes
--------------
shor        Public-key schemes whose hardness (factoring, discrete log) falls to
            Shor's algorithm on a cryptographically relevant quantum computer
            (CRQC): RSA, DSA, DH, ECDH, ECDSA, EdDSA. No key size fixes this.
grover      Symmetric primitives whose effective strength Grover's algorithm
            halves. AES-128 drops to ~64-bit quantum work, which is the reason
            CNSA 2.0 requires AES-256. Not urgent, but worth a line item.
classical   Already broken or deprecated without any quantum computer
            (MD5, SHA-1, DES, 3DES, RC4, TLS 1.0/1.1). Fix regardless.
resistant   Symmetric/hash primitives considered adequate post-quantum
            (AES-256, SHA-384, SHA-512, SHA3, ChaCha20-Poly1305).
pqc         NIST post-quantum standards: ML-KEM (FIPS 203), ML-DSA (FIPS 204),
            SLH-DSA (FIPS 205), plus LMS/XMSS (SP 800-208).
hybrid      Classical + PQC combined (e.g. X25519MLKEM768 in TLS 1.3).
"""

from __future__ import annotations

from dataclasses import dataclass, field

SHOR = "shor"
GROVER = "grover"
CLASSICAL = "classical"
RESISTANT = "resistant"
PQC = "pqc"
HYBRID = "hybrid"

THREAT_LABEL = {
    SHOR: "Broken by Shor's algorithm",
    GROVER: "Weakened by Grover's algorithm",
    CLASSICAL: "Already broken classically",
    RESISTANT: "Quantum-resistant",
    PQC: "Post-quantum standard",
    HYBRID: "Hybrid post-quantum",
}

# Replacement guidance, by role.
KEX_REPLACEMENT = (
    "ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 "
    "(OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+)."
)
SIG_REPLACEMENT = (
    "ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived "
    "(firmware, roots). Certificates follow once your CA and clients support them."
)
PKE_REPLACEMENT = (
    "Stop encrypting with RSA directly. Use ML-KEM-768 to establish a key, then "
    "AES-256-GCM (a KEM-DEM / HPKE construction)."
)


@dataclass(frozen=True)
class Algorithm:
    key: str
    name: str
    family: str
    primitive: str  # CycloneDX 1.6 primitive enum
    threat: str
    replacement: str = ""
    nist_quantum_level: int | None = None  # CycloneDX nistQuantumSecurityLevel (0-6)
    classical_bits: int | None = None
    oid: str | None = None
    crypto_functions: tuple[str, ...] = field(default_factory=tuple)

    @property
    def confidentiality(self) -> bool:
        """True when a break exposes recorded traffic or stored data
        (the "harvest now, decrypt later" case)."""
        return self.primitive in {"key-agree", "kem", "pke"}


_A = Algorithm

_ALGORITHMS = [
    # --- Shor-vulnerable public key ---------------------------------------
    _A("rsa", "RSA", "RSA", "pke", SHOR, PKE_REPLACEMENT, 0, None, "1.2.840.113549.1.1.1",
       ("encrypt", "decrypt", "sign", "verify")),
    _A("rsa-kex", "RSA key transport", "RSA", "pke", SHOR,
       "Disable static-RSA cipher suites now (no forward secrecy), then move to "
       + KEX_REPLACEMENT, 0, None, "1.2.840.113549.1.1.1", ("encapsulate", "decapsulate")),
    _A("rsa-sig", "RSA signature", "RSA", "signature", SHOR, SIG_REPLACEMENT, 0, None,
       "1.2.840.113549.1.1.1", ("sign", "verify")),
    _A("rsa-pss", "RSASSA-PSS", "RSA", "signature", SHOR, SIG_REPLACEMENT, 0, None,
       "1.2.840.113549.1.1.10", ("sign", "verify")),
    _A("dsa", "DSA", "DSA", "signature", SHOR, SIG_REPLACEMENT, 0, None, "1.2.840.10040.4.1",
       ("sign", "verify")),
    _A("dh", "Diffie-Hellman (finite field)", "DH", "key-agree", SHOR, KEX_REPLACEMENT, 0, None,
       "1.2.840.113549.1.3.1", ("keygen",)),
    _A("ecdh", "ECDH", "ECDH", "key-agree", SHOR, KEX_REPLACEMENT, 0, None, "1.3.132.1.12",
       ("keygen",)),
    _A("x25519", "X25519", "ECDH", "key-agree", SHOR, KEX_REPLACEMENT, 0, 128, "1.3.101.110",
       ("keygen",)),
    _A("x448", "X448", "ECDH", "key-agree", SHOR, KEX_REPLACEMENT, 0, 224, "1.3.101.111",
       ("keygen",)),
    _A("ecdsa", "ECDSA", "ECDSA", "signature", SHOR, SIG_REPLACEMENT, 0, None,
       "1.2.840.10045.2.1", ("sign", "verify")),
    _A("ed25519", "Ed25519", "EdDSA", "signature", SHOR, SIG_REPLACEMENT, 0, 128,
       "1.3.101.112", ("sign", "verify")),
    _A("ed448", "Ed448", "EdDSA", "signature", SHOR, SIG_REPLACEMENT, 0, 224, "1.3.101.113",
       ("sign", "verify")),
    _A("ec", "Elliptic curve (use unclear)", "EC", "other", SHOR,
       KEX_REPLACEMENT + " For signatures: " + SIG_REPLACEMENT, 0, None, "1.2.840.10045.2.1"),
    # --- classically broken -------------------------------------------------
    _A("md5", "MD5", "MD5", "hash", CLASSICAL, "SHA-256 or SHA3-256.", None, None,
       "1.2.840.113549.2.5", ("digest",)),
    _A("sha1", "SHA-1", "SHA-1", "hash", CLASSICAL, "SHA-256 or SHA3-256.", None, None,
       "1.3.14.3.2.26", ("digest",)),
    _A("des", "DES", "DES", "block-cipher", CLASSICAL, "AES-256-GCM.", None, 56, None,
       ("encrypt", "decrypt")),
    _A("3des", "Triple DES", "3DES", "block-cipher", CLASSICAL, "AES-256-GCM.", None, 112,
       "1.2.840.113549.3.7", ("encrypt", "decrypt")),
    _A("rc4", "RC4", "RC4", "stream-cipher", CLASSICAL, "AES-256-GCM or ChaCha20-Poly1305.",
       None, None, None, ("encrypt", "decrypt")),
    _A("tls-legacy", "TLS 1.0 / 1.1", "TLS", "other", CLASSICAL,
       "Disable TLS 1.0 and 1.1; serve TLS 1.3 (with TLS 1.2 only where needed).", None, None),
    # --- Grover-weakened ------------------------------------------------------
    _A("aes-128", "AES-128", "AES", "block-cipher", GROVER,
       "AES-256 (CNSA 2.0 requires 256-bit keys).", 1, 128, "2.16.840.1.101.3.4.1.2",
       ("encrypt", "decrypt")),
    _A("aes", "AES (key size not determined)", "AES", "block-cipher", GROVER,
       "Confirm the key is 256-bit; AES-128 drops to ~64-bit strength against Grover.",
       None, None, None, ("encrypt", "decrypt")),
    # --- resistant -------------------------------------------------------------
    _A("aes-192", "AES-192", "AES", "block-cipher", RESISTANT, "", 3, 192, None,
       ("encrypt", "decrypt")),
    _A("aes-256", "AES-256", "AES", "block-cipher", RESISTANT, "", 5, 256,
       "2.16.840.1.101.3.4.1.42", ("encrypt", "decrypt")),
    _A("chacha20", "ChaCha20-Poly1305", "ChaCha20", "ae", RESISTANT, "", None, 256, None,
       ("encrypt", "decrypt")),
    _A("sha256", "SHA-256", "SHA-2", "hash", RESISTANT, "", 2, None,
       "2.16.840.1.101.3.4.2.1", ("digest",)),
    _A("sha384", "SHA-384", "SHA-2", "hash", RESISTANT, "", 4, None,
       "2.16.840.1.101.3.4.2.2", ("digest",)),
    _A("sha512", "SHA-512", "SHA-2", "hash", RESISTANT, "", None, None,
       "2.16.840.1.101.3.4.2.3", ("digest",)),
    _A("sha3", "SHA-3", "SHA-3", "hash", RESISTANT, "", None, None, None, ("digest",)),
    # --- post-quantum ---------------------------------------------------------
    _A("ml-kem-512", "ML-KEM-512", "ML-KEM", "kem", PQC, "", 1, None, "2.16.840.1.101.3.4.4.1",
       ("keygen", "encapsulate", "decapsulate")),
    _A("ml-kem-768", "ML-KEM-768", "ML-KEM", "kem", PQC, "", 3, None, "2.16.840.1.101.3.4.4.2",
       ("keygen", "encapsulate", "decapsulate")),
    _A("ml-kem-1024", "ML-KEM-1024", "ML-KEM", "kem", PQC, "", 5, None,
       "2.16.840.1.101.3.4.4.3", ("keygen", "encapsulate", "decapsulate")),
    _A("ml-kem", "ML-KEM", "ML-KEM", "kem", PQC, "", None, None, None,
       ("keygen", "encapsulate", "decapsulate")),
    _A("ml-dsa-44", "ML-DSA-44", "ML-DSA", "signature", PQC, "", 2, None,
       "2.16.840.1.101.3.4.3.17", ("sign", "verify")),
    _A("ml-dsa-65", "ML-DSA-65", "ML-DSA", "signature", PQC, "", 3, None,
       "2.16.840.1.101.3.4.3.18", ("sign", "verify")),
    _A("ml-dsa-87", "ML-DSA-87", "ML-DSA", "signature", PQC, "", 5, None,
       "2.16.840.1.101.3.4.3.19", ("sign", "verify")),
    _A("ml-dsa", "ML-DSA", "ML-DSA", "signature", PQC, "", None, None, None, ("sign", "verify")),
    _A("slh-dsa", "SLH-DSA", "SLH-DSA", "signature", PQC, "", None, None, None,
       ("sign", "verify")),
    _A("lms", "LMS / XMSS (stateful hash-based)", "LMS", "signature", PQC, "", None, None, None,
       ("sign", "verify")),
    _A("x25519mlkem768", "X25519MLKEM768", "Hybrid ECDH+ML-KEM", "kem", HYBRID, "", 3, None,
       None, ("keygen", "encapsulate", "decapsulate")),
    _A("secp256r1mlkem768", "SecP256r1MLKEM768", "Hybrid ECDH+ML-KEM", "kem", HYBRID, "", 3,
       None, None, ("keygen", "encapsulate", "decapsulate")),
    _A("sntrup761x25519", "sntrup761x25519 (SSH hybrid)", "Hybrid ECDH+NTRU Prime", "kem",
       HYBRID, "", None, None, None, ("keygen", "encapsulate", "decapsulate")),
    _A("secp384r1mlkem1024", "SecP384r1MLKEM1024", "Hybrid ECDH+ML-KEM", "kem", HYBRID, "", 5,
       None, None, ("keygen", "encapsulate", "decapsulate")),
]

ALGORITHMS: dict[str, Algorithm] = {a.key: a for a in _ALGORITHMS}

# OIDs for public-key algorithms we may meet in certificates but cannot
# necessarily load with the installed `cryptography` version.
PUBLIC_KEY_OIDS = {
    "1.2.840.113549.1.1.1": "rsa-sig",
    "1.2.840.113549.1.1.10": "rsa-pss",
    "1.2.840.10045.2.1": "ecdsa",
    "1.2.840.10040.4.1": "dsa",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "2.16.840.1.101.3.4.3.17": "ml-dsa-44",
    "2.16.840.1.101.3.4.3.18": "ml-dsa-65",
    "2.16.840.1.101.3.4.3.19": "ml-dsa-87",
    **{f"2.16.840.1.101.3.4.3.{n}": "slh-dsa" for n in range(20, 32)},
}

# One-line migration targets for tables; the full guidance is Algorithm.replacement.
_SHORT = {
    "rsa": "ML-KEM-768 + AES-256-GCM",
    "rsa-kex": "Disable static RSA; ML-KEM hybrid",
    "dh": "ML-KEM-768 (X25519MLKEM768)",
    "ecdh": "ML-KEM-768 (X25519MLKEM768)",
    "x25519": "ML-KEM-768 (X25519MLKEM768)",
    "x448": "ML-KEM-768 (X25519MLKEM768)",
    "ec": "ML-KEM-768 or ML-DSA-65",
    "md5": "SHA-256",
    "sha1": "SHA-256",
    "des": "AES-256-GCM",
    "3des": "AES-256-GCM",
    "rc4": "AES-256-GCM",
    "tls-legacy": "TLS 1.3",
    "aes-128": "AES-256",
    "aes": "AES-256",
}


def short_replacement(key: str) -> str:
    a = ALGORITHMS[key]
    if key in _SHORT:
        return _SHORT[key]
    if a.threat == SHOR and a.primitive == "signature":
        return "ML-DSA-65 or SLH-DSA"
    return ""


# TLS named groups -> algorithm key
TLS_GROUPS = {
    "x25519": "x25519",
    "x448": "x448",
    "secp256r1": "ecdh",
    "prime256v1": "ecdh",
    "secp384r1": "ecdh",
    "secp521r1": "ecdh",
    "ffdhe2048": "dh",
    "ffdhe3072": "dh",
    "ffdhe4096": "dh",
    "X25519MLKEM768": "x25519mlkem768",
    "SecP256r1MLKEM768": "secp256r1mlkem768",
    "SecP384r1MLKEM1024": "secp384r1mlkem1024",
    "MLKEM512": "ml-kem-512",
    "MLKEM768": "ml-kem-768",
    "MLKEM1024": "ml-kem-1024",
}

# Hybrid / pure PQ groups worth probing, most widely deployed first.
PQ_TLS_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768"]
CLASSICAL_TLS_GROUPS = ["x25519", "secp256r1", "secp384r1", "secp521r1", "x448", "ffdhe2048"]


def get(key: str) -> Algorithm:
    return ALGORITHMS[key]


def symmetric_from_cipher(name: str) -> str | None:
    """Map an OpenSSL / IANA cipher-suite name to its bulk-cipher algorithm key."""
    n = name.upper()
    if "CHACHA20" in n:
        return "chacha20"
    if "AES_256" in n or "AES256" in n:
        return "aes-256"
    if "AES_128" in n or "AES128" in n:
        return "aes-128"
    if "3DES" in n or "DES-CBC3" in n or "DES_EDE" in n:
        return "3des"
    if "RC4" in n:
        return "rc4"
    if "DES" in n:
        return "des"
    return None
