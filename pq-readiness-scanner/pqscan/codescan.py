"""Source-code and configuration scanner.

Two passes per file:
  1. Regex rules keyed by language: API calls, algorithm identifiers,
     config directives (cipher lists, TLS groups, SSH KexAlgorithms).
  2. Key material: PEM blocks and DER files are actually parsed with
     `cryptography`, so a committed certificate or private key is reported
     with its real algorithm and size, not a guess.

Regex scanning cannot see data flow. Each rule carries a confidence so the
report can separate "this line generates an RSA key" (high) from "this
file imports an RSA module" (low).
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

from . import algorithms as alg
from .certs import CURVE_NAMES, certificate_findings, parse_certificate
from .models import Finding

PY = {".py", ".pyi"}
JVM = {".java", ".kt", ".kts", ".scala", ".groovy"}
GO = {".go"}
JS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"}
C = {".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".hh", ".m", ".mm"}
CS = {".cs"}
RUST = {".rs"}
RUBY = {".rb"}
PHP = {".php"}
CODE = PY | JVM | GO | JS | C | CS | RUST | RUBY | PHP | {".swift"}
CONFIG = {".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".toml", ".properties", ".json",
          ".xml", ".env", ".tf", ".hcl"}
KEYFILES = {".pem", ".crt", ".cer", ".key", ".pub", ".der", ".p8", ".csr"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "authorized_keys", "known_hosts", "nginx.conf",
                "httpd.conf", "openssl.cnf", "dockerfile", "haproxy.cfg", "caddyfile"}

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__",
             "dist", "build", "target", "vendor", ".tox", ".idea", ".vscode", ".mypy_cache",
             ".pytest_cache", "site-packages", ".next", ".gradle", "bower_components"}
MAX_BYTES = 2_000_000
COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", ";", "<!--")


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: re.Pattern
    resolve: Callable[[re.Match], str | list[str] | None]  # -> algorithm key(s)
    title: str
    exts: frozenset[str] | None  # None = any scanned text file
    confidence: str = "high"
    flags: frozenset[str] = frozenset()  # e.g. {"config"}
    dynamic: bool = False  # algorithm depends on the matched text


def _fixed(key: str) -> Callable[[re.Match], str]:
    return lambda m: key


def _rule(id, pattern, key, title, exts=None, confidence="high", flags=(), ignorecase=False):
    rx = re.compile(pattern, re.IGNORECASE if ignorecase else 0)
    resolve = key if callable(key) else _fixed(key)
    return Rule(id, rx, resolve, title, frozenset(exts) if exts else None, confidence,
                frozenset(flags), callable(key))


# --- resolvers for rules whose algorithm depends on the captured text ---------

def _jca(m: re.Match) -> str | None:
    """Java Cryptography Architecture algorithm strings."""
    s = m.group(1).upper()
    if s.startswith(("ML-KEM", "MLKEM", "ML-DSA", "MLDSA", "SLH-DSA")):
        return _pq(s)
    if "WITHRSA/PSS" in s or "RSASSA-PSS" in s or s.endswith("WITHRSAANDMGF1"):
        return "rsa-pss"
    if "WITHRSA" in s:
        return "rsa-sig"
    if "WITHECDSA" in s:
        return "ecdsa"
    if "WITHDSA" in s:
        return "dsa"
    if s in ("ED25519", "EDDSA"):
        return "ed25519"
    if s == "ED448":
        return "ed448"
    if s in ("X25519", "XDH"):
        return "x25519"
    if s == "X448":
        return "x448"
    if s in ("ECDH", "ECDHE"):
        return "ecdh"
    if s in ("DH", "DIFFIEHELLMAN"):
        return "dh"
    if s == "EC":
        return "ec"
    if s == "DSA":
        return "dsa"
    if s.startswith("RSA"):
        return "rsa"
    if s.startswith("DESEDE") or s.startswith("TRIPLEDES"):
        return "3des"
    if s.startswith("DES"):
        return "des"
    if s.startswith("RC4") or s.startswith("ARCFOUR"):
        return "rc4"
    if s.startswith("AES_256") or s.startswith("AES256"):
        return "aes-256"
    if s.startswith("AES_128") or s.startswith("AES128"):
        return "aes-128"
    if s.startswith("AES"):
        return "aes"
    if s in ("MD5",):
        return "md5"
    if s in ("SHA1", "SHA-1", "SHA"):
        return "sha1"
    return None


def _node_keytype(m: re.Match) -> str | None:
    return {"rsa": "rsa", "rsa-pss": "rsa-pss", "ec": "ec", "ed25519": "ed25519",
            "ed448": "ed448", "x25519": "x25519", "x448": "x448", "dsa": "dsa",
            "dh": "dh"}.get(m.group(1).lower())


def _webcrypto(m: re.Match) -> str | None:
    return {"RSA-OAEP": "rsa", "RSA-PSS": "rsa-pss", "RSASSA-PKCS1-V1_5": "rsa-sig",
            "ECDSA": "ecdsa", "ECDH": "ecdh", "ED25519": "ed25519",
            "X25519": "x25519"}.get(m.group(1).upper())


def _node_cipher(m: re.Match) -> str | None:
    s = m.group(1).lower()
    if s.startswith("des-ede3") or s.startswith("des3"):
        return "3des"
    if s.startswith("des"):
        return "des"
    if s.startswith("rc4"):
        return "rc4"
    if s.startswith("aes-128") or s.startswith("aes128"):
        return "aes-128"
    if s.startswith("aes-256") or s.startswith("aes256"):
        return "aes-256"
    return None


def _jwt(m: re.Match) -> str:
    return {"RS": "rsa-sig", "PS": "rsa-pss", "ES": "ecdsa"}[m.group(1)]


def _evp_pkey(m: re.Match) -> str | None:
    return {"RSA": "rsa", "RSA_PSS": "rsa-pss", "EC": "ec", "DH": "dh", "DHX": "dh",
            "DSA": "dsa", "ED25519": "ed25519", "ED448": "ed448", "X25519": "x25519",
            "X448": "x448"}.get(m.group(1))


def _pq_name(m: re.Match) -> str:
    return _pq(m.group(0))


def _pq(name: str) -> str:
    """Map a PQC algorithm name (any spelling) to the most specific key we know."""
    s = re.sub(r"[-_ ]", "", name).upper()
    if s.startswith("X25519MLKEM768") or s.startswith("X25519KYBER768"):
        return "x25519mlkem768"
    if s.startswith("SECP256R1MLKEM768"):
        return "secp256r1mlkem768"
    for n in ("512", "768", "1024"):
        if s in (f"MLKEM{n}", f"KYBER{n}"):
            return f"ml-kem-{n}"
    for n in ("44", "65", "87"):
        if s == f"MLDSA{n}":
            return f"ml-dsa-{n}"
    if s.startswith("MLKEM") or s.startswith("KYBER"):
        return "ml-kem"
    if s.startswith("MLDSA") or s.startswith("DILITHIUM"):
        return "ml-dsa"
    if s.startswith("SLHDSA") or s.startswith("SPHINCS"):
        return "slh-dsa"
    return "ml-kem"


def _group_list(m: re.Match) -> str | None:
    """TLS/SSH key-exchange group configuration lines."""
    low = m.group(2).lower()
    if not re.search(r"x25519|x448|secp\d|prime256|p-?(256|384|521)|ffdhe|curve25519|"
                     r"mlkem|kyber|sntrup|diffie-hellman|ecdh", low):
        return None
    if "mlkem" in low or "kyber" in low:
        return "x25519mlkem768"
    if "sntrup761" in low:
        return "sntrup761x25519"
    if "ffdhe" in low or "diffie-hellman" in low:
        return "dh"
    if "x25519" in low or "curve25519" in low:
        return "x25519"
    return "ecdh"


def _cipher_list(m: re.Match) -> list[str]:
    raw = m.group(2)
    v = raw.upper()
    out = []
    if "RC4" in v and "!RC4" not in v:
        out.append("rc4")
    if ("3DES" in v and "!3DES" not in v) or "DES-CBC3" in v:
        out.append("3des")
    # OpenSSL names static-RSA suites with no key-exchange prefix (AES128-SHA, ...).
    if re.search(r"(^|[:\s'\"])(kRSA|RSA\+AES|AES(128|256)-(GCM-)?SHA(256|384)?)\b", raw) \
            and "!kRSA" not in raw:
        out.append("rsa-kex")
    return out


def _ssh_key(m: re.Match) -> str:
    t = m.group(1)
    if t == "ssh-rsa":
        return "rsa-sig"
    if t == "ssh-dss":
        return "dsa"
    if t.startswith("ecdsa"):
        return "ecdsa"
    if t == "ssh-ed448":
        return "ed448"
    return "ed25519"


RULES: list[Rule] = [
    # ---------------- Python --------------------------------------------------
    _rule("py.rsa.keygen", r"\brsa\.generate_private_key\(", "rsa", "RSA key generation", PY),
    _rule("py.rsa.oaep", r"\bpadding\.OAEP\(", "rsa", "RSA-OAEP encryption", PY),
    _rule("py.rsa.pss", r"\bpadding\.PSS\(", "rsa-pss", "RSA-PSS signature", PY),
    _rule("py.ec.keygen", r"\bec\.generate_private_key\(", "ec", "EC key generation", PY),
    _rule("py.ecdh", r"\bec\.ECDH\(\)", "ecdh", "ECDH key agreement", PY),
    _rule("py.ecdsa", r"\bec\.ECDSA\(", "ecdsa", "ECDSA signature", PY),
    _rule("py.x25519", r"\bX25519PrivateKey\b", "x25519", "X25519 key agreement", PY),
    _rule("py.x448", r"\bX448PrivateKey\b", "x448", "X448 key agreement", PY),
    _rule("py.ed25519", r"\bEd25519PrivateKey\b", "ed25519", "Ed25519 signature", PY),
    _rule("py.ed448", r"\bEd448PrivateKey\b", "ed448", "Ed448 signature", PY),
    _rule("py.dh", r"\bdh\.generate_parameters\(", "dh", "Diffie-Hellman parameters", PY),
    _rule("py.dsa", r"\bdsa\.generate_private_key\(", "dsa", "DSA key generation", PY),
    _rule("py.pycryptodome.rsa", r"\bRSA\.(generate|import_key|importKey)\(", "rsa",
          "RSA key (PyCryptodome)", PY),
    _rule("py.pycryptodome.ecc", r"\bECC\.(generate|import_key)\(", "ec",
          "EC key (PyCryptodome)", PY),
    _rule("py.pycryptodome.oaep", r"\bPKCS1_(OAEP|v1_5)\.new\(", "rsa",
          "RSA encryption (PyCryptodome)", PY),
    _rule("py.pycryptodome.dss", r"\bDSS\.new\(", "ecdsa", "DSA/ECDSA signature (PyCryptodome)",
          PY, "medium"),
    _rule("py.paramiko.rsa", r"\bparamiko\.RSAKey\b", "rsa-sig", "SSH RSA key (paramiko)", PY),
    _rule("py.md5", r"\bhashlib\.md5\(", "md5", "MD5 digest", PY),
    _rule("py.sha1", r"\bhashlib\.sha1\(", "sha1", "SHA-1 digest", PY),
    _rule("py.hashlib.new", r"\bhashlib\.new\(\s*['\"](md5|sha1)['\"]",
          lambda m: m.group(1).lower(), "Weak digest via hashlib.new", PY),
    _rule("py.3des", r"\b(algorithms\.TripleDES|DES3\.new)\(", "3des", "Triple DES cipher", PY),
    _rule("py.rc4", r"\b(algorithms\.ARC4|ARC4\.new)\(", "rc4", "RC4 cipher", PY),
    _rule("py.aes128", r"\bAESGCM\.generate_key\(\s*(bit_length\s*=\s*)?128\b", "aes-128",
          "AES-128 key generation", PY),
    # ---------------- Java / Kotlin (JCA) --------------------------------------
    _rule("jca.kpg", r"KeyPairGenerator\.getInstance\(\s*\"([^\"]+)\"", _jca,
          "Key pair generation (JCA)", JVM),
    _rule("jca.sig", r"Signature\.getInstance\(\s*\"([^\"]+)\"", _jca, "Signature (JCA)", JVM),
    _rule("jca.sig.hash", r"Signature\.getInstance\(\s*\"(MD5|SHA1|SHA-1)with",
          lambda m: "md5" if m.group(1) == "MD5" else "sha1", "Signature digest (JCA)", JVM),
    _rule("jca.cipher", r"Cipher\.getInstance\(\s*\"([^\"/]+)", _jca, "Cipher (JCA)", JVM),
    _rule("jca.ka", r"KeyAgreement\.getInstance\(\s*\"([^\"]+)\"", _jca,
          "Key agreement (JCA)", JVM),
    _rule("jca.kem", r"\bKEM\.getInstance\(\s*\"([^\"]+)\"", _jca, "KEM (JCA)", JVM),
    _rule("jca.md", r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1|SHA)\"", _jca,
          "Message digest (JCA)", JVM),
    _rule("jca.kf", r"KeyFactory\.getInstance\(\s*\"([^\"]+)\"", _jca, "Key factory (JCA)",
          JVM, "medium"),
    _rule("bc.rsa", r"\bRSAKeyPairGenerator\b", "rsa", "RSA key generation (Bouncy Castle)", JVM),
    _rule("bc.ec", r"\bECKeyPairGenerator\b", "ec", "EC key generation (Bouncy Castle)", JVM),
    # ---------------- Go ----------------------------------------------------
    _rule("go.rsa.keygen", r"\brsa\.GenerateKey\(", "rsa", "RSA key generation", GO),
    _rule("go.rsa.enc", r"\brsa\.(EncryptOAEP|EncryptPKCS1v15|DecryptOAEP|DecryptPKCS1v15)\(",
          "rsa", "RSA encryption", GO),
    _rule("go.rsa.sig", r"\brsa\.(SignPKCS1v15|SignPSS|VerifyPKCS1v15|VerifyPSS)\(", "rsa-sig",
          "RSA signature", GO),
    _rule("go.ecdsa", r"\becdsa\.(GenerateKey|Sign|SignASN1|Verify|VerifyASN1)\(", "ecdsa",
          "ECDSA", GO),
    _rule("go.ecdh", r"\becdh\.(P256|P384|P521|X25519)\(\)",
          lambda m: "x25519" if m.group(1) == "X25519" else "ecdh", "ECDH key agreement", GO),
    _rule("go.elliptic", r"\belliptic\.P(224|256|384|521)\(\)", "ec", "Elliptic curve", GO,
          "medium"),
    _rule("go.ed25519", r"\bed25519\.(GenerateKey|Sign|NewKeyFromSeed)\(", "ed25519",
          "Ed25519 signature", GO),
    _rule("go.mlkem", r"\bmlkem\.GenerateKey(768|1024)\(", lambda m: f"ml-kem-{m.group(1)}",
          "ML-KEM key generation", GO),
    _rule("go.tls.curves", r"\btls\.(CurveP256|CurveP384|CurveP521|X25519)\b",
          lambda m: "x25519" if m.group(1) == "X25519" else "ecdh",
          "TLS curve preference (classical)", GO, "medium", {"config"}),
    _rule("go.md5", r"\bmd5\.(New|Sum)\(", "md5", "MD5 digest", GO),
    _rule("go.sha1", r"\bsha1\.(New|Sum)\(", "sha1", "SHA-1 digest", GO),
    _rule("go.3des", r"\bdes\.NewTripleDESCipher\(", "3des", "Triple DES cipher", GO),
    _rule("go.des", r"\bdes\.NewCipher\(", "des", "DES cipher", GO),
    _rule("go.rc4", r"\brc4\.NewCipher\(", "rc4", "RC4 cipher", GO),
    # ---------------- JavaScript / TypeScript --------------------------------
    _rule("js.keypair", r"generateKeyPair(?:Sync)?\(\s*['\"]([a-z0-9-]+)['\"]", _node_keytype,
          "Key pair generation (node:crypto)", JS),
    _rule("js.ecdh", r"\bcreateECDH\(", "ecdh", "ECDH key agreement (node:crypto)", JS),
    _rule("js.dh", r"\bcreateDiffieHellman(Group)?\(", "dh", "Diffie-Hellman (node:crypto)", JS),
    _rule("js.rsa.enc", r"\b(publicEncrypt|privateDecrypt)\(", "rsa", "RSA encryption", JS),
    _rule("js.hash", r"createHash\(\s*['\"](md5|sha1)['\"]", lambda m: m.group(1).lower(),
          "Weak digest (node:crypto)", JS),
    _rule("js.sign", r"createSign\(\s*['\"](?:RSA-)?(md5|sha1)", lambda m: m.group(1).lower(),
          "Weak signature digest", JS, ignorecase=True),
    _rule("js.cipher", r"createCipheriv\(\s*['\"]([a-z0-9-]+)['\"]", _node_cipher,
          "Cipher (node:crypto)", JS),
    _rule("js.webcrypto", r"name\s*:\s*['\"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|"
          r"Ed25519|X25519)['\"]", _webcrypto, "Web Crypto algorithm", JS),
    _rule("js.forge.rsa", r"\bpki\.rsa\.generateKeyPair\(", "rsa", "RSA key generation (forge)",
          JS),
    # ---------------- C / C++ (OpenSSL) ----------------------------------------
    _rule("c.rsa.keygen", r"\bRSA_generate_key(_ex)?\(", "rsa", "RSA key generation (OpenSSL)", C),
    _rule("c.rsa.enc", r"\bRSA_(public_encrypt|private_decrypt)\(", "rsa",
          "RSA encryption (OpenSSL)", C),
    _rule("c.rsa.sig", r"\bRSA_(sign|verify)\(", "rsa-sig", "RSA signature (OpenSSL)", C),
    _rule("c.evp.pkey", r"\bEVP_PKEY_(RSA_PSS|RSA|EC|DHX|DH|DSA|ED25519|ED448|X25519|X448)\b",
          _evp_pkey, "EVP key type (OpenSSL)", C),
    _rule("c.evp.name", r"EVP_PKEY_(?:CTX_new_from_name|Q_keygen)\([^\"]*\"([A-Za-z0-9-]+)\"",
          lambda m: _jca(m) or (_pq_name(m) if "KEM" in m.group(1).upper()
                                or "DSA" in m.group(1).upper() else None),
          "EVP key by name (OpenSSL 3)", C),
    _rule("c.ec.curve", r"\b(EC_KEY_new_by_curve_name|NID_X9_62_prime256v1|NID_secp384r1|"
          r"NID_secp521r1)\b", "ec", "Elliptic curve (OpenSSL)", C, "medium"),
    _rule("c.ecdsa", r"\bECDSA_(do_)?sign\(", "ecdsa", "ECDSA signature (OpenSSL)", C),
    _rule("c.ecdh", r"\bECDH_compute_key\(", "ecdh", "ECDH (OpenSSL)", C),
    _rule("c.dh", r"\bDH_generate_key\(", "dh", "Diffie-Hellman (OpenSSL)", C),
    _rule("c.md5", r"\b(MD5_Init|MD5\(|EVP_md5\(\))", "md5", "MD5 digest (OpenSSL)", C),
    _rule("c.sha1", r"\b(SHA1_Init|SHA1\(|EVP_sha1\(\))", "sha1", "SHA-1 digest (OpenSSL)", C),
    _rule("c.3des", r"\bEVP_des_ede3", "3des", "Triple DES (OpenSSL)", C),
    _rule("c.rc4", r"\bEVP_rc4\b", "rc4", "RC4 (OpenSSL)", C),
    _rule("c.aes128", r"\bEVP_aes_128_", "aes-128", "AES-128 (OpenSSL)", C),
    _rule("c.aes256", r"\bEVP_aes_256_", "aes-256", "AES-256 (OpenSSL)", C),
    # ---------------- C# / .NET ------------------------------------------------
    _rule("cs.rsa", r"\b(RSA\.Create\(|new\s+RSACryptoServiceProvider|new\s+RSACng)", "rsa",
          "RSA (.NET)", CS),
    _rule("cs.ecdsa", r"\b(ECDsa\.Create\(|new\s+ECDsaCng)", "ecdsa", "ECDSA (.NET)", CS),
    _rule("cs.ecdh", r"\bECDiffieHellman(Cng)?\.Create\(", "ecdh", "ECDH (.NET)", CS),
    _rule("cs.md5", r"\b(MD5\.Create\(|MD5CryptoServiceProvider)", "md5", "MD5 (.NET)", CS),
    _rule("cs.sha1", r"\b(SHA1\.Create\(|SHA1Managed|SHA1CryptoServiceProvider)", "sha1",
          "SHA-1 (.NET)", CS),
    _rule("cs.3des", r"\b(TripleDES\.Create\(|TripleDESCryptoServiceProvider)", "3des",
          "Triple DES (.NET)", CS),
    _rule("cs.mlkem", r"\bMLKem\.(GenerateKey|ImportPrivateSeed)", "ml-kem", "ML-KEM (.NET)", CS),
    _rule("cs.mldsa", r"\bMLDsa\.(GenerateKey|Import)", "ml-dsa", "ML-DSA (.NET)", CS),
    # ---------------- Rust ---------------------------------------------------
    _rule("rs.rsa", r"\bRsaPrivateKey::new\(", "rsa", "RSA key generation (rsa crate)", RUST),
    _rule("rs.p256.ecdsa", r"\bp(256|384)::ecdsa\b", "ecdsa", "ECDSA (RustCrypto)", RUST),
    _rule("rs.p256.ecdh", r"\bp(256|384)::ecdh\b", "ecdh", "ECDH (RustCrypto)", RUST),
    _rule("rs.ring.sig", r"\bsignature::(ECDSA_P(256|384)\w*|RSA_\w+|ED25519)\b",
          lambda m: "ed25519" if m.group(1) == "ED25519" else
          "rsa-sig" if m.group(1).startswith("RSA") else "ecdsa", "Signature (ring)", RUST),
    _rule("rs.x25519", r"\bx25519_dalek\b", "x25519", "X25519 (x25519-dalek)", RUST),
    _rule("rs.ed25519", r"\bed25519_dalek\b", "ed25519", "Ed25519 (ed25519-dalek)", RUST),
    # ---------------- Ruby / PHP ---------------------------------------------
    _rule("rb.rsa", r"OpenSSL::PKey::RSA\.(new|generate)", "rsa", "RSA key (Ruby OpenSSL)", RUBY),
    _rule("rb.ec", r"OpenSSL::PKey::EC\.(new|generate)", "ec", "EC key (Ruby OpenSSL)", RUBY),
    _rule("rb.md5", r"\bDigest::MD5\b", "md5", "MD5 digest (Ruby)", RUBY),
    _rule("rb.sha1", r"\bDigest::SHA1\b", "sha1", "SHA-1 digest (Ruby)", RUBY),
    _rule("php.keytype", r"\bOPENSSL_KEYTYPE_(RSA|EC|DSA|DH)\b",
          lambda m: {"RSA": "rsa", "EC": "ec", "DSA": "dsa", "DH": "dh"}[m.group(1)],
          "Key type (PHP OpenSSL)", PHP),
    _rule("php.rsa.enc", r"\bopenssl_(public_encrypt|private_decrypt)\(", "rsa",
          "RSA encryption (PHP)", PHP),
    # ---------------- Any language: JWT algs, PQC names ----------------------
    _rule("any.jwt", r"['\"](RS|PS|ES)(256|384|512)['\"]", _jwt,
          "JWT / JOSE signature algorithm", CODE | CONFIG, "medium"),
    _rule("any.pqc", r"\b(X25519[-_]?MLKEM[-_]?768|X25519[-_]?Kyber[-_]?768|"
          r"SecP256r1[-_]?MLKEM[-_]?768|ML[-_]?KEM[-_]?(512|768|1024)|ML[-_]?DSA[-_]?(44|65|87)|"
          r"SLH[-_]?DSA|Kyber(512|768|1024)|Dilithium[2-5]?|SPHINCS\+?)\b",
          _pq_name, "Post-quantum algorithm referenced", CODE | CONFIG, "medium"),
    # ---------------- Config: TLS / SSH ----------------------------------------
    _rule("cfg.groups", r"\b(ssl_ecdh_curve|ssl_conf_command\s+Groups|Groups|Curves|"
          r"jdk\.tls\.namedGroups|ecdhCurve|KexAlgorithms|curvePreferences)\b\s*[=:]?\s*(.+)",
          _group_list, "Key-exchange groups configured", CONFIG | {""},
          "high", {"config"}),
    _rule("cfg.ciphers", r"\b(ssl_ciphers|SSLCipherSuite|CipherString|ciphers|Ciphers)\b"
          r"\s*[=:]?\s*(.+)", _cipher_list, "Cipher list configured",
          CONFIG | JS | PY | {""}, "high", {"config"}),
    _rule("cfg.protocols", r"\b(ssl_protocols|SSLProtocol|MinProtocol|minVersion|"
          r"min_version)\b.*\b(TLSv1(\.1)?|TLSv1_1|TLS1_1|TLSv1\b)(?![.\d_]*[23])",
          "tls-legacy", "Legacy TLS version allowed", CONFIG | {""}, "medium", {"config"}),
    _rule("ssh.pubkey", r"(?:^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ssh-ed448|"
          r"ecdsa-sha2-nistp(?:256|384|521)) AAAA", _ssh_key, "SSH public key",
          None, "high", {"config"}),
]

PEM_RX = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s*(?:\\n|\r?\n|\s)+(.*?)-----END \1-----", re.DOTALL)


def _iter_files(root: Path) -> Iterable[Path]:
    if root.is_file():
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for fn in filenames:
            p = Path(dirpath, fn)
            ext = p.suffix.lower()
            if ext in CODE or ext in CONFIG or ext in KEYFILES or fn.lower() in CONFIG_NAMES \
                    or fn.lower().startswith(("dockerfile", "nginx", "sshd_config")):
                yield p


def _is_test_path(rel: str) -> bool:
    parts = re.split(r"[\\/]", rel.lower())
    return any(p in ("test", "tests", "testdata", "spec", "__tests__", "fixtures", "examples")
               for p in parts[:-1]) or re.search(r"(^|[._-])(test|spec)[._-]", parts[-1]) is not None


def scan_path(root: str | os.PathLike) -> tuple[list[Finding], int]:
    root = Path(root)
    base = root if root.is_dir() else root.parent
    findings: list[Finding] = []
    count = 0
    for path in _iter_files(root):
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        count += 1
        rel = path.relative_to(base).as_posix()
        if b"\x00" in data[:8192]:
            findings.extend(_scan_der(data, rel))
            continue
        text = data.decode("utf-8", errors="replace")
        findings.extend(scan_text(text, rel))
    return findings, count


def scan_text(text: str, rel: str) -> list[Finding]:
    ext = Path(rel).suffix.lower()
    name = Path(rel).name.lower()
    is_config_name = name in CONFIG_NAMES or name.startswith(("nginx", "sshd_config", "dockerfile"))
    test = _is_test_path(rel)
    out: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    # Pass 2 first so PEM bodies are not regex-scanned as code.
    pem_lines: set[int] = set()
    for m in PEM_RX.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        end_line = text.count("\n", 0, m.end()) + 1
        pem_lines.update(range(line, end_line + 1))
        for f in _pem_findings(m.group(0), m.group(1), rel, line):
            f.context["test_path"] = test
            out.append(f)

    for i, raw in enumerate(text.splitlines(), start=1):
        if i in pem_lines or len(raw) > 2000:
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith(COMMENT_PREFIXES):
            continue
        for rule in RULES:
            if rule.exts is not None:
                in_scope = ext in rule.exts or ("" in rule.exts and is_config_name)
                if not in_scope:
                    continue
            m = rule.pattern.search(raw)
            if not m:
                continue
            keys = rule.resolve(m)
            for key in ([keys] if isinstance(keys, str) else keys or []):
                if key not in alg.ALGORITHMS or (i, key) in seen:
                    continue
                seen.add((i, key))
                out.append(Finding(
                    source="config" if "config" in rule.flags else "code",
                    location=rel,
                    line=i,
                    algorithm=key,
                    title=f"{rule.title}: {alg.get(key).name}" if rule.dynamic else rule.title,
                    evidence=stripped[:200],
                    confidence="low" if test and rule.confidence != "low" else rule.confidence,
                    context={"rule": rule.id, "test_path": test},
                ))
    # `elliptic.P256()` next to `ecdsa.GenerateKey(` is one use, not two.
    # Likewise a generic "ML-KEM" beside "ML-KEM-768" on the same line.
    specific = {(f.location, f.line) for f in out
                if f.algorithm in ("ecdsa", "ecdh", "x25519", "ed25519")}
    sized = {(f.location, f.line, f.algorithm.rsplit("-", 1)[0]) for f in out
             if f.algorithm.startswith(("ml-kem-", "ml-dsa-"))}
    return [f for f in out
            if not (f.algorithm == "ec" and (f.location, f.line) in specific)
            and (f.location, f.line, f.algorithm) not in sized]


# --- key material ----------------------------------------------------------

def _key_alg(key) -> tuple[str, str, bool]:
    """(algorithm key, detail, is_private)."""
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return "rsa", f"RSA {key.key_size}", isinstance(key, rsa.RSAPrivateKey)
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return ("ec", f"EC {CURVE_NAMES.get(key.curve.name, key.curve.name)}",
                isinstance(key, ec.EllipticCurvePrivateKey))
    if isinstance(key, (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey)):
        return "ed25519", "Ed25519", isinstance(key, ed25519.Ed25519PrivateKey)
    if isinstance(key, (ed448.Ed448PrivateKey, ed448.Ed448PublicKey)):
        return "ed448", "Ed448", isinstance(key, ed448.Ed448PrivateKey)
    if isinstance(key, (x25519.X25519PrivateKey, x25519.X25519PublicKey)):
        return "x25519", "X25519", isinstance(key, x25519.X25519PrivateKey)
    if isinstance(key, (x448.X448PrivateKey, x448.X448PublicKey)):
        return "x448", "X448", isinstance(key, x448.X448PrivateKey)
    if isinstance(key, (dsa.DSAPrivateKey, dsa.DSAPublicKey)):
        return "dsa", f"DSA {key.key_size}", isinstance(key, dsa.DSAPrivateKey)
    if isinstance(key, (dh.DHPrivateKey, dh.DHPublicKey)):
        return "dh", f"DH {key.key_size}", isinstance(key, dh.DHPrivateKey)
    return "", type(key).__name__, False


def _pem_findings(block: str, label: str, rel: str, line: int) -> list[Finding]:
    pem = block.replace("\\n", "\n").encode()
    if "CERTIFICATE REQUEST" in label:
        return []
    if "CERTIFICATE" in label:
        try:
            cert = x509.load_pem_x509_certificate(pem)
        except ValueError:
            return []
        out = certificate_findings(parse_certificate(cert), rel, "key-material", line)
        for f in out:
            f.context["embedded"] = True
        return out
    if "PRIVATE KEY" in label:
        if "ENCRYPTED" in label:
            return [Finding(
                source="key-material", location=rel, line=line, algorithm="rsa",
                asset_kind="related-crypto-material", confidence="low",
                title="Encrypted private key committed (algorithm hidden by encryption)",
                evidence=f"-----BEGIN {label}-----",
                context={"hardcoded_private_key": True, "key_detail": "encrypted"})]
        try:
            key = serialization.load_pem_private_key(pem, password=None)
        except (ValueError, TypeError):
            return []
        k, detail, _ = _key_alg(key)
        if not k:
            return []
        return [Finding(
            source="key-material", location=rel, line=line, algorithm=k,
            asset_kind="related-crypto-material",
            title=f"Private key committed to source: {detail}",
            detail="Anyone with repository access holds this key today, quantum or not.",
            evidence=f"-----BEGIN {label}-----",
            context={"hardcoded_private_key": True, "key_detail": detail})]
    if "PUBLIC KEY" in label:
        try:
            key = serialization.load_pem_public_key(pem)
        except (ValueError, TypeError):
            return []
        k, detail, _ = _key_alg(key)
        if not k:
            return []
        return [Finding(
            source="key-material", location=rel, line=line, algorithm=k,
            asset_kind="related-crypto-material", title=f"Public key: {detail}",
            evidence=f"-----BEGIN {label}-----", context={"key_detail": detail})]
    return []


def _scan_der(data: bytes, rel: str) -> list[Finding]:
    if Path(rel).suffix.lower() not in {".der", ".cer", ".crt"}:
        return []
    try:
        cert = x509.load_der_x509_certificate(data)
    except ValueError:
        return []
    return certificate_findings(parse_certificate(cert), rel, "key-material")
