"""TLS endpoint scanner.

Uses the standard-library `ssl` module directly. Python 3.15 exposes
`SSLContext.set_groups()` and `SSLSocket.group()`, and OpenSSL 3.5 ships
ML-KEM, so we can ask the question that matters most for "harvest now,
decrypt later": does this server agree a hybrid post-quantum key
(X25519MLKEM768) when a modern client offers one?

Per host we run a few dozen short handshakes:
  * one "browser-like" handshake offering X25519MLKEM768 + x25519 + P-256
  * one handshake per PQ group, offered alone
  * one handshake per classical group, offered alone
  * one per protocol version (TLS 1.0 - 1.3)
  * one per TLS 1.2 cipher suite (optional, --no-suites to skip)
"""

from __future__ import annotations

import socket
import ssl
import warnings
from concurrent.futures import ThreadPoolExecutor
from typing import Any
from urllib.parse import urlsplit

from . import algorithms as alg
from .certs import certificate_findings, parse_der
from .models import Finding, HostResult

BROWSER_GROUPS = "X25519MLKEM768:x25519:secp256r1:secp384r1"
VERSIONS = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}
KX_LABEL = {"kx-rsa": "RSA", "kx-ecdhe": "ECDHE", "kx-dhe": "DHE"}


def local_groups() -> set[str]:
    try:
        return set(ssl.create_default_context().get_groups())
    except AttributeError:  # Python < 3.15
        return set()


def parse_target(target: str, default_port: int = 443) -> tuple[str, int]:
    t = target.strip()
    if "://" in t:
        u = urlsplit(t)
        return u.hostname or "", u.port or default_port
    if t.startswith("["):  # [v6]:port
        host, _, rest = t[1:].partition("]")
        return host, int(rest.lstrip(":") or default_port)
    if t.count(":") == 1:
        host, port = t.split(":")
        return host, int(port)
    return t, default_port


def _context(*, min_v=None, max_v=None, groups: str | None = None,
             ciphers: str | None = None, verify: bool = False) -> ssl.SSLContext:
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if ciphers:
        ctx.set_ciphers(ciphers)
    with warnings.catch_warnings():
        # Probing for TLS 1.0/1.1 is the point; Python warns that they are deprecated.
        warnings.simplefilter("ignore", DeprecationWarning)
        if min_v is not None:
            ctx.minimum_version = min_v
        if max_v is not None:
            ctx.maximum_version = max_v
    if groups:
        ctx.set_groups(groups)
    return ctx


def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float,
               raise_network: bool = False) -> dict[str, Any] | None:
    # Python sends SNI only for names; an IP here is used for certificate checks only.
    sni = host
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=sni) as tls:
                name, version, bits = tls.cipher()
                return {
                    "version": tls.version(),
                    "cipher": name,
                    "bits": bits,
                    "group": tls.group() if hasattr(tls, "group") else None,
                    "server_sigalg": getattr(tls, "server_sigalg", lambda: None)(),
                    "chain": tls.get_unverified_chain() or [],
                }
    except ssl.SSLCertVerificationError:
        raise
    except (ssl.SSLError, ConnectionResetError, ssl.SSLEOFError):
        return None
    except OSError:
        if raise_network:
            raise
        return None


def scan_host(target: str, *, timeout: float = 6.0, enumerate_suites: bool = True,
              workers: int = 8) -> tuple[HostResult, list[Finding]]:
    host, port = parse_target(target)
    res = HostResult(target=f"{host}:{port}", host=host, port=port)
    have = local_groups()

    # 1. Browser-like handshake. Also tells us if the host is reachable at all.
    try:
        base = _handshake(host, port, _context(groups=_filter(BROWSER_GROUPS, have)),
                          timeout, raise_network=True)
        if base is None:  # maybe it only speaks something old
            base = _handshake(host, port, _context(ciphers="ALL:@SECLEVEL=0",
                                                   min_v=ssl.TLSVersion.MINIMUM_SUPPORTED),
                              timeout, raise_network=True)
    except OSError as e:
        res.error = f"{type(e).__name__}: {e}"
        return res, []
    if base is None:
        res.error = "TLS handshake failed with every configuration tried"
        return res, []
    res.reachable = True
    chain_der = base.pop("chain")
    res.negotiated = base

    # 2. Everything else in parallel.
    jobs: dict[str, tuple] = {}
    jobs["verify"] = ("verify",)
    for v, tv in VERSIONS.items():
        jobs[f"ver:{v}"] = ("ver", tv)
    for g in alg.PQ_TLS_GROUPS:
        if g in have:
            jobs[f"pq:{g}"] = ("group", g, ssl.TLSVersion.TLSv1_3)
    for g in alg.CLASSICAL_TLS_GROUPS:
        if g in have:
            jobs[f"cl:{g}"] = ("group", g, None)
    suites = _candidate_tls12_suites() if enumerate_suites else []
    for s in suites:
        jobs[f"suite:{s['name']}"] = ("suite", s["name"])

    def run(job: tuple):
        kind = job[0]
        if kind == "verify":
            try:
                ok = _handshake(host, port, _context(verify=True), timeout)
                return (True, "") if ok else (None, "handshake failed")
            except ssl.SSLCertVerificationError as e:
                return False, e.verify_message or str(e)
        if kind == "ver":
            tv = job[1]
            return _handshake(host, port, _context(min_v=tv, max_v=tv, ciphers="ALL:@SECLEVEL=0"),
                              timeout) is not None
        if kind == "group":
            g, min_v = job[1], job[2]
            return _handshake(host, port, _context(groups=g, min_v=min_v,
                                                   ciphers="ALL:@SECLEVEL=0"), timeout)
        if kind == "suite":
            return _handshake(host, port, _context(
                min_v=ssl.TLSVersion.TLSv1_2, max_v=ssl.TLSVersion.TLSv1_2,
                ciphers=f"{job[1]}:@SECLEVEL=0"), timeout) is not None
        return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = dict(zip(jobs, pool.map(run, jobs.values())))

    res.verified, res.verify_error = results.pop("verify")
    for k, v in results.items():
        kind, _, name = k.partition(":")
        if kind == "ver":
            res.versions[name] = bool(v)
        elif kind == "pq":
            res.pq_groups[name] = bool(v) and (v or {}).get("group") == name
        elif kind == "cl":
            res.classical_groups[name] = bool(v)
    by_name = {s["name"]: s for s in suites}
    for k, ok in results.items():
        if k.startswith("suite:") and ok:
            s = by_name[k[6:]]
            res.tls12_suites.append({
                "name": s["name"],
                "kx": KX_LABEL.get(s["kea"], s["kea"]),
                "auth": s["auth"].replace("auth-", "").upper(),
                "cipher": s["symmetric"],
            })
    res.versions["TLSv1.3"] = res.versions.get("TLSv1.3") or base["version"] == "TLSv1.3"

    for i, der in enumerate(chain_der):
        try:
            res.chain.append(parse_der(der, position=i))
        except Exception:  # malformed or exotic cert: keep scanning
            continue

    return res, host_findings(res)


def _filter(groups: str, have: set[str]) -> str:
    if not have:
        return ""
    return ":".join(g for g in groups.split(":") if g in have)


def _candidate_tls12_suites() -> list[dict[str, Any]]:
    ctx = _context(ciphers="ALL:COMPLEMENTOFALL:@SECLEVEL=0")
    seen, out = set(), []
    for c in ctx.get_ciphers():
        # TLS 1.3 suites don't carry a key exchange; PSK/SRP/anonymous suites
        # can't complete without shared secrets, so skip them all.
        if (c["protocol"] == "TLSv1.3" or c.get("kea") not in KX_LABEL
                or c.get("auth") not in ("auth-rsa", "auth-ecdsa", "auth-dss")
                or c["name"] in seen):
            continue
        seen.add(c["name"])
        out.append(c)
    return out


def host_findings(res: HostResult) -> list[Finding]:
    loc = res.target
    out: list[Finding] = []
    neg = res.negotiated
    neg_group = neg.get("group") or ""
    accepted_classical = [g for g, ok in res.classical_groups.items() if ok]
    pq_supported = [g for g, ok in res.pq_groups.items() if ok]
    common = {
        "negotiated_group": neg_group,
        "negotiated_version": neg.get("version"),
        "negotiated_cipher": neg.get("cipher"),
        "pq_groups_supported": pq_supported,
        "classical_groups_accepted": accepted_classical,
        "role": "key-exchange",
    }

    # Key exchange: the harvest-now-decrypt-later question.
    if not pq_supported:
        key = alg.TLS_GROUPS.get(neg_group, "ecdh")
        out.append(Finding(
            source="tls", location=loc, algorithm=key, asset_kind="protocol",
            title="Key exchange is classical only: no ML-KEM hybrid group accepted",
            detail=(f"A client offering X25519MLKEM768 got {neg_group or 'a classical group'} "
                    f"over {neg.get('version')}. Recorded sessions can be decrypted once a "
                    "quantum computer can break the key exchange."),
            evidence=f"accepted groups: {', '.join(accepted_classical) or neg_group}",
            context={**common, "exposure": "network"},
        ))
    elif neg_group not in alg.TLS_GROUPS or alg.get(alg.TLS_GROUPS[neg_group]).threat == alg.SHOR:
        out.append(Finding(
            source="tls", location=loc, algorithm=alg.TLS_GROUPS.get(neg_group, "ecdh"),
            asset_kind="protocol",
            title=f"Supports {pq_supported[0]} but prefers {neg_group} when both are offered",
            detail=("Server preference picks the classical group, so modern clients still get "
                    "a quantum-vulnerable key exchange. Put the hybrid group first."),
            evidence=f"PQ groups accepted alone: {', '.join(pq_supported)}",
            context={**common, "exposure": "network"},
        ))
    else:
        out.append(Finding(
            source="tls", location=loc, algorithm=alg.TLS_GROUPS[neg_group], asset_kind="protocol",
            title=f"Hybrid post-quantum key exchange negotiated ({neg_group})",
            detail="Modern clients get ML-KEM protection against harvest-now-decrypt-later.",
            evidence=f"PQ groups accepted: {', '.join(pq_supported)}",
            context=common,
        ))
        if res.versions.get("TLSv1.2"):
            out.append(Finding(
                source="tls", location=loc, algorithm="ecdh", asset_kind="protocol",
                title="TLS 1.2 still enabled: those sessions fall back to classical ECDHE",
                detail="Hybrid ML-KEM groups are TLS 1.3 only. Keep 1.2 only for clients that need it.",
                evidence="TLSv1.2 handshake succeeded",
                confidence="medium",
                context={**common, "fallback": True, "exposure": "network"},
            ))

    # Static RSA key transport: no forward secrecy, worst case for HNDL.
    rsa_kx = [s["name"] for s in res.tls12_suites if s["kx"] == "RSA"]
    if rsa_kx:
        out.append(Finding(
            source="tls", location=loc, algorithm="rsa-kex", asset_kind="protocol",
            title=f"{len(rsa_kx)} static-RSA key-transport suite(s) accepted",
            detail=("No forward secrecy: one recovered RSA key decrypts every recorded session "
                    "that used these suites, classically (if the key leaks) or by quantum attack."),
            evidence=", ".join(rsa_kx[:6]) + (" ..." if len(rsa_kx) > 6 else ""),
            context={**common, "suites": rsa_kx, "exposure": "network", "no_pfs": True},
        ))
    dhe = [s["name"] for s in res.tls12_suites if s["kx"] == "DHE"]
    if dhe:
        out.append(Finding(
            source="tls", location=loc, algorithm="dh", asset_kind="protocol",
            title=f"{len(dhe)} finite-field DHE suite(s) accepted",
            detail="Classical DH, quantum-vulnerable, and slow. Prefer TLS 1.3 hybrid groups.",
            evidence=", ".join(dhe[:6]),
            context={**common, "suites": dhe, "exposure": "network"},
        ))

    # Bulk ciphers.
    weak_bulk: dict[str, list[str]] = {}
    for s in res.tls12_suites:
        k = alg.symmetric_from_cipher(s["name"])
        if k in ("3des", "rc4", "des"):
            weak_bulk.setdefault(k, []).append(s["name"])
    for k, names in weak_bulk.items():
        out.append(Finding(
            source="tls", location=loc, algorithm=k, asset_kind="protocol",
            title=f"{alg.get(k).name} cipher suites accepted",
            evidence=", ".join(names),
            context={**common, "suites": names},
        ))
    neg_sym = alg.symmetric_from_cipher(neg.get("cipher", ""))
    if neg_sym == "aes-128":
        out.append(Finding(
            source="tls", location=loc, algorithm="aes-128", asset_kind="protocol",
            title="Default session cipher is AES-128",
            detail="Grover's algorithm halves effective strength. CNSA 2.0 requires AES-256.",
            evidence=neg.get("cipher", ""),
            context=common,
        ))

    # Protocol versions.
    legacy = [v for v in ("TLSv1.0", "TLSv1.1") if res.versions.get(v)]
    if legacy:
        out.append(Finding(
            source="tls", location=loc, algorithm="tls-legacy", asset_kind="protocol",
            title=f"Legacy protocol enabled: {', '.join(legacy)}",
            evidence=", ".join(legacy), context=common,
        ))

    # Certificate chain (authentication). Not HNDL-exposed, but on the clock.
    for info in res.chain:
        for f in certificate_findings(info, loc, "tls"):
            f.context["exposure"] = "network"
            f.context["verified"] = res.verified
            out.append(f)
    return out
