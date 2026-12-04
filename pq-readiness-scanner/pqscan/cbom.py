"""CycloneDX 1.6 Cryptography Bill of Materials (CBOM) writer.

Components are `cryptographic-asset`s of four kinds:
  algorithm                 one per distinct algorithm, with every place it was
                            seen listed under evidence.occurrences
  certificate               one per distinct certificate (by SHA-256)
  protocol                  one per scanned TLS endpoint, with accepted suites
  related-crypto-material   committed private / public keys

Certificates, protocols and keys point at algorithm components by bom-ref,
so the file can be loaded into CBOM tooling (e.g. the CycloneDX or IBM CBOM
viewers) as a graph.
"""

from __future__ import annotations

import json
import uuid
from typing import Any

from . import algorithms as alg
from .models import PRIORITIES, Finding, HostResult, ScanResult

ALG_REF = "crypto/algorithm/{}"


def _rank(p: str) -> int:
    return PRIORITIES.index(p) if p in PRIORITIES else len(PRIORITIES)


def _algorithm_component(key: str, occurrences: list[Finding]) -> dict[str, Any]:
    a = alg.get(key)
    props: dict[str, Any] = {"primitive": a.primitive,
                             "executionEnvironment": "software-plain-ram"}
    if a.crypto_functions:
        props["cryptoFunctions"] = list(a.crypto_functions)
    if a.classical_bits:
        props["classicalSecurityLevel"] = a.classical_bits
    if a.nist_quantum_level is not None:
        props["nistQuantumSecurityLevel"] = a.nist_quantum_level
    for suffix in ("512", "768", "1024", "44", "65", "87"):
        if a.key.endswith("-" + suffix):
            props["parameterSetIdentifier"] = suffix
    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": ALG_REF.format(key),
        "name": a.name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": props},
    }
    if a.oid:
        comp["cryptoProperties"]["oid"] = a.oid
    worst = min((f.priority for f in occurrences), key=_rank, default="OK")
    comp["properties"] = [
        {"name": "pqscan:quantumThreat", "value": a.threat},
        {"name": "pqscan:priority", "value": worst},
    ]
    if a.replacement:
        comp["properties"].append({"name": "pqscan:replacement", "value": a.replacement})
    occ = []
    for f in occurrences:
        o: dict[str, Any] = {"location": f.location}
        if f.line:
            o["line"] = f.line
        ctx = f"{f.title}" + (f" | {f.evidence}" if f.evidence else "")
        o["additionalContext"] = ctx[:500]
        occ.append(o)
    if occ:
        comp["evidence"] = {"occurrences": occ}
    return comp


def _cert_component(f: Finding) -> dict[str, Any]:
    c = f.context
    fp = c["fingerprint_sha256"]
    props: dict[str, Any] = {
        "subjectName": c["subject"],
        "issuerName": c["issuer"],
        "certificateFormat": "X.509",
    }
    if c.get("not_before_ts"):
        props["notValidBefore"] = c["not_before_ts"]
    if c.get("not_after_ts"):
        props["notValidAfter"] = c["not_after_ts"]
    if c.get("signature_key"):
        props["signatureAlgorithmRef"] = ALG_REF.format(c["signature_key"])
    if c.get("key_algorithm"):
        props["subjectPublicKeyRef"] = f"crypto/key/{fp}"
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/certificate/{fp}",
        "name": c["subject"] or fp[:16],
        "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
        "properties": [
            {"name": "pqscan:role", "value": c.get("role", "")},
            {"name": "pqscan:fingerprintSha256", "value": fp},
            {"name": "pqscan:priority", "value": f.priority},
        ],
        "evidence": {"occurrences": [
            {"location": f.location, **({"line": f.line} if f.line else {})}]},
    }


def _key_component(ref: str, algorithm: str, kind: str, detail: str,
                   occurrences: list[Finding]) -> dict[str, Any]:
    props: dict[str, Any] = {"type": kind, "algorithmRef": ALG_REF.format(algorithm)}
    size = "".join(ch for ch in detail.split()[-1] if ch.isdigit()) if detail else ""
    if size and detail.upper().startswith(("RSA", "DSA", "DH")):
        props["size"] = int(size)
    comp: dict[str, Any] = {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": f"{detail or alg.get(algorithm).name} {kind}",
        "cryptoProperties": {"assetType": "related-crypto-material",
                             "relatedCryptoMaterialProperties": props},
    }
    occ = [{"location": f.location, **({"line": f.line} if f.line else {})} for f in occurrences]
    if occ:
        comp["evidence"] = {"occurrences": occ}
    return comp


def _protocol_component(h: HostResult, used: set[str]) -> dict[str, Any]:
    suites = []
    neg = h.negotiated
    if neg.get("version") == "TLSv1.3":
        refs = []
        g = neg.get("group")
        if g in alg.TLS_GROUPS:
            refs.append(ALG_REF.format(alg.TLS_GROUPS[g]))
        sym = alg.symmetric_from_cipher(neg.get("cipher", ""))
        if sym:
            refs.append(ALG_REF.format(sym))
        suites.append({"name": neg.get("cipher"), "algorithms": refs})
    for s in h.tls12_suites:
        refs = []
        kx = {"RSA": "rsa-kex", "ECDHE": "ecdh", "DHE": "dh"}.get(s["kx"])
        if kx:
            refs.append(ALG_REF.format(kx))
        sym = alg.symmetric_from_cipher(s["name"])
        if sym:
            refs.append(ALG_REF.format(sym))
        suites.append({"name": s["name"], "algorithms": refs})
    for sname in suites:
        used.update(r.rsplit("/", 1)[1] for r in sname["algorithms"])
    versions = [v.replace("TLSv", "") for v, ok in h.versions.items() if ok]
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"crypto/protocol/tls/{h.target}",
        "name": f"TLS {h.target}",
        "cryptoProperties": {
            "assetType": "protocol",
            "protocolProperties": {
                "type": "tls",
                "version": max(versions) if versions else (neg.get("version") or ""),
                "cipherSuites": suites,
            },
        },
        "properties": [
            {"name": "pqscan:tlsVersionsAccepted", "value": ", ".join(versions)},
            {"name": "pqscan:pqGroupsAccepted",
             "value": ", ".join(g for g, ok in h.pq_groups.items() if ok) or "none"},
            {"name": "pqscan:negotiatedGroup", "value": neg.get("group") or ""},
        ],
    }


def build(result: ScanResult) -> dict[str, Any]:
    comps: list[dict[str, Any]] = []
    by_alg: dict[str, list[Finding]] = {}
    used: set[str] = set()
    certs_seen: set[str] = set()
    keys: dict[str, tuple[str, str, str, list[Finding]]] = {}

    for f in result.findings:
        if f.asset_kind == "certificate":
            fp = f.context.get("fingerprint_sha256")
            if fp and fp not in certs_seen and f.algorithm == f.context.get("key_algorithm"):
                certs_seen.add(fp)
                comps.append(_cert_component(f))
                keys.setdefault(f"crypto/key/{fp}",
                                (f.algorithm, "public-key", f.context.get("key_detail", ""), []))
                if f.context.get("signature_key"):
                    used.add(f.context["signature_key"])
            by_alg.setdefault(f.algorithm, []).append(f)
        elif f.asset_kind == "related-crypto-material":
            kind = "private-key" if f.context.get("hardcoded_private_key") else "public-key"
            ref = f"crypto/key/{f.id}"
            keys[ref] = (f.algorithm, kind, f.context.get("key_detail", ""), [f])
            by_alg.setdefault(f.algorithm, [])
        else:
            by_alg.setdefault(f.algorithm, []).append(f)

    for h in result.hosts:
        if h.reachable:
            comps.append(_protocol_component(h, used))
    for ref, (k, kind, detail, occ) in keys.items():
        comps.append(_key_component(ref, k, kind, detail, occ))
        used.add(k)

    comps = [_algorithm_component(k, by_alg.get(k, []))
             for k in sorted(set(by_alg) | used, key=lambda k: (alg.get(k).threat, k))] + comps

    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": result.finished,
            "tools": {"components": [{
                "type": "application", "name": result.tool.get("name", "pqscan"),
                "version": result.tool.get("version", "")}]},
            "properties": [
                {"name": f"pqscan:assumption:{k}", "value": str(v)}
                for k, v in result.assumptions.items()
            ],
        },
        "components": comps,
    }


def write(result: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(build(result), fh, indent=2)
        fh.write("\n")
