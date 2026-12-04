"""Shared data types. Every scanner emits `Finding`s; the risk engine scores
them; the CBOM and report writers read them."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from . import algorithms as alg

PRIORITIES = ("P1", "P2", "P3", "OK")
PRIORITY_LABEL = {
    "P1": "Migrate first",
    "P2": "Plan migration",
    "P3": "Hygiene",
    "OK": "Ready / no action",
}


@dataclass
class Finding:
    source: str  # "tls" | "code" | "key-material" | "config"
    location: str  # host:port, or file path relative to the scanned root
    algorithm: str  # key into algorithms.ALGORITHMS
    title: str
    detail: str = ""
    line: int | None = None
    evidence: str = ""
    confidence: str = "high"  # high | medium | low
    asset_kind: str = "algorithm"  # CycloneDX assetType
    context: dict[str, Any] = field(default_factory=dict)
    # filled in by risk.score()
    score: int = 0
    priority: str = ""
    reasons: list[str] = field(default_factory=list)

    @property
    def alg(self) -> alg.Algorithm:
        return alg.get(self.algorithm)

    @property
    def id(self) -> str:
        raw = f"{self.source}|{self.location}|{self.line}|{self.algorithm}|{self.title}"
        return hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:12]

    @property
    def where(self) -> str:
        return f"{self.location}:{self.line}" if self.line else self.location


@dataclass
class CertInfo:
    position: int  # 0 = leaf
    subject: str
    issuer: str
    not_before: str
    not_after: str
    days_left: int
    key_algorithm: str  # algorithm key
    key_detail: str  # "RSA 2048", "P-256", "ML-DSA-65"
    signature_algorithm: str  # e.g. "sha256WithRSAEncryption"
    signature_key: str  # algorithm key of the signing algorithm
    self_signed: bool
    is_ca: bool
    sha256: str
    not_before_ts: str = ""  # ISO 8601 UTC, for the CBOM
    not_after_ts: str = ""


@dataclass
class HostResult:
    target: str  # host:port as given
    host: str
    port: int
    reachable: bool = False
    error: str = ""
    versions: dict[str, bool] = field(default_factory=dict)
    negotiated: dict[str, Any] = field(default_factory=dict)  # default-client handshake
    pq_groups: dict[str, bool] = field(default_factory=dict)
    classical_groups: dict[str, bool] = field(default_factory=dict)
    tls12_suites: list[dict[str, Any]] = field(default_factory=list)
    chain: list[CertInfo] = field(default_factory=list)
    verified: bool | None = None
    verify_error: str = ""

    @property
    def pq_ready(self) -> bool:
        return any(self.pq_groups.values())


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    hosts: list[HostResult] = field(default_factory=list)
    code_roots: list[str] = field(default_factory=list)
    files_scanned: int = 0
    started: str = ""
    finished: str = ""
    assumptions: dict[str, Any] = field(default_factory=dict)
    tool: dict[str, str] = field(default_factory=dict)

    def by_priority(self) -> dict[str, list[Finding]]:
        out: dict[str, list[Finding]] = {p: [] for p in PRIORITIES}
        for f in self.findings:
            out.setdefault(f.priority or "OK", []).append(f)
        for p in out:
            out[p].sort(key=lambda f: (-f.score, f.location, f.line or 0))
        return out
