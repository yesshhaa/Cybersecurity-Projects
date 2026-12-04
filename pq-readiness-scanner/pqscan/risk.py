"""Migration-priority scoring.

Every finding gets a 0-100 score built from explicit, printed reasons, then a
priority tier:

  P1  Migrate first   score >= 70
  P2  Plan migration  score >= 40
  P3  Hygiene         score >= 10
  OK  Ready / none    below that, or already post-quantum

The ordering logic follows Mosca's inequality: if
    data shelf life (x) + migration time (y)  >  time until deadline (z)
then data protected by a quantum-vulnerable key exchange today is already
at risk, because an adversary can record it now and decrypt it later.
Signatures are different: a forged signature needs a quantum computer at
the moment of forgery, so they rank below key exchange unless they are
long-lived (CA keys) or the key itself is exposed.

x, y and the deadline year are user inputs. The default deadline (2035) is
the year NIST IR 8547 (initial public draft, Nov 2024) proposes to disallow
RSA and elliptic-curve algorithms.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass

from . import algorithms as alg
from .models import Finding


@dataclass
class Assumptions:
    data_shelf_life_years: float = 7.0
    migration_years: float = 5.0
    deadline_year: int = 2035

    @property
    def years_to_deadline(self) -> float:
        today = dt.date.today()
        return max(0.0, (dt.date(self.deadline_year, 1, 1) - today).days / 365.25)

    @property
    def mosca_exceeded(self) -> bool:
        return self.data_shelf_life_years + self.migration_years > self.years_to_deadline

    def as_dict(self) -> dict:
        d = asdict(self)
        d["years_to_deadline"] = round(self.years_to_deadline, 1)
        d["mosca_exceeded"] = self.mosca_exceeded
        return d


ENCRYPTION_HINTS = ("encrypt", "oaep", "agreement", "ecdh", "kem", "diffie", "key transport")


def _confidentiality(f: Finding) -> tuple[bool, bool]:
    """(is confidentiality-relevant, is the role certain)."""
    a = f.alg
    if f.context.get("role") == "key-exchange" or a.primitive in ("key-agree", "kem"):
        return True, True
    if a.primitive == "pke":
        if f.source == "tls" or any(h in f.title.lower() for h in ENCRYPTION_HINTS):
            return True, True
        return True, False  # e.g. "RSA key generation": could be sign or encrypt
    if a.key == "ec" and f.asset_kind != "certificate":
        return True, False
    return False, True


def score(f: Finding, a: Assumptions) -> Finding:
    A = f.alg
    ctx = f.context
    s = 0
    why: list[str] = []

    if A.threat in (alg.PQC, alg.HYBRID, alg.RESISTANT):
        f.score, f.priority = 0, "OK"
        f.reasons = [alg.THREAT_LABEL[A.threat]]
        return f

    if A.threat == alg.SHOR:
        s = 50
        why.append("Shor's algorithm breaks it outright; larger keys do not help")
        conf, certain = _confidentiality(f)
        if conf:
            s += 20 if certain else 5
            why.append("Protects confidentiality: data recorded today can be decrypted later"
                       if certain else "May protect confidentiality (use not determined)")
            if certain and a.mosca_exceeded:
                s += 10
                why.append(f"Shelf life {a.data_shelf_life_years:g} y + migration "
                           f"{a.migration_years:g} y exceeds the {a.years_to_deadline:.1f} y "
                           f"left before {a.deadline_year}")
        else:
            days = ctx.get("days_left")
            role = ctx.get("role", "")
            if role in ("root CA", "intermediate CA"):
                s += 5
                why.append("CA keys are long-lived and every certificate below depends on them")
            if isinstance(days, int) and f.asset_kind == "certificate":
                if days < a.years_to_deadline * 365.25:
                    s -= 10
                    why.append(f"Expires in {days} days, so it can be reissued with a PQ key "
                               "on its normal rotation")
                else:
                    s += 5
                    why.append(f"Valid past {a.deadline_year}")
        if ctx.get("no_pfs"):
            s += 15
            why.append("No forward secrecy: one key decrypts every recorded session")
        if ctx.get("fallback"):
            s -= 25
            why.append("Fallback path only; modern clients already get hybrid PQ")
    elif A.threat == alg.CLASSICAL:
        s = 45 if A.primitive == "hash" and f.source == "code" else 55
        why.append("Broken or deprecated today, without any quantum computer")
        if A.primitive == "hash" and f.source == "code":
            why.append("Check whether this hash is security-relevant (it may be a checksum)")
    elif A.threat == alg.GROVER:
        s = 20
        why.append("Grover's algorithm roughly halves effective key strength")

    if ctx.get("exposure") == "network" and A.threat != alg.GROVER and (
            A.threat == alg.CLASSICAL or _confidentiality(f)[0]):
        # Network exposure matters for what can be recorded (key exchange) or is
        # attackable today (classically broken). A signature cannot be harvested.
        s += 10
        why.append("Reachable on a network endpoint, so traffic can be recorded")
    if ctx.get("hardcoded_private_key"):
        s += 25
        why.append("Private key is in source control")
    if f.confidence == "medium":
        s -= 5
    elif f.confidence == "low":
        s -= 15
        why.append("Low-confidence match")
    if ctx.get("test_path"):
        s -= 15
        why.append("In a test or fixture path")

    s = max(0, min(100, s))
    f.score = s
    f.priority = "P1" if s >= 70 else "P2" if s >= 40 else "P3" if s >= 10 else "OK"
    f.reasons = why
    return f


def score_all(findings: list[Finding], a: Assumptions) -> list[Finding]:
    return [score(f, a) for f in findings]
