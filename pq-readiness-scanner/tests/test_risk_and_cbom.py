import json
import tempfile
import unittest
from pathlib import Path

from pqscan import cbom, report
from pqscan.cli import main
from pqscan.models import Finding, ScanResult
from pqscan.risk import Assumptions, score

ROOT = Path(__file__).resolve().parents[1]


def f(algorithm, **kw):
    kw.setdefault("source", "code")
    kw.setdefault("location", "x.py")
    kw.setdefault("title", algorithm)
    return Finding(algorithm=algorithm, **kw)


class RiskTest(unittest.TestCase):
    a = Assumptions(data_shelf_life_years=7, migration_years=5, deadline_year=2035)

    def test_ordering_follows_threat_model(self):
        kex = score(f("x25519", source="tls", context={"role": "key-exchange",
                                                       "exposure": "network"}), self.a)
        sig = score(f("ecdsa", asset_kind="certificate", source="tls",
                      context={"role": "leaf", "days_left": 90, "exposure": "network"}), self.a)
        grover = score(f("aes-128"), self.a)
        pq = score(f("ml-kem-768"), self.a)
        self.assertEqual([kex.priority, sig.priority, grover.priority, pq.priority],
                         ["P1", "P2", "P3", "OK"])
        self.assertGreater(kex.score, sig.score)

    def test_mosca_inequality(self):
        long_lived = Assumptions(data_shelf_life_years=15, migration_years=5, deadline_year=2035)
        short = Assumptions(data_shelf_life_years=0, migration_years=0, deadline_year=2035)
        self.assertTrue(long_lived.mosca_exceeded)
        self.assertFalse(short.mosca_exceeded)
        hi = score(f("ecdh"), long_lived).score
        lo = score(f("ecdh"), short).score
        self.assertEqual(hi - lo, 10)

    def test_ambiguous_rsa_ranks_below_confirmed_encryption(self):
        enc = score(f("rsa", title="RSA-OAEP encryption"), self.a)
        gen = score(f("rsa", title="RSA key generation"), self.a)
        self.assertEqual(enc.priority, "P1")
        self.assertEqual(gen.priority, "P2")

    def test_committed_private_key_is_p1(self):
        k = score(f("ec", source="key-material", asset_kind="related-crypto-material",
                    context={"hardcoded_private_key": True}), self.a)
        self.assertEqual(k.priority, "P1")

    def test_test_paths_and_fallbacks_rank_lower(self):
        normal = score(f("ecdh"), self.a).score
        in_test = score(f("ecdh", context={"test_path": True}), self.a).score
        self.assertLess(in_test, normal)
        fb = score(f("ecdh", source="tls", context={"role": "key-exchange", "fallback": True,
                                                    "exposure": "network"}), self.a)
        self.assertEqual(fb.priority, "P2")


class OutputTest(unittest.TestCase):
    def test_cli_on_demo_writes_valid_cbom_and_reports(self):
        with tempfile.TemporaryDirectory() as out:
            rc = main([str(ROOT / "demo" / "legacy-payments"), "--out", out, "-q",
                       "--fail-on", "P1"])
            self.assertEqual(rc, 2)  # demo has P1 findings
            bom = json.loads(Path(out, "cbom.cdx.json").read_text(encoding="utf-8"))
            html = Path(out, "report.html").read_text(encoding="utf-8")
            md = Path(out, "report.md").read_text(encoding="utf-8")
            findings = json.loads(Path(out, "findings.json").read_text(encoding="utf-8"))

        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        refs = {c["bom-ref"] for c in bom["components"]}
        kinds = {c["cryptoProperties"]["assetType"] for c in bom["components"]}
        self.assertEqual(kinds, {"algorithm", "certificate", "related-crypto-material"})
        for c in bom["components"]:
            self.assertEqual(c["type"], "cryptographic-asset")
            cp = c["cryptoProperties"]
            for ref in (cp.get("certificateProperties", {}).get("signatureAlgorithmRef"),
                        cp.get("certificateProperties", {}).get("subjectPublicKeyRef"),
                        cp.get("relatedCryptoMaterialProperties", {}).get("algorithmRef")):
                if ref:
                    self.assertIn(ref, refs, f"dangling ref {ref}")
            if cp["assetType"] == "algorithm":
                self.assertIn("primitive", cp["algorithmProperties"])
        rsa = next(c for c in bom["components"] if c["bom-ref"] == "crypto/algorithm/rsa")
        self.assertEqual(rsa["cryptoProperties"]["algorithmProperties"]
                         ["nistQuantumSecurityLevel"], 0)
        self.assertTrue(rsa["evidence"]["occurrences"][0]["location"])

        self.assertIn("Migration queue", html)
        self.assertNotIn("<script src", html)  # self-contained
        self.assertIn("| Priority |", md)
        self.assertTrue(all("replacement" in x for x in findings))

    def test_cli_requires_a_target(self):
        self.assertEqual(main(["-q"]), 1)

    def test_empty_scan_renders(self):
        r = ScanResult(finished="2026-01-01T00:00:00Z", assumptions=Assumptions().as_dict())
        self.assertIn("Nothing to migrate", report.html(r))
        self.assertEqual(cbom.build(r)["components"], [])


if __name__ == "__main__":
    unittest.main()
