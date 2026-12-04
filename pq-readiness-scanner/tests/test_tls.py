import ssl
import unittest

from pqscan import tls
from pqscan.risk import Assumptions, score_all

from helpers import LocalTLSServer

HAVE_MLKEM = "X25519MLKEM768" in tls.local_groups()


def by_alg(findings):
    out = {}
    for f in findings:
        out.setdefault(f.algorithm, []).append(f)
    return out


class ParseTargetTest(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(tls.parse_target("example.com"), ("example.com", 443))
        self.assertEqual(tls.parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(tls.parse_target("https://example.com/path"), ("example.com", 443))
        self.assertEqual(tls.parse_target("https://example.com:9443"), ("example.com", 9443))
        self.assertEqual(tls.parse_target("[::1]:8443"), ("::1", 8443))


@unittest.skipUnless(HAVE_MLKEM, "needs Python 3.15+ with OpenSSL 3.5 (ML-KEM groups)")
class LocalServerTest(unittest.TestCase):
    def test_classical_server_is_p1_and_static_rsa_detected(self):
        with LocalTLSServer(groups="x25519:secp256r1",
                            ciphers="ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:@SECLEVEL=0") as srv:
            res, findings = tls.scan_host(f"127.0.0.1:{srv.port}", timeout=3)
        self.assertTrue(res.reachable, res.error)
        self.assertFalse(res.pq_ready)
        self.assertEqual(res.negotiated["group"], "x25519")
        self.assertTrue(res.classical_groups["x25519"])
        self.assertFalse(res.classical_groups["secp384r1"])
        self.assertIn("AES128-SHA", [s["name"] for s in res.tls12_suites])
        self.assertEqual(res.chain[0].key_detail, "RSA 2048")

        score_all(findings, Assumptions())
        found = by_alg(findings)
        kex = found["x25519"][0]
        self.assertIn("classical only", kex.title)
        self.assertEqual(kex.priority, "P1")
        self.assertEqual(found["rsa-kex"][0].priority, "P1")
        self.assertEqual(found["rsa-sig"][0].asset_kind, "certificate")
        self.assertEqual(found["rsa-sig"][0].priority, "P2")

    def test_hybrid_server_is_ok(self):
        with LocalTLSServer(groups="X25519MLKEM768:x25519",
                            min_version=ssl.TLSVersion.TLSv1_3) as srv:
            res, findings = tls.scan_host(f"127.0.0.1:{srv.port}", timeout=3)
        self.assertTrue(res.pq_ready)
        self.assertEqual(res.negotiated["group"], "X25519MLKEM768")
        self.assertFalse(res.versions["TLSv1.2"])
        score_all(findings, Assumptions())
        hybrid = by_alg(findings)["x25519mlkem768"][0]
        self.assertEqual(hybrid.priority, "OK")
        self.assertNotIn("ecdh", by_alg(findings))  # no TLS 1.2 fallback finding

    def test_hybrid_supported_but_not_preferred(self):
        # Server lists x25519 first, so a client offering both gets classical.
        with LocalTLSServer(groups="x25519:X25519MLKEM768") as srv:
            srv.ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
            res, findings = tls.scan_host(f"127.0.0.1:{srv.port}", timeout=3,
                                          enumerate_suites=False)
        self.assertTrue(res.pq_groups["X25519MLKEM768"])
        if res.negotiated["group"] == "x25519":
            titles = [f.title for f in findings]
            self.assertTrue(any("prefers x25519" in t for t in titles), titles)

    def test_unreachable(self):
        res, findings = tls.scan_host("127.0.0.1:1", timeout=1)
        self.assertFalse(res.reachable)
        self.assertTrue(res.error)
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
