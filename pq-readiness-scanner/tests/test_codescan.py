import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from pqscan.codescan import scan_path, scan_text

from helpers import make_cert

ROOT = Path(__file__).resolve().parents[1]


def algs(findings):
    return sorted({f.algorithm for f in findings})


class RuleTest(unittest.TestCase):
    def check(self, filename, code, expected):
        got = algs(scan_text(code, filename))
        self.assertEqual(got, sorted(expected), f"{filename}: {code!r}")

    def test_python(self):
        self.check("a.py", "k = rsa.generate_private_key(65537, 2048)", ["rsa"])
        self.check("a.py", "s = mine.exchange(ec.ECDH(), peer)", ["ecdh"])
        self.check("a.py", "hashlib.md5(b'x')", ["md5"])
        self.check("a.py", "hashlib.new('sha1')", ["sha1"])
        self.check("a.py", "hashlib.sha256(b'x')", [])

    def test_java(self):
        self.check("A.java", 'KeyPairGenerator.getInstance("EC")', ["ec"])
        self.check("A.java", 'Signature.getInstance("SHA256withECDSA")', ["ecdsa"])
        self.check("A.java", 'Signature.getInstance("SHA1withRSA")', ["rsa-sig", "sha1"])
        self.check("A.java", 'Cipher.getInstance("RSA/ECB/OAEPPadding")', ["rsa"])
        self.check("A.java", 'Cipher.getInstance("AES/GCM/NoPadding")', ["aes"])
        self.check("A.java", 'KEM.getInstance("ML-KEM-768")', ["ml-kem-768"])
        self.check("A.java", 'KeyPairGenerator.getInstance("ML-DSA")', ["ml-dsa"])

    def test_go(self):
        self.check("a.go", "k, _ := ecdh.X25519().GenerateKey(rand.Reader)", ["x25519"])
        self.check("a.go", "dk, _ := mlkem.GenerateKey768()", ["ml-kem-768"])
        self.check("a.go", "CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}",
                   ["x25519mlkem768"])
        # one use of ECDSA, not an extra generic "EC" finding
        self.check("a.go", "ecdsa.GenerateKey(elliptic.P256(), rand.Reader)", ["ecdsa"])

    def test_js(self):
        self.check("a.ts", "generateKeyPairSync('rsa', {modulusLength: 2048})", ["rsa"])
        self.check("a.js", "crypto.subtle.generateKey({name: 'ECDSA', namedCurve: 'P-256'})",
                   ["ecdsa"])
        self.check("a.js", "jwt.sign(p, k, { algorithm: 'RS256' })", ["rsa-sig"])
        self.check("a.js", "createCipheriv('des-ede3-cbc', k, iv)", ["3des"])

    def test_c_and_csharp(self):
        self.check("a.c", "RSA_generate_key_ex(r, 2048, e, NULL);", ["rsa"])
        self.check("a.c", 'EVP_PKEY_CTX_new_from_name(NULL, "ML-KEM-768", NULL)', ["ml-kem-768"])
        self.check("a.cs", "using var rsa = RSA.Create(2048);", ["rsa"])

    def test_config(self):
        self.check("nginx.conf", "ssl_ecdh_curve X25519MLKEM768:X25519;", ["x25519mlkem768"])
        self.check("nginx.conf", "ssl_ecdh_curve prime256v1;", ["ecdh"])
        self.check("nginx.conf", "ssl_ciphers 'AES128-SHA:DES-CBC3-SHA';", ["3des", "rsa-kex"])
        self.check("sshd_config", "KexAlgorithms mlkem768x25519-sha256", ["x25519mlkem768"])
        self.check("sshd_config", "KexAlgorithms sntrup761x25519-sha512@openssh.com",
                   ["sntrup761x25519"])
        self.check("app.ini", "Groups = admins,ops", [])  # not a TLS group list
        self.check("authorized_keys", "ssh-rsa AAAAB3NzaC1yc2E user@host", ["rsa-sig"])

    def test_comments_are_skipped(self):
        self.check("a.py", "# k = rsa.generate_private_key(65537, 2048)", [])
        self.check("a.go", "// rsa.GenerateKey(rand.Reader, 2048)", [])

    def test_test_paths_are_low_confidence(self):
        f = scan_text("k = rsa.generate_private_key(65537, 2048)", "tests/test_x.py")[0]
        self.assertEqual(f.confidence, "low")
        self.assertTrue(f.context["test_path"])


class KeyMaterialTest(unittest.TestCase):
    def test_pem_cert_and_key_are_parsed(self):
        key, cert = make_cert("ec")
        pem_key = key.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()).decode()
        pem_cert = cert.public_bytes(serialization.Encoding.PEM).decode()
        text = f"CERT = '''\n{pem_cert}'''\nKEY = '''\n{pem_key}'''\n"
        found = scan_text(text, "config/secrets.py")
        kinds = {(f.algorithm, f.asset_kind) for f in found}
        self.assertIn(("ecdsa", "certificate"), kinds)
        self.assertIn(("ec", "related-crypto-material"), kinds)
        priv = next(f for f in found if f.context.get("hardcoded_private_key"))
        self.assertIn("EC P-256", priv.title)

    def test_escaped_pem_in_json(self):
        _, cert = make_cert("rsa")
        pem = cert.public_bytes(serialization.Encoding.PEM).decode().replace("\n", "\\n")
        found = scan_text('{"cert": "' + pem + '"}', "deploy/values.json")
        self.assertIn("rsa-sig", algs(found))

    def test_scan_path_walks_and_skips(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d, "app.py").write_text("hashlib.md5(b'x')\n")
            Path(d, "node_modules").mkdir()
            Path(d, "node_modules", "dep.js").write_text("createHash('md5')\n")
            Path(d, "image.png").write_bytes(b"\x89PNG\x00\x00")
            found, n = scan_path(d)
        self.assertEqual(n, 1)
        self.assertEqual([f.location for f in found], ["app.py"])

    def test_demo_repository(self):
        found, n = scan_path(ROOT / "demo" / "legacy-payments")
        self.assertGreaterEqual(n, 8)
        got = set(algs(found))
        for expected in ("rsa", "ecdh", "md5", "3des", "rsa-sig", "sha1", "ecdsa",
                         "rsa-kex", "x25519", "dh", "tls-legacy", "x25519mlkem768"):
            self.assertIn(expected, got)


if __name__ == "__main__":
    unittest.main()
