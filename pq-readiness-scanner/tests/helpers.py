"""Test fixtures: throwaway certificates and a local TLS server."""

from __future__ import annotations

import datetime as dt
import os
import socket
import ssl
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID


def make_cert(kind: str = "rsa", days: int = 365, hash_alg=None, cn: str = "localhost"):
    key = (rsa.generate_private_key(public_exponent=65537, key_size=2048) if kind == "rsa"
           else ec.generate_private_key(ec.SECP256R1()))
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), critical=False)
            .sign(key, hash_alg or hashes.SHA256()))
    return key, cert


def pem_files(key, cert, directory: str) -> tuple[str, str]:
    kp, cp = os.path.join(directory, "k.pem"), os.path.join(directory, "c.pem")
    with open(kp, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(cp, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return kp, cp


class LocalTLSServer:
    """Accepts any number of handshakes on 127.0.0.1 until stopped."""

    def __init__(self, *, groups: str, kind: str = "rsa", ciphers: str | None = None,
                 min_version=ssl.TLSVersion.TLSv1_2):
        self._tmp = tempfile.TemporaryDirectory()
        key, cert = make_cert(kind)
        kp, cp = pem_files(key, cert, self._tmp.name)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cp, kp)
        ctx.minimum_version = min_version
        if ciphers:
            ctx.set_ciphers(ciphers)
        ctx.set_groups(groups)
        self.ctx = ctx
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)  # wait for the client to close
        except (OSError, ssl.SSLError):
            pass

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(2)
        self.sock.close()
        self._tmp.cleanup()
