# Post-quantum readiness report

Generated 2026-12-04T04:26:39Z by pqscan 0.1.0.  
**11 to migrate first, 26 to plan, 1 hygiene.**

## Endpoints

| Endpoint | PQ key exchange | Negotiated | TLS | Static RSA suites | Leaf key | Leaf expires |
|---|---|---|---|---|---|---|
| github.com:443 | **none** | x25519 | 1.2, 1.3 | 4 | EC P-256 | 2027-01-27 |
| www.cloudflare.com:443 | X25519MLKEM768 | X25519MLKEM768 | 1.2, 1.3 | 6 | EC P-256 | 2027-02-14 |
| www.google.com:443 | X25519MLKEM768 | X25519MLKEM768 | 1.0, 1.1, 1.2, 1.3 | 4 | EC P-256 | 2027-01-26 |

## Migration queue

| Priority | Score | Where | Finding | Replace with |
|---|---|---|---|---|
| P1 | 100 | `github.com:443` | 4 static-RSA key-transport suite(s) accepted | Disable static-RSA cipher suites now (no forward secrecy), then move to ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 100 | `www.cloudflare.com:443` | 6 static-RSA key-transport suite(s) accepted | Disable static-RSA cipher suites now (no forward secrecy), then move to ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 100 | `www.google.com:443` | 4 static-RSA key-transport suite(s) accepted | Disable static-RSA cipher suites now (no forward secrecy), then move to ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 90 | `github.com:443` | Key exchange is classical only: no ML-KEM hybrid group accepted | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 80 | `app/crypto_utils.py:14` | RSA-OAEP encryption | Stop encrypting with RSA directly. Use ML-KEM-768 to establish a key, then AES-256-GCM (a KEM-DEM / HPKE construction). |
| P1 | 80 | `app/crypto_utils.py:20` | ECDH key agreement | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 80 | `deploy/nginx.conf:8` | Cipher list configured: RSA key transport | Disable static-RSA cipher suites now (no forward secrecy), then move to ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 80 | `deploy/nginx.conf:9` | Key-exchange groups configured: X25519 | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 80 | `deploy/sshd_config:3` | Key-exchange groups configured: Diffie-Hellman (finite field) | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P1 | 80 | `deploy/keys/server.key:1` | Private key committed to source: RSA 2048 | Stop encrypting with RSA directly. Use ML-KEM-768 to establish a key, then AES-256-GCM (a KEM-DEM / HPKE construction). |
| P1 | 75 | `gateway/tls.go:21` | TLS curve preference (classical): X25519 | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P2 | 60 | `github.com:443` | Intermediate CA certificate key: EC P-256 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 60 | `github.com:443` | Intermediate CA certificate key: EC P-384 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 60 | `www.cloudflare.com:443` | TLS 1.2 still enabled: those sessions fall back to classical ECDHE | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P2 | 60 | `www.google.com:443` | TLS 1.2 still enabled: those sessions fall back to classical ECDHE | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). |
| P2 | 55 | `www.google.com:443` | Legacy protocol enabled: TLSv1.0, TLSv1.1 | Disable TLS 1.0 and 1.1; serve TLS 1.3 (with TLS 1.2 only where needed). |
| P2 | 55 | `app/crypto_utils.py:7` | RSA key generation | Stop encrypting with RSA directly. Use ML-KEM-768 to establish a key, then AES-256-GCM (a KEM-DEM / HPKE construction). |
| P2 | 55 | `app/crypto_utils.py:19` | EC key generation | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). For signatures: ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 55 | `deploy/nginx.conf:8` | Cipher list configured: Triple DES | AES-256-GCM. |
| P2 | 55 | `deploy/keys/server.crt:1` | Leaf certificate key: RSA 2048 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 55 | `src/main/java/com/acme/payments/ReceiptSigner.java:10` | Key pair generation (JCA): RSA | Stop encrypting with RSA directly. Use ML-KEM-768 to establish a key, then AES-256-GCM (a KEM-DEM / HPKE construction). |
| P2 | 55 | `src/main/java/com/acme/payments/ReceiptSigner.java:23` | Cipher (JCA): Triple DES | AES-256-GCM. |
| P2 | 55 | `web/session.ts:4` | Key pair generation (node:crypto): Elliptic curve (use unclear) | ML-KEM-768 (FIPS 203). In TLS 1.3, enable the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, Java 24+). For signatures: ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 50 | `deploy/nginx.conf:7` | Legacy TLS version allowed | Disable TLS 1.0 and 1.1; serve TLS 1.3 (with TLS 1.2 only where needed). |
| P2 | 50 | `gateway/tls.go:26` | ECDSA | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 50 | `src/main/java/com/acme/payments/ReceiptSigner.java:16` | Signature (JCA): RSA signature | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 45 | `www.cloudflare.com:443` | Intermediate CA certificate key: EC P-256 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 45 | `www.cloudflare.com:443` | Intermediate CA certificate key: EC P-384 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 45 | `www.google.com:443` | Intermediate CA certificate key: EC P-256 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 45 | `www.google.com:443` | Intermediate CA certificate key: EC P-384 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 45 | `app/crypto_utils.py:24` | MD5 digest | SHA-256 or SHA3-256. |
| P2 | 45 | `src/main/java/com/acme/payments/ReceiptSigner.java:16` | Signature digest (JCA): SHA-1 | SHA-256 or SHA3-256. |
| P2 | 45 | `web/session.ts:7` | JWT / JOSE signature algorithm: ECDSA | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 45 | `web/session.ts:11` | Weak digest (node:crypto): SHA-1 | SHA-256 or SHA3-256. |
| P2 | 40 | `github.com:443` | Leaf certificate key: EC P-256 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 40 | `www.cloudflare.com:443` | Leaf certificate key: EC P-256 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P2 | 40 | `www.google.com:443` | Leaf certificate key: EC P-256 | ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) where signatures are long-lived (firmware, roots). Certificates follow once your CA and clients support them. |
| P3 | 20 | `github.com:443` | Default session cipher is AES-128 | AES-256 (CNSA 2.0 requires 256-bit keys). |

## Assumptions

- Data shelf life: 7.0 years
- Migration time: 5.0 years
- Deadline: 2035 (8.1 years away)
- Mosca's inequality exceeded: yes
