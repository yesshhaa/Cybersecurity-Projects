# pqscan: post-quantum crypto readiness scanner

pqscan finds the cryptography that a quantum computer will break, in two places:

- **TLS endpoints.** It runs a few dozen real handshakes per host and asks whether the server
  agrees a hybrid ML-KEM key (`X25519MLKEM768`) when a modern client offers one. It also
  reports which classical groups, protocol versions and TLS 1.2 suites the server accepts,
  and what key signs every certificate in the chain.
- **Source code and configuration.** About 100 rules cover Python, Java/Kotlin, Go,
  JS/TS, C/C++ (OpenSSL), C#, Rust, Ruby and PHP, plus nginx/Apache cipher lists, TLS
  group settings and SSH `KexAlgorithms`. Certificates and keys committed to the repo
  are parsed, not pattern-matched, so they're reported with their real algorithm and size.

Everything ends up in a **CycloneDX 1.6 CBOM** (Cryptography Bill of Materials) and a
**migration queue** ranked by what to fix first.

```
$ pqscan github.com www.cloudflare.com ./demo/legacy-payments

pqscan: 41 findings  P1=11  P2=26  P3=1  OK=3
  github.com:443           negotiated x25519           PQ groups: none
  www.cloudflare.com:443   negotiated X25519MLKEM768   PQ groups: X25519MLKEM768
  code: 8 files under demo/legacy-payments

  Top of the migration queue:
  P1  100  github.com:443           4 static-RSA key-transport suite(s) accepted
  P1   90  github.com:443           Key exchange is classical only: no ML-KEM hybrid group accepted
  P1   80  app/crypto_utils.py:14   RSA-OAEP encryption
  ...
```

Host results above are from a scan on 4 Dec 2026; servers change. `sample-output/` holds
the full report, CBOM and findings from that run.

## Why key exchange comes first

NIST published the first post-quantum standards in August 2024: ML-KEM (FIPS 203) for key
establishment, and ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures. RSA, Diffie-Hellman
and elliptic-curve schemes all fall to Shor's algorithm, and larger keys don't help.

The two kinds of exposure have different deadlines:

- **Key exchange and encryption (confidentiality).** An adversary can record encrypted traffic
  or stored ciphertext today and decrypt it once a quantum computer exists ("harvest now, decrypt
  later"). If your data must stay secret longer than the time left, you're already late.
- **Signatures (authenticity).** A forgery needs the quantum computer at the moment of attack.
  Certificates that rotate before then can switch to ML-DSA on their normal schedule.

pqscan's scoring encodes that difference with **Mosca's inequality**: if
*data shelf life (x) + migration time (y) > time until the deadline (z)*, every
quantum-vulnerable key exchange protecting that data moves up the queue.

## Install and run

Requires **Python 3.15+** and **OpenSSL 3.5+** (the versions that expose ML-KEM groups and
`SSLContext.set_groups()`), plus `cryptography`.

```powershell
pip install .
pqscan example.com internal-api.corp:8443 C:\src\payments
```

Or without installing: `python -m pqscan ...`

| Option | Default | Meaning |
|---|---|---|
| `targets` | | Hosts (`host`, `host:port`, `https://...`) and paths; anything that exists on disk is scanned as code |
| `--hosts-file F` | | One host per line, `#` comments allowed |
| `-o, --out DIR` | `pqscan-out` | Where reports go |
| `--formats` | `html,md,cbom,json` | Which outputs to write |
| `--shelf-life Y` | `7` | Years your data must stay confidential (x) |
| `--migration Y` | `5` | Years you expect migration to take (y) |
| `--deadline YEAR` | `2035` | When quantum-vulnerable crypto must be gone (z). The default is the date NIST IR 8547 (draft) proposes for disallowing RSA and ECC |
| `--no-suites` | off | Skip TLS 1.2 cipher-suite enumeration (about 50 fewer handshakes per host) |
| `--fail-on P1` | `never` | Exit with status 2 if anything at or above that priority is found, for CI |

### Outputs

| File | For |
|---|---|
| `report.html` | People. Self-contained (no external requests): endpoint matrix, filterable migration queue with the reasoning behind every score, per-file code findings, full inventory |
| `report.md` | Pull requests and tickets |
| `cbom.cdx.json` | Tools. CycloneDX 1.6: `algorithm`, `certificate`, `protocol` and `related-crypto-material` assets linked by `bom-ref`, with every occurrence as evidence and NIST quantum security levels |
| `findings.json` | Scripts. Flat list with scores, reasons and replacements |

### In CI

```yaml
- run: pip install ./tools/pqscan && pqscan . --out pqscan --fail-on P1
- uses: actions/upload-artifact@v4
  with: { name: cbom, path: pqscan/ }
```

## How findings are prioritised

Every finding gets a 0-100 score from reasons the report prints, then a tier:

| Tier | Score | Typical contents |
|---|---|---|
| **P1** Migrate first | 70+ | Endpoints with no ML-KEM hybrid group; static-RSA suites (no forward secrecy); RSA/ECDH encryption and key agreement in code; classical-only TLS/SSH group config; private keys committed to the repo |
| **P2** Plan | 40-69 | Certificate and signing keys (RSA, ECDSA, EdDSA); key generation whose use can't be determined; things already broken classically (3DES, SHA-1, MD5, TLS 1.0/1.1); TLS 1.2 fallback on otherwise hybrid servers |
| **P3** Hygiene | 10-39 | AES-128 (Grover's algorithm halves its strength; CNSA 2.0 requires AES-256) |
| **OK** | | ML-KEM, ML-DSA, SLH-DSA, hybrids, AES-256, SHA-384+ |

Scores move with context. Network-reachable key exchange goes up. CA keys that outlive the
deadline go up. Certificates that expire before it go down. Matches in test and fixture paths go
down. So do low-confidence pattern matches.

## Design notes

**Why not sslyze?** The original plan used sslyze. pqscan talks to OpenSSL through the standard
`ssl` module instead, for two reasons. Python 3.15's `set_groups()` and `group()` APIs let it
offer exactly one key-exchange group per handshake, so it can test ML-KEM hybrid support
directly. And sslyze depends on its own compiled OpenSSL build (`nassl`), which doesn't ship
for Python 3.15 or carry ML-KEM. The cost is that pqscan doesn't check for TLS
vulnerabilities like Heartbleed or ROBOT. Pair it with sslyze or testssl.sh for those.

**What regex scanning can and can't tell you.** A rule sees one line. It knows
`rsa.generate_private_key(...)` makes an RSA key, but not whether that key later encrypts or
signs, so such findings are scored as "use unclear" and rank below confirmed encryption. MD5 and
SHA-1 in code are often checksums, not security, and the report says so. Treat code findings as
a high-recall inventory to confirm, not a verdict.

## Project layout

```
pqscan/
  algorithms.py   knowledge base: threat class, CycloneDX primitive, NIST level, OID, replacement
  tls.py          endpoint scanner (handshake probes, chain capture)
  certs.py        X.509 parsing shared by TLS and file scanning
  codescan.py     language rules, config rules, PEM/DER key-material parsing
  risk.py         scoring and Mosca's inequality
  cbom.py         CycloneDX 1.6 writer
  report.py       terminal, Markdown and HTML output
  cli.py
demo/legacy-payments/   deliberately outdated sample service (keys are throwaway)
sample-output/          reports from scanning the demo plus three public hosts
tests/                  unittest suite; TLS tests run against local servers, offline
```

Run the tests:

```powershell
$env:PYTHONPATH="."; python -m unittest discover -s tests
```

## Limits

- Code scanning covers the languages listed above. Binaries, JARs and container images aren't
  unpacked, and dependencies are only seen where vendored source is scanned (`node_modules`,
  `vendor` and virtualenvs are skipped by default).
- TLS scanning covers TLS on a direct connection. STARTTLS (SMTP, IMAP, Postgres), SSH, IPsec
  and QUIC aren't probed, though SSH and TLS *configuration files* are read.
- A host is only as PQ-ready as its clients. pqscan reports what the server accepts and prefers,
  not what every client will negotiate.
- The CBOM follows the CycloneDX 1.6 specification but hasn't been checked against the
  official JSON schema in this repo's tests.
