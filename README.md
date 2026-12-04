# Cybersecurity Projects

Security tools I've built while studying for my MS in Cybersecurity and CompTIA Security+. Each folder is a self-contained project with its own README, usage instructions, and tests where applicable.

**Start here:** [Detection Rule Research Lab](./detection-rule-lab/) is the project most relevant to SOC and detection work.

## 🛡️ Detection and monitoring

| Project | Summary | Stack |
|---|---|---|
| [Detection Rule Research Lab](./detection-rule-lab/) | Turns a detection hypothesis into a tested Sigma rule: synthetic Sysmon events, automated match/non-match tests, and documented false positives and blind spots. Mapped to MITRE ATT&CK T1059.001, T1027.010, T1564.003, T1105 | Python (stdlib), Sigma |
| [Packet Sniffer](./Packet-Sniffer/) | Decodes Ethernet, IPv4/IPv6, TCP, UDP and ICMP headers by hand, with BPF filtering and pcap read/write for Wireshark analysis | Python, raw sockets, Scapy |

## 🌐 Web and application security

| Project | Summary | Stack |
|---|---|---|
| [Cookie & Session Analyzer](./cookie-session-analyzer/) | Audits Set-Cookie headers and JWTs for missing flags, weak tokens and tamperable state, grades A–F against OWASP/CWE, and writes hardened headers | Node.js CLI + browser app |
| [Async Directory Brute-Forcer](./Brute-force/) | Wordlist-based content discovery with soft-404 detection and extension fuzzing (MITRE ATT&CK T1595.003), for authorized testing only | Python, aiohttp |

## 🔐 Cryptography

| Project | Summary | Stack |
|---|---|---|
| [Post-Quantum Readiness Scanner](./pq-readiness-scanner/) | Finds quantum-vulnerable crypto (RSA, ECDH, ECDSA) in TLS endpoints and source code, tests servers for hybrid ML-KEM key exchange, and writes a CycloneDX 1.6 CBOM with a migration queue ranked by harvest-now-decrypt-later risk | Python, OpenSSL 3.5, cryptography |
| [HashCrack](./Hashcrack/) | Hash cracking with targeted, mutation-based wordlist generation; demonstrates why weak and personal-info passwords fail | Python (stdlib) |
| [Steganography Tool](./stego-tool/) | LSB message hiding in PNG images with an optional encryption layer | Python |

## Related repositories

- [Log Parser](https://github.com/yesshhaa/Log-Parser): SSH and Apache log threat detection
- [Async Port Scanner](https://github.com/yesshhaa/Port-Scanner): TCP scanning with banner grabbing and MITRE ATT&CK T1046 mapping
- [CTF write-ups](https://github.com/yesshhaa/CTF-) and [OverTheWire Bandit](https://github.com/yesshhaa/Over-the-Wire)

---

⚠️ Offensive tools in this repo are for education and authorized testing only.

**Contact:** [yesha.patel0710@gmail.com](mailto:yesha.patel0710@gmail.com) · [LinkedIn](https://www.linkedin.com/in/yesha-patel-99710a328/)
