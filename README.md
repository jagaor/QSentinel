# QSentinel

**Post-Quantum Cryptography Migration Analyzer**

## Screenshots

| Dashboard | Scan Results |
|-----------|-------------|
| ![Dashboard](docs/screenshots/01_dashboard.png) | ![Scan Results](docs/screenshots/02_scan_results.png) |

| Finding Detail | Network Scanner |
|---------------|----------------|
| ![Finding Detail](docs/screenshots/03_finding_expanded.png) | ![Network Tab](docs/screenshots/04_network_tab.png) |

QSentinel scans source code repositories and live network endpoints to detect cryptographic primitives that will be broken by a sufficiently large quantum computer (Shor's / Grover's attacks), and produces a migration report that maps each finding to the corresponding NIST-standardized post-quantum replacement.

## Why

In August 2024 NIST finalized the first post-quantum cryptography standards:

| Standard  | Algorithm           | Purpose                       |
|-----------|---------------------|-------------------------------|
| FIPS 203  | ML-KEM (Kyber)      | Key Encapsulation             |
| FIPS 204  | ML-DSA (Dilithium)  | Digital Signatures            |
| FIPS 205  | SLH-DSA (SPHINCS+)  | Stateless Hash-Based Sigs     |
| FIPS 206  | FN-DSA (Falcon)     | Compact Lattice Signatures    |

Classical asymmetric primitives (RSA, ECDSA, ECDH, DH, DSA) become insecure once a Cryptographically Relevant Quantum Computer (CRQC) exists. "Harvest now, decrypt later" attacks make migration urgent for any data with confidentiality lifetime > ~10 years.

## Features

- **Source code scanner** — regex + AST hints across Python, Java, Go, JavaScript/Node, C/C++/OpenSSL, Rust, .NET.
- **Network scanner** — probes TLS endpoints, parses leaf certificate, classifies public-key algorithm and signature algorithm, flags weak key sizes.
- **NIST PQC mapper** — maps each finding to ML-KEM, ML-DSA, SLH-DSA, or FN-DSA per use case.
- **Risk scoring** — CRITICAL / HIGH / MEDIUM / LOW based on algorithm, key size, exposure, and data lifetime sensitivity.
- **Reports** — Markdown and self-contained HTML.

## Install

```bash
cd QSentinel
python -m venv .venv
# Windows
.venv\Scripts\activate
# *nix
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Scan source tree:

```bash
python -m qsentinel scan-code ./path/to/repo --output report.md
```

Scan TLS endpoint(s):

```bash
python -m qsentinel scan-net example.com:443 api.example.com:443 --output report.html --format html
```

Combined scan:

```bash
python -m qsentinel scan-all ./repo --hosts example.com:443 --output full.html --format html
```

## Output

Each finding contains: file/host, line/port, vulnerable primitive, key size, NIST PQC replacement, migration notes, references.

## Limitations

- Static regex scanning produces false positives — review findings.
- TLS scanner requires reachable hosts and does not bypass firewalls or perform authenticated probing.
- Does not detect algorithms hidden behind dynamic dispatch / config files (yet).
- Hybrid PQC modes (X25519+Kyber768) are recommended for transition; the report flags candidates but operator picks final scheme.

## License

MIT.
