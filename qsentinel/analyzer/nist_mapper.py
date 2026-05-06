"""Map vulnerable classical algorithms to NIST PQC replacements.

References:
- FIPS 203 (ML-KEM)   — https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204 (ML-DSA)   — https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205 (SLH-DSA)  — https://csrc.nist.gov/pubs/fips/205/final
- FIPS 206 (FN-DSA)   — Falcon, draft
- NIST SP 800-208     — Stateful hash-based signatures (LMS, XMSS) for firmware
- CNSA 2.0 timeline   — https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3148990/
"""

from qsentinel.models import Severity


# ---- Algorithm -> PQC replacement mapping ----

KEM_REPLACEMENT = "ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)"
SIG_REPLACEMENT = "ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)"
SIG_REPLACEMENT_HASH = "SLH-DSA (FIPS 205, formerly SPHINCS+)"
SIG_REPLACEMENT_COMPACT = "FN-DSA (FIPS 206, formerly Falcon)"


def map_algorithm(algo: str, key_size: int | None = None) -> dict:
    """Return mapping info for a vulnerable primitive.

    Returns dict with: severity, pqc, notes, refs, cwe.
    """
    a = algo.upper()

    # ---- Asymmetric: RSA / DSA / DH ----
    if a.startswith("RSA"):
        return {
            "severity": _rsa_severity(key_size),
            "pqc": f"{KEM_REPLACEMENT} for encryption / key transport; {SIG_REPLACEMENT} for signatures",
            "notes": (
                "RSA is broken by Shor's algorithm in polynomial time on a CRQC. "
                "For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. "
                "For long-term signatures (firmware, code-signing), prefer SLH-DSA — "
                "stateless and hash-based, conservative security assumption."
            ),
            "refs": [
                "https://csrc.nist.gov/pubs/fips/203/final",
                "https://csrc.nist.gov/pubs/fips/204/final",
            ],
            "cwe": "CWE-1240",
        }

    if a.startswith("DSA"):
        return {
            "severity": Severity.CRITICAL,
            "pqc": SIG_REPLACEMENT,
            "notes": (
                "DSA is quantum-broken AND already deprecated by FIPS 186-5. "
                "Migrate to ML-DSA. If signature size matters (constrained devices), evaluate FN-DSA."
            ),
            "refs": [
                "https://csrc.nist.gov/pubs/fips/186/5/final",
                "https://csrc.nist.gov/pubs/fips/204/final",
            ],
            "cwe": "CWE-327",
        }

    if a.startswith("ECDSA") or a.startswith("EC-DSA"):
        return {
            "severity": Severity.CRITICAL,
            "pqc": f"{SIG_REPLACEMENT} (general); {SIG_REPLACEMENT_COMPACT} where signature size is critical",
            "notes": (
                "ECDSA on any standard curve (P-256, P-384, secp256k1, etc.) is broken by Shor's. "
                "ML-DSA-65 is the recommended general-purpose replacement (NIST Cat 3)."
            ),
            "refs": ["https://csrc.nist.gov/pubs/fips/204/final"],
            "cwe": "CWE-327",
        }

    if a.startswith("ECDH") or a.startswith("ECC") or a.startswith("X25519") or a.startswith("X448"):
        return {
            "severity": Severity.CRITICAL,
            "pqc": KEM_REPLACEMENT,
            "notes": (
                "Elliptic-curve key agreement is quantum-broken. "
                "For TLS 1.3 deploy hybrid X25519+ML-KEM-768 first (Chrome / Cloudflare default), "
                "then pure ML-KEM once peers support it."
            ),
            "refs": [
                "https://csrc.nist.gov/pubs/fips/203/final",
                "https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/",
            ],
            "cwe": "CWE-327",
        }

    if a.startswith("DH") or "DIFFIE" in a:
        return {
            "severity": Severity.CRITICAL,
            "pqc": KEM_REPLACEMENT,
            "notes": (
                "Finite-field Diffie-Hellman is quantum-broken. Replace with ML-KEM. "
                "If currently using DH-1024 or smaller, this is also classically weak — fix immediately."
            ),
            "refs": ["https://csrc.nist.gov/pubs/fips/203/final"],
            "cwe": "CWE-326",
        }

    # ---- Hashes (Grover halves security) ----
    if a in ("MD5", "MD4", "MD2"):
        return {
            "severity": Severity.HIGH,
            "pqc": "SHA-256 / SHA-3 (already classically broken — not a PQC issue)",
            "notes": (
                "MD-family hashes are classically broken (collision attacks). "
                "Not strictly a PQC concern, but flagged because any cryptographic refresh must replace these."
            ),
            "refs": ["https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf"],
            "cwe": "CWE-327",
        }

    if a in ("SHA1", "SHA-1"):
        return {
            "severity": Severity.HIGH,
            "pqc": "SHA-256 / SHA-384 / SHA-3",
            "notes": (
                "SHA-1 is classically broken (SHAttered, 2017). Migrate to SHA-2 or SHA-3. "
                "Grover's algorithm further halves effective hash security — prefer ≥ SHA-384 for long-lived data."
            ),
            "refs": ["https://shattered.io/"],
            "cwe": "CWE-328",
        }

    if a in ("3DES", "DES", "RC4"):
        return {
            "severity": Severity.HIGH,
            "pqc": "AES-256-GCM / ChaCha20-Poly1305",
            "notes": (
                "Symmetric primitive already classically weak. "
                "Quantum context: AES-128 effective security ≈ 64 bits under Grover — use AES-256 for long-term data."
            ),
            "refs": [],
            "cwe": "CWE-327",
        }

    if a.startswith("AES-128") or a == "AES128":
        return {
            "severity": Severity.MEDIUM,
            "pqc": "AES-256-GCM",
            "notes": (
                "AES-128 is currently safe but Grover's algorithm halves effective key length to ~64 bits. "
                "For data with > 10 year confidentiality lifetime, migrate to AES-256."
            ),
            "refs": ["https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3148990/"],
            "cwe": None,
        }

    # Unknown / unmapped
    return {
        "severity": Severity.INFO,
        "pqc": "Manual review required",
        "notes": "Algorithm not in QSentinel knowledge base. Verify against NIST PQC guidance.",
        "refs": ["https://csrc.nist.gov/projects/post-quantum-cryptography"],
        "cwe": None,
    }


def _rsa_severity(key_size: int | None) -> Severity:
    if key_size is None:
        return Severity.HIGH
    if key_size < 2048:
        return Severity.CRITICAL  # also classically broken
    if key_size <= 3072:
        return Severity.CRITICAL
    return Severity.HIGH  # 4096+ still quantum-broken, just harder
