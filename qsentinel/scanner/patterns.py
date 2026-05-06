"""Regex patterns for quantum-vulnerable cryptography across languages.

Each entry: (compiled_regex, algorithm_id, language, key_size_extractor_or_None).
key_size_extractor: callable receiving regex match -> int|None.
"""

import re
from typing import Callable, Optional, Pattern

PatternEntry = tuple[Pattern[str], str, str, Optional[Callable]]


def _grp(name: str) -> Callable:
    return lambda m: int(m.group(name)) if m.group(name) else None


PATTERNS: list[PatternEntry] = [
    # ---------- Python (cryptography, pycryptodome) ----------
    (
        re.compile(r"rsa\.generate_private_key\s*\(.*?key_size\s*=\s*(?P<ks>\d+)", re.S),
        "RSA", "python", _grp("ks"),
    ),
    (
        re.compile(r"RSA\.generate\s*\(\s*(?P<ks>\d+)"),
        "RSA", "python", _grp("ks"),
    ),
    (
        re.compile(r"ec\.generate_private_key\s*\(\s*ec\.(?P<curve>SECP\w+|BrainpoolP\w+)"),
        "ECC", "python", None,
    ),
    (
        re.compile(r"\bECDSA\b|\bec\.ECDSA\b"),
        "ECDSA", "python", None,
    ),
    (
        re.compile(r"\bdh\.generate_parameters\b|\bDH\.generate\b"),
        "DH", "python", None,
    ),
    (
        re.compile(r"\bDSA\.generate\b|\bdsa\.generate_private_key\b"),
        "DSA", "python", None,
    ),
    (
        re.compile(r"hashlib\.(?P<h>md5|sha1)\s*\("),
        "HASH", "python", None,
    ),
    (
        re.compile(r"Crypto\.Hash\.(?P<h>MD5|SHA1)\b"),
        "HASH", "python", None,
    ),

    # ---------- Java (JCA / Bouncy Castle) ----------
    (
        re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"RSA"\s*\)'),
        "RSA", "java", None,
    ),
    (
        re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"EC"\s*\)'),
        "ECC", "java", None,
    ),
    (
        re.compile(r'KeyPairGenerator\.getInstance\s*\(\s*"DSA"\s*\)'),
        "DSA", "java", None,
    ),
    (
        re.compile(r'Signature\.getInstance\s*\(\s*"(?P<sig>SHA\d*with(RSA|ECDSA|DSA))"', re.I),
        "SIG", "java", None,
    ),
    (
        re.compile(r'MessageDigest\.getInstance\s*\(\s*"(?P<h>MD5|SHA-1|SHA1)"', re.I),
        "HASH", "java", None,
    ),
    (
        re.compile(r"\.initialize\s*\(\s*(?P<ks>\d+)\s*\)"),
        "RSA_KEYSIZE_HINT", "java", _grp("ks"),
    ),

    # ---------- Go (crypto/rsa, crypto/ecdsa) ----------
    (
        re.compile(r"rsa\.GenerateKey\s*\([^,]+,\s*(?P<ks>\d+)\s*\)"),
        "RSA", "go", _grp("ks"),
    ),
    (
        re.compile(r"ecdsa\.GenerateKey\s*\(\s*elliptic\.(?P<curve>P\d+)\(\)"),
        "ECDSA", "go", None,
    ),
    (
        re.compile(r"\bdsa\.GenerateParameters\b|\bdsa\.GenerateKey\b"),
        "DSA", "go", None,
    ),
    (
        re.compile(r'"crypto/md5"|"crypto/sha1"'),
        "HASH", "go", None,
    ),

    # ---------- JavaScript / Node ----------
    (
        re.compile(r"crypto\.generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"]", re.I),
        "RSA", "javascript", None,
    ),
    (
        re.compile(r"crypto\.generateKeyPair(?:Sync)?\s*\(\s*['\"]ec['\"]", re.I),
        "ECC", "javascript", None,
    ),
    (
        re.compile(r"crypto\.generateKeyPair(?:Sync)?\s*\(\s*['\"]dsa['\"]", re.I),
        "DSA", "javascript", None,
    ),
    (
        re.compile(r"crypto\.createHash\s*\(\s*['\"](?P<h>md5|sha1)['\"]", re.I),
        "HASH", "javascript", None,
    ),
    (
        re.compile(r"modulusLength\s*:\s*(?P<ks>\d+)"),
        "RSA_KEYSIZE_HINT", "javascript", _grp("ks"),
    ),

    # ---------- C / C++ / OpenSSL ----------
    (
        re.compile(r"\bRSA_generate_key(_ex)?\s*\("),
        "RSA", "c", None,
    ),
    (
        re.compile(r"\bEVP_PKEY_CTX_new_id\s*\([^,]*,\s*EVP_PKEY_RSA\b"),
        "RSA", "c", None,
    ),
    (
        re.compile(r"\bEVP_PKEY_CTX_new_id\s*\([^,]*,\s*EVP_PKEY_EC\b"),
        "ECC", "c", None,
    ),
    (
        re.compile(r"\bEC_KEY_new_by_curve_name\s*\(\s*NID_(?P<curve>\w+)"),
        "ECC", "c", None,
    ),
    (
        re.compile(r"\bDH_generate_(parameters|key)(_ex)?\b"),
        "DH", "c", None,
    ),
    (
        re.compile(r"\bDSA_generate_(parameters|key)(_ex)?\b"),
        "DSA", "c", None,
    ),
    (
        re.compile(r"\b(MD5|SHA1)_(Init|Update|Final)\s*\("),
        "HASH", "c", None,
    ),

    # ---------- Rust (rust-crypto, ring, openssl) ----------
    (
        re.compile(r"\bRsaPrivateKey::new\b|\bRsaPrivateKey::random\b"),
        "RSA", "rust", None,
    ),
    (
        re.compile(r"\bEcdsaKeyPair\b|\bsigning_key::EcdsaKeyPair\b"),
        "ECDSA", "rust", None,
    ),
    (
        re.compile(r"\bMd5::|md5::Md5\b|\bSha1::|sha1::Sha1\b"),
        "HASH", "rust", None,
    ),

    # ---------- .NET / C# ----------
    (
        re.compile(r"\bRSACryptoServiceProvider\b|\bRSA\.Create\b"),
        "RSA", "csharp", None,
    ),
    (
        re.compile(r"\bECDsaCng\b|\bECDsa\.Create\b"),
        "ECDSA", "csharp", None,
    ),
    (
        re.compile(r"\bDSACryptoServiceProvider\b"),
        "DSA", "csharp", None,
    ),
    (
        re.compile(r"\bMD5CryptoServiceProvider\b|\bSHA1Managed\b|\bSHA1CryptoServiceProvider\b"),
        "HASH", "csharp", None,
    ),

    # ---------- Config files / certs ----------
    (
        re.compile(r"-----BEGIN RSA PRIVATE KEY-----"),
        "RSA", "pem", None,
    ),
    (
        re.compile(r"-----BEGIN EC PRIVATE KEY-----"),
        "ECC", "pem", None,
    ),
    (
        re.compile(r"-----BEGIN DSA PRIVATE KEY-----"),
        "DSA", "pem", None,
    ),
    (
        re.compile(r"\bssh-rsa\s+[A-Za-z0-9+/=]"),
        "RSA", "ssh", None,
    ),
    (
        re.compile(r"\becdsa-sha2-(?P<curve>nistp\d+)\s+[A-Za-z0-9+/=]"),
        "ECDSA", "ssh", None,
    ),
]


# Refines a generic match: e.g. HASH match with subgroup 'h' -> MD5 or SHA1.
def refine_algorithm(algo: str, match: re.Match) -> str:
    if algo == "HASH":
        try:
            h = match.group("h")
            return h.upper().replace("-", "")
        except (IndexError, ValueError):
            return "HASH"
    if algo == "ECC":
        try:
            curve = match.group("curve")
            return f"ECC-{curve}"
        except (IndexError, ValueError):
            return algo
    if algo == "ECDSA":
        try:
            curve = match.group("curve")
            return f"ECDSA-{curve}"
        except (IndexError, ValueError):
            return algo
    if algo == "SIG":
        try:
            return match.group("sig").upper()
        except (IndexError, ValueError):
            return algo
    return algo


# File extension -> language hint (for filtering relevant patterns).
EXT_LANG = {
    ".py": "python",
    ".java": "java",
    ".kt": "java",         # Kotlin shares JCA
    ".scala": "java",
    ".go": "go",
    ".js": "javascript",
    ".ts": "javascript",
    ".jsx": "javascript",
    ".tsx": "javascript",
    ".mjs": "javascript",
    ".c": "c",
    ".cc": "c",
    ".cpp": "c",
    ".cxx": "c",
    ".h": "c",
    ".hpp": "c",
    ".rs": "rust",
    ".cs": "csharp",
    ".pem": "pem",
    ".crt": "pem",
    ".key": "pem",
    ".pub": "ssh",
}


SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "target", "build", "dist", ".idea", ".vscode", "vendor",
    "bin", "obj", ".gradle", ".mvn",
}
