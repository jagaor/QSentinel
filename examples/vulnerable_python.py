"""Sample file with quantum-vulnerable cryptography. For QSentinel testing."""

import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, dh
from cryptography.hazmat.primitives import hashes


def generate_rsa():
    # Quantum-broken: RSA broken by Shor's algorithm.
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generate_rsa_weak():
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def generate_ecdsa():
    # Quantum-broken: ECDSA broken by Shor's algorithm.
    return ec.generate_private_key(ec.SECP256R1())


def generate_dsa():
    return dsa.generate_private_key(key_size=2048)


def fingerprint(data: bytes) -> str:
    # Classically broken: SHA-1.
    return hashlib.sha1(data).hexdigest()


def legacy_md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
