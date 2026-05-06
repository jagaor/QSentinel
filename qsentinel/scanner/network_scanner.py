"""TLS endpoint scanner — pulls leaf cert, classifies pubkey + sig algorithm."""

import socket
import ssl
from typing import Iterable

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import (dsa, ec, ed448, ed25519,
                                                       rsa)
from cryptography.x509.oid import SignatureAlgorithmOID

from qsentinel.analyzer.nist_mapper import map_algorithm
from qsentinel.models import Finding, FindingKind, ScanReport, Severity


def _fetch_cert(host: str, port: int, timeout: float = 5.0) -> bytes:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
    return der


def _classify_pubkey(cert: x509.Certificate) -> tuple[str, int | None]:
    pk = cert.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        return ("RSA", pk.key_size)
    if isinstance(pk, ec.EllipticCurvePublicKey):
        return (f"ECDSA-{pk.curve.name}", pk.curve.key_size)
    if isinstance(pk, dsa.DSAPublicKey):
        return ("DSA", pk.key_size)
    if isinstance(pk, ed25519.Ed25519PublicKey):
        return ("Ed25519", 256)
    if isinstance(pk, ed448.Ed448PublicKey):
        return ("Ed448", 448)
    return (type(pk).__name__, None)


_SIG_OID_MAP = {
    SignatureAlgorithmOID.RSA_WITH_MD5: "RSA+MD5",
    SignatureAlgorithmOID.RSA_WITH_SHA1: "RSA+SHA1",
    SignatureAlgorithmOID.RSA_WITH_SHA224: "RSA+SHA224",
    SignatureAlgorithmOID.RSA_WITH_SHA256: "RSA+SHA256",
    SignatureAlgorithmOID.RSA_WITH_SHA384: "RSA+SHA384",
    SignatureAlgorithmOID.RSA_WITH_SHA512: "RSA+SHA512",
    SignatureAlgorithmOID.ECDSA_WITH_SHA1: "ECDSA+SHA1",
    SignatureAlgorithmOID.ECDSA_WITH_SHA224: "ECDSA+SHA224",
    SignatureAlgorithmOID.ECDSA_WITH_SHA256: "ECDSA+SHA256",
    SignatureAlgorithmOID.ECDSA_WITH_SHA384: "ECDSA+SHA384",
    SignatureAlgorithmOID.ECDSA_WITH_SHA512: "ECDSA+SHA512",
    SignatureAlgorithmOID.DSA_WITH_SHA1: "DSA+SHA1",
    SignatureAlgorithmOID.DSA_WITH_SHA256: "DSA+SHA256",
}


def _classify_sigalg(cert: x509.Certificate) -> str:
    return _SIG_OID_MAP.get(cert.signature_algorithm_oid,
                            cert.signature_algorithm_oid.dotted_string)


def scan_host(host: str, port: int = 443) -> list[Finding]:
    findings: list[Finding] = []
    try:
        der = _fetch_cert(host, port)
    except (OSError, ssl.SSLError, socket.timeout) as e:
        findings.append(Finding(
            kind=FindingKind.NETWORK,
            severity=Severity.INFO,
            algorithm="UNREACHABLE",
            location=f"{host}:{port}",
            snippet=f"connection error: {e}",
            pqc_replacement="N/A",
            migration_notes="Host could not be probed.",
        ))
        return findings

    cert = x509.load_der_x509_certificate(der)
    pk_algo, pk_size = _classify_pubkey(cert)
    sig_algo = _classify_sigalg(cert)
    subject = cert.subject.rfc4514_string()

    # Public key finding
    if not pk_algo.startswith("Ed"):  # EdDSA also quantum-broken but mapper handles it
        info = map_algorithm(pk_algo.split("-")[0], pk_size)
        algo_label = f"{pk_algo}-{pk_size}" if pk_size and pk_algo == "RSA" else pk_algo
        findings.append(Finding(
            kind=FindingKind.NETWORK,
            severity=info["severity"],
            algorithm=algo_label,
            location=f"{host}:{port}",
            snippet=f"subject={subject}; pubkey={pk_algo}/{pk_size}",
            key_size=pk_size,
            pqc_replacement=info["pqc"],
            migration_notes=info["notes"],
            references=info["refs"],
            cwe=info["cwe"],
        ))
    else:
        # EdDSA — quantum-broken (still discrete log)
        info = map_algorithm("ECDSA", pk_size)
        findings.append(Finding(
            kind=FindingKind.NETWORK,
            severity=info["severity"],
            algorithm=pk_algo,
            location=f"{host}:{port}",
            snippet=f"subject={subject}; pubkey={pk_algo}/{pk_size}",
            key_size=pk_size,
            pqc_replacement=info["pqc"],
            migration_notes="Ed25519/Ed448 are quantum-broken (Shor's). " + info["notes"],
            references=info["refs"],
            cwe=info["cwe"],
        ))

    # Signature algorithm finding (only if uses weak hash or weak base alg)
    if "MD5" in sig_algo or "SHA1" in sig_algo:
        h = "MD5" if "MD5" in sig_algo else "SHA1"
        info = map_algorithm(h)
        findings.append(Finding(
            kind=FindingKind.NETWORK,
            severity=info["severity"],
            algorithm=sig_algo,
            location=f"{host}:{port}",
            snippet=f"certificate signed with {sig_algo}",
            pqc_replacement=info["pqc"],
            migration_notes=info["notes"],
            references=info["refs"],
            cwe=info["cwe"],
        ))

    return findings


def scan_hosts(targets: Iterable[str]) -> ScanReport:
    """targets: iterable of 'host[:port]' strings."""
    report = ScanReport(target="network")
    for t in targets:
        host, _, port_s = t.partition(":")
        port = int(port_s) if port_s else 443
        report.hosts_scanned += 1
        report.findings.extend(scan_host(host, port))

    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
             Severity.LOW: 3, Severity.INFO: 4}
    report.findings.sort(key=lambda f: (order[f.severity], f.location))
    return report
