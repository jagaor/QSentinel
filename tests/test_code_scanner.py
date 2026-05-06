"""Smoke tests for QSentinel code scanner."""

from pathlib import Path

from qsentinel.models import Severity
from qsentinel.scanner import code_scanner


EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_scans_example_directory():
    rep = code_scanner.scan_path(EXAMPLES)
    assert rep.files_scanned > 0
    assert len(rep.findings) > 0


def test_detects_rsa_in_python():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_python.py")
    algos = {f.algorithm for f in rep.findings}
    assert any(a.startswith("RSA") for a in algos)


def test_detects_ecdsa_and_dsa():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_python.py")
    algos = {f.algorithm for f in rep.findings}
    assert any(a.startswith("ECC") or a.startswith("ECDSA") for a in algos)
    assert "DSA" in algos


def test_detects_md5_and_sha1():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_python.py")
    algos = {f.algorithm for f in rep.findings}
    assert "MD5" in algos
    assert "SHA1" in algos


def test_severity_critical_for_rsa_1024():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_python.py")
    rsa_1024 = [f for f in rep.findings if f.algorithm == "RSA-1024"]
    assert rsa_1024
    assert rsa_1024[0].severity == Severity.CRITICAL


def test_pqc_replacement_populated():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_python.py")
    for f in rep.findings:
        assert f.pqc_replacement, f"missing replacement for {f.algorithm}"


def test_java_detection():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_java.java")
    algos = {f.algorithm for f in rep.findings}
    assert any(a.startswith("RSA") for a in algos)
    assert "DSA" in algos


def test_go_detection():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_go.go")
    algos = {f.algorithm for f in rep.findings}
    assert any(a.startswith("RSA") for a in algos)
    assert any(a.startswith("ECDSA") for a in algos)


def test_c_detection():
    rep = code_scanner.scan_path(EXAMPLES / "vulnerable_openssl.c")
    algos = {f.algorithm for f in rep.findings}
    assert any(a.startswith("RSA") for a in algos)
    assert any(a.startswith("ECC") for a in algos)
    assert "DH" in algos
    assert "DSA" in algos
