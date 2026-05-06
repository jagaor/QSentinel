from qsentinel.analyzer import nist_mapper
from qsentinel.models import Severity


def test_rsa_maps_to_kyber_and_dilithium():
    info = nist_mapper.map_algorithm("RSA", 2048)
    assert "ML-KEM" in info["pqc"]
    assert "ML-DSA" in info["pqc"]
    assert info["severity"] == Severity.CRITICAL


def test_ecdsa_maps_to_dilithium():
    info = nist_mapper.map_algorithm("ECDSA")
    assert "ML-DSA" in info["pqc"]
    assert info["severity"] == Severity.CRITICAL


def test_ecdh_maps_to_kyber():
    info = nist_mapper.map_algorithm("ECDH")
    assert "ML-KEM" in info["pqc"]


def test_md5_high_severity():
    info = nist_mapper.map_algorithm("MD5")
    assert info["severity"] == Severity.HIGH


def test_unknown_returns_info():
    info = nist_mapper.map_algorithm("XYZZY")
    assert info["severity"] == Severity.INFO
