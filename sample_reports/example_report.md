# QSentinel — PQC Migration Report

**Target:** `C:\Users\javie\Desktop\QSentinel\examples`
**Generated:** 2026-05-06 15:57 UTC
**Files scanned:** 5  ·  **Hosts scanned:** 0

## Summary

| Severity | Count |
|----------|-------|
| 🔴 CRITICAL | 15 |
| 🟠 HIGH | 8 |
| 🟡 MEDIUM | 0 |
| 🟢 LOW | 0 |
| ⚪ INFO | 5 |
| **Total** | **28** |

## Executive Summary

QSentinel identified **23 critical/high-severity** uses of quantum-vulnerable cryptography across the scanned scope. These primitives (RSA, ECC, DH, DSA) will be broken by Shor's algorithm once a Cryptographically Relevant Quantum Computer (CRQC) is available. Per CNSA 2.0 timelines and ENISA guidance, migration to NIST PQC standards (ML-KEM, ML-DSA) should begin immediately for any data with a confidentiality requirement extending beyond ~2030.

## Findings

### 1. 🔴 CRITICAL — `RSA-2048`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_go.go:15`
- **Language:** go
- **Key size:** 2048 bits
- **CWE:** CWE-1240
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for encryption / key transport; ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for signatures

```
priv, _ := rsa.GenerateKey(rand.Reader, 2048)
```

**Migration notes:** RSA is broken by Shor's algorithm in polynomial time on a CRQC. For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. For long-term signatures (firmware, code-signing), prefer SLH-DSA — stateless and hash-based, conservative security assumption.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final

### 2. 🔴 CRITICAL — `ECDSA-P256`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_go.go:20`
- **Language:** go
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) (general); FN-DSA (FIPS 206, formerly Falcon) where signature size is critical

```
priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
```

**Migration notes:** ECDSA on any standard curve (P-256, P-384, secp256k1, etc.) is broken by Shor's. ML-DSA-65 is the recommended general-purpose replacement (NIST Cat 3).

**References:**
- https://csrc.nist.gov/pubs/fips/204/final

### 3. 🔴 CRITICAL — `DSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_go.go:26`
- **Language:** go
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)

```
dsa.GenerateParameters(params, rand.Reader, dsa.L1024N160)
```

**Migration notes:** DSA is quantum-broken AND already deprecated by FIPS 186-5. Migrate to ML-DSA. If signature size matters (constrained devices), evaluate FN-DSA.

**References:**
- https://csrc.nist.gov/pubs/fips/186/5/final
- https://csrc.nist.gov/pubs/fips/204/final

### 4. 🔴 CRITICAL — `ECC`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_java.java:14`
- **Language:** java
- **CWE:** CWE-327
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)

```
KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
```

**Migration notes:** Elliptic-curve key agreement is quantum-broken. For TLS 1.3 deploy hybrid X25519+ML-KEM-768 first (Chrome / Cloudflare default), then pure ML-KEM once peers support it.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/

### 5. 🔴 CRITICAL — `DSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_java.java:19`
- **Language:** java
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)

```
KeyPairGenerator kpg = KeyPairGenerator.getInstance("DSA");
```

**Migration notes:** DSA is quantum-broken AND already deprecated by FIPS 186-5. Migrate to ML-DSA. If signature size matters (constrained devices), evaluate FN-DSA.

**References:**
- https://csrc.nist.gov/pubs/fips/186/5/final
- https://csrc.nist.gov/pubs/fips/204/final

### 6. 🔴 CRITICAL — `DSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_node.js:12`
- **Language:** javascript
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)

```
return crypto.generateKeyPairSync('dsa', { modulusLength: 2048 });
```

**Migration notes:** DSA is quantum-broken AND already deprecated by FIPS 186-5. Migrate to ML-DSA. If signature size matters (constrained devices), evaluate FN-DSA.

**References:**
- https://csrc.nist.gov/pubs/fips/186/5/final
- https://csrc.nist.gov/pubs/fips/204/final

### 7. 🔴 CRITICAL — `ECC`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_node.js:8`
- **Language:** javascript
- **CWE:** CWE-327
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)

```
return crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
```

**Migration notes:** Elliptic-curve key agreement is quantum-broken. For TLS 1.3 deploy hybrid X25519+ML-KEM-768 first (Chrome / Cloudflare default), then pure ML-KEM once peers support it.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/

### 8. 🔴 CRITICAL — `ECC-X9_62_prime256v1`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_openssl.c:15`
- **Language:** c
- **CWE:** CWE-327
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)

```
EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
```

**Migration notes:** Elliptic-curve key agreement is quantum-broken. For TLS 1.3 deploy hybrid X25519+ML-KEM-768 first (Chrome / Cloudflare default), then pure ML-KEM once peers support it.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/

### 9. 🔴 CRITICAL — `DH`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_openssl.c:18`
- **Language:** c
- **CWE:** CWE-326
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)

```
DH_generate_parameters_ex(dh, 2048, DH_GENERATOR_2, NULL);
```

**Migration notes:** Finite-field Diffie-Hellman is quantum-broken. Replace with ML-KEM. If currently using DH-1024 or smaller, this is also classically weak — fix immediately.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final

### 10. 🔴 CRITICAL — `DSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_openssl.c:21`
- **Language:** c
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)

```
DSA_generate_parameters_ex(dsa, 1024, NULL, 0, NULL, NULL, NULL);
```

**Migration notes:** DSA is quantum-broken AND already deprecated by FIPS 186-5. Migrate to ML-DSA. If signature size matters (constrained devices), evaluate FN-DSA.

**References:**
- https://csrc.nist.gov/pubs/fips/186/5/final
- https://csrc.nist.gov/pubs/fips/204/final

### 11. 🔴 CRITICAL — `RSA-2048`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:10`
- **Language:** python
- **Key size:** 2048 bits
- **CWE:** CWE-1240
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for encryption / key transport; ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for signatures

```
return rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

**Migration notes:** RSA is broken by Shor's algorithm in polynomial time on a CRQC. For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. For long-term signatures (firmware, code-signing), prefer SLH-DSA — stateless and hash-based, conservative security assumption.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final

### 12. 🔴 CRITICAL — `RSA-1024`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:14`
- **Language:** python
- **Key size:** 1024 bits
- **CWE:** CWE-1240
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for encryption / key transport; ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for signatures

```
return rsa.generate_private_key(public_exponent=65537, key_size=1024)
```

**Migration notes:** RSA is broken by Shor's algorithm in polynomial time on a CRQC. For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. For long-term signatures (firmware, code-signing), prefer SLH-DSA — stateless and hash-based, conservative security assumption.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final

### 13. 🔴 CRITICAL — `ECDSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:18`
- **Language:** python
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) (general); FN-DSA (FIPS 206, formerly Falcon) where signature size is critical

```
# Quantum-broken: ECDSA broken by Shor's algorithm.
```

**Migration notes:** ECDSA on any standard curve (P-256, P-384, secp256k1, etc.) is broken by Shor's. ML-DSA-65 is the recommended general-purpose replacement (NIST Cat 3).

**References:**
- https://csrc.nist.gov/pubs/fips/204/final

### 14. 🔴 CRITICAL — `ECC-SECP256R1`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:19`
- **Language:** python
- **CWE:** CWE-327
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber)

```
return ec.generate_private_key(ec.SECP256R1())
```

**Migration notes:** Elliptic-curve key agreement is quantum-broken. For TLS 1.3 deploy hybrid X25519+ML-KEM-768 first (Chrome / Cloudflare default), then pure ML-KEM once peers support it.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://datatracker.ietf.org/doc/draft-ietf-tls-hybrid-design/

### 15. 🔴 CRITICAL — `DSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:23`
- **Language:** python
- **CWE:** CWE-327
- **PQC replacement:** ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium)

```
return dsa.generate_private_key(key_size=2048)
```

**Migration notes:** DSA is quantum-broken AND already deprecated by FIPS 186-5. Migrate to ML-DSA. If signature size matters (constrained devices), evaluate FN-DSA.

**References:**
- https://csrc.nist.gov/pubs/fips/186/5/final
- https://csrc.nist.gov/pubs/fips/204/final

### 16. 🟠 HIGH — `SHA1`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_java.java:25`
- **Language:** java
- **CWE:** CWE-328
- **PQC replacement:** SHA-256 / SHA-384 / SHA-3

```
MessageDigest md = MessageDigest.getInstance("SHA-1");
```

**Migration notes:** SHA-1 is classically broken (SHAttered, 2017). Migrate to SHA-2 or SHA-3. Grover's algorithm further halves effective hash security — prefer ≥ SHA-384 for long-lived data.

**References:**
- https://shattered.io/

### 17. 🟠 HIGH — `RSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_java.java:8`
- **Language:** java
- **CWE:** CWE-1240
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for encryption / key transport; ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for signatures

```
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
```

**Migration notes:** RSA is broken by Shor's algorithm in polynomial time on a CRQC. For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. For long-term signatures (firmware, code-signing), prefer SLH-DSA — stateless and hash-based, conservative security assumption.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final

### 18. 🟠 HIGH — `MD5`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_node.js:16`
- **Language:** javascript
- **CWE:** CWE-327
- **PQC replacement:** SHA-256 / SHA-3 (already classically broken — not a PQC issue)

```
return crypto.createHash('md5').update(data).digest('hex');
```

**Migration notes:** MD-family hashes are classically broken (collision attacks). Not strictly a PQC concern, but flagged because any cryptographic refresh must replace these.

**References:**
- https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

### 19. 🟠 HIGH — `SHA1`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_node.js:20`
- **Language:** javascript
- **CWE:** CWE-328
- **PQC replacement:** SHA-256 / SHA-384 / SHA-3

```
return crypto.createHash('sha1').update(data).digest('hex');
```

**Migration notes:** SHA-1 is classically broken (SHAttered, 2017). Migrate to SHA-2 or SHA-3. Grover's algorithm further halves effective hash security — prefer ≥ SHA-384 for long-lived data.

**References:**
- https://shattered.io/

### 20. 🟠 HIGH — `RSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_node.js:4`
- **Language:** javascript
- **CWE:** CWE-1240
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for encryption / key transport; ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for signatures

```
return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
```

**Migration notes:** RSA is broken by Shor's algorithm in polynomial time on a CRQC. For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. For long-term signatures (firmware, code-signing), prefer SLH-DSA — stateless and hash-based, conservative security assumption.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final

### 21. 🟠 HIGH — `RSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_openssl.c:13`
- **Language:** c
- **CWE:** CWE-1240
- **PQC replacement:** ML-KEM (FIPS 203, formerly CRYSTALS-Kyber) for encryption / key transport; ML-DSA (FIPS 204, formerly CRYSTALS-Dilithium) for signatures

```
RSA_generate_key_ex(r, 2048, e, NULL);
```

**Migration notes:** RSA is broken by Shor's algorithm in polynomial time on a CRQC. For TLS, deploy hybrid X25519+ML-KEM-768 (RFC 9794 / draft) during transition. For long-term signatures (firmware, code-signing), prefer SLH-DSA — stateless and hash-based, conservative security assumption.

**References:**
- https://csrc.nist.gov/pubs/fips/203/final
- https://csrc.nist.gov/pubs/fips/204/final

### 22. 🟠 HIGH — `SHA1`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:28`
- **Language:** python
- **CWE:** CWE-328
- **PQC replacement:** SHA-256 / SHA-384 / SHA-3

```
return hashlib.sha1(data).hexdigest()
```

**Migration notes:** SHA-1 is classically broken (SHAttered, 2017). Migrate to SHA-2 or SHA-3. Grover's algorithm further halves effective hash security — prefer ≥ SHA-384 for long-lived data.

**References:**
- https://shattered.io/

### 23. 🟠 HIGH — `MD5`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_python.py:32`
- **Language:** python
- **CWE:** CWE-327
- **PQC replacement:** SHA-256 / SHA-3 (already classically broken — not a PQC issue)

```
return hashlib.md5(data).hexdigest()
```

**Migration notes:** MD-family hashes are classically broken (collision attacks). Not strictly a PQC concern, but flagged because any cryptographic refresh must replace these.

**References:**
- https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf

### 24. ⚪ INFO — `HASH`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_go.go:10`
- **Language:** go
- **PQC replacement:** Manual review required

```
"crypto/sha1"
```

**Migration notes:** Algorithm not in QSentinel knowledge base. Verify against NIST PQC guidance.

**References:**
- https://csrc.nist.gov/projects/post-quantum-cryptography

### 25. ⚪ INFO — `HASH`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_go.go:7`
- **Language:** go
- **PQC replacement:** Manual review required

```
"crypto/md5"
```

**Migration notes:** Algorithm not in QSentinel knowledge base. Verify against NIST PQC guidance.

**References:**
- https://csrc.nist.gov/projects/post-quantum-cryptography

### 26. ⚪ INFO — `SHA256WITHECDSA`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_java.java:30`
- **Language:** java
- **PQC replacement:** Manual review required

```
return Signature.getInstance("SHA256withECDSA");
```

**Migration notes:** Algorithm not in QSentinel knowledge base. Verify against NIST PQC guidance.

**References:**
- https://csrc.nist.gov/projects/post-quantum-cryptography

### 27. ⚪ INFO — `HASH`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_openssl.c:24`
- **Language:** c
- **PQC replacement:** Manual review required

```
MD5_CTX m; MD5_Init(&m); MD5_Update(&m, "x", 1); MD5_Final(buf, &m);
```

**Migration notes:** Algorithm not in QSentinel knowledge base. Verify against NIST PQC guidance.

**References:**
- https://csrc.nist.gov/projects/post-quantum-cryptography

### 28. ⚪ INFO — `HASH`

- **Location:** `C:\Users\javie\Desktop\QSentinel\examples\vulnerable_openssl.c:26`
- **Language:** c
- **PQC replacement:** Manual review required

```
SHA_CTX s; SHA1_Init(&s); SHA1_Update(&s, "x", 1); SHA1_Final(buf, &s);
```

**Migration notes:** Algorithm not in QSentinel knowledge base. Verify against NIST PQC guidance.

**References:**
- https://csrc.nist.gov/projects/post-quantum-cryptography

## Migration Roadmap

1. **Inventory** — confirm findings, classify by data lifetime and exposure.
2. **Pilot hybrid** — for TLS, deploy hybrid X25519+ML-KEM-768 in non-production first.
3. **Library upgrade** — adopt OpenSSL 3.5+, BoringSSL post-quantum branch, or liboqs.
4. **Code-signing & firmware** — migrate to SLH-DSA (FIPS 205) or stateful HBS (LMS/XMSS, SP 800-208) — these are conservative choices for long-lived signatures.
5. **Certificate authority** — coordinate with internal/external CAs for PQC-capable issuance.
6. **Crypto-agility** — abstract crypto behind interfaces so future algorithm swaps are configuration-only.
7. **Compliance** — track CNSA 2.0 (NSA), BSI TR-02102, ANSSI guidance for sector-specific deadlines.

---
_Report generated by QSentinel. Findings should be validated by qualified cryptography reviewers before production migration._