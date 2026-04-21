# Cryptographic Weaknesses

## Overview

Cryptographic vulnerabilities in binaries include use of weak algorithms,
incorrect implementation of crypto primitives, hardcoded keys/IVs, insufficient
randomness, and improper key management. These are found in network protocols,
file encryption, authentication, and integrity verification.

## CWE Identifiers

| CWE | Name | Notes |
| ----- | ------ | ------- |
| CWE-327 | Use of a Broken or Risky Cryptographic Algorithm | MD5, DES, RC4 |
| CWE-328 | Use of Weak Hash without Salt | Password storage |
| CWE-330 | Use of Insufficiently Random Values | Predictable PRNG |
| CWE-321 | Use of Hard-coded Cryptographic Key | Key in binary |
| CWE-329 | Generation of Predictable IV/Nonce | Fixed or sequential IV |
| CWE-347 | Improper Verification of Cryptographic Signature | Missing or weak sig check |
| CWE-916 | Use of Password Hash With Insufficient Effort | Low iteration count |
| CWE-326 | Inadequate Encryption Strength | Short key length |
| CWE-295 | Improper Certificate Validation | TLS verification disabled |

## Binary-Level Indicators

```c
// Hardcoded key in .rodata or stack
unsigned char key[] = {0x41, 0x42, 0x43, ...};  // fixed key
AES_encrypt(data, encrypted, &key);

// Weak algorithm
MD5(password, strlen(password), hash);    // MD5 for password hashing
DES_ecb_encrypt(&input, &output, &ks);   // DES — broken

// Predictable random
srand(time(NULL));        // predictable seed
token = rand() % 100000;  // predictable token

// Fixed IV/nonce
unsigned char iv[16] = {0};  // all-zero IV
AES_cbc_encrypt(data, out, len, &key, iv, AES_ENCRYPT);

// Missing signature verification
cert = parse_certificate(data);
// Missing: verify_signature(cert, ca_key)
trust_certificate(cert);  // trusts without verification

// Comparison timing leak
if (memcmp(provided_hash, expected_hash, 32) != 0)
    return AUTH_FAILED;  // timing side-channel
```

## Patch Patterns

```c
// FIX 1: Replaced weak algorithm
// MD5 → SHA-256, DES → AES-256-GCM
SHA256(password_with_salt, len, hash);

// FIX 2: Removed hardcoded key
key = derive_key_from_config(config_path);

// FIX 3: Cryptographically secure random
RAND_bytes(token, sizeof(token));  // OpenSSL CSPRNG

// FIX 4: Random IV generation
RAND_bytes(iv, sizeof(iv));

// FIX 5: Added signature verification
if (!verify_signature(cert, ca_pubkey)) return INVALID;

// FIX 6: Constant-time comparison
if (CRYPTO_memcmp(provided, expected, 32) != 0) return FAIL;

// FIX 7: Added salt and iterations
PKCS5_PBKDF2_HMAC(password, len, salt, salt_len, 100000, EVP_sha256(), ...);
```

## Cross-Function Analysis

- **Key lifecycle**: Where is the key generated/loaded? Where stored? Where used?
  Is it the same key everywhere (key reuse)?
- **PRNG seeding**: Trace the seed to `srand()` or other PRNG init. Is it
  predictable (time, PID, counter)?
- **Certificate validation chain**: Trace from TLS handshake to certificate
  verification. Are all steps present?
- **Crypto context reuse**: Same AES context reused across connections
  without re-keying.

## Exploit Primitives

| Pattern | Primitive | Impact |
| --------- | ----------- | -------- |
| Hardcoded key | Decrypt all data | Confidentiality break |
| Predictable random | Token/session prediction | Authentication bypass |
| MD5/SHA1 for integrity | Collision attack | Forgery |
| Fixed IV with CBC | Known-plaintext attack | Decrypt data |
| Missing cert validation | Man-in-the-Middle | Intercept encrypted traffic |
| Timing side-channel | Byte-by-byte hash recovery | Authentication bypass |

## Examples

```c
// Example 1: Deterministic encryption due to fixed IV
void encrypt_record(uint8_t *in, size_t len, uint8_t *out) {
  uint8_t iv[16] = {0};
  AES_cbc_encrypt(in, out, len, &ctx, iv, AES_ENCRYPT);
}

// Patch: fresh random IV per message
void encrypt_record(uint8_t *in, size_t len, uint8_t *out) {
  uint8_t iv[16];
  RAND_bytes(iv, sizeof(iv));
  memcpy(out, iv, sizeof(iv));
  AES_cbc_encrypt(in, out + 16, len, &ctx, iv, AES_ENCRYPT);
}

// Example 2: Non-constant-time MAC validation
if (memcmp(tag_from_client, expected_tag, 32) != 0) {
  return AUTH_FAIL;
}

// Patch: constant-time compare
if (CRYPTO_memcmp(tag_from_client, expected_tag, 32) != 0) {
  return AUTH_FAIL;
}
```

## Real-World CVE Patterns

- **CVE-2014-0224** (OpenSSL CCS injection): ChangeCipherSpec message accepted
  before key material established, allowing MITM to force weak keys.
- **CVE-2022-0778** (OpenSSL): infinite loop in BN_mod_sqrt() — crafted
  certificate with invalid explicit curve parameters caused DoS.
- **CVE-2020-1472** (Zerologon): cryptographic flaw in Netlogon protocol —
  AES-CFB8 with all-zero IV allowed authentication bypass by brute-forcing
  8-byte nonces.

Pattern: Crypto CVEs often involve (1) incorrect use of cryptographic primitives
(wrong mode, fixed IV, predictable random), (2) missing validation of
cryptographic parameters (certificates, key lengths, curve points), or
(3) timing side-channels in comparison operations.
