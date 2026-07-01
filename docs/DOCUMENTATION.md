# Technical documentation -- param-integrity-guard

How the tool protects the integrity of trained ML parameters, why each design choice was made, and what the system does and doesn't defend against.

## 1. Problem and threat model

After training, a machine learning model is just a set of numbers -- weights and biases -- sitting on disk. A system loads those numbers and uses them to make decisions. If an attacker can modify those numbers between training and deployment, they control the model's behavior. This is a model/data-poisoning attack (OWASP LLM04 in the LLM setting; more generally an integrity attack on a trained artifact).

The assumed attacker can read and write the parameter file -- a compromised storage location, a tampered artifact in transit, a malicious step in a supply chain. The goal is to detect any change to the parameters before the model is used and refuse to load a modified one. Knowing *who* produced the parameters (authenticity) matters too, not just that they're unchanged.

What's out of scope: keeping the parameters secret. The goal here is integrity and authenticity, not confidentiality. Section 6 gets into why that distinction matters.

## 2. Cryptographic building blocks

| Concern | Mechanism | Standard |
|---|---|---|
| Authenticity + integrity of parameters | Ed25519 digital signature | RFC 8032 |
| Integrity fingerprint (human-checkable) | SHA-256 digest | FIPS 180-4 |
| Deterministic input to hash/sign | Canonical JSON serialization | - |
| Key identification | SHA-256 fingerprint of the public key | FIPS 180-4 |

**Why digital signatures instead of a MAC?** A MAC (e.g. HMAC) uses one shared secret for both producing and verifying the tag -- anyone who can verify can also forge. Signatures split this: the private key signs, the public key only verifies. The model publisher keeps the private key offline; anyone can verify with the public key but can't produce a new valid signature. That asymmetry is exactly what you need for distributing a trained model.

**Why Ed25519?** It's fast, misuse-resistant, uses deterministic signing (no fragile per-signature randomness), and has small keys and signatures. None of the foot-guns that older schemes have.

## 3. Canonical serialization

A signature is computed over bytes, but model parameters are a structured object (a dict of lists and numbers). The same logical parameters can serialize to different byte strings depending on key order, whitespace, or float formatting -- and any byte difference produces a completely different hash and an invalid signature.

To make signing and verification reproducible, both sides serialize parameters the same way:

```python
json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

- `sort_keys=True` -- fixes key order.
- `separators=(",", ":")` -- removes whitespace.
- UTF-8 -- fixes the byte encoding.

This is the same idea behind canonicalization in real signing systems (JSON Canonicalization Scheme, COSE/CBOR canonical form, etc.). It's a small detail that matters a lot: skip it and verification becomes flaky for reasons that have nothing to do with security.

> Floating-point parameters are serialized via Python's `repr`-based JSON encoding, which is deterministic for a given value. For a production system handling parameters from different sources, you'd want to pin an explicit format -- see Limitations.

## 4. Signing flow

```
params (dict)
   |  canonical_bytes()
   v
canonical bytes  --SHA-256-->  digest (hex)        -- stored in manifest (human-checkable)
   |
   |  Ed25519 sign with PRIVATE key
   v
signature (base64) -- stored in manifest
```

The signature is over the canonical bytes. SHA-256 is recorded separately in the manifest as a quick human-readable fingerprint; the actual cryptographic guarantee comes from the Ed25519 signature.

### The manifest (params/model.sig.json)

A detached signature -- the signature lives beside the parameters rather than inside them, so the parameter file stays a clean, usable artifact.

```json
{
  "version": "1.0",
  "algorithm": "Ed25519",
  "hash_algorithm": "SHA-256",
  "params_sha256": "<hex digest of canonical params>",
  "signature": "<base64 Ed25519 signature>",
  "public_key_id": "<16-hex fingerprint of the signing public key>",
  "signed_at": "<ISO-8601 UTC timestamp>",
  "metadata": { "model_type": "logistic_regression", "n_params": 3 }
}
```

`public_key_id` lets a verifier know which key signed this manifest -- relevant for the key-substitution scenario.

## 5. Verification flow

```
load params  --canonical_bytes-->  recompute SHA-256
                                       |
                                       +-- compare with manifest.params_sha256  -- mismatch -> FAIL
                                       |
load public key, manifest.signature    |
                                       v
       Ed25519 verify(signature, canonical bytes, public key)
                                       |
                           valid -> PASS        invalid -> FAIL
```

`verify_params` returns `(bool, reason)` and never raises on a bad signature -- an invalid signature is an expected outcome, not an error. Only after a PASS does the surrounding system load and use the parameters.

## 6. Integrity vs. confidentiality

Encryption protects confidentiality -- it stops an attacker from *reading* the parameters. It does nothing to stop them from *changing* the parameters. An attacker who can flip bytes in an encrypted blob still corrupts the model; they just can't read it while doing so.

This project doesn't encrypt the parameters, and that's intentional. The threat is tampering, and the right tool for that is an integrity/authenticity mechanism (a signature), not a cipher. A confidential-but-unsigned model is fully poisonable; an unencrypted-but-signed model detects the attack. That contrast is the main point.

This is also where cryptography stops being the answer for AI security in general. Signatures protect the artifact at rest and in transit, but they can't defend against attacks that come through the legitimate input path -- prompt injection, adversarial inputs, query-based model extraction. Those require different approaches entirely.

## 7. The four demonstration scenarios

1. **Clean flow.** Train, sign, verify (PASS), run inference. Establishes the baseline: the model works and its parameters are authenticated.

2. **Tampering/poisoning.** A single weight is altered. Verification fails on both the SHA-256 digest and the signature, and the loader refuses the model. The demo also runs the tampered model to show accuracy collapsing -- making the consequence of an undetected change concrete.

3. **Signature forgery attempt.** The attacker has the tampered parameters and the public key but not the private key. Any attempt to produce a matching signature fails verification against the original public key. This shows the asymmetric property: being able to verify doesn't let you forge.

4. **Key-substitution attack.** The attacker generates their own keypair, tampers the parameters, and re-signs with their private key, producing a manifest that's internally consistent. Verification passes against the attacker's public key but fails against the original pinned key.

   The point: a valid signature only means "whoever holds this key signed it." You need to verify against a trusted, pinned public key delivered through a separate channel from the parameters. Without a trust anchor, an attacker just swaps in their own key and re-signs. This is probably the most important scenario and it connects directly to broader AI-security threat modeling.

## 8. Reusability and integration

`integrity.py` is independent of the toy model. The public API is:

- `generate_keypair(keys_dir)`
- `canonical_bytes(params) -> bytes`
- `sign_params(params_path, private_key_path, manifest_path, metadata=None) -> dict`
- `verify_params(params_path, public_key_path, manifest_path) -> (bool, reason)`
- `public_key_id(public_key_path) -> str`

To integrate: call `verify_params` against a pinned public key before loading any learned parameters or calibration state, and abort on failure. No other coupling needed.

## 9. Limitations

- **Demo-grade key handling.** The private key is stored unencrypted on disk for convenience. A real deployment would keep it in an HSM, a KMS, or at least an encrypted keystore -- not on the same machine as the verifier.
- **Float canonicalization.** Determinism relies on Python's float repr being stable for a given value. Parameters from different runtimes or languages should agree on an explicit numeric format before signing.
- **No revocation or key rotation.** There's no mechanism to revoke a compromised key or rotate signing keys. A production system needs a key-management policy (NIST SP 800-57).
- **Trust anchor is manual.** Pinning the trusted public key is the operator's responsibility. The tool doesn't establish a PKI or certificate chain.

## 10. References

- RFC 8032 -- Edwards-Curve Digital Signature Algorithm (EdDSA / Ed25519)
- FIPS 180-4 -- Secure Hash Standard (SHA-256)
- NIST SP 800-57 -- Recommendation for Key Management
- OWASP Top 10 for LLM Applications (2025) -- LLM04: Data and Model Poisoning
- `cryptography` library documentation -- Ed25519 signing and verification
