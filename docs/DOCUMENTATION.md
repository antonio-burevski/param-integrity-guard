# Technical documentation — `param-integrity-guard`

How the tool protects the integrity of trained ML parameters, why each cryptographic choice was made, and what the design does and does not defend against.

---

## 1. Problem and threat model

A machine-learning model is, after training, just a set of numbers — weights and biases — stored somewhere on disk. A larger system loads those numbers and uses them to make decisions (here: classification). If an attacker can modify those numbers between training and use, they control the model's behaviour: this is a **model/data-poisoning** attack (OWASP LLM04 in the LLM setting; more generally an integrity attack on a trained artifact).

**What we assume the attacker can do:** read and write the parameter file on disk (e.g. a compromised storage location, a malicious supply-chain step, a tampered artifact in transit).

**What we want to guarantee:** before the model is used, we can detect *any* change to the parameters and refuse to load a modified model. We also want to know *who* produced the parameters (authenticity), not merely that they are unchanged.

**Out of scope:** keeping the parameters secret. The parameters here are not confidential — the goal is integrity and authenticity, not confidentiality. (Section 6 explains why this distinction is the whole point.)

---

## 2. Cryptographic building blocks

| Concern | Mechanism | Standard |
|---|---|---|
| Authenticity + integrity of parameters | Ed25519 digital signature | RFC 8032 |
| Integrity fingerprint (human-checkable) | SHA-256 digest | FIPS 180-4 |
| Deterministic input to hash/sign | Canonical JSON serialization | — |
| Key identification | SHA-256 fingerprint of the public key | FIPS 180-4 |

**Why digital signatures and not a MAC?** A MAC (e.g. HMAC) uses one shared secret for both producing and checking the tag — anyone who can verify can also forge. A signature splits this: the **private key** signs, the **public key** only verifies. The model publisher keeps the private key offline; every consumer can verify with the public key but none of them can forge a new valid signature. That asymmetry is exactly what we want for distributing a trained model.

**Why Ed25519?** It is a modern, fast, misuse-resistant elliptic-curve signature scheme with deterministic signing (no fragile per-signature randomness), small keys and signatures, and wide library support. It avoids the foot-guns of older schemes.

---

## 3. Canonical serialization (why it exists)

A signature is computed over **bytes**, but model parameters are a structured object (a dict of lists and numbers). The same logical parameters could serialize to different byte strings depending on key order, whitespace, or float formatting — and *any* byte difference produces a completely different hash and an invalid signature.

To make signing and verification reproducible, both sides serialize the parameters identically:

```python
json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

- `sort_keys=True` — fixes key order.
- `separators=(",", ":")` — removes incidental whitespace.
- UTF-8 — fixes the byte encoding.

This is the same idea behind canonicalization in real signing systems (JSON Canonicalization Scheme, COSE/CBOR canonical form, etc.). It is a small detail with large consequences: skip it and verification becomes flaky for reasons that have nothing to do with security.

> Note: floating-point parameters are serialized via Python's `repr`-based JSON encoding, which is deterministic for a given value. For a production system handling parameters from heterogeneous sources, you would fix a precision/format explicitly — this is discussed in Limitations.

---

## 4. Signing flow

```
params (dict)
   │  canonical_bytes()
   ▼
canonical bytes  ──SHA-256──▶  digest (hex)        ── stored in manifest (human-checkable)
   │
   │  Ed25519 sign with PRIVATE key
   ▼
signature (base64) ── stored in manifest
```

The signature is produced over the canonical bytes. SHA-256 is recorded separately in the manifest as a quick, human-readable integrity fingerprint; the cryptographic guarantee comes from the Ed25519 signature.

### The manifest (`params/model.sig.json`)

A **detached** signature — the signature lives beside the parameters rather than inside them, so the parameter file stays a clean, usable artifact.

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

`public_key_id` lets a verifier tell *which* key signed this manifest — important for the key-substitution scenario.

---

## 5. Verification flow

```
load params  ──canonical_bytes──▶ recompute SHA-256
                                      │
                                      ├─ compare with manifest.params_sha256  ── mismatch ⇒ FAIL
                                      │
load public key, manifest.signature  │
                                      ▼
        Ed25519 verify(signature, canonical bytes, public key)
                                      │
                          valid ⇒ PASS        invalid ⇒ FAIL
```

`verify_params` returns `(bool, reason)` and never raises on a bad signature — an invalid signature is an expected outcome, not an exceptional one. Only after a PASS does the surrounding system load and use the parameters.

---

## 6. Integrity is not confidentiality (the central lesson)

It is tempting to think "encrypt the model and you're safe." Encryption protects **confidentiality** — it stops an attacker from *reading* the parameters. It does nothing to stop an attacker from *changing* them. An attacker who can flip bytes in an encrypted blob still corrupts the model; they just can't read it while doing so.

This project deliberately does **not** encrypt the parameters. The threat is tampering, and the correct tool for tampering is an integrity/authenticity mechanism — a signature — not a cipher. Demonstrating that a perfectly confidential-but-unsigned model is still fully poisonable, while an unencrypted-but-signed model detects the attack, is the core argument of the project.

This also marks the boundary where cryptography stops being the answer for AI security generally: signatures protect the artifact at rest and in transit, but they do not defend against attacks that arrive through the *legitimate* input path (prompt injection, adversarial inputs, query-based model extraction). Those require different defences — which is where the related thesis work picks up.

---

## 7. The four demonstration scenarios

1. **Clean flow.** Train → sign → verify (PASS) → run inference. Establishes the baseline: the model works and its parameters are authenticated.

2. **Tampering / poisoning.** A single weight is altered. Verification FAILS on both the SHA-256 digest and the signature, and the loader refuses the model. The demo also runs the tampered model to show accuracy collapsing — making the *consequence* of an undetected change concrete.

3. **Signature forgery attempt.** The attacker has the tampered parameters and the public key but **not** the private key. Any attempt to produce a matching signature fails verification against the original public key. This shows the asymmetric property: verifying does not enable forging.

4. **Key-substitution attack (trust anchor).** The attacker generates *their own* keypair, tampers the parameters, and re-signs with their own private key, producing a manifest that is internally consistent. Verification **PASSES** against the attacker's public key but **FAILS** against the original, *pinned* public key. 

   The lesson: a valid signature only means "whoever holds *this* key signed it." Security requires verifying against a **trusted, pinned public key** delivered through a separate channel from the parameters. Without a trust anchor, an attacker simply swaps in their own key and re-signs. This is the most important scenario and the bridge to broader AI-security threat modelling.

---

## 8. Reusability and integration

`integrity.py` is independent of the toy model. Its public surface is:

- `generate_keypair(keys_dir)`
- `canonical_bytes(params) -> bytes`
- `sign_params(params_path, private_key_path, manifest_path, metadata=None) -> dict`
- `verify_params(params_path, public_key_path, manifest_path) -> (bool, reason)`
- `public_key_id(public_key_path) -> str`

A larger system integrates it by calling `verify_params` against a pinned public key immediately before loading any learned parameters or calibration state, and aborting on failure. No other coupling is required.

---

## 9. Limitations

- **Demo-grade key handling.** The private key is stored unencrypted on disk for convenience. A real deployment keeps it in an HSM, a KMS, or at least an encrypted keystore, and never on the same machine as the verifier.
- **Float canonicalization.** Determinism relies on Python's float repr being stable for a given value. Parameters originating from different runtimes/languages should agree on an explicit numeric format before signing.
- **No revocation / rotation.** There is no mechanism here to revoke a compromised key or rotate signing keys. A production system needs a key-management policy (NIST SP 800-57).
- **Trust anchor is manual.** Pinning the trusted public key is the operator's responsibility; the tool does not establish a PKI or certificate chain.

---

## 10. References

- RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA / Ed25519)
- FIPS 180-4 — Secure Hash Standard (SHA-256)
- NIST SP 800-57 — Recommendation for Key Management
- OWASP Top 10 for LLM Applications (2025) — LLM04: Data and Model Poisoning
- `cryptography` library documentation — Ed25519 signing and verification
