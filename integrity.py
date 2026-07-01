"""
Core reusable module for cryptographic integrity protection of ML model parameters.

Provides Ed25519 keypair generation, deterministic serialization, signing, and
verification. Import this module to plug integrity checking into any ML pipeline.
"""

import base64
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def generate_keypair(keys_dir: str, force: bool = False) -> None:
    """
    Generate an Ed25519 keypair and write private.pem / public.pem into keys_dir.

    Args:
        keys_dir: Directory where key files will be written (created if absent).
        force: Overwrite existing key files when True; skip silently when False.
    """
    keys_path = Path(keys_dir)
    keys_path.mkdir(parents=True, exist_ok=True)

    private_path = keys_path / "private.pem"
    public_path = keys_path / "public.pem"

    if not force and private_path.exists() and public_path.exists():
        return

    private_key = Ed25519PrivateKey.generate()

    private_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    public_path.write_bytes(
        private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )


def canonical_bytes(params: dict) -> bytes:
    """
    Deterministically serialize a params dict to bytes.

    sort_keys=True eliminates key-insertion-order variance.
    separators=(",",":") removes any whitespace variance.
    Together they guarantee the same params always hash identically across
    Python versions, platforms, and dict construction order.

    Args:
        params: Model parameters dictionary (must be JSON-serialisable).

    Returns:
        UTF-8 encoded canonical JSON bytes.
    """
    return json.dumps(
        params,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_params(
    params_path: str,
    private_key_path: str,
    manifest_path: str,
    metadata: dict | None = None,
) -> dict:
    """
    Sign model parameters and write a detached manifest file.

    Loads params from params_path, computes canonical bytes and SHA-256 digest,
    produces an Ed25519 signature over the canonical bytes, and writes the
    manifest JSON to manifest_path.

    Args:
        params_path: Path to the params JSON file.
        private_key_path: Path to the PKCS8 private key PEM file.
        manifest_path: Destination path for the signature manifest JSON.
        metadata: Optional metadata dict to embed in the manifest.

    Returns:
        The manifest dict that was written to disk.
    """
    params = json.loads(Path(params_path).read_text(encoding="utf-8"))
    canon = canonical_bytes(params)
    digest = hashlib.sha256(canon).hexdigest()

    private_key = serialization.load_pem_private_key(
        Path(private_key_path).read_bytes(), password=None
    )
    signature = private_key.sign(canon)

    raw_pub = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(raw_pub).hexdigest()[:16]

    manifest = {
        "version": "1.0",
        "algorithm": "Ed25519",
        "hash_algorithm": "SHA-256",
        "params_sha256": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
        "public_key_id": key_id,
        "signed_at": datetime.now(timezone.utc).isoformat(),
        "metadata": metadata or {},
    }

    Path(manifest_path).parent.mkdir(parents=True, exist_ok=True)
    Path(manifest_path).write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    return manifest


def verify_params(
    params_path: str,
    public_key_path: str,
    manifest_path: str,
) -> tuple[bool, str]:
    """
    Verify the integrity and authenticity of model parameters.

    Recomputes canonical bytes and SHA-256, checks the digest against the manifest,
    then verifies the Ed25519 signature against the supplied public key.
    Never raises on a bad signature — all failures are returned as (False, reason).

    Args:
        params_path: Path to the params JSON file.
        public_key_path: Path to the trusted public key PEM file.
        manifest_path: Path to the signature manifest JSON.

    Returns:
        (True, "OK") on success, or (False, "<reason>") on any failure.
    """
    try:
        params = json.loads(Path(params_path).read_text(encoding="utf-8"))
        manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))

        canon = canonical_bytes(params)
        digest = hashlib.sha256(canon).hexdigest()

        if digest != manifest["params_sha256"]:
            return False, (
                f"digest mismatch: computed {digest[:16]}… "
                f"expected {manifest['params_sha256'][:16]}…"
            )

        public_key = serialization.load_pem_public_key(
            Path(public_key_path).read_bytes()
        )
        sig_bytes = base64.b64decode(manifest["signature"])
        public_key.verify(sig_bytes, canon)

        return True, "OK"

    except InvalidSignature:
        return False, "invalid signature: Ed25519 verification failed"
    except (KeyError, json.JSONDecodeError) as exc:
        return False, f"malformed manifest: {exc}"
    except FileNotFoundError as exc:
        return False, f"file not found: {exc}"


def public_key_id(public_key_path: str) -> str:
    """
    Return a short fingerprint for a public key.

    Fingerprint = first 16 hex chars of SHA-256 of the key's raw bytes.
    Used to identify which key signed a manifest without exposing the full key.

    Args:
        public_key_path: Path to the public key PEM file.

    Returns:
        16-character lowercase hex string.
    """
    public_key = serialization.load_pem_public_key(
        Path(public_key_path).read_bytes()
    )
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]
