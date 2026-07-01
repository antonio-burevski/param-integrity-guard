"""
Demonstrates four integrity scenarios for param-integrity-guard.

  1. Clean flow              — sign then verify untouched params     → PASS
  2. Tampering / poisoning   — flip a weight, re-verify              → FAIL (detected)
  3. Signature forgery       — sign with a different key, verify original pubkey → FAIL
  4. Key-substitution attack — attacker re-signs with own key        → PASS (attacker key)
                                                                     → FAIL (pinned key)

Run: python3 demo.py
"""

import json
import shutil
import sys
from pathlib import Path

import numpy as np

import integrity
from train_model import N_FEATURES, SEED, train, predict

# ── File paths ────────────────────────────────────────────────────────────────

PARAMS_PATH = "params/model.json"
MANIFEST_PATH = "params/model.sig.json"
KEYS_DIR = "keys"
PRIVATE_KEY = "keys/private.pem"
PUBLIC_KEY = "keys/public.pem"
ATTACKER_DIR = "keys/attacker"
ATTACKER_MANIFEST = "params/model.attacker.sig.json"

# ── ANSI helpers (degrade gracefully when not a TTY) ─────────────────────────

_TTY = sys.stdout.isatty()


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _TTY else text


def green(t: str) -> str: return _c("32", t)
def red(t: str) -> str:   return _c("31", t)
def bold(t: str) -> str:  return _c("1",  t)


def pass_tag() -> str: return green("[PASS]")
def fail_tag() -> str: return red("[FAIL]")


def header(title: str) -> None:
    print()
    print(bold("=" * 62))
    print(bold(f"  {title}"))
    print(bold("=" * 62))


def verify_line(label: str, ok: bool, reason: str) -> None:
    """Print the raw verification result (True/False)."""
    verdict = "PASS" if ok else "FAIL"
    print(f"  {label} → {verdict}: {reason}")


def scenario_line(description: str, passed: bool) -> None:
    """Print whether the scenario's expected outcome was met."""
    print(f"  Scenario outcome [{description}]: {pass_tag() if passed else fail_tag()}")


# ── Shared training data (deterministic) ─────────────────────────────────────

def _dataset() -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(SEED)
    X = np.vstack([
        rng.normal(0.0, 1.0, (100, N_FEATURES)),
        rng.normal(2.0, 1.0, (100, N_FEATURES)),
    ])
    y = np.array([0] * 100 + [1] * 100, dtype=int)
    return X, y


def _accuracy(params: dict, X: np.ndarray, y: np.ndarray) -> float:
    return float((predict(params, X) == y).mean())


# ── Demo setup — always start from clean state ────────────────────────────────

def setup() -> None:
    """Reset all generated artifacts so the demo is fully idempotent."""
    for p in [PARAMS_PATH, MANIFEST_PATH, ATTACKER_MANIFEST]:
        Path(p).unlink(missing_ok=True)
    for d in [KEYS_DIR, ATTACKER_DIR]:
        if Path(d).exists():
            shutil.rmtree(d)

    # Train model
    rng = np.random.default_rng(SEED)
    X = np.vstack([
        rng.normal(0.0, 1.0, (100, N_FEATURES)),
        rng.normal(2.0, 1.0, (100, N_FEATURES)),
    ])
    y = np.array([0] * 100 + [1] * 100, dtype=float)
    weights, bias = train(X, y)
    params = {
        "weights": weights.tolist(),
        "bias": float(bias),
        "feature_names": [f"feature_{i}" for i in range(N_FEATURES)],
    }
    Path(PARAMS_PATH).parent.mkdir(parents=True, exist_ok=True)
    Path(PARAMS_PATH).write_text(json.dumps(params, indent=2), encoding="utf-8")

    # Generate trusted keypair
    integrity.generate_keypair(KEYS_DIR, force=True)

    print("  Setup complete: model trained, keys generated.")


# ── Scenario 1 ────────────────────────────────────────────────────────────────

def scenario_1() -> None:
    header("Scenario 1 — Clean flow  (expected: PASS)")

    meta = {"model_type": "logistic_regression", "n_params": N_FEATURES + 1}
    integrity.sign_params(PARAMS_PATH, PRIVATE_KEY, MANIFEST_PATH, metadata=meta)
    key_fp = integrity.public_key_id(PUBLIC_KEY)
    print(f"  Signed with key fingerprint: {key_fp}")

    ok, reason = integrity.verify_params(PARAMS_PATH, PUBLIC_KEY, MANIFEST_PATH)
    verify_line("verify_params()", ok, reason)
    scenario_line("expected PASS", ok)

    if ok:
        X, y = _dataset()
        acc = _accuracy(json.loads(Path(PARAMS_PATH).read_text()), X, y)
        print(f"  Model accuracy: {acc:.2%}")
        print("  → Integrity confirmed. Model is safe to use.")

    assert ok, "Scenario 1: expected PASS"


# ── Scenario 2 ────────────────────────────────────────────────────────────────

def scenario_2() -> None:
    header("Scenario 2 — Tampering / model poisoning  (expected: FAIL)")

    params = json.loads(Path(PARAMS_PATH).read_text())
    original_w0 = params["weights"][0]
    params["weights"][0] *= -3          # poison one weight
    Path(PARAMS_PATH).write_text(json.dumps(params, indent=2), encoding="utf-8")
    print(f"  Poisoned weights[0]: {original_w0:.6f} → {params['weights'][0]:.6f}")

    ok, reason = integrity.verify_params(PARAMS_PATH, PUBLIC_KEY, MANIFEST_PATH)
    verify_line("verify_params()", ok, reason)
    scenario_line("expected FAIL — tampering detected", not ok)

    X, y = _dataset()
    tampered_acc = _accuracy(params, X, y)
    print(f"  Accuracy with tampered params: {tampered_acc:.2%}  ← consequence of poisoning")
    print("  → Loader refuses model. Poisoning detected before use.")

    assert not ok, "Scenario 2: expected FAIL (tamper detected)"


# ── Scenario 3 ────────────────────────────────────────────────────────────────

def scenario_3() -> None:
    header("Scenario 3 — Signature forgery attempt  (expected: FAIL)")

    # Attacker generates their own keypair and signs the tampered params
    integrity.generate_keypair(ATTACKER_DIR, force=True)
    integrity.sign_params(PARAMS_PATH, f"{ATTACKER_DIR}/private.pem", ATTACKER_MANIFEST)
    print("  Attacker signed tampered params with a freshly generated key.")

    # Verify the attacker's manifest against the ORIGINAL trusted public key
    ok, reason = integrity.verify_params(PARAMS_PATH, PUBLIC_KEY, ATTACKER_MANIFEST)
    verify_line("verify_params() [attacker sig vs trusted pubkey]", ok, reason)
    scenario_line("expected FAIL — forgery detected", not ok)

    orig_fp = integrity.public_key_id(PUBLIC_KEY)
    atk_fp  = integrity.public_key_id(f"{ATTACKER_DIR}/public.pem")
    print(f"  Trusted key  : {orig_fp}")
    print(f"  Attacker key : {atk_fp}  ← different — forgery detected")
    print("  → Cannot forge an Ed25519 signature without the private key.")

    assert not ok, "Scenario 3: expected FAIL (forgery detected)"


# ── Scenario 4 ────────────────────────────────────────────────────────────────

def scenario_4() -> None:
    header("Scenario 4 — Key-substitution / trust-anchor attack")
    print("  Attacker re-signs tampered params with their own key and claims it is valid.")

    # Attacker's manifest was produced in scenario 3; reuse it here.

    # 4a — verify against ATTACKER's own public key → should PASS
    ok_atk, reason_atk = integrity.verify_params(
        PARAMS_PATH, f"{ATTACKER_DIR}/public.pem", ATTACKER_MANIFEST
    )
    verify_line("verify_params() [attacker sig vs attacker pubkey]", ok_atk, reason_atk)
    scenario_line("expected PASS (self-consistent)", ok_atk)

    # 4b — verify against ORIGINAL trusted/pinned public key → should FAIL
    ok_orig, reason_orig = integrity.verify_params(PARAMS_PATH, PUBLIC_KEY, ATTACKER_MANIFEST)
    verify_line("verify_params() [attacker sig vs pinned pubkey]", ok_orig, reason_orig)
    scenario_line("expected FAIL — key substitution detected", not ok_orig)

    print()
    print("  KEY TAKEAWAY:")
    print("  Signatures alone are not enough — you must pin/trust a specific public key.")
    print("  Without a trust anchor, an attacker can substitute their own key and re-sign.")

    assert ok_atk,   "Scenario 4a: expected PASS (attacker key validates attacker sig)"
    assert not ok_orig, "Scenario 4b: expected FAIL (attacker sig fails against pinned key)"


# ── Entry point ───────────────────────────────────────────────────────────────

def main() -> None:
    print(bold("param-integrity-guard — Ed25519 integrity demonstration"))
    print("Protects ML model parameters against tampering and model poisoning.\n")

    print(bold("[ Setup ]"))
    setup()

    scenario_1()
    scenario_2()
    scenario_3()
    scenario_4()

    header("All four scenarios completed successfully.")


if __name__ == "__main__":
    main()
