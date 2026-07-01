# param-integrity-guard

Cryptographic integrity protection for the **trained parameters** of a machine-learning model, using **Ed25519** digital signatures.

The tool signs a model's learned parameters and verifies that signature before the model is ever used. Any unauthorized change to the parameters — a data/model-poisoning attack — is detected and the tampered model is rejected.

> Applied Cryptography course project. Standalone demo now; the signing/verification core is reusable and is meant to later plug into a larger ML evaluation system.

---

## Requirements

- Python 3.10 or newer
- `pip` and a virtual environment (recommended)

Python dependencies (installed below): `cryptography`, `numpy`.

---

## Setup

```bash
git clone <your-repo-url> param-integrity-guard
cd param-integrity-guard

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

---

## Quick start

Run the full demonstration — this is what you show / screenshot for the report:

```bash
python3 demo.py
```

It executes four scenarios in order and prints `[PASS]` / `[FAIL]` for each:

1. **Clean flow** — train, sign, verify (PASS), use the model.
2. **Tampering** — one weight is altered; verification FAILS and the model is refused. You also see the model's accuracy collapse, so the consequence is visible, not just a hash mismatch.
3. **Forgery attempt** — trying to produce a valid signature without the private key FAILS.
4. **Key substitution** — an attacker re-signs the tampered params with *their own* key. Verification PASSES against the attacker's key but FAILS against the trusted (pinned) public key — showing that signatures need a trust anchor.

`demo.py` resets state between runs, so you can run it as many times as you like.

---

## Running the steps manually

If you want to drive the pieces yourself instead of the all-in-one demo:

```bash
# 1. Train the toy model -> params/model.json
python3 train_model.py

# 2. Generate a keypair + sign the parameters -> keys/, params/model.sig.json
python3 -c "import integrity; \
integrity.generate_keypair('keys'); \
integrity.sign_params('params/model.json', 'keys/private.pem', 'params/model.sig.json', \
                       {'model_type': 'logistic_regression'})"

# 3. Verify
python3 -c "import integrity; \
ok, msg = integrity.verify_params('params/model.json', 'keys/public.pem', 'params/model.sig.json'); \
print(ok, msg)"
```

Step 3 prints `True OK` on intact parameters. Edit a number in `params/model.json` and re-run step 3 — it will print `False` with the reason.

---

## Project layout

```
param-integrity-guard/
├── train_model.py        # trains a toy logistic-regression model, saves params
├── integrity.py          # CORE: keygen, canonical serialization, sign, verify
├── demo.py               # runs the four scenarios with PASS/FAIL output
├── requirements.txt
├── .gitignore
├── params/
│   ├── model.json        # the trained parameters (the asset being protected)
│   └── model.sig.json    # detached signature manifest
└── keys/
    ├── private.pem       # signing key — GITIGNORED, never commit
    └── public.pem        # verification key — distributed with the model
```

---

## Integrating into a larger system

`integrity.py` is the reusable part. Anywhere a bigger system loads model parameters or learned state, call the verifier first and refuse to proceed on failure:

```python
import integrity

ok, msg = integrity.verify_params(
    "params/model.json",
    "keys/public.pem",          # a PINNED, trusted public key
    "params/model.sig.json",
)
if not ok:
    raise SystemExit(f"Refusing to load model: integrity check failed ({msg})")

# ... safe to load parameters and run inference ...
```

The important detail: the `public.pem` you verify against must be a **pinned, trusted** key shipped through a separate channel from the parameters. Scenario 4 in the demo shows why.

---

## Troubleshooting

- **`ModuleNotFoundError: cryptography`** — activate the venv and re-run `pip install -r requirements.txt`.
- **Verification fails on a clean model** — make sure `params/model.json` was not reformatted by an editor; canonical serialization is whitespace/key-order independent, but changing a numeric value (even trailing precision) changes the hash. Re-sign after any legitimate change.
- **No colours in output** — expected when piping to a file or a non-TTY terminal; PASS/FAIL still print as plain text.

---

## How it works

See [`DOCUMENTATION.md`](DOCUMENTATION.md) for the threat model, the cryptographic design (canonical serialization, hashing vs. signing, the manifest), and why this protects **integrity/authenticity** rather than confidentiality.
