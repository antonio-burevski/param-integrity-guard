# param-integrity-guard

Cryptographic integrity protection for trained ML model parameters, using Ed25519 digital signatures.

The tool signs a model's learned parameters and verifies that signature before the model is loaded. If the parameters were tampered with -- a poisoning attack -- the check fails and the model is rejected.

> Applied Cryptography course project. The signing/verification core is designed to plug into a larger ML evaluation system later.

## Requirements

- Python 3.10+
- `pip` and a virtual environment

Dependencies (installed below): `cryptography`, `numpy`.

## Setup

```bash
git clone <your-repo-url> param-integrity-guard
cd param-integrity-guard

python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

pip install -r requirements.txt
```

## Quick start

```bash
python3 demo.py
```

This runs four scenarios and prints `[PASS]` or `[FAIL]` for each:

1. **Clean flow** - train, sign, verify (PASS), run inference.
2. **Tampering** - one weight is altered; verification fails and the model is rejected. The demo also runs the tampered model so you can see the accuracy collapse, not just a hash mismatch.
3. **Forgery attempt** - trying to produce a valid signature without the private key fails.
4. **Key substitution** - an attacker re-signs tampered params with their own key. It verifies against the attacker's key but fails against the pinned trusted key, showing why signatures need a trust anchor.

You can run `demo.py` as many times as you want; it resets state between runs.

## Running manually

If you want to drive things step by step:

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

Step 3 prints `True OK` on intact parameters. Edit a number in `params/model.json` and re-run -- it'll print `False` with the reason.

## Project layout

```
param-integrity-guard/
├── train_model.py        # trains a toy logistic-regression model, saves params
├── integrity.py          # core: keygen, canonical serialization, sign, verify
├── demo.py               # runs the four scenarios with PASS/FAIL output
├── requirements.txt
├── .gitignore
├── params/
│   ├── model.json        # the trained parameters (the asset being protected)
│   └── model.sig.json    # detached signature manifest
└── keys/
    ├── private.pem       # signing key -- gitignored, never commit
    └── public.pem        # verification key -- distributed with the model
```

## Integrating into a larger system

`integrity.py` is the reusable part. Wherever a system loads model parameters, call the verifier first and refuse to proceed on failure:

```python
import integrity

ok, msg = integrity.verify_params(
    "params/model.json",
    "keys/public.pem",          # a pinned, trusted public key
    "params/model.sig.json",
)
if not ok:
    raise SystemExit(f"Refusing to load model: integrity check failed ({msg})")

# safe to load parameters and run inference
```

One thing to keep in mind: the `public.pem` you verify against needs to be a pinned, trusted key shipped through a separate channel from the parameters. Scenario 4 in the demo shows why this matters.

## Troubleshooting

- **`ModuleNotFoundError: cryptography`** -- activate the venv and re-run `pip install -r requirements.txt`.
- **Verification fails on a clean model** -- make sure `params/model.json` wasn't reformatted by your editor. Canonical serialization is whitespace/key-order independent, but any numeric change (even floating point precision) will change the hash. Re-sign after any legitimate change.
- **No colors in output** -- expected when piping to a file or a non-TTY terminal. PASS/FAIL still print as plain text.

## How it works

See [DOCUMENTATION.md](DOCUMENTATION.md) for the threat model, the cryptographic design (canonical serialization, hashing vs. signing, the manifest), and why this protects integrity/authenticity rather than confidentiality.
