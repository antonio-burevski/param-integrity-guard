"""
Trains a tiny logistic regression classifier on a synthetic 2-class dataset
and saves the learned parameters to params/model.json.

Run directly to (re)train: python3 train_model.py
"""

import json
from pathlib import Path

import numpy as np

SEED = 42
N_SAMPLES = 200
N_FEATURES = 4
FEATURE_NAMES = [f"feature_{i}" for i in range(N_FEATURES)]
PARAMS_PATH = "params/model.json"


def _sigmoid(z: np.ndarray) -> np.ndarray:
    return 1.0 / (1.0 + np.exp(-np.clip(z, -500, 500)))


def train(X: np.ndarray, y: np.ndarray, lr: float = 0.1, epochs: int = 500) -> tuple[np.ndarray, float]:
    """
    Fit logistic regression via batch gradient descent.

    Args:
        X: Feature matrix (n_samples, n_features).
        y: Binary labels (0 or 1), shape (n_samples,).
        lr: Learning rate.
        epochs: Number of full-batch gradient steps.

    Returns:
        (weights, bias) as a numpy array and float.
    """
    n = X.shape[0]
    weights = np.zeros(X.shape[1])
    bias = 0.0
    for _ in range(epochs):
        error = _sigmoid(X @ weights + bias) - y
        weights -= lr * (X.T @ error) / n
        bias -= lr * error.mean()
    return weights, bias


def predict(params: dict, X: np.ndarray) -> np.ndarray:
    """
    Return binary class predictions (0 or 1) for feature matrix X.

    Args:
        params: Dict with "weights" (list) and "bias" (float).
        X: Feature matrix (n_samples, n_features).

    Returns:
        Integer array of predicted class labels.
    """
    weights = np.array(params["weights"])
    bias = float(params["bias"])
    return (_sigmoid(X @ weights + bias) >= 0.5).astype(int)


def main() -> None:
    rng = np.random.default_rng(SEED)
    # Class 0 centred at origin; class 1 centred at (2, 2, 2, 2) — linearly separable
    X = np.vstack([
        rng.normal(0.0, 1.0, (N_SAMPLES // 2, N_FEATURES)),
        rng.normal(2.0, 1.0, (N_SAMPLES // 2, N_FEATURES)),
    ])
    y = np.array([0] * (N_SAMPLES // 2) + [1] * (N_SAMPLES // 2), dtype=float)

    weights, bias = train(X, y)
    params = {"weights": weights.tolist(), "bias": float(bias), "feature_names": FEATURE_NAMES}

    preds = predict(params, X)
    print(f"Training accuracy: {(preds == y.astype(int)).mean():.2%}")

    Path(PARAMS_PATH).parent.mkdir(parents=True, exist_ok=True)
    Path(PARAMS_PATH).write_text(json.dumps(params, indent=2), encoding="utf-8")
    print(f"Saved parameters → {PARAMS_PATH}")


if __name__ == "__main__":
    main()
