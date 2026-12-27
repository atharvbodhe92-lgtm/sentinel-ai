import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

ARTIFACT_DIR = Path(__file__).parent
MODEL_PATH = ARTIFACT_DIR / "model.joblib"
METRICS_PATH = ARTIFACT_DIR / "metrics.json"

# Features: [req_count, auth_fails_401_403, not_found_404, flood_errs_429_5xx, error_ratio, avg_severity]
LABELS = ["NORMAL", "SSH_BRUTE_FORCE", "DDOS_FLOOD", "DIRB_SCAN"]


def build_labeled_dataset(n_per_class: int = 1200, seed: int = 42) -> tuple[np.ndarray, np.ndarray]:
    rng = np.random.default_rng(seed)
    X_parts, y_parts = [], []

    # 0: NORMAL traffic (includes occasional typos / 404s / 1-2 failed logins)
    req = rng.integers(1, 18, size=n_per_class)
    auth = rng.choice([0, 1, 2], size=n_per_class, p=[0.88, 0.10, 0.02])
    nf = rng.choice([0, 1, 2], size=n_per_class, p=[0.85, 0.12, 0.03])
    flood = rng.choice([0, 1], size=n_per_class, p=[0.96, 0.04])
    err_ratio = np.clip((auth + nf + flood) / req, 0.0, 0.35)
    sev = rng.uniform(0.0, 0.45, size=n_per_class)
    X_parts.append(np.column_stack([req, auth, nf, flood, err_ratio, sev]))
    y_parts.append(np.zeros(n_per_class, dtype=int))

    # 1: SSH_BRUTE_FORCE / Login Brute-Force
    req = rng.integers(5, 45, size=n_per_class)
    auth = np.minimum(req, rng.integers(4, 40, size=n_per_class))
    nf = rng.choice([0, 1], size=n_per_class, p=[0.92, 0.08])
    flood = rng.choice([0, 1], size=n_per_class, p=[0.95, 0.05])
    err_ratio = np.clip((auth + nf + flood) / req, 0.55, 1.0)
    sev = rng.uniform(1.6, 2.3, size=n_per_class)
    X_parts.append(np.column_stack([req, auth, nf, flood, err_ratio, sev]))
    y_parts.append(np.ones(n_per_class, dtype=int))

    # 2: DDOS_FLOOD
    req = rng.integers(10, 120, size=n_per_class)
    auth = rng.choice([0, 1, 2], size=n_per_class, p=[0.85, 0.10, 0.05])
    nf = rng.choice([0, 1, 2], size=n_per_class, p=[0.85, 0.10, 0.05])
    flood = np.minimum(req, rng.integers(5, 100, size=n_per_class))
    err_ratio = np.clip((auth + nf + flood) / req, 0.50, 1.0)
    sev = rng.uniform(2.2, 3.0, size=n_per_class)
    X_parts.append(np.column_stack([req, auth, nf, flood, err_ratio, sev]))
    y_parts.append(np.full(n_per_class, 2, dtype=int))

    # 3: DIRB_SCAN (Directory enumeration — heavy 404s)
    req = rng.integers(8, 80, size=n_per_class)
    auth = rng.choice([0, 1, 2], size=n_per_class, p=[0.85, 0.10, 0.05])
    nf = np.minimum(req, rng.integers(6, 70, size=n_per_class))
    flood = rng.choice([0, 1], size=n_per_class, p=[0.95, 0.05])
    err_ratio = np.clip((auth + nf + flood) / req, 0.60, 1.0)
    sev = rng.uniform(1.5, 2.2, size=n_per_class)
    X_parts.append(np.column_stack([req, auth, nf, flood, err_ratio, sev]))
    y_parts.append(np.full(n_per_class, 3, dtype=int))

    return np.vstack(X_parts), np.concatenate(y_parts)


def train_and_evaluate() -> dict:
    X, y = build_labeled_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    # 1. Supervised Classifier (Zero hardcoded rules)
    clf = RandomForestClassifier(n_estimators=150, max_depth=10, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)

    # 2. Unsupervised Zero-Day Detector (trained ONLY on NORMAL traffic)
    X_normal_train = X_train[y_train == 0]
    iso = IsolationForest(n_estimators=120, contamination=0.015, random_state=42)
    iso.fit(X_normal_train)

    # Evaluate on held-out test set
    y_pred = clf.predict(X_test)
    y_true_bin = (y_test != 0).astype(int)
    y_pred_bin = (y_pred != 0).astype(int)

    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin).ravel()
    fpr = round(float(fp / (fp + tn)), 4)

    metrics = {
        "dataset_samples": int(len(X)),
        "test_samples": int(len(X_test)),
        "precision": round(float(precision_score(y_true_bin, y_pred_bin)), 4),
        "recall": round(float(recall_score(y_true_bin, y_pred_bin)), 4),
        "f1_score": round(float(f1_score(y_true_bin, y_pred_bin)), 4),
        "false_positive_rate": fpr,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }

    joblib.dump({"classifier": clf, "isolation_forest": iso, "labels": LABELS}, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2))

    print("\n=== SentinelAI Hybrid ML Evaluation (Held-Out Test Set) ===")
    print(classification_report(y_test, y_pred, target_names=LABELS, digits=4))
    print(f"Binary Precision : {metrics['precision']}")
    print(f"Binary Recall    : {metrics['recall']}")
    print(f"Binary F1-Score  : {metrics['f1_score']}")
    print(f"False Positive Rate (FPR): {metrics['false_positive_rate']}")
    print(f"Saved model -> {MODEL_PATH} | metrics -> {METRICS_PATH}\n")
    return metrics


if __name__ == "__main__":
    train_and_evaluate()