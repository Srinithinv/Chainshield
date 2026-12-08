"""Reproducible synthetic/documented package-reputation dataset & model training/evaluation."""

import json
from pathlib import Path
import random
import joblib
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

from app.config import settings
from app.modules.ml_anomaly.features import FEATURE_ORDER, compute_rule_baseline_score


MODEL_VERSION = "chainshield-ml-v1.0"
RANDOM_SEED = 42


def generate_documented_dataset(seed: int = RANDOM_SEED) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict]:
    """
    Generate a deterministic, documented synthetic benchmark dataset modeled on
    supply-chain anomaly patterns (typosquatting, dependency confusion, install hooks,
    metadata gaps) with package-family group IDs to prevent train/test leakage.
    """
    rng = random.Random(seed)
    rows: list[list[float]] = []
    labels: list[int] = []
    groups: list[str] = []

    # 155 benign package records across 31 families
    for fam in range(31):
        for _ in range(5):
            typo = rng.choice([0.0, 0.0, 0.0, round(rng.uniform(0.0, 0.35), 3)])
            ver_jump = rng.choice([0.0, 0.0, 0.0, 0.35])
            install_script = 1.0 if rng.random() < 0.06 else 0.0
            age = round(rng.uniform(180.0, 2600.0), 1)
            burst = round(rng.uniform(0.02, 0.25), 3)
            maintainers = float(rng.randint(2, 12))
            incons = round(rng.choice([0.0, 0.0, 0.2, 0.3]), 3)
            adv = round(rng.choice([0.0, 0.0, 0.2, 0.4]), 3)
            rows.append([typo, ver_jump, install_script, age, burst, maintainers, incons, adv])
            labels.append(0)
            groups.append(f"benign-fam-{fam}")

    # 85 suspicious/malicious-pattern records across 17 families
    for fam in range(17):
        pattern = fam % 3
        for _ in range(5):
            if pattern == 0:
                # Typosquatting + young package + install script
                typo = round(rng.uniform(0.78, 0.96), 3)
                ver_jump = round(rng.choice([0.0, 0.35]), 3)
                install_script = 1.0 if rng.random() < 0.8 else 0.0
                age = round(rng.uniform(1.0, 40.0), 1)
                burst = round(rng.uniform(0.45, 0.95), 3)
                maintainers = 1.0
                incons = round(rng.uniform(0.3, 0.8), 3)
            elif pattern == 1:
                # Dependency confusion (high 99.x major version + single maintainer)
                typo = round(rng.uniform(0.0, 0.5), 3)
                ver_jump = round(rng.choice([0.75, 1.0]), 3)
                install_script = 1.0 if rng.random() < 0.7 else 0.0
                age = round(rng.uniform(1.0, 25.0), 1)
                burst = round(rng.uniform(0.5, 1.0), 3)
                maintainers = 1.0
                incons = round(rng.uniform(0.4, 0.9), 3)
            else:
                # Compromised/burst takeover pattern
                typo = round(rng.uniform(0.0, 0.4), 3)
                ver_jump = round(rng.choice([0.0, 0.75]), 3)
                install_script = 1.0
                age = round(rng.uniform(5.0, 120.0), 1)
                burst = round(rng.uniform(0.65, 1.0), 3)
                maintainers = float(rng.choice([1, 1, 2]))
                incons = round(rng.uniform(0.5, 1.0), 3)
            adv = round(rng.choice([0.0, 0.2]), 3)
            rows.append([typo, ver_jump, install_script, age, burst, maintainers, incons, adv])
            labels.append(1)
            groups.append(f"suspicious-fam-{fam}")

    X = np.array(rows, dtype=float)
    y = np.array(labels, dtype=int)
    g = np.array(groups)
    metadata = {
        "dataset_name": "chainshield-synthetic-pkg-reputation-v1",
        "license": "Project-internal synthetic research benchmark (CC0-1.0)",
        "total_samples": int(len(y)),
        "positive_samples": int(y.sum()),
        "negative_samples": int((1 - y).sum()),
        "positive_ratio": round(float(y.mean()), 3),
        "split_strategy": "GroupShuffleSplit (70% train / 30% test by package family, zero leakage)",
        "random_seed": seed,
        "features": list(FEATURE_ORDER),
        "limitations": (
            "Trained on synthetic supply-chain attack patterns rather than proprietary malicious "
            "registry tarballs. Outputs are advisory signals requiring human review, never proof."
        ),
    }
    return X, y, g, metadata


def _eval_binary_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float = 0.5) -> dict:
    y_pred = (y_prob >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    return {
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def _artifacts_dir() -> Path:
    d = settings.data_dir / "ml_artifacts"
    d.mkdir(parents=True, exist_ok=True)
    return d


def train_and_evaluate_models(force_retrain: bool = False) -> tuple[dict, dict]:
    """Train Rule, LogisticRegression, RandomForest, and IsolationForest baselines."""
    art_dir = _artifacts_dir()
    bundle_path = art_dir / "model_bundle.joblib"
    report_path = art_dir / "evaluation_report.json"

    if not force_retrain and bundle_path.exists() and report_path.exists():
        bundle = joblib.load(bundle_path)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        return bundle, report

    X, y, groups, dataset_meta = generate_documented_dataset(seed=RANDOM_SEED)
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.30, random_state=RANDOM_SEED)
    train_idx, test_idx = next(splitter.split(X, y, groups))

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # 1. Rule-based baseline
    rule_probs_test = np.array(
        [
            compute_rule_baseline_score(dict(zip(FEATURE_ORDER, row)))[0]
            for row in X_test
        ]
    )

    # 2. Interpretable Logistic Regression
    lr = LogisticRegression(random_state=RANDOM_SEED, max_iter=500)
    lr.fit(X_train_scaled, y_train)
    lr_probs_test = lr.predict_proba(X_test_scaled)[:, 1]

    # 3. Random Forest
    rf = RandomForestClassifier(
        n_estimators=60, max_depth=6, random_state=RANDOM_SEED
    )
    rf.fit(X_train, y_train)
    rf_probs_test = rf.predict_proba(X_test)[:, 1]

    # 4. Unsupervised Isolation Forest (fit only on benign/train samples)
    X_train_benign = X_train_scaled[y_train == 0]
    iso = IsolationForest(contamination=0.15, random_state=RANDOM_SEED)
    iso.fit(X_train_benign)
    raw_anom = -iso.decision_function(X_test_scaled)
    # Min-max scale decision scores into [0, 1] using train benign percentiles
    train_scores = -iso.decision_function(X_train_scaled)
    lo, hi = float(np.percentile(train_scores, 5)), float(np.percentile(train_scores, 95))
    span = (hi - lo) if (hi - lo) > 1e-6 else 1.0
    iso_probs_test = np.clip((raw_anom - lo) / span, 0.0, 1.0)

    report = {
        "model_version": MODEL_VERSION,
        "dataset": {
            **dataset_meta,
            "train_samples": int(len(y_train)),
            "test_samples": int(len(y_test)),
        },
        "models": {
            "rule_baseline": _eval_binary_metrics(y_test, rule_probs_test, threshold=0.40),
            "logistic_regression": _eval_binary_metrics(y_test, lr_probs_test, threshold=0.50),
            "random_forest": _eval_binary_metrics(y_test, rf_probs_test, threshold=0.50),
            "isolation_forest": _eval_binary_metrics(y_test, iso_probs_test, threshold=0.55),
        },
        "logistic_coefficients": {
            feat: round(float(coef), 4)
            for feat, coef in zip(FEATURE_ORDER, lr.coef_[0])
        },
        "random_forest_importances": {
            feat: round(float(imp), 4)
            for feat, imp in zip(FEATURE_ORDER, rf.feature_importances_)
        },
    }

    bundle = {
        "model_version": MODEL_VERSION,
        "scaler": scaler,
        "logistic_regression": lr,
        "random_forest": rf,
        "isolation_forest": iso,
        "iso_lo": lo,
        "iso_span": span,
    }
    joblib.dump(bundle, bundle_path)
    report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return bundle, report
