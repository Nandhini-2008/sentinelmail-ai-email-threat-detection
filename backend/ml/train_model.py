"""Train and evaluate the Scikit-learn TF-IDF + LogisticRegression phishing classifier."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import Pipeline

ML_DIR = Path(__file__).resolve().parent
BACKEND_DIR = ML_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from ml.dataset import get_labeled_dataset  # noqa: E402

MODEL_PATH = ML_DIR / "model.joblib"
METRICS_PATH = ML_DIR / "metrics.json"


def train_and_evaluate() -> dict:
    texts, labels = get_labeled_dataset()

    x_train, x_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )

    pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    stop_words="english",
                    ngram_range=(1, 2),
                    max_features=3000,
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    C=2.0,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    cv_f1_scores = cross_val_score(pipeline, x_train, y_train, cv=cv, scoring="f1")

    pipeline.fit(x_train, y_train)
    y_pred = pipeline.predict(x_test)
    y_prob = pipeline.predict_proba(x_test)[:, 1]

    cm = confusion_matrix(y_test, y_pred).tolist()
    report = classification_report(y_test, y_pred, target_names=["Benign", "Phishing"], output_dict=True)

    # Refit final artifact on full curated corpus after recording honest held-out test metrics
    final_pipeline = Pipeline(
        steps=[
            (
                "tfidf",
                TfidfVectorizer(
                    lowercase=True,
                    stop_words="english",
                    ngram_range=(1, 2),
                    max_features=3000,
                    sublinear_tf=True,
                ),
            ),
            (
                "clf",
                LogisticRegression(
                    C=2.0,
                    max_iter=1000,
                    class_weight="balanced",
                    random_state=42,
                ),
            ),
        ]
    )
    final_pipeline.fit(texts, labels)
    joblib.dump(final_pipeline, MODEL_PATH)

    metrics = {
        "model_name": "TF-IDF (1-2 ngrams) + LogisticRegression",
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "total_samples": len(texts),
        "benign_samples": labels.count(0),
        "malicious_samples": labels.count(1),
        "train_split_size": len(x_train),
        "test_split_size": len(x_test),
        "held_out_accuracy": round(float(accuracy_score(y_test, y_pred)), 4),
        "held_out_precision": round(float(precision_score(y_test, y_pred)), 4),
        "held_out_recall": round(float(recall_score(y_test, y_pred)), 4),
        "held_out_f1": round(float(f1_score(y_test, y_pred)), 4),
        "held_out_roc_auc": round(float(roc_auc_score(y_test, y_prob)), 4),
        "cv_5fold_f1_mean": round(float(cv_f1_scores.mean()), 4),
        "cv_5fold_f1_std": round(float(cv_f1_scores.std()), 4),
        "confusion_matrix": {
            "labels": ["Benign", "Phishing"],
            "matrix": cm,
        },
        "classification_report": report,
        "scope_note": (
            "Evaluated on a curated 180-sample starter corpus (80/20 stratified split + 5-fold CV). "
            "In production, this text classifier complements the deterministic header, URL, and attachment forensic engine."
        ),
    }

    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    result = train_and_evaluate()
    print(json.dumps(result, indent=2))
