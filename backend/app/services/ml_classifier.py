import json
from pathlib import Path
import joblib
import numpy as np

ML_DIR = Path(__file__).resolve().parent.parent.parent / "ml"
MODEL_PATH = ML_DIR / "model.joblib"
METRICS_PATH = ML_DIR / "metrics.json"

_cached_pipeline = None
_cached_metrics: dict | None = None


def get_model_metrics() -> dict:
    """Return evaluation metrics for the trained Scikit-learn model."""
    global _cached_metrics
    if _cached_metrics is not None:
        return _cached_metrics
    if METRICS_PATH.exists():
        _cached_metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))
        return _cached_metrics
    return {
        "available": False,
        "message": "ML model metrics not found. Run backend/ml/train_model.py to train and evaluate.",
    }


def _load_pipeline():
    global _cached_pipeline
    if _cached_pipeline is not None:
        return _cached_pipeline
    if not MODEL_PATH.exists():
        return None
    _cached_pipeline = joblib.load(MODEL_PATH)
    return _cached_pipeline


def predict_email_text(subject: str | None, body_text: str | None) -> dict:
    """Evaluate email subject + body using the trained Scikit-learn TF-IDF + LogisticRegression model."""
    combined = f"{subject or ''}\n{body_text or ''}".strip()
    if not combined:
        return {
            "available": False,
            "probability": None,
            "top_phishing_terms": [],
            "top_benign_terms": [],
            "model_name": None,
            "note": "No textual content available for ML text classification.",
        }

    pipeline = _load_pipeline()
    if pipeline is None:
        return {
            "available": False,
            "probability": None,
            "top_phishing_terms": [],
            "top_benign_terms": [],
            "model_name": None,
            "note": "Trained ML artifact not found; scoring relies solely on heuristic rules.",
        }

    prob = float(pipeline.predict_proba([combined])[0][1])

    tfidf = pipeline.named_steps["tfidf"]
    clf = pipeline.named_steps["clf"]
    vec = tfidf.transform([combined])
    feature_names = tfidf.get_feature_names_out()
    coefs = clf.coef_[0]

    nonzero_idx = vec.nonzero()[1]
    contributions = []
    for idx in nonzero_idx:
        val = float(vec[0, idx]) * float(coefs[idx])
        contributions.append((feature_names[idx], val))

    contributions.sort(key=lambda item: item[1], reverse=True)
    top_phishing = [
        {"term": term, "contribution": round(float(val), 4)}
        for term, val in contributions[:5]
        if val > 0
    ]
    top_benign = [
        {"term": term, "contribution": round(float(val), 4)}
        for term, val in reversed(contributions[-5:])
        if val < 0
    ]

    metrics = get_model_metrics()
    return {
        "available": True,
        "probability": round(prob, 4),
        "top_phishing_terms": top_phishing,
        "top_benign_terms": top_benign,
        "model_name": metrics.get("model_name", "TF-IDF + LogisticRegression"),
        "held_out_f1": metrics.get("held_out_f1"),
        "scope_note": metrics.get("scope_note"),
    }


def combine_scores(heuristic_score: int, ml_result: dict) -> tuple[int, list[dict]]:
    """Combine explainable heuristic score with ML text classifier probability transparently."""
    extra_reasons: list[dict] = []
    if not ml_result.get("available") or ml_result.get("probability") is None:
        return heuristic_score, extra_reasons

    prob = float(ml_result["probability"])
    ml_score = round(prob * 100)

    if heuristic_score >= 65:
        combined = max(heuristic_score, round(0.75 * heuristic_score + 0.25 * ml_score))
    else:
        combined = round(0.70 * heuristic_score + 0.30 * ml_score)
    combined = max(0, min(100, combined))

    top_terms = ", ".join(item["term"] for item in ml_result.get("top_phishing_terms", [])[:4])
    if prob >= 0.70:
        extra_reasons.append(
            {
                "category": "AI/ML Text Classifier",
                "severity": "HIGH" if prob >= 0.85 else "MEDIUM",
                "points": round(0.30 * ml_score),
                "title": f"ML Model Flagged Phishing Language ({round(prob * 100, 1)}%)",
                "detail": (
                    f"Trained {ml_result.get('model_name')} scored the message body/subject at "
                    f"{round(prob * 100, 1)}% phishing probability (held-out F1={ml_result.get('held_out_f1')})."
                ),
                "evidence": f"Top contributing n-grams: {top_terms}" if top_terms else None,
            }
        )
    elif prob >= 0.45 and heuristic_score >= 20:
        extra_reasons.append(
            {
                "category": "AI/ML Text Classifier",
                "severity": "LOW",
                "points": round(0.30 * ml_score),
                "title": f"ML Model Moderate Risk Signal ({round(prob * 100, 1)}%)",
                "detail": (
                    f"Trained {ml_result.get('model_name')} assigned {round(prob * 100, 1)}% phishing probability."
                ),
                "evidence": f"Top contributing n-grams: {top_terms}" if top_terms else None,
            }
        )

    return combined, extra_reasons
