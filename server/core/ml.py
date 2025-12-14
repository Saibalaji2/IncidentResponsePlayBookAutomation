# server/core/ml.py
"""
Simple ML model for prioritizing alerts and reducing false positives.

Model:
- DictVectorizer -> LogisticRegression
- Trained on analyst labels (true_positive / false_positive)

ML does NOT replace detectors. It adds probability scoring to improve triage.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Dict, Any, Tuple, Optional

from server.core.datastore import DataStore, utc_iso


def _extract_features(alert: Dict[str, Any]) -> Dict[str, Any]:
    ev = alert.get("evidence") or {}
    return {
        "alert_type": alert.get("alert_type") or "",
        "severity": alert.get("severity") or "",
        "host": alert.get("host") or "",
        "source": alert.get("source") or "",
        "image": ev.get("image") or "",
        "parent": ev.get("parent") or ev.get("parent_image") or "",
        "user": ev.get("user") or "",
        "src_ip": ev.get("src_ip") or "",
        "filename": ev.get("filename") or "",
        "command_line_has_encoded": " -enc " in (ev.get("command_line") or "").lower(),
        "path_is_temp_or_appdata": any(p in (ev.get("image") or "").lower() for p in ["\\appdata\\", "\\temp\\"]),
    }


def _ensure_sklearn():
    try:
        import sklearn  # noqa: F401
        from sklearn.feature_extraction import DictVectorizer  # noqa: F401
        from sklearn.linear_model import LogisticRegression  # noqa: F401
        from sklearn.pipeline import Pipeline  # noqa: F401
        import joblib  # noqa: F401
        return True, ""
    except Exception as e:
        return False, f"{e.__class__.__name__}: {e}"


def train_model(store: DataStore, model_path: Optional[str] = None) -> Dict[str, Any]:
    ok, _err = _ensure_sklearn()
    if not ok:
        store.set_ml_meta({"loaded": False, "reason": "sklearn_not_installed"})
        return {"ok": False, "reason": "sklearn_not_installed"}

    import joblib
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline

    labels = store.get_labels()
    snap = store.snapshot()
    alerts = snap.get("alerts") or []

    X, y = [], []
    for a in alerts:
        aid = a.get("id")
        lab = (labels.get(aid) or a.get("label") or "").lower()
        if lab not in ("true_positive", "false_positive"):
            continue
        X.append(_extract_features(a))
        y.append(1 if lab == "true_positive" else 0)

    if len(set(y)) < 2:
        store.set_ml_meta({"loaded": False, "reason": "need_both_classes", "samples_total": len(y), "samples_used": 0})
        return {"ok": False, "reason": "need_both_classes", "samples_total": len(y), "samples_used": 0}

    pipe = Pipeline(
        steps=[
            ("vec", DictVectorizer(sparse=True)),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
        ]
    )
    pipe.fit(X, y)

    server_dir = Path(__file__).resolve().parents[1]
    if model_path is None:
        model_path = os.getenv("SOAR_ML_MODEL_PATH", str(server_dir / "data" / "ml_model.joblib"))
    mp = Path(model_path)
    mp.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, mp)

    meta = store.set_ml_meta(
        {
            "trained_at": utc_iso(),
            "samples_total": len(y),
            "samples_used": len(y),
            "model_path": str(mp),
            "loaded": True,
            "reason": "",
        }
    )
    return {
        "ok": True,
        "trained_at": meta.get("trained_at"),
        "samples_total": meta.get("samples_total"),
        "samples_used": meta.get("samples_used"),
    }


def load_model(store: DataStore):
    ok, _ = _ensure_sklearn()
    if not ok:
        return None
    import joblib
    meta = store.ml_meta()
    mp = meta.get("model_path")
    if not mp or not Path(mp).exists():
        store.set_ml_meta({"loaded": False, "reason": "model_not_found"})
        return None
    try:
        model = joblib.load(mp)
        store.set_ml_meta({"loaded": True, "reason": ""})
        return model
    except Exception:
        store.set_ml_meta({"loaded": False, "reason": "model_load_failed"})
        return None


def predict_tp_probability(store: DataStore, model, alert: Dict[str, Any]) -> Tuple[float, str]:
    """
    Returns (probability_true_positive, decision_string)
    decision_string:
      - "allowed" (tp prob >= threshold)
      - "suppressed_by_ml" (tp prob < threshold)   [we only store this, not auto-suppress]
    """
    if model is None:
        return 0.5, ""
    settings = store.settings()
    thr = float(settings.get("ml_threshold", 0.65))
    feats = _extract_features(alert)
    try:
        proba = float(model.predict_proba([feats])[0][1])
    except Exception:
        return 0.5, ""
    decision = "allowed" if proba >= thr else "suppressed_by_ml"
    return proba, decision
