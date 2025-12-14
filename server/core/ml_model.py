from __future__ import annotations

import os
import time
from typing import Any, Dict, List, Optional, Tuple

# Safe import: if sklearn isn't installed, server still runs
try:
    import joblib
    import numpy as np
    from sklearn.feature_extraction import DictVectorizer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
except Exception:  # pragma: no cover
    joblib = None
    np = None
    DictVectorizer = None
    LogisticRegression = None
    Pipeline = None


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime())


SUSP_PATH_TOKENS = ["\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\"]
LOLBINS = ["powershell", "cmd.exe", "rundll32", "regsvr32", "mshta", "wscript", "cscript", "bitsadmin", "certutil"]


def extract_features(alert: Dict[str, Any]) -> Dict[str, Any]:
    """
    Convert an alert into ML features (flat dict).
    Works with your stored alert format.
    """
    ev = alert.get("evidence", {}) or {}
    alert_type = str(alert.get("alert_type") or alert.get("type") or "")
    severity = str(alert.get("severity") or "medium").lower()
    host = str(alert.get("host") or "")

    image = str(ev.get("image") or ev.get("process_path") or "").lower()
    cmd = str(ev.get("command_line") or "").lower()
    parent = str(ev.get("parent_image") or "").lower()
    user = str(ev.get("user") or ev.get("username") or "").lower()
    ip = str(ev.get("src_ip") or ev.get("ip") or "").strip()

    feats: Dict[str, Any] = {
        "alert_type": alert_type,
        "severity": severity,
        "host": host,
        "has_ip": 1 if ip else 0,
        "user_is_system": 1 if user == "system" else 0,
        "cmd_len": len(cmd),
        "path_len": len(image),
        "parent_office": 1 if (parent.endswith("\\winword.exe") or parent.endswith("\\excel.exe")) else 0,
        "path_susp": 1 if any(t in image for t in SUSP_PATH_TOKENS) else 0,
        "cmd_has_lolbin": 1 if any(t in cmd for t in LOLBINS) else 0,
        "cmd_has_encoded": 1 if ("-enc" in cmd or "encodedcommand" in cmd) else 0,
    }

    # brute force count (if present)
    try:
        failures = int(ev.get("failures", 0) or 0)
    except Exception:
        failures = 0
    feats["bf_failures"] = failures
    feats["bf_success_after_fail"] = 1 if ev.get("success_after_fail") is True else 0

    return feats


def _label_to_y(label: str) -> Optional[int]:
    """
    Binary classifier:
      1 = true positive (actionable)
      0 = false positive / benign / duplicate
    """
    if not label:
        return None
    l = label.strip().lower()
    if l == "true_positive":
        return 1
    if l in ("false_positive", "benign", "duplicate"):
        return 0
    return None


class MLModel:
    """
    Wraps sklearn pipeline and persistence.
    """
    def __init__(self, model_path: str):
        self.model_path = model_path
        self.pipeline = None  # type: ignore
        self.info: Dict[str, Any] = {"loaded": False}

    def available(self) -> bool:
        return (joblib is not None) and (Pipeline is not None)

    def load_if_exists(self) -> bool:
        if not self.available():
            self.info = {"loaded": False, "reason": "sklearn_not_installed"}
            return False
        if not os.path.exists(self.model_path):
            self.info = {"loaded": False, "reason": "model_not_found"}
            return False
        try:
            obj = joblib.load(self.model_path)
            self.pipeline = obj.get("pipeline")
            self.info = obj.get("info", {})
            self.info["loaded"] = True
            return True
        except Exception as e:
            self.pipeline = None
            self.info = {"loaded": False, "reason": f"load_failed:{type(e).__name__}"}
            return False

    def train_from_samples(self, labeled_samples: List[Dict[str, Any]]) -> Dict[str, Any]:
        if not self.available():
            return {"ok": False, "reason": "sklearn_not_installed"}

        X: List[Dict[str, Any]] = []
        y: List[int] = []

        for s in labeled_samples:
            lab = s.get("label")
            yy = _label_to_y(str(lab) if lab is not None else "")
            if yy is None:
                continue

            # We stored evidence + metadata in labeled_samples
            alert_like = {
                "alert_type": s.get("alert_type"),
                "severity": s.get("severity"),
                "host": s.get("host"),
                "evidence": s.get("evidence", {}),
            }
            X.append(extract_features(alert_like))
            y.append(yy)

        if len(set(y)) < 2:
            return {"ok": False, "reason": "need_both_classes", "samples_used": len(y)}

        # Simple, strong baseline for tabular: LogisticRegression + DictVectorizer
        pipeline = Pipeline(steps=[
            ("vec", DictVectorizer(sparse=True)),
            ("clf", LogisticRegression(max_iter=200, class_weight="balanced")),
        ])

        pipeline.fit(X, y)

        info = {
            "trained_at": _now_iso(),
            "samples_total": len(labeled_samples),
            "samples_used": len(y),
            "classes": {"0": "non_actionable", "1": "true_positive"},
        }

        # Save
        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        joblib.dump({"pipeline": pipeline, "info": info}, self.model_path)

        self.pipeline = pipeline
        self.info = {**info, "loaded": True}
        return {"ok": True, **info}

    def predict_tp_probability(self, alert: Dict[str, Any]) -> Optional[float]:
        """
        Returns probability that alert is a TRUE POSITIVE (1).
        """
        if not self.pipeline:
            return None
        feats = extract_features(alert)
        try:
            proba = self.pipeline.predict_proba([feats])[0]
            # proba format: [P(class0), P(class1)]
            return float(proba[1])
        except Exception:
            return None
