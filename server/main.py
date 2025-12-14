# server/main.py
from __future__ import annotations
LAST_EMAIL_TS = 0
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
import sys
import os

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
# =========================
# Config / Paths
# =========================
DATA_DIR = Path("server/data")
DATA_DIR.mkdir(parents=True, exist_ok=True)

STORE_PATH = DATA_DIR / "datastore.json"
ML_MODEL_PATH = DATA_DIR / "ml_model.joblib"

API_KEY = os.environ.get("SOAR_API_KEY", "").strip()  # if set, enforce x-api-key

DEFAULT_SETTINGS = {
    "email_enabled": True,
    "email_threshold": 80,
    "cooldown_seconds": 600,

    # token creation threshold (approval link)
    "approval_threshold": 60,

    # auto triage for low score
    "auto_triage_below": 35,

    # ML gating
    "ml_enabled": False,
    "ml_threshold": 0.70,

    # baseline gating (rate / burst control)
    "baseline_enabled": True,
    "baseline_threshold": 10,
    "baseline_window_seconds": 3600,
}

app = FastAPI(title="SOAR Backend", version="3.0")




# =========================
# Utilities
# =========================
def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha1(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8", errors="ignore")).hexdigest()


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("utf-8").rstrip("=")


def sign_token(payload: dict, secret: str) -> str:
    # Simple compact token: base64url(json) + "." + base64url(hmac)
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).digest()
    return f"{b64url(raw)}.{b64url(sig)}"


def verify_token(token: str, secret: str) -> dict:
    try:
        p, s = token.split(".", 1)
        raw = base64.urlsafe_b64decode(p + "==")
        sig = base64.urlsafe_b64decode(s + "==")
        expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected):
            raise ValueError("bad_signature")
        payload = json.loads(raw.decode("utf-8"))
        return payload
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"invalid_token: {e}")


def require_api_key(req: Request):
    if not API_KEY:
        return
    got = req.headers.get("x-api-key", "")
    if got != API_KEY:
        raise HTTPException(status_code=401, detail="missing_or_invalid_api_key")


# =========================
# JSON Store (thread-safe)
# =========================
class Store:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.data = self._load()

    def _load(self) -> dict:
        if not self.path.exists():
            return {
                "settings": dict(DEFAULT_SETTINGS),
                "alerts": [],
                "commands": [],
                "labels": {},  # alert_id -> label
                "suppressions": {
                    "process": set(),
                    "file": set(),
                    "correlation": set(),
                },
                "baseline": {
                    "counts": {},  # key -> list[timestamps]
                },
                "ml": {
                    "trained_at": None,
                    "samples_total": 0,
                    "samples_used": 0,
                    "classes": [],
                }
            }
        try:
            obj = json.loads(self.path.read_text(encoding="utf-8"))
            # convert sets stored as lists
            sup = obj.get("suppressions", {})
            for k in ("process", "file", "correlation"):
                sup[k] = set(sup.get(k, []))
            obj["suppressions"] = sup
            if "settings" not in obj:
                obj["settings"] = dict(DEFAULT_SETTINGS)
            return obj
        except Exception:
            # corrupted store -> reset safely
            return {
                "settings": dict(DEFAULT_SETTINGS),
                "alerts": [],
                "commands": [],
                "labels": {},
                "suppressions": {"process": set(), "file": set(), "correlation": set()},
                "baseline": {"counts": {}},
                "ml": {"trained_at": None, "samples_total": 0, "samples_used": 0, "classes": []},
            }

    def _save(self):
        # convert sets to lists
        obj = dict(self.data)
        sup = dict(obj.get("suppressions", {}))
        for k in ("process", "file", "correlation"):
            sup[k] = sorted(list(sup.get(k, set())))
        obj["suppressions"] = sup
        self.path.write_text(json.dumps(obj, indent=2), encoding="utf-8")

    def get_settings(self) -> dict:
        with self.lock:
            return dict(self.data.get("settings", {}))

    def update_settings(self, patch: dict) -> dict:
        with self.lock:
            s = self.data.setdefault("settings", dict(DEFAULT_SETTINGS))
            for k, v in patch.items():
                if k in DEFAULT_SETTINGS:
                    s[k] = v
            self._save()
            return dict(s)

    def add_alert(self, alert: dict):
        with self.lock:
            self.data.setdefault("alerts", []).append(alert)
            self._save()

    def list_alerts(self) -> List[dict]:
        with self.lock:
            return list(self.data.get("alerts", []))

    def update_alert(self, alert_id: str, patch: dict) -> Optional[dict]:
        with self.lock:
            alerts = self.data.get("alerts", [])
            for i, a in enumerate(alerts):
                if a.get("id") == alert_id or a.get("alert_id") == alert_id:
                    a.update(patch)
                    a["updated_at"] = utc_now_iso()
                    alerts[i] = a
                    self._save()
                    return dict(a)
            return None

    def add_command(self, cmd: dict):
        with self.lock:
            self.data.setdefault("commands", []).append(cmd)
            self._save()

    def list_commands(self) -> List[dict]:
        with self.lock:
            return list(self.data.get("commands", []))

    def update_command(self, cmd_id: str, patch: dict) -> Optional[dict]:
        with self.lock:
            cmds = self.data.get("commands", [])
            for i, c in enumerate(cmds):
                if c.get("id") == cmd_id:
                    c.update(patch)
                    cmds[i] = c
                    self._save()
                    return dict(c)
            return None

    # label + suppression rules
    def set_label(self, alert_id: str, label: str):
        with self.lock:
            self.data.setdefault("labels", {})[alert_id] = label
            self._save()

    def get_label(self, alert_id: str) -> str:
        with self.lock:
            return str(self.data.get("labels", {}).get(alert_id, ""))

    def add_suppression(self, mode: str, key: str):
        with self.lock:
            sup = self.data.setdefault("suppressions", {"process": set(), "file": set(), "correlation": set()})
            sup.setdefault(mode, set()).add(key)
            self._save()

    def is_suppressed(self, mode: str, key: str) -> bool:
        with self.lock:
            sup = self.data.get("suppressions", {})
            return key in sup.get(mode, set())

    # baseline counters
    def baseline_add(self, correlation_key: str, ts: float):
        with self.lock:
            counts = self.data.setdefault("baseline", {}).setdefault("counts", {})
            counts.setdefault(correlation_key, []).append(ts)
            self._save()

    def baseline_get_top(self, window_seconds: int, top_n: int = 5) -> List[dict]:
        now = time.time()
        with self.lock:
            counts = self.data.get("baseline", {}).get("counts", {})
            out = []
            for k, arr in counts.items():
                # keep only window
                arr2 = [t for t in arr if now - t <= window_seconds]
                counts[k] = arr2
                if arr2:
                    out.append({"correlation_key": k, "count": len(arr2), "last_seen": max(arr2)})
            out.sort(key=lambda x: x["count"], reverse=True)
            self._save()
            return out[:top_n]

    def baseline_reset(self):
        with self.lock:
            self.data.setdefault("baseline", {})["counts"] = {}
            self._save()

    # ML metadata
    def set_ml_meta(self, meta: dict):
        with self.lock:
            self.data["ml"] = meta
            self._save()

    def get_ml_meta(self) -> dict:
        with self.lock:
            return dict(self.data.get("ml", {}))


store = Store(STORE_PATH)


# =========================
# Action Mapping (IMPORTANT)
# =========================
def choose_action(alert_type: str, evidence: dict) -> Optional[str]:
    """
    Map alert_type -> playbook action.
    Your agent supports: isolate, dump_memory
    """
    t = (alert_type or "").lower()

    if t == "suspicious_process":
        return "isolate"

    if t == "high_memory_process":
        return "dump_memory"

    # ✅ FIX: previously no action -> no approval_token
    if t == "suspicious_file_create":
        # safest default: isolate (since executable in temp/appdata is suspicious)
        return "isolate"

    # optional: do not auto-approve network
    if t == "suspicious_network":
        return None

    return None


# =========================
# ML (optional)
# =========================
SKLEARN_AVAILABLE = True
try:
    import joblib  # type: ignore
    from sklearn.feature_extraction import DictVectorizer  # type: ignore
    from sklearn.linear_model import LogisticRegression  # type: ignore
    from sklearn.pipeline import Pipeline  # type: ignore
except Exception:
    SKLEARN_AVAILABLE = False
    joblib = None
    DictVectorizer = None
    LogisticRegression = None
    Pipeline = None


_ml_model = None


def _extract_features(alert: dict) -> dict:
    ev = alert.get("evidence") or {}
    return {
        "alert_type": alert.get("alert_type") or alert.get("type") or "",
        "severity": alert.get("severity") or "",
        "score": float(alert.get("score") or 0),
        "host": alert.get("host") or "",
        "image": (ev.get("image") or ev.get("Image") or ""),
        "parent": (ev.get("parent") or ev.get("ParentImage") or ""),
        "filename": (ev.get("filename") or ev.get("TargetFilename") or ""),
        "src_ip": (ev.get("src_ip") or ev.get("SourceIp") or ""),
    }


def _load_ml_model():
    global _ml_model
    if not SKLEARN_AVAILABLE:
        _ml_model = None
        return
    if ML_MODEL_PATH.exists():
        try:
            _ml_model = joblib.load(ML_MODEL_PATH)
        except Exception:
            _ml_model = None


_load_ml_model()


def _ml_predict_tp_prob(alert: dict) -> Optional[float]:
    if not _ml_model:
        return None
    try:
        x = _extract_features(alert)
        proba = _ml_model.predict_proba([x])[0]
        # class order may vary; assume positive class is "1"
        classes = list(_ml_model.classes_)
        if 1 in classes:
            idx = classes.index(1)
            return float(proba[idx])
        # fallback: if only {0,1} but stored as strings etc
        return float(max(proba))
    except Exception:
        return None


# =========================
# Endpoints
# =========================
@app.get("/settings")
def get_settings(req: Request):
    require_api_key(req)
    return {"settings": store.get_settings()}


@app.post("/settings")
async def post_settings(req: Request):
    require_api_key(req)
    body = await req.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="invalid_json")
    s = store.update_settings(body)
    return {"settings": s}


@app.get("/alerts")
def get_alerts(req: Request, limit: int = 200, offset: int = 0, host: str = "", status: str = "", alert_type: str = ""):
    require_api_key(req)
    items = store.list_alerts()

    # newest first
    def sort_key(a: dict) -> str:
        return str(a.get("created_at") or "")

    items.sort(key=sort_key, reverse=True)

    if host:
        items = [x for x in items if str(x.get("host", "")).lower() == host.lower()]
    if status:
        items = [x for x in items if str(x.get("status", "")).lower() == status.lower()]
    if alert_type:
        items = [x for x in items if str(x.get("alert_type", "")).lower() == alert_type.lower()]

    total = len(items)
    items = items[offset: offset + limit]
    return {"total": total, "limit": limit, "offset": offset, "items": items}


@app.post("/alerts")
async def receive_alert(req: Request):
    require_api_key(req)
    body = await req.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="alert_must_be_object")

    s = store.get_settings()
    alert_id = str(body.get("alert_id") or body.get("id") or f"ALERT-{secrets.token_hex(4)}")
    host = str(body.get("host") or "TESTHOST")
    alert_type = str(body.get("type") or body.get("alert_type") or "unknown")
    severity = str(body.get("severity") or "low")
    score = int(body.get("score") or 50)
    description = str(body.get("description") or "")
    evidence = body.get("evidence") if isinstance(body.get("evidence"), dict) else {}
    source = str(body.get("source") or body.get("src") or "sysmon")
    

    

    # correlation key used for baseline + suppression
    img = str((evidence.get("image") or evidence.get("Image") or "unknown"))
    fname = str((evidence.get("filename") or evidence.get("TargetFilename") or "unknown"))
    correlation_key = f"{host}|{alert_type}|{img or fname}|unknown"

    record = {
        "id": alert_id,
        "case_id": f"CASE-{secrets.token_hex(4)}",
        "host": host,
        "alert_type": alert_type,
        "severity": severity,
        "score": score,
        "confidence": float(body.get("confidence") or 0.5),
        "status": "new",
        "title": f"{alert_type} on {host}",
        "description": description,
        "evidence": evidence,
        "correlation_key": correlation_key,
        "source": source,
        "event_id": body.get("event_id") or "",
        "created_at": body.get("created_at") or utc_now_iso(),
        "updated_at": utc_now_iso(),
        "approval_token": "",
        "approval_url": "",
        "label": store.get_label(alert_id) or "",
        "ml_tp_probability": None,
        "ml_decision": "",
        "suppression_reason": "",
        "baseline_count": 0,
    }

    # --- baseline tracking ---
    now = time.time()
    if s.get("baseline_enabled"):
        store.baseline_add(correlation_key, now)
        top = store.baseline_get_top(int(s.get("baseline_window_seconds", 3600)), top_n=1)
        # compute count for this key in window
        # (quick scan in top only won't include all keys; so we store an approximate baseline_count by counting in store)
        # We'll approximate by reading top list and matching:
        # If not in top, baseline_count remains 0.
        for it in top:
            if it["correlation_key"] == correlation_key:
                record["baseline_count"] = int(it["count"])

    # --- analyst suppression rules ---
    # if suppressed by correlation/process/file rules, mark suppressed
    if store.is_suppressed("correlation", correlation_key):
        record["status"] = "suppressed"
        record["suppression_reason"] = "analyst_suppression_correlation"

    if img and store.is_suppressed("process", img):
        record["status"] = "suppressed"
        record["suppression_reason"] = "analyst_suppression_process"

    if fname and store.is_suppressed("file", fname):
        record["status"] = "suppressed"
        record["suppression_reason"] = "analyst_suppression_file"

    # --- auto triage ---
    if record["status"] == "new" and score < int(s.get("auto_triage_below", 35)):
        record["status"] = "triaged"

    # --- ML gating (optional) ---
    if s.get("ml_enabled"):
        prob = _ml_predict_tp_prob(record)
        record["ml_tp_probability"] = prob
        if prob is not None:
            thr = float(s.get("ml_threshold", 0.70))
            record["ml_decision"] = "allowed" if prob >= thr else "blocked"
            if prob < thr and record["status"] == "new":
                record["status"] = "triaged"

    # --- Approval token generation (THIS IS WHAT YOU NEED) ---
    action = choose_action(alert_type, evidence)
    if record["status"] == "new" and action and score >= int(s.get("approval_threshold", 60)):
        secret = API_KEY or "dev-secret"
        payload = {
            "kind": "approve",
            "alert_id": alert_id,
            "case_id": record["case_id"],
            "host": host,
            "action": action,
            "exp": int(time.time()) + 3600,  # 1 hour
            "nonce": secrets.token_hex(16),
        }
        tok = sign_token(payload, secret)
        try:
            email_enabled = bool(s.get("email_enabled", False))
            email_threshold = int(s.get("email_threshold", 80))
            cooldown_seconds = int(s.get("cooldown_seconds", 600))
            score = int(s.get("score", 80))
            global LAST_EMAIL_TS
            now_ts = time.time()
            print(f"[DEBUG] Email enabled? {email_enabled}")
            print(f"[DEBUG] Email threshold = {email_threshold}")
            print(f"[DEBUG] Alert score = {score}")
            send_email_allowed = True

            if not email_enabled:
                print("[DEBUG] Email disabled → skipping email")
                send_email_allowed = False

            if score < email_threshold:
                print("[DEBUG] Score below threshold → skipping email")
                send_email_allowed = False

            if now_ts - LAST_EMAIL_TS < cooldown_seconds:
                print("[DEBUG] Cooldown active → skipping email")
                send_email_allowed = False

            if email_enabled and score >= email_threshold:
                print("[DEBUG] Score high enough → sending email...")

                from server.services.email_service import EmailService
                svc = EmailService()

                subject = f"SOAR Alert: {alert_type} on {host}"
                body_txt = (
                    f"Alert ID: {alert_id}\n"
                    f"Host: {host}\n"
                    f"Type: {alert_type}\n"
                    f"Severity Score: {score}\n\n"
                    f"http://127.0.0.1:8000/approve?token={tok}"
                )

                ok, msg = svc.send_approval_email(subject, body_txt)
                print(f"[DEBUG] Email send result: ok={ok}, msg={msg}")
            else:
                print("[DEBUG] Email NOT sent: either disabled or score < threshold")
        except Exception as e:        
            print("Email not sent")
            print("ERROR:", e)   
        record["approval_token"] = tok
        record["approval_url"] = f"http://127.0.0.1:8000/approve?token={tok}"



    store.add_alert(record)
    return {"status": "received", "case_id": record["case_id"], "id": record["id"], "approval_token": record["approval_token"]}


@app.post("/alerts/{alert_id}/label")
async def label_alert(req: Request, alert_id: str):
    require_api_key(req)
    body = await req.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="label_must_be_object")

    label = str(body.get("label") or "").strip()
    suppress_mode = str(body.get("suppress_mode") or "").strip()  # process/file/correlation

    if not label:
        raise HTTPException(status_code=422, detail="missing_label")

    # update label store
    store.set_label(alert_id, label)

    patch = {"label": label}

    # Apply suppression
    if label == "false_positive":
        # set suppressed status
        patch["status"] = "suppressed"

        # fetch alert to decide suppression key
        alerts = store.list_alerts()
        a = next((x for x in alerts if x.get("id") == alert_id), None)
        if a:
            if suppress_mode == "process":
                key = str((a.get("evidence") or {}).get("image") or "")
                if key:
                    store.add_suppression("process", key)
                    patch["suppression_reason"] = "analyst_suppression_process"
            elif suppress_mode == "file":
                key = str((a.get("evidence") or {}).get("filename") or "")
                if key:
                    store.add_suppression("file", key)
                    patch["suppression_reason"] = "analyst_suppression_file"
            elif suppress_mode == "correlation":
                key = str(a.get("correlation_key") or "")
                if key:
                    store.add_suppression("correlation", key)
                    patch["suppression_reason"] = "analyst_suppression_correlation"
            else:
                # default
                patch["suppression_reason"] = "analyst_suppression"

    if label == "closed":
        patch["status"] = "closed"

    updated = store.update_alert(alert_id, patch)
    if not updated:
        raise HTTPException(status_code=404, detail="alert_not_found")
    return updated


@app.get("/approve", response_class=HTMLResponse)
def approve(req: Request, token: str):
    require_api_key(req)
    secret = API_KEY or "dev-secret"
    payload = verify_token(token, secret)

    if payload.get("kind") != "approve":
        raise HTTPException(status_code=400, detail="wrong_token_kind")

    if int(payload.get("exp") or 0) < int(time.time()):
        raise HTTPException(status_code=400, detail="token_expired")

    alert_id = str(payload["alert_id"])
    host = str(payload["host"])
    action = str(payload["action"])

    # Create a command (pending)
    cmd_id = f"CMD-{secrets.token_hex(4)}"
    cmd = {
        "id": cmd_id,
        "host": host,
        "action": action,
        "args": {},  # agent may use evidence from alert if needed
        "status": "pending",
        "created_at": utc_now_iso(),
        "delivered_at": "",
        "executed_at": "",
        "result": {},
        "source_alert_id": alert_id,
    }
    store.add_command(cmd)

    # Mark alert approved
    store.update_alert(alert_id, {"status": "approved"})

    return f"""
    <html><body style="font-family:Arial">
      <h2>✅ Approved</h2>
      <p>Alert: <b>{alert_id}</b></p>
      <p>Command created: <b>{cmd_id}</b></p>
      <p>Host: <b>{host}</b> | Action: <b>{action}</b></p>
      <p>You can close this tab now.</p>
    </body></html>
    """


@app.get("/commands")
def get_commands(req: Request, host: str, limit: int = 200, offset: int = 0):
    require_api_key(req)
    items = store.list_commands()

    # only commands for host
    items = [x for x in items if str(x.get("host", "")).lower() == host.lower()]

    # pending first
    items.sort(key=lambda x: (x.get("status") != "pending", str(x.get("created_at") or "")), reverse=False)

    # Mark pending as delivered when polled (agent behavior)
    out_items = []
    for c in items:
        if c.get("status") == "pending":
            updated = store.update_command(c["id"], {"status": "delivered", "delivered_at": utc_now_iso()})
            out_items.append(updated or c)
        else:
            out_items.append(c)

    total = len(out_items)
    out_items = out_items[offset: offset + limit]
    return {"total": total, "limit": limit, "offset": offset, "items": out_items}


@app.post("/commands/{cmd_id}/report")
async def report_command(req: Request, cmd_id: str):
    require_api_key(req)
    body = await req.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=422, detail="report_must_be_object")

    patch = {
        "status": "executed",
        "executed_at": utc_now_iso(),
        "result": body,
    }
    updated = store.update_command(cmd_id, patch)
    if not updated:
        raise HTTPException(status_code=404, detail="command_not_found")
    return updated


# ---------- Baseline endpoints ----------
@app.get("/baseline/status")
def baseline_status(req: Request):
    require_api_key(req)
    s = store.get_settings()
    top = store.baseline_get_top(int(s.get("baseline_window_seconds", 3600)), top_n=5)
    return {
        "enabled": bool(s.get("baseline_enabled")),
        "threshold": int(s.get("baseline_threshold", 10)),
        "window_seconds": int(s.get("baseline_window_seconds", 3600)),
        "top": top,
    }


@app.post("/baseline/reset")
def baseline_reset(req: Request):
    require_api_key(req)
    store.baseline_reset()
    return {"ok": True}


# ---------- ML endpoints ----------
@app.get("/ml/status")
def ml_status(req: Request):
    require_api_key(req)
    meta = store.get_ml_meta()
    return {
        "available": bool(SKLEARN_AVAILABLE),
        "loaded": bool(_ml_model is not None),
        "info": {
            "loaded": bool(_ml_model is not None),
            "reason": "" if _ml_model else "model_not_found",
            "trained_at": meta.get("trained_at"),
            "samples_total": meta.get("samples_total", 0),
            "samples_used": meta.get("samples_used", 0),
            "model_path": str(ML_MODEL_PATH) if ML_MODEL_PATH.exists() else None,
        }
    }


@app.post("/ml/train")
def ml_train(req: Request):
    require_api_key(req)
    if not SKLEARN_AVAILABLE:
        return {"ok": False, "reason": "sklearn_not_installed", "trained_at": None, "samples_total": None, "samples_used": None}

    # collect labeled alerts
    alerts = store.list_alerts()
    X = []
    y = []

    for a in alerts:
        aid = str(a.get("id") or "")
        lab = store.get_label(aid)
        if lab == "true_positive":
            X.append(_extract_features(a))
            y.append(1)
        elif lab == "false_positive":
            X.append(_extract_features(a))
            y.append(0)

    if not X:
        return {"ok": False, "reason": "no_labels", "trained_at": None, "samples_total": 0, "samples_used": 0}

    if len(set(y)) < 2:
        return {"ok": False, "reason": "need_both_classes", "trained_at": None, "samples_total": len(y), "samples_used": 0}

    model = Pipeline([
        ("vec", DictVectorizer(sparse=True)),
        ("clf", LogisticRegression(max_iter=500)),
    ])

    model.fit(X, y)
    joblib.dump(model, ML_MODEL_PATH)

    meta = {
        "trained_at": utc_now_iso(),
        "samples_total": len(y),
        "samples_used": len(y),
        "classes": sorted(list(set(y))),
    }
    store.set_ml_meta(meta)

    # load for runtime
    _load_ml_model()

    return {"ok": True, "reason": "", "trained_at": meta["trained_at"], "samples_total": meta["samples_total"], "samples_used": meta["samples_used"]}
