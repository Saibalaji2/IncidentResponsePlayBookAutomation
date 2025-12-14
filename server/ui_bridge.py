# server/ui_bridge.py
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

import requests
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

BACKEND_URL = "http://127.0.0.1:8000"
STATIC_DIR = "server/static"

LOG_BUFFER_LIMIT = 2000
LOGS: List[Dict[str, Any]] = []

app = FastAPI(title="SOAR UI Bridge", version="3.1")
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _backend_get(path: str, params: Optional[dict] = None, expect_json: bool = True):
    url = f"{BACKEND_URL}{path}"
    try:
        r = requests.get(url, params=params, timeout=8)
        r.raise_for_status()
        if expect_json:
            return r.json()
        return r.text
    except requests.RequestException as e:
        raise HTTPException(status_code=502, detail=f"Backend GET failed: {e}")
    except ValueError:
        raise HTTPException(status_code=502, detail="Backend returned non-JSON")


def _backend_post(path: str, json_body: Optional[dict] = None, params: Optional[dict] = None):
    url = f"{BACKEND_URL}{path}"
    try:
        r = requests.post(url, params=params, json=json_body, timeout=12)
        r.raise_for_status()
        return r.json()
    except requests.RequestException as e:
        # try to surface backend JSON error if any
        try:
            return {"ok": False, "detail": r.json()}  # type: ignore[name-defined]
        except Exception:
            raise HTTPException(status_code=502, detail=f"Backend POST failed: {e}")
    except ValueError:
        raise HTTPException(status_code=502, detail="Backend returned non-JSON")


@app.get("/", response_class=HTMLResponse)
def index():
    with open(f"{STATIC_DIR}/index.html", "r", encoding="utf-8") as f:
        return f.read()


# ---------- HEALTH ----------
@app.get("/api/health")
def health():
    detail: Dict[str, Any] = {"backend": BACKEND_URL}
    try:
        _ = _backend_get("/settings")
        detail["backend_ok"] = True
    except Exception as e:
        detail["backend_ok"] = False
        detail["backend_error"] = str(e)
    return {"bridge_ok": True, "backend_ok": detail.get("backend_ok", False), "detail": detail}


# ---------- SETTINGS ----------
@app.get("/api/settings")
def get_settings():
    return _backend_get("/settings")


@app.post("/api/settings")
async def update_settings(req: Request):
    body = await req.json()
    return _backend_post("/settings", json_body=body)


# ---------- ALERTS ----------
@app.get("/api/alerts")
def get_alerts(limit: int = 200, offset: int = 0, host: str = "", status: str = "", alert_type: str = ""):
    params = {"limit": limit, "offset": offset}
    if host:
        params["host"] = host
    if status:
        params["status"] = status
    if alert_type:
        params["alert_type"] = alert_type
    return _backend_get("/alerts", params=params)


@app.post("/api/alerts/{alert_id}/label")
async def label_alert(alert_id: str, req: Request):
    body = await req.json()
    return _backend_post(f"/alerts/{alert_id}/label", json_body=body)


@app.post("/api/alerts/{alert_id}/close")
def close_alert(alert_id: str):
    return _backend_post(f"/alerts/{alert_id}/label", json_body={"label": "closed"})


# ✅ backend /approve returns HTML, not JSON
@app.get("/api/approve", response_class=HTMLResponse)
def approve_token(token: str):
    html = _backend_get("/approve", params={"token": token}, expect_json=False)
    return HTMLResponse(content=html)


# ---------- COMMANDS ----------
@app.get("/api/commands")
def get_commands(host: str = ""):
    if not host:
        raise HTTPException(status_code=400, detail="host is required")
    return _backend_get("/commands", params={"host": host})


# ---------- LOGS ----------
@app.post("/logs")
async def ingest_logs(req: Request):
    body = await req.json()
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="invalid log payload")

    body.setdefault("received_at", time.time())
    LOGS.append(body)
    if len(LOGS) > LOG_BUFFER_LIMIT:
        del LOGS[: len(LOGS) - LOG_BUFFER_LIMIT]
    return {"ok": True}


@app.get("/api/logs")
def get_logs(limit: int = 200, host: str = ""):
    raw = LOGS[-limit:]

    # Normalize to what UI expects: time, level, logger, host, msg
    items: List[Dict[str, Any]] = []
    for x in raw:
        d = dict(x)

        # msg alias
        if "msg" not in d:
            d["msg"] = d.get("message") or d.get("msg") or d.get("text") or ""

        # time alias (if some logger uses timestamp)
        if "time" not in d and "timestamp" in d:
            d["time"] = d.get("timestamp")

        # host alias
        if "host" not in d and "hostname" in d:
            d["host"] = d.get("hostname")

        items.append(d)

    # IMPORTANT: if UI filters by host but the log has no host, still show it
    if host:
        host_l = host.lower()
        items = [x for x in items if (not x.get("host")) or str(x.get("host", "")).lower() == host_l]

    return {"total": len(LOGS), "limit": limit, "items": items}
