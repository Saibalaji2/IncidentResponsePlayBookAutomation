# server/ui_bridge.py
"""
UI Bridge for SOAR Endpoint.
- API endpoints first (so they are not shadowed)
- Static served from /static
- Index served at /
"""
import logging
import json
from pathlib import Path
from collections import deque
from threading import Lock
from typing import Optional, Dict, Any

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
import httpx

ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
CONFIG_PATH = ROOT / "config_ui.json"

# config
DEFAULT_BACKEND = "http://127.0.0.1:8000"
_backend_url = DEFAULT_BACKEND
if CONFIG_PATH.exists():
    try:
        cfg = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        _backend_url = cfg.get("backend_url", DEFAULT_BACKEND)
    except Exception:
        pass

# logging
logger = logging.getLogger("ui_bridge")
logger.setLevel(logging.INFO)
handler = logging.StreamHandler()
handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
logger.addHandler(handler)

app = FastAPI(title="SOAR UI Bridge")

# ---- in-memory stores (thread-safe) ----
LOG_LIMIT = 2000
_alert_limit = 800
_cmd_limit = 500

_logs = deque(maxlen=LOG_LIMIT)
_logs_lock = Lock()

_alert_cache = deque(maxlen=_alert_limit)
_alert_lock = Lock()

_commands_cache = deque(maxlen=_cmd_limit)
_commands_lock = Lock()

def push_log(entry: Dict[str, Any]):
    with _logs_lock:
        _logs.appendleft(entry)

def push_alert_cache(a: Dict[str, Any]):
    with _alert_lock:
        _alert_cache.appendleft(a)

def push_command_cache(c: Dict[str, Any]):
    with _commands_lock:
        _commands_cache.appendleft(c)

async def proxy_get(path: str, params: Optional[dict] = None):
    url = _backend_url.rstrip("/") + "/" + path.lstrip("/")
    async with httpx.AsyncClient(timeout=8.0) as client:
        try:
            r = await client.get(url, params=params)
            r.raise_for_status()
            return r.json()
        except httpx.HTTPStatusError as e:
            logger.warning("proxy_get status error %s -> %s", url, e)
            raise HTTPException(status_code=502, detail=str(e))
        except Exception as e:
            logger.exception("proxy_get exception %s -> %s", url, e)
            raise HTTPException(status_code=502, detail=str(e))

# ---- API routes (defined BEFORE static mount) ----

@app.on_event("startup")
async def startup():
    logger.info("UI bridge startup: backend=%s static_dir=%s", _backend_url, STATIC_DIR)

@app.post("/logs")
async def ingest_log(req: Request):
    """
    Agent posts JSON logs here.
    Normalises to {time, level, logger, message, raw}
    """
    try:
        body = await req.json()
    except Exception:
        raw = (await req.body()).decode("utf-8", errors="ignore")
        body = {"raw": raw}
    entry = {
        "time": body.get("time") or body.get("timestamp") or __import__("datetime").datetime.utcnow().isoformat() + "Z",
        "level": body.get("level") or "INFO",
        "logger": body.get("logger") or body.get("name") or "agent",
        "message": body.get("message") or body.get("msg") or str(body.get("raw", "")),
        "raw": body
    }
    push_log(entry)
    logger.debug("ingest_log: %s %s", entry["level"], (entry["message"] or "")[:120])
    return JSONResponse({"status": "stored", "ok": True})

@app.get("/api/logs")
async def get_logs(limit: int = 200):
    with _logs_lock:
        data = list(_logs)[:limit]
    return JSONResponse({"logs": data, "count": len(data)})

@app.get("/api/alerts")
async def api_alerts():
    # try several backend endpoints
    tried = []
    endpoints = ["/api/alerts", "/alerts", "/events", "/alerts?host=TESTHOST", "/api/alerts?host=TESTHOST"]
    for ep in endpoints:
        tried.append(_backend_url.rstrip("/") + ep)
        try:
            data = await proxy_get(ep)
            # cache alerts if present
            if isinstance(data, dict) and data.get("alerts"):
                for a in data["alerts"][:50]:
                    push_alert_cache(a)
            return JSONResponse({"source": ep, "data": data})
        except HTTPException:
            continue
    with _alert_lock:
        cached = list(_alert_cache)
    return JSONResponse({"detail": "no alerts found", "tried": tried, "cached_count": len(cached), "cached": cached})

@app.get("/api/commands")
async def api_commands():
    tried = []
    endpoints = ["/api/commands", "/commands", "/commands?host=TESTHOST", "/api/commands?host=TESTHOST"]
    for ep in endpoints:
        tried.append(_backend_url.rstrip("/") + ep)
        try:
            data = await proxy_get(ep)
            if isinstance(data, dict) and data.get("commands"):
                for c in data["commands"][:50]:
                    push_command_cache(c)
            return JSONResponse({"source": ep, "data": data})
        except HTTPException:
            continue
    with _commands_lock:
        cached = list(_commands_cache)
    return JSONResponse({"detail": "no commands found", "tried": tried, "cached_count": len(cached), "cached": cached})

@app.get("/health")
async def health():
    return {"ok": True, "backend": _backend_url}

# Explicit index route
@app.get("/", response_class=HTMLResponse)
async def index():
    idx = STATIC_DIR / "index.html"
    if idx.exists():
        return FileResponse(str(idx))
    return HTMLResponse("<h1>UI static index not found</h1>", status_code=404)

# ---- Now mount static UNDER /static (not root) ----
if not STATIC_DIR.exists():
    STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
