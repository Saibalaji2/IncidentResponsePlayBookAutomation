# agent/utils/http_client.py
import json
import logging
import requests
from typing import Any, Dict, List, Optional

LOG = logging.getLogger("agent.http_client")
LOG.setLevel(logging.INFO)

DEFAULT_TIMEOUT = 6  # seconds

def send_alert(server_url: str, alert: Dict[str, Any]) -> None:
    """
    Send alert to server_url + /alerts (POST).
    Raises requests.RequestException on failure.
    """
    url = server_url.rstrip("/") + "/alerts"
    headers = {"Content-Type": "application/json"}
    try:
        LOG.info("send_alert -> POST %s payload preview: %s", url, { "alert_id": alert.get("alert_id"), "type": alert.get("type") })
        r = requests.post(url, json=alert, headers=headers, timeout=DEFAULT_TIMEOUT)
        r.raise_for_status()
        LOG.info("send_alert success status=%s", r.status_code)
    except Exception as e:
        LOG.exception("send_alert failed to %s: %s", url, e)
        raise

def poll_commands(server_url: str, host: str) -> List[Dict[str, Any]]:
    """
    Poll commands endpoint. Will try several possible endpoints to remain compatible.
    Returns list of commands (possibly empty).
    """
    tried = []
    candidates = [
        server_url.rstrip("/") + "/api/commands",
        server_url.rstrip("/") + "/commands?host=" + host,
        server_url.rstrip("/") + "/commands",
    ]
    for url in candidates:
        try:
            LOG.debug("poll_commands -> GET %s", url)
            r = requests.get(url, timeout=DEFAULT_TIMEOUT)
            if r.status_code == 200:
                data = r.json()
                # support either {"commands": [...]} or [...]
                if isinstance(data, dict) and "commands" in data:
                    return data["commands"] or []
                if isinstance(data, list):
                    return data
                return []
            tried.append(url)
        except Exception as e:
            LOG.debug("poll_commands request failed to %s: %s", url, e)
    LOG.info("poll_commands: no commands found. tried=%s", tried)
    return []

def post_report(server_url: str, host: str, cmd_id: str, result: Dict[str, Any]) -> None:
    """
    Post back execution report for a command.
    Tries /api/commands/{id}/report or fallback to /report
    """
    payload = {
        "host": host,
        "id": cmd_id,
        "result": result
    }
    candidates = [
        server_url.rstrip("/") + f"/api/commands/{cmd_id}/report",
        server_url.rstrip("/") + f"/commands/{cmd_id}/report",
        server_url.rstrip("/") + "/api/commands/report",
        server_url.rstrip("/") + "/report",
    ]
    for url in candidates:
        try:
            LOG.info("post_report -> POST %s", url)
            r = requests.post(url, json=payload, timeout=DEFAULT_TIMEOUT)
            if r.status_code in (200, 201, 202):
                LOG.info("post_report success %s", r.status_code)
                return
        except Exception as e:
            LOG.debug("post_report failed: %s -> %s", url, e)
    LOG.warning("post_report: all endpoints failed for cmd %s", cmd_id)
