"""
HTTP client used by the agent to talk to backend (FastAPI on :8000)

Expected backend endpoints:
- POST  /alerts
- GET   /commands?host=HOSTNAME
- POST  /commands/{id}/report

Auth:
- Optional header: x-api-key: <SOAR_API_KEY>
"""

from __future__ import annotations

import time
from typing import Any, Dict, Optional

import requests


class HttpClient:
    def __init__(
        self,
        base_url: str,
        api_key: str = "",
        timeout: float = 8.0,
        retries: int = 2,
        retry_sleep: float = 0.6,
    ) -> None:
        self.base_url = (base_url or "").rstrip("/")
        self.api_key = api_key or ""
        self.timeout = float(timeout)
        self.retries = int(retries)
        self.retry_sleep = float(retry_sleep)

        self.session = requests.Session()

    def _headers(self) -> Dict[str, str]:
        h = {"Content-Type": "application/json"}
        if self.api_key:
            h["x-api-key"] = self.api_key
        return h

    def _request(self, method: str, path: str, **kwargs) -> Dict[str, Any]:
        url = f"{self.base_url}{path}"
        headers = kwargs.pop("headers", None) or {}
        merged = self._headers()
        merged.update(headers)

        last_err: Optional[Exception] = None

        for attempt in range(self.retries + 1):
            try:
                resp = self.session.request(
                    method=method,
                    url=url,
                    headers=merged,
                    timeout=self.timeout,
                    **kwargs,
                )
                # Raise for non-2xx so agent sees real issue
                resp.raise_for_status()

                # Some endpoints may return empty body
                if not resp.text.strip():
                    return {}

                return resp.json()

            except Exception as e:
                last_err = e
                if attempt < self.retries:
                    time.sleep(self.retry_sleep)
                    continue
                raise

        # should never reach here
        raise last_err or RuntimeError("unknown http error")

    # ---------- Public API used by agent.py ----------

    def send_alert(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", "/alerts", json=payload)

    def poll_commands(self, host: str, limit: int = 200) -> Dict[str, Any]:
        params = {"host": host, "limit": int(limit)}
        return self._request("GET", "/commands", params=params)

    def report_command(self, command_id: str, report: Dict[str, Any]) -> Dict[str, Any]:
        return self._request("POST", f"/commands/{command_id}/report", json=report)


# ---- Backward compatibility aliases (if any old code imports these) ----
SOARHttpClient = HttpClient
