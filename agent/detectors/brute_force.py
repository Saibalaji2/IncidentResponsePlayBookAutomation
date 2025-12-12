# agent/detectors/brute_force.py
"""
Simple sliding-window brute-force detector.
Looks for Windows Security event id 4625 (failed logon) coming from 'security' source.
Usage: instantiate BruteForceDetector(window_seconds=120, threshold=5)
"""

import time
import os
import logging
from collections import defaultdict

LOG = logging.getLogger("agent.detectors.brute_force")
LOG.setLevel(logging.DEBUG)

class BruteForceDetector:
    def __init__(self, window_seconds=120, threshold=5):
        self.window_seconds = window_seconds
        self.threshold = threshold
        # per-source timestamps
        self.counters = defaultdict(list)

    def _parse_event(self, ev):
        # prefer ev['data'] if present
        data = ev.get("data") or {}
        if data:
            return data
        # try to parse xml minimal for ip field if present
        xml = ev.get("xml") or ""
        if not xml:
            return {}
        # lightweight parse: search for <Data Name='IpAddress'> or Ip
        ip = None
        for token in ("IpAddress", "Ip"):
            tag = f"Name='{token}'"
            if tag in xml:
                # naive extraction - look after token
                try:
                    start = xml.index(tag)
                    # find next <Data ...> value occurrence
                except ValueError:
                    continue
        return {}

    def process_event(self, ev):
        """
        ev: dict with keys like 'source', 'event_id', 'data' etc.
        returns: list of alert dicts
        """
        alerts = []
        try:
            src = ev.get("source", "").lower()
            # only interested in Windows Security log
            if src != "security":
                LOG.debug("[brute][SKIP] not security event")
                return alerts

            # event id for failed logon: 4625 (Windows Security)
            ev_id = int(ev.get("event_id") or ev.get("EventID") or 0)
            if ev_id != 4625:
                LOG.debug("[brute][SKIP] event id=%s", ev_id)
                return alerts

            data = ev.get("data") or {}
            ip = data.get("IpAddress") or data.get("Ip") or data.get("SourceIp") or "unknown"
            if not ip:
                ip = "unknown"

            now = time.time()
            lst = self.counters[ip]
            lst.append(now)
            # keep within window
            self.counters[ip] = [t for t in lst if now - t <= self.window_seconds]
            LOG.debug("[brute][COUNT] ip=%s count=%d", ip, len(self.counters[ip]))
            if len(self.counters[ip]) >= self.threshold:
                alert = {
                    "alert_id": f"bf_{int(now)}_{ip.replace(':','_')}",
                    "type": "bruteforce",
                    "severity": "medium",
                    "description": f"Multiple failed logons from {ip}",
                    "evidence": {"ip": ip, "count": len(self.counters[ip]), "raw": data}
                }
                alerts.append(alert)
                # reset to avoid spam
                self.counters[ip] = []
        except Exception:
            LOG.exception("brute detector error")
        return alerts
