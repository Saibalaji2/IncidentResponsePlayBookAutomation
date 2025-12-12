# agent/detectors/process_memory.py
"""
Process memory detector: when an event references a ProcessId, check its current RSS/private memory via psutil
and raise alert if above threshold_mb.

Requires psutil package (pip install psutil). If psutil is not available, detector is a no-op.
"""

import logging
import time

LOG = logging.getLogger("agent.detectors.process_memory")
LOG.setLevel(logging.DEBUG)

try:
    import psutil
    PSUTIL_AVAILABLE = True
except Exception:
    PSUTIL_AVAILABLE = False
    LOG.debug("psutil not available; process_memory detector will be disabled")

def _parse_sysmon_data(ev):
    if ev.get("data"):
        return ev.get("data")
    xml = ev.get("xml") or ""
    if not xml:
        return {}
    out = {}
    try:
        import re
        for m in re.finditer(r"<Data Name='([^']+)'>(.*?)</Data>", xml, flags=re.DOTALL):
            out[m.group(1)] = m.group(2)
    except Exception:
        LOG.debug("xml parse fallback failed")
    return out

class ProcessMemoryDetector:
    def __init__(self, threshold_mb=200):
        self.threshold_mb = threshold_mb

    def process_event(self, ev):
        alerts = []
        if not PSUTIL_AVAILABLE:
            return alerts
        try:
            data = _parse_sysmon_data(ev)
            pid = data.get("ProcessId") or data.get("ProcessId".lower()) or ev.get("process_id") or ev.get("pid")
            if not pid:
                # no pid in event
                return alerts
            try:
                pid = int(pid)
            except Exception:
                return alerts
            try:
                p = psutil.Process(pid)
                mem = p.memory_info().rss  # bytes
                mem_mb = mem / 1024.0 / 1024.0
                LOG.debug("[memdet] pid=%s mem_mb=%.1f threshold_mb=%s", pid, mem_mb, self.threshold_mb)
                if mem_mb >= self.threshold_mb:
                    alert = {
                        "alert_id": f"mem_high_{pid}_{int(time.time())}",
                        "type": "high_memory_process",
                        "severity": "medium",
                        "description": f"Process {pid} using {int(mem_mb)} MB RAM (threshold {self.threshold_mb} MB)",
                        "evidence": {"pid": pid, "mem_mb": mem_mb, "image": getattr(p, "exe", lambda: "")()}
                    }
                    alerts.append(alert)
            except psutil.NoSuchProcess:
                LOG.debug("process %s no longer exists", pid)
            except Exception:
                LOG.exception("psutil read error")
        except Exception:
            LOG.exception("process_memory error")
        return alerts
