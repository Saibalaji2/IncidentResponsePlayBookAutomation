# agent/detectors/process_monitor.py
"""
Process monitor detector.
Raises alerts when:
 - Process image runs from TEMP / AppData (common malware staging)
 - Parent process is in suspicious_parents list (config)
 - Process creates network connections AND parent is suspicious (optional)
"""

import os
import logging

LOG = logging.getLogger("agent.detectors.process_monitor")
LOG.setLevel(logging.DEBUG)

def _parse_sysmon_data(ev):
    # return ev['data'] if present, else try to parse xml for useful Data tags
    data = ev.get("data") or {}
    if data:
        return data
    xml = ev.get("xml") or ""
    if not xml:
        return {}
    # lightweight xml parsing to extract <Data Name='X'>value</Data>
    out = {}
    try:
        import re
        for m in re.finditer(r"<Data Name='([^']+)'>(.*?)</Data>", xml, flags=re.DOTALL):
            k = m.group(1)
            v = m.group(2)
            out[k] = v
    except Exception:
        LOG.debug("xml parse fallback failed")
    return out

class ProcessMonitorDetector:
    def __init__(self, suspicious_parents=None):
        if suspicious_parents is None:
            suspicious_parents = []
        self.suspicious_parents = [p.lower() for p in suspicious_parents]

    def _in_temp_appdata(self, path):
        if not path:
            return False
        p = path.lower()
        return ("\\temp\\" in p) or ("\\appdata\\" in p)

    def process_event(self, ev):
        alerts = []
        try:
            ev_id = int(ev.get("event_id") or ev.get("EventID") or 0)
            data = _parse_sysmon_data(ev)
            LOG.debug("[procmon][CALL] event_id= %s source= %s", ev_id, ev.get("source"))

            if ev_id not in (1, 5, 11):  # ProcessCreate=1, ProcessTerminate=5, FileCreate=11 (we still check)
                LOG.debug("[procmon][SKIP] event_id=%s", ev_id)
                return alerts

            image = data.get("Image") or data.get("image") or ""
            parent = data.get("ParentImage") or data.get("ParentImage".lower()) or data.get("ParentImage")
            parent = parent or data.get("ParentImage") or data.get("ParentImage")
            parent = parent or data.get("ParentImage")
            parent = parent or data.get("ParentImage")
            parent = data.get("ParentImage") or data.get("ParentImage")
            # normalize
            image = (image or "").strip()
            parent = (parent or "").strip()

            LOG.debug("[procmon][DATA] image=%s parent=%s", image, parent)

            suspicious_parent = any(sp in (parent or "").lower() for sp in self.suspicious_parents)
            in_temp = self._in_temp_appdata(image)

            # rule: new process in temp/appdata -> alert (file create/process create)
            if in_temp and ev_id in (1, 11):
                alert = {
                    "alert_id": f"proc_susp_temp_{int(time.time())}",
                    "type": "suspicious_process",
                    "severity": "high",
                    "description": f"Process executing from temp/appdata: {image}",
                    "evidence": {"image": image, "parent": parent, "event_id": ev_id, "data": data}
                }
                alerts.append(alert)
            # rule: suspicious parent spawning child
            elif suspicious_parent and ev_id == 1:
                alert = {
                    "alert_id": f"proc_susp_parent_{int(time.time())}",
                    "type": "suspicious_process",
                    "severity": "medium",
                    "description": f"Child process {image} spawned by suspicious parent {parent}",
                    "evidence": {"image": image, "parent": parent, "data": data}
                }
                alerts.append(alert)

        except Exception:
            LOG.exception("process monitor error")
        return alerts

# we use time here
import time
