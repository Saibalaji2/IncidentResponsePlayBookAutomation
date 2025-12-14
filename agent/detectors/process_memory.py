"""
ProcessMemoryDetector

Uses psutil (optional) to check RSS memory for processes.
Triggered on Sysmon EventID 1 (Process Create).

If psutil is not installed, the detector does nothing.
"""

from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from typing import Any, Dict, List

try:
    import psutil  # type: ignore
except Exception:
    psutil = None  # type: ignore


def _as_dict(v: Any) -> Dict[str, Any]:
    return v if isinstance(v, dict) else {}


def _parse_eventdata_from_xml(xml_text: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    if not xml_text:
        return out
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return out

    def local(tag: str) -> str:
        return tag.split("}")[-1] if "}" in tag else tag

    for ed in root.iter():
        if local(ed.tag) != "EventData":
            continue
        for data_el in ed:
            if local(data_el.tag) != "Data":
                continue
            name = data_el.attrib.get("Name") or ""
            value = (data_el.text or "").strip()
            if name:
                out[name] = value
        break
    return out


def _get_field(ev: Dict[str, Any], *names: str) -> str:
    data = _as_dict(ev.get("data"))
    for n in names:
        if n in data and str(data[n]).strip():
            return str(data[n]).strip()

    xml_fields = _parse_eventdata_from_xml(str(ev.get("xml") or ""))
    for n in names:
        if n in xml_fields and xml_fields[n].strip():
            return xml_fields[n].strip()

    lower_map = {k.lower(): str(v) for k, v in data.items()}
    for n in names:
        if n.lower() in lower_map and lower_map[n.lower()].strip():
            return lower_map[n.lower()].strip()

    lower_xml = {k.lower(): v for k, v in xml_fields.items()}
    for n in names:
        if n.lower() in lower_xml and lower_xml[n.lower()].strip():
            return lower_xml[n.lower()].strip()

    return ""


@dataclass
class ProcessMemoryDetector:
    threshold_mb: int = 200

    def detect(self, ev: Dict[str, Any]) -> List[Dict[str, Any]]:
        if psutil is None:
            return []

        if str(ev.get("event_id") or "") != "1":
            return []

        pid_s = _get_field(ev, "ProcessId", "ProcessID")
        image = _get_field(ev, "Image")

        try:
            pid = int(pid_s)
        except Exception:
            return []

        try:
            p = psutil.Process(pid)
            mem_mb = p.memory_info().rss / (1024 * 1024)
        except Exception:
            return []

        if mem_mb < float(self.threshold_mb):
            return []

        ts = int(time.time())
        return [{
            "alert_id": f"mem_high_{pid}_{ts}",
            "type": "high_memory_process",
            "severity": "medium",
            "description": f"High memory process: pid={pid} mem_mb={mem_mb:.1f} image={image}",
            "evidence": {
                "pid": pid,
                "mem_mb": round(mem_mb, 1),
                "image": image,
                "detected_at": ev.get("timecreated"),
                "event_id": ev.get("event_id"),
            },
        }]
