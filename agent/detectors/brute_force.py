import time


class BruteForceDetector:
    def __init__(self, fail_threshold: int = 8, window_seconds: int = 120):
        self.fail_threshold = int(fail_threshold)
        self.window_seconds = int(window_seconds)
        self._events = {}  # key -> list[timestamps]

    def process_event(self, ev):
        # Only works if you feed Security events (EventID 4625).
        if str(ev.get("source") or "").lower() != "security":
            return []

        eid = str(ev.get("event_id") or "").strip()
        if eid != "4625":
            return []

        data = ev.get("data") or {}
        user = data.get("TargetUserName", "unknown")
        ip = data.get("IpAddress", "unknown")
        key = f"{user}|{ip}"

        now = int(time.time())
        arr = self._events.setdefault(key, [])
        arr.append(now)
        arr[:] = [t for t in arr if now - t <= self.window_seconds]

        if len(arr) >= self.fail_threshold:
            return [{
                "alert_id": f"bruteforce_{now}",
                "type": "brute_force",
                "severity": "high",
                "description": f"Possible brute force: {len(arr)} failures in {self.window_seconds}s for {user} from {ip}",
                "evidence": {"user": user, "ip": ip, "count": len(arr), "detected_at": ev.get("timecreated", "")},
            }]
        return []
