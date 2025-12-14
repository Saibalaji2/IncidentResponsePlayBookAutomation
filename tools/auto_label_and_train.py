# tools/auto_label_and_train.py
import argparse
import re
import sys
from typing import Dict, Any, List, Tuple, Set
import requests

DEFAULT_BACKEND = "http://127.0.0.1:8000"

SAFE_FP_PATH_PATTERNS = [
    r"\\windows\\system32\\",
    r"\\program files\\",
    r"\\program files \(x86\)\\",
    r"\\microsoft\\edge\\",
    r"\\bravesoftware\\brave-browser\\",
    r"\\google\\chrome\\",
    r"\\mozilla firefox\\",
]

SUSPICIOUS_TP_PATTERNS = [
    r"\\appdata\\local\\temp\\",
    r"\\appdata\\roaming\\",
]

ENCODED_PS_HINTS = [
    " -enc ",
    " -encodedcommand ",
    "frombase64string",
]


def req_get(url: str, params=None, headers=None, timeout: int = 15):
    return requests.get(url, params=params, headers=headers, timeout=timeout)


def req_post(url: str, json_body=None, headers=None, timeout: int = 20):
    return requests.post(url, json=json_body, headers=headers, timeout=timeout)


def get_alerts(base: str, limit: int = 200) -> List[Dict[str, Any]]:
    r = req_get(f"{base}/alerts", params={"limit": limit}, timeout=20)
    r.raise_for_status()
    data = r.json()
    return data.get("items", [])


def label_alert(base: str, api_key: str, alert_id: str, label: str, suppress_mode: str = "") -> Dict[str, Any]:
    headers = {}
    if api_key:
        headers["X-API-Key"] = api_key
    payload = {"label": label}
    if suppress_mode:
        payload["suppress_mode"] = suppress_mode
    r = req_post(f"{base}/alerts/{alert_id}/label", json_body=payload, headers=headers, timeout=25)
    r.raise_for_status()
    return r.json()


def train(base: str, api_key: str) -> Dict[str, Any]:
    headers = {}
    if api_key:
        headers["X-API-Key"] = api_key
    r = req_post(f"{base}/ml/train", json_body={}, headers=headers, timeout=60)
    r.raise_for_status()
    return r.json()


def looks_like_fp(alert: Dict[str, Any]) -> Tuple[bool, str]:
    ev = alert.get("evidence") or {}
    p = str(ev.get("image") or ev.get("filename") or "")
    p_low = p.lower()

    for pat in SAFE_FP_PATH_PATTERNS:
        if re.search(pat, p_low):
            if ev.get("image"):
                return True, "process"
            if ev.get("filename"):
                return True, "file"
            return True, "correlation"
    return False, ""


def looks_like_tp(alert: Dict[str, Any]) -> bool:
    ev = alert.get("evidence") or {}
    img = str(ev.get("image") or "").lower()
    cmd = str(ev.get("command_line") or "").lower()

    for pat in SUSPICIOUS_TP_PATTERNS:
        if re.search(pat, img):
            for h in ENCODED_PS_HINTS:
                if h in cmd:
                    return True
            parent = str(ev.get("parent_image") or ev.get("parent") or "").lower()
            if "powershell" in parent or "cmd.exe" in parent:
                return True
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backend", default=DEFAULT_BACKEND)
    ap.add_argument("--api-key", default="")
    ap.add_argument("--limit", type=int, default=200)
    ap.add_argument("--max-fp", type=int, default=10)
    ap.add_argument("--max-tp", type=int, default=5)
    ap.add_argument("--repair-tp", action="store_true")
    ap.add_argument("--force-tp-from-highscore", action="store_true",
                    help="If no TP found, label highest-score unlabeled alerts as TP")
    args = ap.parse_args()

    print(f"[INFO] backend = {args.backend}", flush=True)

    try:
        r = req_get(f"{args.backend}/", timeout=5)
        r.raise_for_status()
        print("[OK] backend reachable", flush=True)
    except Exception as e:
        print(f"[ERROR] backend not reachable: {e}", flush=True)
        sys.exit(1)

    alerts = get_alerts(args.backend, limit=args.limit)
    print(f"[OK] fetched {len(alerts)} alerts", flush=True)

    labeled_this_run: Set[str] = set()

    # repair step
    if args.repair_tp:
        print("[INFO] repair-tp enabled...", flush=True)
        repaired = 0
        for a in alerts:
            if repaired >= args.max_tp:
                break
            aid = a.get("id")
            if not aid or aid in labeled_this_run:
                continue
            if a.get("label") == "false_positive" and looks_like_tp(a):
                label_alert(args.backend, args.api_key, aid, "true_positive")
                labeled_this_run.add(aid)
                print(f"[REPAIR TP] {aid} -> true_positive", flush=True)
                repaired += 1

    # label TP
    new_tp = 0
    for a in alerts:
        if new_tp >= args.max_tp:
            break
        aid = a.get("id")
        if not aid or aid in labeled_this_run:
            continue
        if a.get("label") in ("true_positive", "false_positive"):
            continue
        if looks_like_tp(a):
            label_alert(args.backend, args.api_key, aid, "true_positive")
            labeled_this_run.add(aid)
            print(f"[TP] labeled {aid} type={a.get('alert_type')}", flush=True)
            new_tp += 1

    # optional fallback: force TP from high score
    if new_tp == 0 and args.force_tp_from_highscore:
        print("[WARN] No TP found by heuristics. Forcing TP from highest-score alerts...", flush=True)
        # pick highest score unlabeled
        candidates = []
        for a in alerts:
            aid = a.get("id")
            if not aid or aid in labeled_this_run:
                continue
            if a.get("label") in ("true_positive", "false_positive"):
                continue
            candidates.append(a)
        candidates.sort(key=lambda x: int(x.get("score") or 0), reverse=True)
        for a in candidates[: max(2, args.max_tp)]:
            aid = a.get("id")
            label_alert(args.backend, args.api_key, aid, "true_positive")
            labeled_this_run.add(aid)
            print(f"[TP-FORCED] labeled {aid} score={a.get('score')}", flush=True)
            new_tp += 1

    # label FP
    new_fp = 0
    for a in alerts:
        if new_fp >= args.max_fp:
            break
        aid = a.get("id")
        if not aid or aid in labeled_this_run:
            continue
        if a.get("label") in ("true_positive", "false_positive"):
            continue
        ok, mode = looks_like_fp(a)
        if ok:
            label_alert(args.backend, args.api_key, aid, "false_positive", suppress_mode=mode)
            labeled_this_run.add(aid)
            print(f"[FP] labeled {aid} mode={mode} type={a.get('alert_type')}", flush=True)
            new_fp += 1

    print("\n=== SUMMARY ===", flush=True)
    print(f"New TP labeled: {new_tp}", flush=True)
    print(f"New FP labeled: {new_fp}", flush=True)

    print("[INFO] training ML...", flush=True)
    t = train(args.backend, args.api_key)
    print("[OK] train response:", flush=True)
    print(t, flush=True)


if __name__ == "__main__":
    try:
        main()
    except requests.exceptions.Timeout:
        print("[ERROR] Request timed out.", flush=True)
        sys.exit(2)
    except Exception as e:
        print(f"[ERROR] {type(e).__name__}: {e}", flush=True)
        sys.exit(3)
