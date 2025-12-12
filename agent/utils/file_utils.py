# agent/utils/file_utils.py
import hashlib

def compute_hashes(path):
    try:
        with open(path, "rb") as f:
            data = f.read()
    except Exception:
        return {}
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest()
    }
