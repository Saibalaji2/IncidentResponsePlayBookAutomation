# server/core/token_utils.py
import os, time, json, hmac, hashlib, base64
from dotenv import load_dotenv
from pathlib import Path

env_path = Path(__file__).parent.parent / '.env'
if env_path.exists():
    load_dotenv(env_path)

SECRET = os.getenv('SECRET', 'please-change-this-secret').encode()

def make_token(payload: dict, expiry_seconds: int = 600):
    payload = dict(payload)
    payload['exp'] = int(time.time()) + int(expiry_seconds)
    if 'nonce' not in payload:
        payload['nonce'] = hashlib.sha256(str(time.time()).encode()).hexdigest()[:12]
    msg = json.dumps(payload, separators=(',', ':'), sort_keys=True).encode()
    sig = hmac.new(SECRET, msg, hashlib.sha256).hexdigest()
    token = base64.urlsafe_b64encode(msg).decode() + '.' + sig
    return token

def verify_token(token: str):
    try:
        msg_b64, sig = token.split('.')
        msg = base64.urlsafe_b64decode(msg_b64.encode())
        expected = hmac.new(SECRET, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return False, 'bad_signature'
        payload = json.loads(msg)
        if payload.get('exp', 0) < int(time.time()):
            return False, 'expired'
        return True, payload
    except Exception as e:
        return False, str(e)
