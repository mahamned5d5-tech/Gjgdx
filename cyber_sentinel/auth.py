"""Password hashing (PBKDF2-HMAC-SHA256) + signed bearer tokens (stdlib HMAC)."""
import base64, hashlib, hmac, json, os, secrets, time
from .db import new_id, now

ROLES = {"admin": 3, "analyst": 2, "viewer": 1}

def hash_password(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 240_000)
    return dk.hex(), salt.hex()

def verify_password(pw, hash_hex, salt_hex):
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), bytes.fromhex(salt_hex), 240_000)
    return hmac.compare_digest(dk.hex(), hash_hex)

def _b64(b): return base64.urlsafe_b64encode(b).rstrip(b"=").decode()
def _unb64(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

class TokenService:
    def __init__(self, secret):
        self.secret = secret.encode() if isinstance(secret, str) else secret
    def issue(self, user_id, username, role, ttl_s=8*3600):
        payload = {"sub": user_id, "usr": username, "role": role, "exp": int(now())+ttl_s}
        body = _b64(json.dumps(payload, separators=(",",":")).encode())
        sig = _b64(hmac.new(self.secret, body.encode(), hashlib.sha256).digest())
        return f"{body}.{sig}"
    def verify(self, token):
        try:
            body, sig = token.split(".", 1)
            exp = _b64(hmac.new(self.secret, body.encode(), hashlib.sha256).digest())
            if not hmac.compare_digest(exp, sig): return None
            p = json.loads(_unb64(body))
            if p["exp"] < now(): return None
            return p
        except Exception:
            return None

def load_or_create_secret(path):
    if os.path.exists(path):
        with open(path) as f: return f.read().strip()
    s = secrets.token_hex(32)
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    fd = os.open(path, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f: f.write(s)
    return s

def create_user(db, username, password, role="analyst"):
    if role not in ROLES: raise ValueError("invalid role")
    if len(password) < 8: raise ValueError("password must be at least 8 characters")
    h, s = hash_password(password)
    db.x("INSERT INTO users VALUES (?,?,?,?,?,?,?)",
         (new_id(), username, h, s, role, 1, now()))
    return db.q("SELECT id,username,role,is_active,created_at FROM users WHERE username=?",
                (username,), one=True)

def require_role(user, minimum):
    return user and ROLES.get(user.get("role"), 0) >= ROLES[minimum]
