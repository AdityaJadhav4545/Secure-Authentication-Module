# auth_server.py
# Secure Authentication Server (Final Clean Version)

from credential_manager import hash_password, verify_password, EncryptedCredentialStore
import hmac, time, os, json, secrets
from dataclasses import dataclass, field
from typing import Optional

# ─── Initialize Secure Credential Store ─────────────────────────────────────────
cred_store = EncryptedCredentialStore()

# Create default user (runs on start)
hashed = hash_password("Admin@123456")
cred_store.set("admin", hashed + "|admin")

# ─── Constants ─────────────────────────────────────────────────────────────────
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_DURATION    = 300
SESSION_TTL         = 3600
RATE_WINDOW         = 60
RATE_MAX_REQUESTS   = 10

# ─── RBAC Roles ────────────────────────────────────────────────────────────────
ROLES = {
    "admin":    ["read", "write", "delete", "manage_users", "view_logs"],
    "operator": ["read", "write"],
    "viewer":   ["read"],
    "guest":    [],
}

# ─── Data Structures ───────────────────────────────────────────────────────────
@dataclass
class LoginAttempt:
    failed_count: int = 0
    locked_until: float = 0.0
    request_timestamps: list = field(default_factory=list)

@dataclass
class Session:
    token: str
    username: str
    role: str
    created_at: float
    expires_at: float

_attempt_store = {}
_session_store = {}

# ─── Rate Limiting ─────────────────────────────────────────────────────────────
def check_rate_limit(username: str) -> bool:
    now = time.time()
    state = _attempt_store.setdefault(username, LoginAttempt())

    state.request_timestamps = [t for t in state.request_timestamps if now - t < RATE_WINDOW]

    if len(state.request_timestamps) >= RATE_MAX_REQUESTS:
        audit_log("RATE_LIMIT_EXCEEDED", username)
        return False

    state.request_timestamps.append(now)
    return True

# ─── Lockout Handling ──────────────────────────────────────────────────────────
def is_locked(username: str) -> bool:
    state = _attempt_store.get(username)
    return state and time.time() < state.locked_until

def record_failed_attempt(username: str):
    state = _attempt_store.setdefault(username, LoginAttempt())
    state.failed_count += 1

    if state.failed_count >= MAX_FAILED_ATTEMPTS:
        state.locked_until = time.time() + LOCKOUT_DURATION
        audit_log("ACCOUNT_LOCKED", username)

def reset_failed_attempts(username: str):
    state = _attempt_store.get(username)
    if state:
        state.failed_count = 0
        state.locked_until = 0.0

# ─── Session Management ─────────────────────────────────────────────────────────
def create_session(username: str, role: str) -> str:
    token = secrets.token_hex(32)
    now = time.time()

    _session_store[token] = Session(
        token=token,
        username=username,
        role=role,
        created_at=now,
        expires_at=now + SESSION_TTL
    )

    audit_log("SESSION_CREATED", username, detail=f"role={role}")
    return token

def validate_session(token: str) -> Optional[Session]:
    session = _session_store.get(token)

    if not session:
        return None

    if time.time() > session.expires_at:
        del _session_store[token]
        return None

    return session

def revoke_session(token: str):
    _session_store.pop(token, None)

# ─── RBAC ──────────────────────────────────────────────────────────────────────
def check_permission(role: str, permission: str) -> bool:
    return permission in ROLES.get(role, [])

# ─── Audit Logging ─────────────────────────────────────────────────────────────
_LOG_SECRET = os.environ.get("LOG_SECRET", secrets.token_hex(32)).encode()

def audit_log(event: str, username: str, detail: str = ""):
    entry = {
        "ts": time.time(),
        "event": event,
        "user": username,
        "detail": detail
    }

    payload = json.dumps(entry, sort_keys=True).encode()
    sig = hmac.new(_LOG_SECRET, payload, digestmod="sha256").hexdigest()

    print(f"[AUDIT] {payload.decode()} | sig={sig[:16]}…")

# ─── 🔐 AUTHENTICATION FUNCTION (FINAL) ─────────────────────────────────────────
def authenticate(username: str, password: str) -> Optional[str]:

    if not check_rate_limit(username):
        audit_log("AUTH_FAIL_RATE_LIMIT", username)
        return None

    if is_locked(username):
        audit_log("AUTH_FAIL_LOCKED", username)
        return None

    # Get encrypted credential
    data = cred_store.get(username)

    if not data:
        record_failed_attempt(username)
        audit_log("AUTH_FAIL_NO_USER", username)
        return None

    stored_hash, role = data.split("|")

    # Verify password using Argon2
    if not verify_password(stored_hash, password):
        record_failed_attempt(username)
        audit_log("AUTH_FAIL_BAD_PASSWORD", username)
        return None

    reset_failed_attempts(username)

    token = create_session(username, role)

    audit_log("AUTH_SUCCESS", username)

    return token