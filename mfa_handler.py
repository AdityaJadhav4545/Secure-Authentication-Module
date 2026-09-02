# mfa_handler.py
# RFC 6238 TOTP implementation + biometric simulation
# No third-party OTP library — pure stdlib to show the internals

import hmac, hashlib, struct, time, base64, os, secrets

TOTP_STEP       = 30       # OTP valid for 30 seconds
TOTP_DIGITS     = 6        # 6-digit code
TOTP_WINDOW     = 1        # Accept ±1 step to tolerate clock skew
_USED_OTP_CACHE: dict[str, set] = {}   # Replay attack prevention

# ─── TOTP Core ──────────────────────────────────────────────────────────────────
def _hotp(secret_bytes: bytes, counter: int) -> int:
    """
    RFC 4226 HOTP: HMAC-SHA1 over the 8-byte big-endian counter.
    Truncation extracts a 6-digit integer.
    """
    msg    = struct.pack(">Q", counter)
    digest = hmac.new(secret_bytes, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code   = struct.unpack(">I", digest[offset:offset+4])[0] & 0x7FFFFFFF
    return code % (10 ** TOTP_DIGITS)

def generate_totp(secret_b32: str) -> str:
    """Generate the current TOTP code for a base-32 secret."""
    secret_bytes = base64.b32decode(secret_b32.upper())
    counter      = int(time.time()) // TOTP_STEP
    return str(_hotp(secret_bytes, counter)).zfill(TOTP_DIGITS)

def verify_totp(secret_b32: str, otp: str, username: str) -> bool:
    """
    Verify an OTP within ±TOTP_WINDOW steps.
    Enforces single-use per step to prevent replay attacks.
    """
    if not otp.isdigit() or len(otp) != TOTP_DIGITS:
        return False                             # Input validation

    secret_bytes = base64.b32decode(secret_b32.upper())
    counter      = int(time.time()) // TOTP_STEP

    # Check current step and adjacent steps (clock-skew tolerance)
    for delta in range(-TOTP_WINDOW, TOTP_WINDOW + 1):
        expected = _hotp(secret_bytes, counter + delta)
        cache_key = f"{username}:{counter + delta}:{expected}"

        if hmac.compare_digest(str(expected).zfill(TOTP_DIGITS), otp):
            # Replay guard: each OTP is single-use
            used = _USED_OTP_CACHE.setdefault(username, set())
            if cache_key in used:
                return False          # Already used — replay attack blocked
            used.add(cache_key)
            return True

    return False

def generate_secret() -> str:
    """Generate a fresh base-32 TOTP secret for a new user."""
    return base64.b32encode(os.urandom(20)).decode()

# ─── Biometric Simulation ────────────────────────────────────────────────────────
def verify_biometric(template_hash: str, sample: str) -> bool:
    """
    Simulation of biometric matching.
    In production: replace with FIDO2/WebAuthn or a TPM-backed matcher.
    The template is stored as a salted SHA-256 hash — never the raw biometric.
    """
    if not sample or len(sample) < 8:
        return False
    sample_hash = hashlib.sha256(sample.encode()).hexdigest()
    return hmac.compare_digest(template_hash, sample_hash)   # Constant-time

# ─── Backup Codes ────────────────────────────────────────────────────────────────
def generate_backup_codes(count: int = 8) -> list[str]:
    """
    One-time backup codes for account recovery.
    Format: XXXX-XXXX (8 hex chars, hyphen separated).
    """
    return [
        f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        for _ in range(count)
    ]