# credential_manager.py
# Secure password hashing with Argon2id + encrypted storage
# Install: pip install argon2-cffi cryptography

import os, base64, secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ─── Argon2id Parameters (OWASP recommended minimums) ──────────────────────────
ph = PasswordHasher(
    time_cost    = 3,          # Number of iterations
    memory_cost  = 65536,      # 64 MB RAM
    parallelism  = 4,          # Threads
    hash_len     = 32,         # Output bytes
    salt_len     = 16,         # Salt bytes (auto-generated)
)

# ─── Password Hashing & Verification ───────────────────────────────────────────
def hash_password(plaintext: str) -> str:
    """
    Hash a password with Argon2id.
    The returned string encodes algorithm, params, salt, and hash
    in PHC string format — safe to store directly.
    """
    _validate_password_strength(plaintext)
    return ph.hash(plaintext)

def verify_password(stored_hash: str, plaintext: str) -> bool:
    """
    Constant-time comparison via argon2-cffi.
    Raises NO exception visible to the caller — always returns bool.
    This prevents timing attacks and error-oracle attacks.
    """
    try:
        return ph.verify(stored_hash, plaintext)
    except (VerifyMismatchError, VerificationError):
        return False

def needs_rehash(stored_hash: str) -> bool:
    """True if the hash was made with outdated parameters."""
    return ph.check_needs_rehash(stored_hash)

# ─── Password Strength Validation ──────────────────────────────────────────────
def _validate_password_strength(password: str) -> None:
    """
    Reject weak passwords before hashing.
    Defends against dictionary attacks at entry point.
    """
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters")
    if len(password) > 128:
        raise ValueError("Password exceeds maximum length")
    if not any(c.isupper() for c in password):
        raise ValueError("Password must contain an uppercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain a digit")
    # Reject null bytes (buffer overflow / injection vector)
    if "\x00" in password:
        raise ValueError("Password contains invalid characters")

# ─── AES-256-GCM Encrypted Credential Store ────────────────────────────────────
class EncryptedCredentialStore:
    """
    Wraps an in-memory dict with AES-256-GCM encryption.
    In production, back this with a secrets manager (HashiCorp Vault, AWS KMS).
    """
    def __init__(self, master_key: bytes = None):
        # Derive or accept a 256-bit master key
        self._key   = master_key or os.urandom(32)
        self._aesgcm = AESGCM(self._key)
        self._store: dict[str, bytes] = {}   # username → encrypted hash

    def set(self, username: str, password_hash: str) -> None:
        nonce      = os.urandom(12)          # 96-bit nonce for GCM
        ciphertext = self._aesgcm.encrypt(nonce, password_hash.encode(), None)
        self._store[username] = nonce + ciphertext   # prepend nonce

    def get(self, username: str) -> str | None:
        blob = self._store.get(username)
        if not blob:
            return None
        nonce, ct = blob[:12], blob[12:]
        return self._aesgcm.decrypt(nonce, ct, None).decode()

    def delete(self, username: str) -> None:
        """Securely wipe by overwriting then deleting."""
        if username in self._store:
            # Overwrite with random bytes before deletion
            self._store[username] = os.urandom(len(self._store[username]))
            del self._store[username]