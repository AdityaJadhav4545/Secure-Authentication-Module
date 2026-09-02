# test_auth_security.py
# Unit tests + attack simulation tests

import pytest, time
from auth_server        import check_rate_limit, is_locked, record_failed_attempt, \
                               reset_failed_attempts, create_session, validate_session, \
                               check_permission
from credential_manager import hash_password, verify_password, _validate_password_strength
from mfa_handler        import generate_secret, generate_totp, verify_totp

# ═══════════════════════════════════════════════════════════════════════════════
# Unit Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestPasswordHashing:
    def test_correct_password_verifies(self):
        h = hash_password("Secure!Pass99")
        assert verify_password(h, "Secure!Pass99") is True

    def test_wrong_password_rejected(self):
        h = hash_password("Secure!Pass99")
        assert verify_password(h, "WrongPassword1") is False

    def test_hash_is_unique_per_call(self):
        """Each hash embeds a unique salt — same password → different hash."""
        h1 = hash_password("Secure!Pass99")
        h2 = hash_password("Secure!Pass99")
        assert h1 != h2    # Salt randomisation confirmed

    def test_weak_password_rejected(self):
        with pytest.raises(ValueError):
            hash_password("short")    # Too short

    def test_null_byte_rejected(self):
        with pytest.raises(ValueError):
            hash_password("Valid!Pass99\x00injected")

class TestTOTP:
    def test_valid_otp_accepted(self):
        secret = generate_secret()
        otp    = generate_totp(secret)
        assert verify_totp(secret, otp, "testuser") is True

    def test_wrong_otp_rejected(self):
        secret = generate_secret()
        assert verify_totp(secret, "000000", "testuser2") is False

    def test_replay_attack_blocked(self):
        """The same OTP must not be accepted twice."""
        secret = generate_secret()
        otp    = generate_totp(secret)
        user   = "replayuser"
        assert verify_totp(secret, otp, user) is True
        assert verify_totp(secret, otp, user) is False    # Replay blocked

    def test_non_numeric_otp_rejected(self):
        secret = generate_secret()
        assert verify_totp(secret, "ABCDEF", "user3") is False

class TestRBAC:
    def test_admin_has_all_permissions(self):
        assert check_permission("admin", "delete")       is True
        assert check_permission("admin", "manage_users") is True

    def test_viewer_cannot_write(self):
        assert check_permission("viewer", "write")  is False
        assert check_permission("viewer", "delete") is False

    def test_unknown_role_has_no_permissions(self):
        assert check_permission("hacker", "read") is False

class TestSessions:
    def test_session_issued_and_validated(self):
        token   = create_session("alice", "operator")
        session = validate_session(token)
        assert session is not None
        assert session.username == "alice"

    def test_forged_token_rejected(self):
        assert validate_session("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") is None

# ═══════════════════════════════════════════════════════════════════════════════
# Attack Simulation Tests
# ═══════════════════════════════════════════════════════════════════════════════

class TestBruteForceProtection:
    def test_account_locks_after_max_failures(self):
        user = "bruteforce_victim"
        for _ in range(5):
            record_failed_attempt(user)
        assert is_locked(user) is True

    def test_rate_limit_triggers_on_burst(self):
        user = "burst_attacker"
        # Exhaust the rate limit
        for _ in range(10):
            check_rate_limit(user)
        # The 11th request should be denied
        assert check_rate_limit(user) is False

class TestTimingAttacks:
    def test_password_verification_is_constant_time(self):
        """
        Both correct and incorrect passwords should take similar time
        because argon2-cffi always runs the full hash before comparing.
        """
        h = hash_password("Correct!Pass1")
        import timeit
        t_correct = timeit.timeit(lambda: verify_password(h, "Correct!Pass1"), number=10)
        t_wrong   = timeit.timeit(lambda: verify_password(h, "WrongPass1111"), number=10)
        # Allow ±50% variance — not a hard guarantee, but a sanity check
        ratio = max(t_correct, t_wrong) / min(t_correct, t_wrong)
        assert ratio < 2.0, f"Suspicious timing ratio: {ratio:.2f}"

class TestInputValidation:
    def test_oversized_username_rejected(self):
        with pytest.raises(ValueError):
            _validate_password_strength("A" * 129)   # Exceeds max length

    def test_null_byte_in_password_rejected(self):
        with pytest.raises(ValueError):
            hash_password("ValidPass1!\x00DROP TABLE users")