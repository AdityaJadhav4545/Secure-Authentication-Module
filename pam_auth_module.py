# pam_auth_module.py
# Python-level simulation of a PAM module integration
# In production: use pam_python or write pam_custom.so in C

"""
/etc/pam.d/common-auth configuration to use this module:

  auth    required    pam_python.so pam_auth_module.py
  auth    required    pam_unix.so nullok_secure
  account required    pam_python.so pam_auth_module.py
  session required    pam_python.so pam_auth_module.py

The PAM conversation functions below implement the standard
pam_sm_authenticate / pam_sm_acct_mgmt / pam_sm_open_session contract.
"""

from auth_server      import check_rate_limit, is_locked, record_failed_attempt, \
                             reset_failed_attempts, create_session, audit_log
from credential_manager import verify_password
from mfa_handler        import verify_totp

# Simulated PAM return codes (match libpam constants)
PAM_SUCCESS     = 0
PAM_AUTH_ERR    = 7
PAM_ACCT_EXPIRED= 13
PAM_MAXTRIES    = 24

# In-memory user database (replace with /etc/shadow + encrypted store)
USER_DB = {
    "alice": {
        "hash":       "$argon2id$...",   # Real hash from hash_password()
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "role":        "operator",
        "active":      True,
    }
}

def pam_sm_authenticate(pamh, flags, argv):
    """Primary authentication entry point called by PAM."""
    try:
        username = pamh.get_item(pamh.PAM_USER)
        password = pamh.conversation(pamh.Message(pamh.PAM_PROMPT_ECHO_OFF,
                                                   "Password: ")).resp
        otp      = pamh.conversation(pamh.Message(pamh.PAM_PROMPT_ECHO_OFF,
                                                   "OTP: ")).resp

        # Sanitise inputs
        username = username.strip()[:64]
        password = password.strip()[:128]
        otp      = otp.strip()[:6]

        # Rate limit check
        if not check_rate_limit(username):
            audit_log("AUTH_RATE_LIMITED", username)
            return PAM_MAXTRIES

        # Account lockout check
        if is_locked(username):
            audit_log("AUTH_LOCKED", username)
            return PAM_MAXTRIES

        user = USER_DB.get(username)
        if not user or not user["active"]:
            # Avoid username enumeration: run fake verify to maintain timing
            verify_password("$argon2id$dummy", password)
            audit_log("AUTH_UNKNOWN_USER", username)
            return PAM_AUTH_ERR

        # Password verification (constant-time)
        if not verify_password(user["hash"], password):
            record_failed_attempt(username)
            audit_log("AUTH_BAD_PASSWORD", username)
            return PAM_AUTH_ERR

        # MFA verification
        if not verify_totp(user["totp_secret"], otp, username):
            record_failed_attempt(username)
            audit_log("AUTH_BAD_OTP", username)
            return PAM_AUTH_ERR

        # All factors passed
        reset_failed_attempts(username)
        token = create_session(username, user["role"])
        audit_log("AUTH_SUCCESS", username, detail=f"session={token[:8]}…")
        return PAM_SUCCESS

    except Exception as exc:
        audit_log("AUTH_EXCEPTION", "unknown", detail=str(exc))
        return PAM_AUTH_ERR

def pam_sm_acct_mgmt(pamh, flags, argv):
    """Account validity check (called after authentication)."""
    username = pamh.get_item(pamh.PAM_USER)
    user = USER_DB.get(username)
    if not user or not user["active"]:
        return PAM_ACCT_EXPIRED
    return PAM_SUCCESS

def pam_sm_open_session(pamh, flags, argv):
    """Called when a session opens. Good place to set environment vars."""
    username = pamh.get_item(pamh.PAM_USER)
    audit_log("SESSION_OPEN", username)
    return PAM_SUCCESS

def pam_sm_close_session(pamh, flags, argv):
    """Called when session ends."""
    username = pamh.get_item(pamh.PAM_USER)
    audit_log("SESSION_CLOSE", username)
    return PAM_SUCCESS