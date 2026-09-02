def check_rate_limit(username: str) -> bool:
    now = time.time()
    state = _attempt_store.setdefault(username, LoginAttempt())

    # keep only recent requests
    state.request_timestamps = [
        t for t in state.request_timestamps if now - t < RATE_WINDOW
    ]

    if len(state.request_timestamps) >= RATE_MAX_REQUESTS:
        audit_log("RATE_LIMIT_EXCEEDED", username)
        return False

    state.request_timestamps.append(now)
    return True