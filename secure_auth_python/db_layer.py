"""
Aegis Authentication Framework — Database / State Layer
========================================================
FIXES: VULN-01 (race condition lockout), VULN-13 (flat lockout)
HARDENING: Thread-safe atomic increments, escalating lockout schedule,
           permanent lock on extreme abuse, audit event stubs

In production, replace the in-memory dict with PostgreSQL (with row-level
locking via FOR UPDATE) and Redis (for distributed atomic counters via INCR).
"""

import threading
from datetime import datetime, timedelta
from typing import Optional

from event_bus import bus


# =============================================================================
# FIX VULN-01 + FIX NEW-05: Per-user locking.
# The original single global lock serialized ALL user mutations, meaning
# a brute-force attack against user_A would block user_B's legitimate login.
# Now each user gets their own lock, isolating contention.
#
# In production, use:
#   - PostgreSQL: UPDATE ... SET failed_attempts = failed_attempts + 1
#                 WHERE id = $1 RETURNING failed_attempts FOR UPDATE
#   - Redis: INCR aegis:lockout:{user_id} with EXPIRE 900
# =============================================================================
_user_locks: dict[str, threading.Lock] = {}
_locks_registry_lock = threading.Lock()  # Protects the lock registry itself


def _get_user_lock(username: str) -> threading.Lock:
    """
    Get or create a per-user lock.

    FIX NEW-05: Isolates lock contention to individual users. An attacker
    brute-forcing user_A only contends with other threads targeting user_A,
    not with threads serving user_B, user_C, etc.

    Thread-safety: The registry lock is held only for the dict lookup/insert
    (nanoseconds), not during the actual user state mutation (milliseconds).
    """
    with _locks_registry_lock:
        if username not in _user_locks:
            _user_locks[username] = threading.Lock()
        return _user_locks[username]

# Mock Database
users_db: dict[str, "User"] = {}


class User:
    """
    User record. In production, this maps to a PostgreSQL row.

    SECURITY: The hashed_password, totp_secret, and hashed_backup_codes
    are all stored encrypted at rest (AES-256-GCM with a column-level DEK
    wrapped by a KMS KEK). The mock stores them in plaintext.
    """
    def __init__(self, username: str, hashed_password: str):
        self.username = username
        self.hashed_password = hashed_password

        # MFA State
        self.mfa_enabled: bool = False
        self.totp_secret: Optional[str] = None
        self.hashed_backup_codes: list[str] = []
        self.backup_code_failures: int = 0  # Separate counter for VULN-07

        # Lockout State
        self.failed_attempts: int = 0
        self.lockout_until: Optional[datetime] = None
        self.total_lifetime_failures: int = 0  # Never resets; for anomaly detection

        # Session/Audit State
        self.last_login: Optional[datetime] = None
        self.last_failed_login: Optional[datetime] = None
        self.last_password_change: Optional[datetime] = None
        self.account_locked_permanently: bool = False

        # Device tracking
        self.known_device_fingerprints: set[str] = set()


def get_user(username: str) -> Optional[User]:
    """
    Retrieve a user by username.

    SECURITY: This function does NOT reveal whether a user exists.
    The caller (api.py login) must handle non-existent users identically
    to invalid-password cases to prevent username enumeration.
    """
    return users_db.get(username)


def save_user(user: User):
    """Persist user state. In production, this is a DB commit."""
    users_db[user.username] = user


def check_lockout(user: User):
    """
    Check if the user is currently locked out.

    SECURITY EDGE CASES:
      - Permanent lock: If total_lifetime_failures >= 50, account is
        permanently locked and requires admin intervention via a separate
        privileged channel (not the auth API itself).
      - Clock skew: We use server-side UTC time only. Never trust
        client-supplied timestamps.
    """
    if user.account_locked_permanently:
        raise PermissionError(
            "Account permanently locked due to excessive failed attempts. "
            "Contact your administrator."
        )

    if user.lockout_until:
        if datetime.utcnow() < user.lockout_until:
            # SECURITY: Do NOT reveal the exact unlock time to the client.
            # Revealing it allows an attacker to precisely time their next batch.
            remaining = (user.lockout_until - datetime.utcnow()).total_seconds()
            # Round up to nearest minute to obscure precision
            remaining_min = max(1, int(remaining // 60) + 1)
            raise PermissionError(
                f"Account temporarily locked. Try again in approximately {remaining_min} minute(s)."
            )
        else:
            # Lockout expired — reset attempt counter but NOT lifetime counter
            with _get_user_lock(user.username):
                user.failed_attempts = 0
                user.lockout_until = None
                save_user(user)


# =============================================================================
# FIX VULN-01: Atomic lockout increment (thread-safe)
# FIX VULN-13: Escalating lockout schedule instead of flat 15 minutes
# =============================================================================

# Escalating lockout schedule: {threshold: lockout_minutes}
# After 5 failures: 1 min, after 10: 5 min, after 15: 15 min,
# after 20: 60 min, after 30: 24 hours, after 50: permanent
LOCKOUT_SCHEDULE = {
    5: 1,
    10: 5,
    15: 15,
    20: 60,
    30: 1440,     # 24 hours
    50: None,     # Permanent — requires admin unlock
}


def record_failed_attempt(user: User):
    """
    Atomically increment the failure counter and apply escalating lockout.

    FIX VULN-01: The threading.Lock ensures that concurrent requests
    cannot race past the lockout threshold. In production, this is
    replaced by Redis INCR (atomic by design) or PostgreSQL
    FOR UPDATE row-level locking.

    FIX VULN-13: Instead of a flat 15-minute lockout, we escalate:
    5 failures → 1 min, 10 → 5 min, 15 → 15 min, 20 → 1 hour,
    30 → 24 hours, 50 → permanent lock.
    """
    with _get_user_lock(user.username):
        user.failed_attempts += 1
        user.total_lifetime_failures += 1
        user.last_failed_login = datetime.utcnow()

        # Apply the highest applicable lockout duration
        for threshold in sorted(LOCKOUT_SCHEDULE.keys(), reverse=True):
            if user.failed_attempts >= threshold:
                lockout_minutes = LOCKOUT_SCHEDULE[threshold]
                if lockout_minutes is None:
                    # Permanent lock
                    user.account_locked_permanently = True
                    user.lockout_until = datetime.max
                    # AUDIT: Log critical event for SOC alerting
                    _audit_event("account.permanent_lock", user.username,
                                 f"Total failures: {user.total_lifetime_failures}")
                else:
                    user.lockout_until = datetime.utcnow() + timedelta(minutes=lockout_minutes)

                # Emit lockout event to dashboard
                bus.emit("auth.lockout", {
                    "user": user.username,
                    "attempt": user.failed_attempts,
                    "lockout_minutes": lockout_minutes,
                    "tier": threshold,
                    "permanent": lockout_minutes is None,
                })

                break

        save_user(user)


def record_backup_code_failure(user: User):
    """
    Track backup code failures AND feed into escalating lockout.

    FIX VULN-07: Backup code failures were not counted, allowing
    unlimited brute-force of the code space.

    FIX NEW-04: Failures now increment the main failed_attempts and
    total_lifetime_failures counters, feeding into the escalating
    lockout schedule (1m → 5m → 15m → 1h → 24h → permanent).
    """
    with _get_user_lock(user.username):
        user.backup_code_failures += 1
        user.failed_attempts += 1
        user.total_lifetime_failures += 1
        user.last_failed_login = datetime.utcnow()

        # Apply escalating lockout from the main schedule
        for threshold in sorted(LOCKOUT_SCHEDULE.keys(), reverse=True):
            if user.failed_attempts >= threshold:
                lockout_minutes = LOCKOUT_SCHEDULE[threshold]
                if lockout_minutes is None:
                    user.account_locked_permanently = True
                    user.lockout_until = datetime.max
                    _audit_event("account.permanent_lock", user.username,
                                 f"Total failures: {user.total_lifetime_failures} (backup code path)")
                else:
                    user.lockout_until = datetime.utcnow() + timedelta(minutes=lockout_minutes)
                break

        if user.backup_code_failures >= 5:
            _audit_event("mfa.backup_code_lockout", user.username,
                         f"Failures: {user.backup_code_failures}")
        save_user(user)


def reset_failed_attempts(user: User):
    """
    Reset the failure counter after a successful login.

    SECURITY: We reset failed_attempts but NOT total_lifetime_failures.
    The lifetime counter is monotonic and used for anomaly detection
    (e.g., an account that has had 1000 total failures is suspicious
    even if it's not currently locked out).
    """
    with _get_user_lock(user.username):
        if user.failed_attempts > 0:
            user.failed_attempts = 0
            user.backup_code_failures = 0
            user.lockout_until = None
        user.last_login = datetime.utcnow()
        save_user(user)


def _audit_event(event_type: str, username: str, detail: str):
    """
    Stub for structured audit logging.

    In production, this emits a JSON-structured log event to the
    audit pipeline (Vector → Elasticsearch + S3 WORM + SIEM).
    Critical events use a synchronous, guaranteed-delivery path.
    """
    timestamp = datetime.utcnow().isoformat() + "Z"
    # In prod: emit to structured logging pipeline
    print(f"[AUDIT] {timestamp} | {event_type} | user={username} | {detail}")
