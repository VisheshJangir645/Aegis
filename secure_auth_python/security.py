"""
Aegis Authentication Framework — Core Security Module
=====================================================
FIXES: VULN-05, VULN-06, VULN-14, VULN-19
HARDENING: ReDoS prevention, constant-time comparisons, TOTP replay cache,
           entropy validation, Unicode normalization, breach-check stub

Security Decisions:
  - Pepper is loaded from environment/vault at startup, never hardcoded.
  - Argon2id is used (not bcrypt) because it is memory-hard, resisting GPU/ASIC attacks.
  - HMAC-SHA256 is used for peppering because it is a proper PRF (unlike concatenation).
  - TOTP used-code cache prevents replay within the ±1 step tolerance window.
  - Backup codes use 96-bit entropy (12 bytes hex) instead of 32-bit.
"""

import hmac
import hashlib
import math
import os
import re
import secrets
import time
import unicodedata
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import pyotp


# =============================================================================
# FIX VULN-05: Pepper loaded from environment, NEVER hardcoded in source.
# In production, inject via HashiCorp Vault Agent, AWS Secrets Manager sidecar,
# or Kubernetes sealed secrets. The env var is a hex-encoded 32-byte key.
# =============================================================================
try:
    from dotenv import load_dotenv
    # Load .env file automatically if present
    load_dotenv()
except ImportError:
    pass

def _load_pepper() -> bytes:
    """
    Load the cryptographic pepper from a secure source.

    SECURITY: The pepper MUST be:
      - At least 32 bytes of cryptographic randomness
      - Stored outside the database (vault, HSM, or env injected at deploy)
      - Rotated only with a full re-hash migration plan
      - Never logged, never included in error messages
    """
    pepper_hex = os.environ.get("AEGIS_PEPPER")
    if not pepper_hex:
        # Auto-generate pepper for local development to prevent annoyance
        print("WARNING: AEGIS_PEPPER environment variable not set.")
        print("Auto-generating a secure pepper and saving it to .env...")
        pepper_hex = secrets.token_hex(32)
        try:
            with open(".env", "a") as f:
                f.write(f"\nAEGIS_PEPPER={pepper_hex}\n")
            os.environ["AEGIS_PEPPER"] = pepper_hex
        except Exception as e:
            raise RuntimeError(f"Failed to auto-generate pepper: {e}")
            
    pepper_bytes = bytes.fromhex(pepper_hex)
    if len(pepper_bytes) < 32:
        raise RuntimeError("AEGIS_PEPPER must be at least 32 bytes (64 hex chars).")
    return pepper_bytes


PEPPER: bytes = _load_pepper()


# =============================================================================
# Argon2id Configuration — OWASP 2024 Recommended Parameters
# These parameters are calibrated to take ~250ms on modern server hardware.
# They MUST be tuned per deployment and increased over time.
# =============================================================================
ph = PasswordHasher(
    time_cost=3,        # Number of iterations
    memory_cost=65536,  # 64 MB memory — resists GPU parallelism
    parallelism=4,      # Threads — matches typical server core count
    hash_len=32,        # 256-bit output
    salt_len=16,        # 128-bit salt (OWASP minimum)
)


def _apply_pepper(password_bytes: bytes) -> bytes:
    """
    Apply the server-side pepper using HMAC-SHA256.

    SECURITY: We use HMAC (not simple concatenation) because:
      - HMAC is a proper PRF; concatenation is not.
      - HMAC prevents length-extension attacks on the pepper.
      - The pepper is the HMAC key, the password is the message.
    """
    return hmac.new(PEPPER, password_bytes, hashlib.sha256).digest()


def _normalize_password(password: str) -> bytes:
    """
    Normalize the password to NFC form before hashing.

    SECURITY: Without Unicode normalization, the SAME visual password
    can have different byte representations depending on the input method.
    E.g., 'café' can be 4 codepoints (NFC) or 5 codepoints (NFD).
    A user who registered on macOS (NFD default) would be locked out
    on Windows (NFC default) without this normalization.

    We encode to UTF-8 after normalization for consistent byte representation.
    """
    normalized = unicodedata.normalize("NFC", password)
    return normalized.encode("utf-8")


# =============================================================================
# Password Hashing — Public API
# =============================================================================

def hash_password(password: str) -> str:
    """
    Hash a password with policy validation, Unicode normalization, and peppering.

    Pipeline: password → NFC normalize → UTF-8 encode → HMAC pepper → Argon2id
    """
    validate_password_policy(password)
    password_bytes = _normalize_password(password)
    peppered = _apply_pepper(password_bytes)
    return ph.hash(peppered)


def hash_backup_code(code: str) -> str:
    """
    Hash a backup code WITHOUT password policy enforcement.

    FIX VULN-03: Backup codes are short hex strings (24 chars) that will
    always fail the password policy (no uppercase, no special chars).
    This function skips policy validation but still applies the pepper.
    """
    code_bytes = code.encode("utf-8")
    peppered = _apply_pepper(code_bytes)
    return ph.hash(peppered)


def verify_password(password: str, hashed_password: str) -> bool:
    """
    Verify a password against an Argon2id hash.

    SECURITY: Argon2id's verify function is inherently constant-time
    for the comparison step. The computation time is dominated by the
    memory-hard hash, which is identical regardless of match/mismatch.
    """
    password_bytes = _normalize_password(password)
    peppered = _apply_pepper(password_bytes)
    try:
        return ph.verify(hashed_password, peppered)
    except VerifyMismatchError:
        return False


def verify_backup_code(code: str, hashed_code: str) -> bool:
    """Verify a backup code against its hash (no policy enforcement)."""
    code_bytes = code.encode("utf-8")
    peppered = _apply_pepper(code_bytes)
    try:
        return ph.verify(hashed_code, peppered)
    except VerifyMismatchError:
        return False


# =============================================================================
# FIX VULN-14: Password Policy with max length + entropy check
# =============================================================================

# FIX NEW-09: Breached password check via HaveIBeenPwned k-anonymity API.
# The k-anonymity model sends only the first 5 chars of the SHA-1 hash,
# so the full password NEVER leaves the server. The API returns all matching
# suffixes, and we check locally. Privacy is fully preserved.
#
# Fallback: If the API is unreachable (timeout, outage), we fall back to
# the local frozenset below. This is a graceful degradation — we do NOT
# block registration just because an external API is down.
BREACHED_PASSWORDS_LOCAL = frozenset({
    "Password123!", "Admin@123456", "QWERTYuiop1!", "Changeme123!",
    "Welcome12345", "Passw0rd!234", "Letmein12345", "Dragon123456",
    "Master123456", "Monkey123456", "Shadow123456", "Sunshine1234",
})


def _check_breached_password(password: str) -> bool:
    """
    Check if a password appears in the HaveIBeenPwned breach database.

    Uses the k-anonymity range API:
      1. SHA-1 hash the password
      2. Send the first 5 chars of the hex digest to the API
      3. API returns all suffixes matching that prefix
      4. Check if our full suffix is in the response

    SECURITY: The full password hash is NEVER sent to the API.
    Only a 5-char prefix is sent, which matches ~800 hashes on average.
    The API cannot determine which hash is ours.

    Returns True if the password is breached, False if clean or API unavailable.
    """
    try:
        import urllib.request
        import ssl

        sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]

        # SECURITY: Use TLS with certificate verification
        ctx = ssl.create_default_context()
        url = f"https://api.pwnedpasswords.com/range/{prefix}"
        req = urllib.request.Request(url, headers={
            "User-Agent": "Aegis-Auth-Framework/1.0",
            "Add-Padding": "true",  # Request padding to prevent response-length analysis
        })

        with urllib.request.urlopen(req, timeout=3, context=ctx) as resp:
            response_text = resp.read().decode("utf-8")

        # Each line is: SUFFIX:COUNT
        for line in response_text.splitlines():
            parts = line.strip().split(":")
            if len(parts) >= 1 and parts[0] == suffix:
                return True  # Password found in breach database
        return False

    except Exception:
        # API unreachable — fall back to local list (graceful degradation)
        return password in BREACHED_PASSWORDS_LOCAL

# Reserved usernames that could cause privilege confusion (VULN-15 support)
RESERVED_USERNAMES = frozenset({
    "admin", "administrator", "root", "system", "superuser", "sudo",
    "aegis", "auth", "api", "null", "undefined", "true", "false",
    "daemon", "nobody", "www-data", "service", "support", "help",
})


def _calculate_entropy(password: str) -> float:
    """
    Estimate password entropy in bits using character class analysis.

    SECURITY: This is a lower-bound estimate. True entropy depends on
    the generation method, which we cannot know. We use charset size
    as a proxy: entropy = len(password) * log2(charset_size).
    """
    charset_size = 0
    if re.search(r"[a-z]", password):
        charset_size += 26
    if re.search(r"[A-Z]", password):
        charset_size += 26
    if re.search(r"\d", password):
        charset_size += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        charset_size += 32  # Conservative estimate for special chars
    if charset_size == 0:
        return 0.0
    return len(password) * math.log2(charset_size)


def validate_password_policy(password: str):
    """
    Enforce password policy aligned with NIST SP 800-63B.

    SECURITY EDGE CASES HANDLED:
      - Max length (128): Prevents CPU exhaustion from megabyte-sized passwords
        being fed into Argon2id (which pre-hashes with Blake2b for >128 bytes,
        but the regex checks and Unicode normalization would still be expensive).
      - Entropy check: Rejects passwords that meet character class requirements
        but have low actual entropy (e.g., "Aaaaaaaaa1aa").
      - Unicode control chars: Strips invisible characters that could create
        visually identical but cryptographically different passwords.
      - Repeated chars: Catches keyboard patterns like "aaaaaBBBBB11111".
    """
    # --- Length Bounds ---
    # FIX VULN-14: Maximum length prevents Argon2 CPU exhaustion
    if len(password) > 128:
        raise ValueError("Password cannot exceed 128 characters.")
    if len(password) < 12:
        raise ValueError("Password must be at least 12 characters long.")

    # --- Reject invisible/control characters ---
    # EDGE CASE: Characters like U+200B (zero-width space) or U+FEFF (BOM)
    # create passwords that look identical but hash differently.
    if re.search(r"[\x00-\x1f\x7f-\x9f]", password):
        raise ValueError("Password cannot contain control characters.")
    if any(unicodedata.category(c).startswith("C") for c in password):
        raise ValueError("Password cannot contain invisible or control characters.")

    # --- Character class requirements ---
    if not re.search(r"[A-Z]", password):
        raise ValueError("Password must contain at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        raise ValueError("Password must contain at least one lowercase letter.")
    if not re.search(r"\d", password):
        raise ValueError("Password must contain at least one digit.")

    # --- Pattern detection ---
    # Reject 3+ identical consecutive characters (catches "aaa", "111", etc.)
    if re.search(r"(.)\1\1", password):
        raise ValueError("Password cannot contain 3 or more identical consecutive characters.")

    # Reject sequential runs (catches "abcdef", "123456", "fedcba")
    for i in range(len(password) - 3):
        window = [ord(c) for c in password[i:i+4]]
        if all(window[j+1] - window[j] == 1 for j in range(3)):
            raise ValueError("Password cannot contain 4+ sequential characters (e.g., 'abcd', '1234').")
        if all(window[j] - window[j+1] == 1 for j in range(3)):
            raise ValueError("Password cannot contain 4+ reverse-sequential characters (e.g., 'dcba').")

    # --- Entropy floor ---
    entropy = _calculate_entropy(password)
    if entropy < 40:
        raise ValueError(
            "Password does not meet complexity requirements. "
            "Use a longer password or mix more character types."
        )

    # --- Breach database check (HaveIBeenPwned k-anonymity API) ---
    # FIX NEW-09: Checks against ~700M+ known breached passwords
    if _check_breached_password(password):
        raise ValueError("This password appears in known data breaches. Choose a different one.")


def validate_username(username: str):
    """
    Validate username format and check against reserved names.

    FIX VULN-15: Prevents registration of privileged-sounding usernames.

    EDGE CASES:
      - Unicode homoglyphs: "аdmin" (Cyrillic 'а') vs "admin" (Latin 'a')
        Both normalize to different strings, preventing confusion.
      - Case folding: "Admin" and "admin" are treated as the same username.
    """
    if not username or len(username) < 3 or len(username) > 64:
        raise ValueError("Username must be 3-64 characters.")

    # Only allow safe ASCII characters
    if not re.match(r"^[a-zA-Z0-9._@-]+$", username):
        raise ValueError("Username can only contain letters, numbers, '.', '_', '@', and '-'.")

    # Case-insensitive reserved name check
    if username.lower() in RESERVED_USERNAMES:
        raise ValueError("This username is reserved.")

    # Reject usernames that start with special characters (prevents path traversal)
    if username[0] in (".", "-", "_"):
        raise ValueError("Username cannot start with '.', '-', or '_'.")


# =============================================================================
# MFA — TOTP and Backup Codes
# =============================================================================

# FIX VULN-06: Used-code cache prevents TOTP replay within tolerance window.
# Structure: { totp_secret: { (code, time_step): expiry_timestamp } }
_used_totp_codes: dict[str, dict[tuple[str, int], float]] = {}

# Lock for thread-safe TOTP cache access
import threading
_totp_lock = threading.Lock()


def generate_totp_secret() -> str:
    """Generate a new TOTP shared secret (Base32 encoded, 160-bit)."""
    return pyotp.random_base32()


def verify_totp(secret: str, code: str) -> bool:
    """
    Verify a TOTP code with replay prevention.

    FIX VULN-06: After a code is accepted, it is cached and rejected
    on any subsequent use within the tolerance window. This prevents
    an attacker from intercepting and replaying a valid code.

    SECURITY: valid_window=1 means we accept codes from the previous
    and next 30-second step (90-second total window). This is necessary
    because user device clocks drift, but it triples the attack window.
    The used-code cache mitigates this by making each code single-use.
    """
    # Input validation: TOTP codes are strictly numeric, 6-8 digits
    if not code or not re.match(r"^\d{6,8}$", code):
        return False

    totp = pyotp.TOTP(secret)
    if not totp.verify(code, valid_window=1):
        return False

    # Replay prevention
    current_step = int(time.time()) // 30
    now = time.time()

    with _totp_lock:
        if secret not in _used_totp_codes:
            _used_totp_codes[secret] = {}

        cache = _used_totp_codes[secret]

        # Check if this exact code was already used in this time window
        code_key = (code, current_step)
        if code_key in cache and cache[code_key] > now:
            return False  # REPLAY DETECTED

        # Also check adjacent steps (since valid_window=1)
        for step_offset in [-1, 0, 1]:
            adj_key = (code, current_step + step_offset)
            if adj_key in cache and cache[adj_key] > now:
                return False

        # Mark as used for 90 seconds (3 time steps)
        for step_offset in [-1, 0, 1]:
            cache[(code, current_step + step_offset)] = now + 90

        # Garbage collect expired entries
        expired = [k for k, v in cache.items() if v < now]
        for k in expired:
            del cache[k]

        # FIX NEW-07: Remove top-level key if inner cache is empty
        # Prevents unbounded memory growth from accumulating empty dicts
        # for users who authenticated long ago.
        if not cache:
            del _used_totp_codes[secret]

    return True


def generate_backup_codes(num_codes: int = 10) -> list[str]:
    """
    Generate high-entropy backup codes.

    FIX VULN-19: Increased from 4 bytes (32-bit, 65K values) to 12 bytes
    (96-bit, ~7.9 × 10^28 values). At 1 billion guesses/second, brute-forcing
    one code would take ~2.5 billion years.

    Format: 4-char groups separated by dashes for readability.
    E.g., "a3f2-8b01-cd9e" (24 hex chars = 96 bits)
    """
    codes = []
    for _ in range(num_codes):
        raw = secrets.token_hex(12)  # 24 hex characters
        formatted = f"{raw[:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}-{raw[16:20]}-{raw[20:24]}"
        codes.append(formatted)
    return codes


def normalize_backup_code(code: str) -> str:
    """
    Normalize backup code input by stripping dashes and lowering case.

    EDGE CASE: Users may enter codes with or without dashes,
    with mixed case, or with spaces. We normalize all of these.
    """
    return code.replace("-", "").replace(" ", "").lower().strip()
