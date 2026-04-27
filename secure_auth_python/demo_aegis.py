import os
import secrets
import subprocess
import time
import requests
import pyotp

# 1. Set the pepper
os.environ["AEGIS_PEPPER"] = secrets.token_hex(32)

print("Starting Aegis Auth API...")
server_process = subprocess.Popen(
    ["uvicorn", "api:app", "--host", "127.0.0.1", "--port", "8000"],
    env=os.environ.copy(),
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL
)

time.sleep(2)  # Wait for server to start

BASE_URL = "http://127.0.0.1:8000"

try:
    print("\n--- 1. Testing Registration ---")
    res = requests.post(f"{BASE_URL}/api/auth/register", json={
        "username": "testuser",
        "password": "Aegis!Demo!VerySecure!2026"
    })
    print("Registration Response:", res.status_code, res.json())

    print("\n--- 2. Testing Anti-Enumeration (Non-existent user) ---")
    start = time.time()
    res = requests.post(f"{BASE_URL}/api/auth/login", json={
        "username": "doesnotexist",
        "password": "AnyPassword123!"
    })
    elapsed = time.time() - start
    print(f"Login non-existent user: {res.status_code} {res.json()} (Took {elapsed:.2f}s)")

    print("\n--- 3. Testing Real User Login ---")
    start = time.time()
    res = requests.post(f"{BASE_URL}/api/auth/login", json={
        "username": "testuser",
        "password": "Aegis!Demo!VerySecure!2026"
    })
    elapsed = time.time() - start
    print(f"Login real user: {res.status_code} {res.json()} (Took {elapsed:.2f}s)")
    
    # We need to test MFA enrollment but our mock doesn't fully validate JWT yet
    # so we'll just mock the Authorization header mapping for testuser
    print("\n--- 4. Testing Authenticated MFA Enrollment ---")
    res = requests.post(f"{BASE_URL}/api/mfa/enroll", headers={
        "Authorization": "Bearer dummy_token",
        "X-Authenticated-User": "testuser"
    })
    mfa_data = res.json()
    print("MFA Enrollment Response:", res.status_code)
    if "totp_secret" in mfa_data:
        totp_secret = mfa_data["totp_secret"]
        print("  Obtained TOTP Secret:", totp_secret)
        print("  Obtained Backup Codes (first 2):", mfa_data["backup_codes"][:2])
    
    print("\n--- 5. Testing Login with MFA Required (without code) ---")
    res = requests.post(f"{BASE_URL}/api/auth/login", json={
        "username": "testuser",
        "password": "Aegis!Demo!VerySecure!2026"
    })
    print("Login without TOTP Code:", res.status_code, res.json())
    
    print("\n--- 6. Testing Login with TOTP Code ---")
    totp = pyotp.TOTP(totp_secret)
    current_code = totp.now()
    print(f"  Generated code: {current_code}")
    res = requests.post(f"{BASE_URL}/api/auth/login", json={
        "username": "testuser",
        "password": "Aegis!Demo!VerySecure!2026",
        "totp_code": current_code
    })
    print("Login with valid TOTP:", res.status_code, res.json())

    print("\n--- 7. Testing TOTP Replay Attack ---")
    print(f"  Reusing the same code: {current_code}")
    res = requests.post(f"{BASE_URL}/api/auth/login", json={
        "username": "testuser",
        "password": "Aegis!Demo!VerySecure!2026",
        "totp_code": current_code
    })
    print("Login replay TOTP:", res.status_code, res.json())

    print("\n--- 8. Testing Account Lockout (5 bad passwords) ---")
    for i in range(5):
        res = requests.post(f"{BASE_URL}/api/auth/login", json={
            "username": "testuser",
            "password": "Bad!Password!Guess!111",
            "totp_code": "000000"
        })
        print(f"Bad attempt {i+1}: {res.status_code} {res.json()}")
    
    print("Attempting to login normally after lockout:")
    res = requests.post(f"{BASE_URL}/api/auth/login", json={
        "username": "testuser",
        "password": "StrongPassword123!"
    })
    print("Post-lockout login attempt:", res.status_code, res.json())

finally:
    print("\nShutting down API...")
    server_process.terminate()
    server_process.wait()
