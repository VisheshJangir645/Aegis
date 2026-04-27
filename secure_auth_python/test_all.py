"""
Aegis Authentication Framework — Comprehensive Functional Test Suite
=====================================================================
Tests all API endpoints, WebSocket connectivity, and error handling paths.
"""

import requests
import json
import sys

BASE = "http://127.0.0.1:8000"
passed = 0
failed = 0
errors = []


def test(name, fn):
    global passed, failed
    try:
        fn()
        passed += 1
        print(f"  [PASS] {name}")
    except AssertionError as e:
        failed += 1
        errors.append((name, str(e)))
        print(f"  [FAIL] {name}: {e}")
    except Exception as e:
        failed += 1
        errors.append((name, str(e)))
        print(f"  [ERROR] {name}: {e}")


# ── TEST 1: Health Check ──
def test_health():
    r = requests.get(f"{BASE}/health")
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    body = r.json()
    assert body["status"] == "ok", f"Expected ok, got {body}"
    cc = r.headers.get("Cache-Control", "")
    assert "max-age" in cc, f"Missing Cache-Control header, got: '{cc}'"
    print(f"    Response: {body}, Cache-Control: {cc}")

test("Health Check", test_health)


# ── TEST 2: User Registration ──
def test_register():
    r = requests.post(f"{BASE}/api/auth/register", json={
        "username": "testrunner01",
        "password": "Secur3P@ssw0rd!XyZ"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}: {r.text}"
    body = r.json()
    assert "Registration successful" in body.get("message", ""), f"Unexpected: {body}"
    print(f"    Response: {body}")

test("User Registration", test_register)


# ── TEST 3: Duplicate Registration ──
def test_duplicate_register():
    r = requests.post(f"{BASE}/api/auth/register", json={
        "username": "testrunner01",
        "password": "An0therP@ssw0rd!99"
    })
    assert r.status_code == 400, f"Expected 400, got {r.status_code}"
    body = r.json()
    assert "unavailable" in body.get("detail", "").lower(), f"Unexpected: {body}"
    print(f"    Response: {body}")

test("Duplicate Registration Rejected", test_duplicate_register)


# ── TEST 4: Reserved Username ──
def test_reserved_username():
    r = requests.post(f"{BASE}/api/auth/register", json={
        "username": "admin",
        "password": "Secur3P@ssw0rd!XyZ"
    })
    assert r.status_code == 400, f"Expected 400, got {r.status_code}"
    print(f"    Response: {r.json()}")

test("Reserved Username Rejected", test_reserved_username)


# ── TEST 5: Weak Password ──
def test_weak_password():
    r = requests.post(f"{BASE}/api/auth/register", json={
        "username": "testrunner02",
        "password": "short"
    })
    assert r.status_code == 400, f"Expected 400, got {r.status_code}"
    print(f"    Response: {r.json()}")

test("Weak Password Rejected", test_weak_password)


# ── TEST 6: Successful Login ──
def test_login_success():
    r = requests.post(f"{BASE}/api/auth/login", json={
        "username": "testrunner01",
        "password": "Secur3P@ssw0rd!XyZ"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}: {r.text}"
    body = r.json()
    assert body.get("status") == "SUCCESS", f"Unexpected: {body}"
    print(f"    Response: {body}")

test("Successful Login", test_login_success)


# ── TEST 7: Wrong Password ──
def test_wrong_password():
    r = requests.post(f"{BASE}/api/auth/login", json={
        "username": "testrunner01",
        "password": "WrongPassword123!"
    })
    assert r.status_code == 401, f"Expected 401, got {r.status_code}"
    body = r.json()
    assert "invalid" in body.get("detail", "").lower(), f"Unexpected: {body}"
    print(f"    Response: {body}")

test("Wrong Password Rejected", test_wrong_password)


# ── TEST 8: Non-existent User (anti-enumeration) ──
def test_nonexistent_user():
    r = requests.post(f"{BASE}/api/auth/login", json={
        "username": "i_dont_exist_xyz",
        "password": "SomePassword123!"
    })
    assert r.status_code == 401, f"Expected 401, got {r.status_code}"
    body = r.json()
    # Should give same error as wrong password (anti-enumeration)
    assert "invalid" in body.get("detail", "").lower(), f"Unexpected: {body}"
    print(f"    Response: {body}")

test("Non-existent User (anti-enumeration)", test_nonexistent_user)


# ── TEST 9: MFA Enrollment without auth (should 401) ──
def test_mfa_no_auth():
    r = requests.post(f"{BASE}/api/mfa/enroll")
    assert r.status_code == 401, f"Expected 401, got {r.status_code}"
    print(f"    Response: {r.json()}")

test("MFA Enrollment without Auth", test_mfa_no_auth)


# ── TEST 10: Dashboard Snapshot ──
def test_snapshot():
    r = requests.get(f"{BASE}/api/dashboard/snapshot")
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    data = r.json()
    assert data.get("type") == "snapshot", f"Expected snapshot type, got: {data.get('type')}"
    kpi = data.get("data", {}).get("kpi", {})
    assert "auth_success_24h" in kpi, f"Missing KPI keys: {kpi}"
    timeline = data.get("data", {}).get("timeline", {})
    assert len(timeline.get("labels", [])) == 24, f"Timeline should have 24 labels"
    print(f"    KPIs: {json.dumps(kpi)}")
    print(f"    Recent events count: {len(data.get('data', {}).get('recent_events', []))}")

test("Dashboard Snapshot", test_snapshot)


# ── TEST 11: Dashboard Metrics ──
def test_metrics():
    r = requests.get(f"{BASE}/api/dashboard/metrics")
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    data = r.json()
    assert "total_events_emitted" in data, f"Missing metrics keys: {data}"
    assert "current_subscribers" in data, f"Missing subscriber count: {data}"
    print(f"    Metrics: {json.dumps(data)}")

test("Dashboard Metrics", test_metrics)


# ── TEST 12: Dashboard Logs ──
def test_logs():
    r = requests.get(f"{BASE}/api/dashboard/logs")
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    data = r.json()
    assert "total" in data, f"Missing total in response: {data}"
    assert "events" in data, f"Missing events in response: {data}"
    assert data["total"] > 0, f"Expected some events from prior tests, got {data['total']}"
    print(f"    Total events: {data['total']}, Page: {data['page']}")

test("Dashboard Logs", test_logs)


# ── TEST 13: Dashboard Logs with severity filter ──
def test_logs_filter():
    r = requests.get(f"{BASE}/api/dashboard/logs", params={"severity": "warning"})
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    data = r.json()
    print(f"    Warning events: {data['total']}")

test("Dashboard Logs (severity filter)", test_logs_filter)


# ── TEST 14: OS Log Ingestion - Windows Event 4624 ──
def test_ingest_win_success():
    r = requests.post(f"{BASE}/system/ingest_log", json={
        "event_id": "4624",
        "target_user": "admin_user",
        "ip": "192.168.1.100",
        "logon_type": "Interactive"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    body = r.json()
    assert body.get("status") == "accepted", f"Unexpected: {body}"
    print(f"    Response: {body}")

test("OS Log Ingestion (Win 4624)", test_ingest_win_success)


# ── TEST 15: OS Log Ingestion - Windows Event 4625 ──
def test_ingest_win_failure():
    r = requests.post(f"{BASE}/system/ingest_log", json={
        "event_id": "4625",
        "target_user": "admin_user",
        "ip": "10.0.0.99",
        "reason": "bad_password"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    body = r.json()
    assert body.get("event") == "login_failure", f"Unexpected: {body}"
    print(f"    Response: {body}")

test("OS Log Ingestion (Win 4625)", test_ingest_win_failure)


# ── TEST 16: OS Log Ingestion - Privilege Escalation ──
def test_ingest_privesc():
    r = requests.post(f"{BASE}/system/ingest_log", json={
        "event_id": "4672",
        "target_user": "admin_user",
        "ip": "192.168.1.100",
        "privileges": "SeDebugPrivilege"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    body = r.json()
    assert body.get("event") == "privilege_escalation", f"Unexpected: {body}"
    print(f"    Response: {body}")

test("OS Log Ingestion (Privilege Escalation)", test_ingest_privesc)


# ── TEST 17: OS Log Ingestion - Linux SSH ──
def test_ingest_linux_ssh():
    r = requests.post(f"{BASE}/system/ingest_log", json={
        "source": "linux",
        "action": "accepted_publickey",
        "user": "devops_user",
        "ip": "10.0.0.50"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    body = r.json()
    assert body.get("event") == "login_success", f"Unexpected: {body}"
    print(f"    Response: {body}")

test("OS Log Ingestion (Linux SSH)", test_ingest_linux_ssh)


# ── TEST 18: Alert Passthrough ──
def test_alert():
    r = requests.post(f"{BASE}/system/ingest_log", json={
        "type": "alert",
        "message": "Suspicious activity detected",
        "alert_type": "anomaly",
        "severity": "critical",
        "user": "unknown"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    body = r.json()
    assert body.get("event") == "alert", f"Unexpected: {body}"
    print(f"    Response: {body}")

test("Alert Passthrough", test_alert)


# ── TEST 19: Rate Limiting (register endpoint - 3 per 5 min) ──
def test_rate_limit():
    # We already used 2 register attempts. The 3rd should be the limit.
    # Send the 3rd (should work)
    r = requests.post(f"{BASE}/api/auth/register", json={
        "username": "ratelimit_test",
        "password": "Secur3P@ssw0rd!XyZ"
    })
    print(f"    3rd register attempt: {r.status_code}")
    # 4th should be rate limited
    r = requests.post(f"{BASE}/api/auth/register", json={
        "username": "ratelimit_test2",
        "password": "Secur3P@ssw0rd!XyZ"
    })
    assert r.status_code == 429, f"Expected 429 rate limit, got {r.status_code}: {r.text}"
    assert "Retry-After" in r.headers, "Missing Retry-After header"
    print(f"    4th register attempt (rate limited): {r.status_code}")
    print(f"    Retry-After: {r.headers.get('Retry-After')}")

test("Rate Limiting (register)", test_rate_limit)


# ── TEST 20: Dashboard serves frontend ──
def test_dashboard_html():
    r = requests.get(f"{BASE}/dashboard/")
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    assert "html" in r.headers.get("content-type", "").lower(), f"Not HTML: {r.headers.get('content-type')}"
    assert "Aegis" in r.text, "Dashboard HTML doesn't contain 'Aegis'"
    print(f"    Content-Type: {r.headers.get('content-type')}")
    print(f"    HTML length: {len(r.text)} chars")

test("Dashboard Frontend Served", test_dashboard_html)


# ── TEST 21: GZip compression on large response ──
def test_gzip():
    r = requests.get(f"{BASE}/api/dashboard/snapshot", headers={
        "Accept-Encoding": "gzip, deflate"
    })
    assert r.status_code == 200, f"Expected 200, got {r.status_code}"
    encoding = r.headers.get("Content-Encoding", "none")
    print(f"    Content-Encoding: {encoding}")
    print(f"    Response size: {len(r.content)} bytes")

test("GZip Compression", test_gzip)


# ── TEST 22: Invalid JSON to ingest ──
def test_invalid_json():
    r = requests.post(f"{BASE}/system/ingest_log",
                       data="not valid json",
                       headers={"Content-Type": "application/json"})
    assert r.status_code == 400 or r.status_code == 422, f"Expected 400/422, got {r.status_code}"
    print(f"    Status: {r.status_code}")

test("Invalid JSON Rejected", test_invalid_json)


# ── Print Summary ──
print()
print("=" * 60)
print(f"RESULTS: {passed} passed, {failed} failed out of {passed + failed}")
print("=" * 60)

if errors:
    print()
    print("FAILURES:")
    for name, err in errors:
        print(f"  - {name}: {err}")

sys.exit(0 if failed == 0 else 1)
