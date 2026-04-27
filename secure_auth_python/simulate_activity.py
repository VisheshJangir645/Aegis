import requests
import time
import random

BASE_URL = "http://127.0.0.1:8001"

def simulate():
    users = ["admin_user", "dev_alice", "sec_bob", "guest_99", "root_admin"]
    ips = ["192.168.1.10", "10.0.0.5", "172.16.0.22", "8.8.8.8", "1.1.1.1"]
    
    print("Starting simulation...")
    
    # 1. Successful Logins
    for _ in range(5):
        user = random.choice(users)
        ip = random.choice(ips)
        print(f"Simulating success for {user} from {ip}")
        requests.post(f"{BASE_URL}/system/ingest_log", json={
            "event_id": "4624",
            "target_user": user,
            "ip": ip,
            "logon_type": "Interactive"
        })
        time.sleep(1)

    # 2. Failed Logins
    for _ in range(8):
        user = random.choice(users)
        ip = random.choice(ips)
        print(f"Simulating failure for {user} from {ip}")
        requests.post(f"{BASE_URL}/system/ingest_log", json={
            "event_id": "4625",
            "target_user": user,
            "ip": ip,
            "reason": "Invalid credentials"
        })
        time.sleep(1)

    # 3. Privilege Escalations
    for _ in range(2):
        user = random.choice(users)
        ip = random.choice(ips)
        print(f"Simulating privesc for {user} from {ip}")
        requests.post(f"{BASE_URL}/system/ingest_log", json={
            "event_id": "4672",
            "target_user": user,
            "ip": ip,
            "privileges": "SeDebugPrivilege"
        })
        time.sleep(1)

    # 4. Brute Force Detection
    bf_ip = "192.168.1.50"
    print(f"Simulating brute force from {bf_ip}")
    for i in range(6):
        requests.post(f"{BASE_URL}/system/ingest_log", json={
            "event_id": "4625",
            "target_user": "admin",
            "ip": bf_ip,
            "reason": f"Brute attempt {i+1}"
        })
        time.sleep(0.5)

    print("Simulation complete.")

if __name__ == "__main__":
    simulate()
