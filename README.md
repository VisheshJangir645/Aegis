# Aegis — Authentication Framework

A production-grade authentication framework with real-time security monitoring, multi-factor authentication (MFA), and OS-level integration adapters for Linux PAM, Windows Credential Provider, and macOS Authorization Plugin.

## Project Structure

```
├── secure_auth_python/         # Core authentication backend
│   ├── api.py                  # FastAPI endpoints (auth, MFA, log ingestion)
│   ├── security.py             # Argon2id hashing, TOTP, backup codes
│   ├── db_layer.py             # User storage and lockout logic
│   ├── session_mgmt.py         # JWT session and token management
│   ├── event_bus.py            # In-memory pub/sub for real-time events
│   ├── ws_server.py            # WebSocket server for dashboard streaming
│   ├── gunicorn.conf.py        # Production Gunicorn configuration
│   ├── test_all.py             # Comprehensive test suite
│   ├── demo_aegis.py           # End-to-end demo script
│   ├── simulate_activity.py    # Activity simulation for dashboard
│   ├── requirements.txt        # Python dependencies
│   ├── .env                    # Environment variables (local only)
│   └── frontend/               # Real-time security dashboard
│       ├── index.html
│       ├── app.js
│       └── styles.css
├── os_integration/             # OS-level auth adapters
│   ├── linux_pam/              # Linux PAM module (C)
│   ├── windows_cp/             # Windows Credential Provider (C++)
│   └── macos_auth/             # macOS Authorization Plugin
├── render.yaml                 # Render.com deployment config
└── *.md                        # Architecture & threat model docs
```

## Prerequisites

- **Python 3.11+**
- **pip** (comes with Python)
- **Git**

## Running Locally

### 1. Clone the repository

```bash
git clone https://github.com/VisheshJangir645/Aegis.git
cd Aegis
```

### 2. Create a virtual environment (recommended)

```bash
python -m venv venv

# Windows
venv\Scripts\activate

# macOS / Linux
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r secure_auth_python/requirements.txt
```

### 4. Set up environment variables

Create a `.env` file inside `secure_auth_python/` (if it doesn't already exist):

```bash
cd secure_auth_python
```

```env
AEGIS_PEPPER=your_random_hex_string_here
```

You can generate a pepper with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

### 5. Start the development server

```bash
cd secure_auth_python
python -m uvicorn api:app --host 0.0.0.0 --port 8000 --reload
```

The `--reload` flag enables auto-restart on file changes during development.

### 6. Open the dashboard

Navigate to **[http://localhost:8000/dashboard](http://localhost:8000/dashboard)** in your browser.

The dashboard connects via WebSocket for real-time event streaming. Use the **Simulate** panel (bottom-right) to trigger demo scenarios like brute-force attacks and admin access flows.

## Running Tests

```bash
cd secure_auth_python
python test_all.py
```

> **Note:** The test suite starts the API server automatically on port 8000. Make sure no other process is using that port.

## Running the Demo Script

```bash
cd secure_auth_python
python demo_aegis.py
```

This walks through the full authentication lifecycle: registration → login → MFA enrollment → MFA login → backup code usage.

## Production Deployment

For production, use Gunicorn with the included configuration:

```bash
cd secure_auth_python
gunicorn -c gunicorn.conf.py api:app
```

Or deploy directly to [Render](https://render.com) using the `render.yaml` at the project root.

## API Endpoints

| Method | Endpoint                    | Description                        |
|--------|-----------------------------|------------------------------------|
| POST   | `/api/auth/register`        | Register a new user                |
| POST   | `/api/auth/login`           | Authenticate (password + MFA)      |
| POST   | `/api/mfa/enroll`           | Enroll/re-enroll MFA (auth required) |
| POST   | `/system/ingest_log`        | OS log ingestion (Windows/Linux)   |
| GET    | `/health`                   | Health check                       |
| WS     | `/ws/dashboard`             | Real-time event stream             |
| GET    | `/api/dashboard/snapshot`   | REST fallback for dashboard state  |
| GET    | `/api/dashboard/logs`       | Paginated audit log query          |
| GET    | `/api/dashboard/metrics`    | Event bus performance metrics      |

## License

This project is for educational and portfolio purposes.
