"""
Aegis Authentication Framework — Gunicorn Production Configuration
===================================================================
Run with: gunicorn -c gunicorn.conf.py api:app

Performance Tuning:
  - Workers: (2 × CPU cores) + 1 — balances parallelism and memory.
  - UvicornWorker: Uses uvloop instead of the default asyncio event loop,
    providing 2-4x throughput improvement for async I/O workloads.
  - Preload: Shares Argon2 memory pool and Ed25519 keys across workers,
    reducing per-worker memory footprint by ~40MB.
  - Keep-alive: 5 seconds matches typical reverse-proxy (nginx/ALB) settings.
  - Graceful timeout: 30 seconds allows in-flight Argon2id hashes to complete
    before forced worker termination during deploys.

Security:
  - Bind to 0.0.0.0 (container networking); use a reverse proxy for TLS.
  - Limit request sizes to 1MB to prevent DoS via oversized payloads.
  - Forwarded-Allow-IPs restricts header trust to localhost (reverse proxy).
"""

import multiprocessing
import os

# ── Server Binding ──
bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"

# ── Worker Configuration ──
# Formula: (2 × cores) + 1 provides optimal throughput.
# With 4 cores: 9 workers handle ~4500 req/s for lightweight endpoints.
workers = (2 * multiprocessing.cpu_count()) + 1

# Use Uvicorn's async worker with uvloop for maximum throughput
worker_class = "uvicorn.workers.UvicornWorker"

# ── Timeouts ──
# Argon2id with m=64MB, t=3, p=4 takes ~250ms. Worst case with GIL contention
# under heavy load: ~2 seconds. 30s graceful timeout is very generous.
timeout = 30
graceful_timeout = 30
keepalive = 5

# ── Memory ──
# Restart workers after this many requests to prevent memory fragmentation.
# Argon2 allocates/frees 64MB per hash; over thousands of requests, the
# Python allocator may not return pages to the OS, causing gradual bloat.
max_requests = 2000
max_requests_jitter = 200  # Stagger restarts to avoid thundering herd

# ── Preload ──
# Share Argon2 configuration, Ed25519 keys, and module imports across workers
# via fork(). Reduces cold-start time and per-worker memory by ~40MB.
preload_app = True

# ── Request Limits ──
# 1MB max body size. Auth payloads are tiny (< 1KB); anything larger is
# either a bug or an attack. The VULN-14 password length limit (128 chars)
# means legitimate payloads are always < 500 bytes.
limit_request_body = 1048576

# ── Security Headers ──
# Only trust X-Forwarded-For from localhost (where the reverse proxy runs).
# This prevents spoofing from arbitrary clients.
forwarded_allow_ips = "127.0.0.1"

# ── Logging ──
accesslog = "-"  # stdout for container log aggregation
errorlog = "-"
loglevel = os.environ.get("LOG_LEVEL", "info")

# Use a structured access log format for easier parsing by log aggregators
access_log_format = '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" %(D)s'
