"""
Aegis Event Bus — In-Process Pub/Sub for Dashboard Events
==========================================================
Architecture:
  - Auth endpoints (sync) call `emit()` to publish events.
  - WebSocket handler subscribes via `subscribe()`, receives events
    through an asyncio.Queue.
  - Thread-safe: sync→async bridge via `call_soon_threadsafe`.

Event Schema:
  Every event is a dict with at minimum:
    {
      "type":    "auth.success" | "auth.failure" | "auth.lockout" | ...,
      "ts":      ISO-8601 timestamp,
      "data":    { ... event-specific payload ... }
    }

SECURITY:
  - No raw credentials, TOTP codes, or tokens are ever included.
  - User identifiers are pseudonymized where required (configurable).
  - IP addresses are included for admin views; truncation can be
    applied per-subscriber role.
"""

import asyncio
import collections
import threading
import time
from datetime import datetime, timezone
from typing import Optional


class EventBus:
    """
    Lightweight pub/sub with per-subscriber async queues.

    Each dashboard WebSocket connection gets its own queue.
    Events are fanned out to all subscribers synchronously
    (O(n) where n = number of connected dashboards — typically < 10).
    """

    def __init__(self, max_queue_size: int = 500):
        self._subscribers: dict[int, asyncio.Queue] = {}
        self._lock = threading.Lock()
        self._max_queue_size = max_queue_size
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._sub_id_counter = 0

        # Rolling counters for KPI snapshots (thread-safe via lock)
        self._counters_lock = threading.Lock()
        self._counters = {
            "auth_success_24h": 0,
            "auth_failed_24h": 0,
            "active_sessions": 0,
            "mfa_challenges": 0,
            "lockouts_24h": 0,
            "token_replays_24h": 0,
            "privilege_escalations_24h": 0,
            "alerts_24h": 0,
        }

        # Canonical severity mapping — single source of truth
        self._severity_map = {
            "auth.success": "info",
            "auth.register": "info",
            "session.create": "info",
            "session.destroy": "info",
            "token.refresh": "info",
            "mfa.enroll": "info",
            "auth.failure": "warning",
            "mfa.challenge": "warning",
            "mfa.verify_fail": "warning",
            "auth.lockout": "critical",
            "token.replay": "critical",
            "privilege_escalation": "critical",
            "alert": "critical",
            "policy.change": "warning",
        }

        # Sliding window for timeline chart (hourly buckets)
        self._hourly_success = [0] * 24
        self._hourly_failed = [0] * 24

        # PERFORMANCE: Use deque with maxlen for O(1) bounded buffer.
        # The old list implementation used slicing (self._recent[-N:])
        # which creates a new list copy on every overflow. Deque with maxlen
        # automatically discards the oldest entry in O(1) when full.
        self._recent_events: collections.deque = collections.deque(maxlen=200)

        # Performance metrics for monitoring subscriber health
        self._metrics = {
            "total_events_emitted": 0,
            "total_events_dropped": 0,
            "peak_subscribers": 0,
        }

    def set_loop(self, loop: asyncio.AbstractEventLoop):
        """Register the asyncio event loop (called once at startup)."""
        self._loop = loop

    def subscribe(self) -> tuple[int, asyncio.Queue]:
        """
        Create a new subscriber queue. Returns (subscriber_id, queue).
        The caller must call unsubscribe(id) on disconnect.
        """
        with self._lock:
            self._sub_id_counter += 1
            sid = self._sub_id_counter
            q = asyncio.Queue(maxsize=self._max_queue_size)
            self._subscribers[sid] = q
            # Track peak subscriber count for capacity planning
            current = len(self._subscribers)
            if current > self._metrics["peak_subscribers"]:
                self._metrics["peak_subscribers"] = current
        return sid, q

    def unsubscribe(self, sid: int):
        """Remove a subscriber."""
        with self._lock:
            self._subscribers.pop(sid, None)

    def emit(self, event_type: str, data: dict):
        """
        Publish an event from sync code (e.g., api.py login handler).

        Thread-safe. Bridges to the async event loop via call_soon_threadsafe.
        If no loop is set yet (startup), events are buffered but not dispatched.

        Severity is auto-injected from the canonical mapping so every
        consumer (frontend, SIEM export, audit log) gets consistent values.
        """
        severity = data.pop("severity", None) or self._severity_map.get(event_type, "info")
        event = {
            "type": event_type,
            "ts": datetime.now(timezone.utc).isoformat(),
            "severity": severity,
            "data": data,
        }

        # Update internal counters
        self._update_counters(event_type, data)

        # Buffer for late-joining subscribers (deque auto-evicts oldest when full)
        with self._lock:
            self._recent_events.append(event)
            self._metrics["total_events_emitted"] += 1

        # Fan out to all subscriber queues
        if self._loop and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._dispatch, event)

    def _dispatch(self, event: dict):
        """Put event into all subscriber queues (runs on the event loop thread)."""
        with self._lock:
            for sid, q in list(self._subscribers.items()):
                try:
                    q.put_nowait(event)
                except asyncio.QueueFull:
                    # Slow consumer — drop oldest events to prevent memory leak
                    try:
                        q.get_nowait()
                        q.put_nowait(event)
                    except (asyncio.QueueEmpty, asyncio.QueueFull):
                        self._metrics["total_events_dropped"] += 1

    def _update_counters(self, event_type: str, data: dict):
        """Update rolling KPI counters based on event type."""
        hour = datetime.now(timezone.utc).hour
        with self._counters_lock:
            if event_type == "auth.success":
                self._counters["auth_success_24h"] += 1
                self._hourly_success[hour] += 1
            elif event_type == "auth.failure":
                self._counters["auth_failed_24h"] += 1
                self._hourly_failed[hour] += 1
            elif event_type == "auth.lockout":
                self._counters["lockouts_24h"] += 1
                self._hourly_failed[hour] += 1
            elif event_type == "mfa.challenge":
                self._counters["mfa_challenges"] += 1
            elif event_type == "token.replay":
                self._counters["token_replays_24h"] += 1
            elif event_type == "session.create":
                self._counters["active_sessions"] += 1
            elif event_type == "session.destroy":
                self._counters["active_sessions"] = max(0, self._counters["active_sessions"] - 1)
            elif event_type == "privilege_escalation":
                self._counters["privilege_escalations_24h"] += 1
            elif event_type == "alert":
                self._counters["alerts_24h"] += 1

    def get_snapshot(self) -> dict:
        """
        Return a full state snapshot for newly connecting dashboards.

        This allows a new WebSocket connection to immediately render
        KPIs, charts, and recent events without waiting for new activity.
        """
        with self._counters_lock:
            counters = dict(self._counters)
            hourly_success = list(self._hourly_success)
            hourly_failed = list(self._hourly_failed)
        with self._lock:
            # Slice the last 50 from the deque — O(1) deque iteration
            recent = list(self._recent_events)[-50:]

        return {
            "type": "snapshot",
            "ts": datetime.now(timezone.utc).isoformat(),
            "data": {
                "kpi": counters,
                "timeline": {
                    "labels": [f"{str(h).zfill(2)}:00" for h in range(24)],
                    "success": hourly_success,
                    "failed": hourly_failed,
                },
                "recent_events": recent,
            },
        }

    def get_recent_events(self, limit: int = 50) -> list[dict]:
        """Return the most recent N events for initial log table population."""
        with self._lock:
            return list(self._recent_events)[-limit:]

    def get_metrics(self) -> dict:
        """
        Return internal performance metrics for monitoring.

        PERFORMANCE: These metrics help identify:
          - Event throughput (total_events_emitted)
          - Slow consumers (total_events_dropped > 0 indicates backpressure)
          - Capacity needs (peak_subscribers for connection pool sizing)
          - Current subscriber count for health checks
        """
        with self._lock:
            current_subs = len(self._subscribers)
            buffer_size = len(self._recent_events)
        return {
            **self._metrics,
            "current_subscribers": current_subs,
            "buffer_utilization": buffer_size,
        }


# ---------------------------------------------------------------------------
# Module-level singleton — imported by api.py, ws_server.py, db_layer.py
# ---------------------------------------------------------------------------
bus = EventBus()
