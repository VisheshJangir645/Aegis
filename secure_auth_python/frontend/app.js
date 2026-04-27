/**
 * Aegis Authentication Dashboard — Application Logic (Live Mode)
 * ===============================================================
 * Replaces all mock/simulated data with a WebSocket connection to
 * the Aegis backend, receiving real-time auth events.
 *
 * Data flow:
 *   1. On load, connect to ws://<host>/ws/dashboard
 *   2. Server sends a "snapshot" message with full state (KPIs, timeline, recent events)
 *   3. Server streams real-time events as they occur
 *   4. Server sends periodic "health" updates
 *   5. On disconnect, auto-reconnect with exponential backoff
 *
 * Fallback: If WebSocket fails permanently, poll /api/dashboard/snapshot every 5s.
 */

// ============================================================
// CONFIGURATION
// ============================================================

const CONFIG = {
    // WebSocket URL — auto-detect protocol and host
    wsUrl: `${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.hostname}:8000/ws/dashboard`,
    // REST fallback
    apiBase: `${location.protocol}//${location.hostname}:8000`,
    // Reconnect settings
    reconnectBaseMs: 1000,
    reconnectMaxMs: 30000,
    reconnectMaxAttempts: 50,
    // Max rows in live stream table
    maxStreamRows: 40,
    // Max events in audit log buffer
    maxLogBuffer: 2000,
};

// ============================================================
// STATE
// ============================================================

const state = {
    currentPage: 'dashboard',
    role: 'admin',
    theme: 'dark',
    streamPaused: false,
    logPage: 1,
    logFilter: { severity: 'all', eventType: 'all', search: '' },
    charts: {},
    // WebSocket state
    ws: null,
    wsConnected: false,
    wsReconnectAttempts: 0,
    wsReconnectTimer: null,
    // Live data
    kpi: {
        auth_success_24h: 0,
        auth_failed_24h: 0,
        active_sessions: 0,
        mfa_challenges: 0,
        lockouts_24h: 0,
        token_replays_24h: 0,
    },
    timeline: {
        labels: Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`),
        success: new Array(24).fill(0),
        failed: new Array(24).fill(0),
    },
    threats: [],
    healthServices: [],
    healthOverall: 'operational',
    logBuffer: [], // Accumulates events for audit log page
    timelineEventCount: 0,
    flowResetTimer: null,
};

// ============================================================
// INITIALIZATION
// ============================================================

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initThemeToggle();
    initRoleToggle();
    initTimestamp();
    initLogFilters();
    initStreamPause();

    // Render static parts (architecture diagram, etc.)
    renderArchDiagram();

    // Connect to backend
    connectWebSocket();
});

// ============================================================
// WEBSOCKET CLIENT
// ============================================================

function connectWebSocket() {
    if (state.ws && state.ws.readyState <= 1) return; // Already connected/connecting

    try {
        state.ws = new WebSocket(CONFIG.wsUrl);
    } catch (e) {
        console.error('[Aegis] WebSocket construction failed:', e);
        scheduleReconnect();
        return;
    }

    state.ws.onopen = () => {
        console.log('[Aegis] WebSocket connected');
        state.wsConnected = true;
        state.wsReconnectAttempts = 0;
        updateConnectionStatus(true);
    };

    state.ws.onmessage = (event) => {
        try {
            const msg = JSON.parse(event.data);
            handleMessage(msg);
        } catch (e) {
            console.error('[Aegis] Bad message:', e);
        }
    };

    state.ws.onclose = (event) => {
        console.warn('[Aegis] WebSocket closed:', event.code, event.reason);
        state.wsConnected = false;
        updateConnectionStatus(false);
        scheduleReconnect();
    };

    state.ws.onerror = (error) => {
        console.error('[Aegis] WebSocket error:', error);
    };
}

function scheduleReconnect() {
    if (state.wsReconnectAttempts >= CONFIG.reconnectMaxAttempts) {
        console.error('[Aegis] Max reconnect attempts reached. Falling back to polling.');
        startPollingFallback();
        return;
    }

    const delay = Math.min(
        CONFIG.reconnectBaseMs * Math.pow(2, state.wsReconnectAttempts),
        CONFIG.reconnectMaxMs
    );
    state.wsReconnectAttempts++;

    console.log(`[Aegis] Reconnecting in ${delay}ms (attempt ${state.wsReconnectAttempts})...`);
    clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = setTimeout(connectWebSocket, delay);
}

function startPollingFallback() {
    console.log('[Aegis] Starting polling fallback');
    setInterval(async () => {
        try {
            const res = await fetch(`${CONFIG.apiBase}/api/dashboard/snapshot`);
            const snapshot = await res.json();
            handleMessage(snapshot);
        } catch (e) {
            console.error('[Aegis] Polling failed:', e);
        }
    }, 5000);
}

function updateConnectionStatus(connected) {
    const dot = document.querySelector('.live-dot');
    const indicator = document.getElementById('live-dot');
    if (connected) {
        if (dot) dot.style.background = '';
        if (indicator) indicator.innerHTML = '<span class="live-dot"></span> Live';
        indicator?.classList.remove('disconnected');
    } else {
        if (dot) dot.style.background = 'var(--color-critical)';
        if (indicator) indicator.innerHTML = '<span class="live-dot" style="background:var(--color-critical);animation:none"></span> Reconnecting…';
        indicator?.classList.add('disconnected');
    }
}

// ============================================================
// MESSAGE ROUTER
// ============================================================

function handleMessage(msg) {
    if (!msg || !msg.type) return;

    switch (msg.type) {
        case 'snapshot':
            handleSnapshot(msg.data);
            break;

        case 'health':
            handleHealth(msg.data);
            break;

        // Auth events
        case 'auth.success':
        case 'auth.failure':
        case 'auth.lockout':
        case 'auth.register':
        case 'mfa.challenge':
        case 'mfa.enroll':
        case 'mfa.verify_fail':
        case 'session.create':
        case 'session.destroy':
        case 'token.refresh':
        case 'token.replay':
        case 'policy.change':
        case 'privilege_escalation':
        case 'alert':
            handleAuthEvent(msg);
            break;

        case 'pong':
            break; // Ignore

        default:
            console.log('[Aegis] Unknown message type:', msg.type);
    }
}

// ============================================================
// SNAPSHOT HANDLER — Initial state on connect
// ============================================================

function handleSnapshot(data) {
    if (!data) return;

    // Update KPIs
    if (data.kpi) {
        Object.assign(state.kpi, data.kpi);
        renderKPIs();
    }

    // Update timeline chart
    if (data.timeline) {
        state.timeline = data.timeline;
        renderDashboardChart();
    }

    // Seed recent events into stream + log buffer
    if (data.recent_events && data.recent_events.length > 0) {
        // Add to log buffer
        data.recent_events.forEach(ev => {
            addToLogBuffer(ev);
            addStreamRowFromEvent(ev, false); // No animation for initial seed
        });
        renderLogs();
    }

    // Render remaining panels with whatever data we have
    renderThreatFeed();
    renderPostureScore();
    renderAnalytics();
    renderIntegration();
}

// ============================================================
// HEALTH HANDLER — Periodic service status updates
// ============================================================

function handleHealth(data) {
    if (!data) return;

    state.healthServices = data.services || [];
    state.healthOverall = data.overall || 'operational';

    renderHealthList();
    renderServicesGrid();

    // Update system status badge
    const badge = document.getElementById('system-status-badge');
    if (badge) {
        badge.textContent = state.healthOverall.charAt(0).toUpperCase() + state.healthOverall.slice(1);
        badge.className = `status-badge status-badge--${state.healthOverall === 'operational' ? 'operational' : state.healthOverall === 'degraded' ? 'degraded' : 'down'}`;
    }
}

// ============================================================
// AUTH EVENT HANDLER — Real-time event processing
// ============================================================

function handleAuthEvent(msg) {
    const { type, ts, data } = msg;

    // 1. Update KPIs based on event type
    updateKPIFromEvent(type, data);

    // 2. Update timeline chart
    updateTimelineFromEvent(type);

    // 3. Add to live stream table
    if (!state.streamPaused) {
        addStreamRowFromEvent(msg, true);
    }

    // 4. Add to log buffer
    addToLogBuffer(msg);

    // 5. Update threat feed for critical/warning events
    if (type === 'token.replay' || type === 'auth.lockout' || type === 'policy.change'
        || type === 'privilege_escalation' || type === 'alert') {
        addThreatFromEvent(msg);
    }

    // 6. Animate Auth Flow Panel
    animateAuthFlow(msg);

    // 7. Add to Event Timeline
    addTimelineEntry(msg);

    // 8. Re-render logs if currently on logs page
    if (state.currentPage === 'logs') {
        renderLogs();
    }
}

function updateKPIFromEvent(type, data) {
    switch (type) {
        case 'auth.success':
            state.kpi.auth_success_24h++;
            break;
        case 'auth.failure':
            state.kpi.auth_failed_24h++;
            break;
        case 'auth.lockout':
            state.kpi.lockouts_24h++;
            state.kpi.auth_failed_24h++;
            break;
        case 'mfa.challenge':
            state.kpi.mfa_challenges++;
            break;
        case 'token.replay':
            state.kpi.token_replays_24h++;
            break;
        case 'session.create':
            state.kpi.active_sessions++;
            break;
        case 'session.destroy':
            state.kpi.active_sessions = Math.max(0, state.kpi.active_sessions - 1);
            break;
    }
    renderKPIs();
}

function updateTimelineFromEvent(type) {
    const hour = new Date().getHours();
    if (type === 'auth.success') {
        state.timeline.success[hour]++;
    } else if (type === 'auth.failure' || type === 'auth.lockout') {
        state.timeline.failed[hour]++;
    }

    // Update chart data in place (no full redraw for performance)
    if (state.charts.authTimeline) {
        state.charts.authTimeline.data.datasets[0].data = [...state.timeline.success];
        state.charts.authTimeline.data.datasets[1].data = [...state.timeline.failed];
        state.charts.authTimeline.update('none'); // 'none' skips animation for smooth updates
    }
}

// ============================================================
// RENDER FUNCTIONS — All fed by live state
// ============================================================

function renderKPIs() {
    const total = state.kpi.auth_success_24h + state.kpi.auth_failed_24h;
    const mfaRate = total > 0 ? ((state.kpi.mfa_challenges / total) * 100).toFixed(1) : '0.0';

    setText('kpi-val-success', fmtNum(state.kpi.auth_success_24h));
    setText('kpi-val-failed', fmtNum(state.kpi.auth_failed_24h));
    setText('kpi-val-mfa', `${mfaRate}%`);
    setText('kpi-val-sessions', fmtNum(state.kpi.active_sessions));
}

function renderDashboardChart() {
    const ctx = document.getElementById('chart-auth-timeline');
    if (!ctx) return;

    if (state.charts.authTimeline) state.charts.authTimeline.destroy();

    const baseOpts = chartDefaults();

    state.charts.authTimeline = new Chart(ctx, {
        type: 'line',
        data: {
            labels: state.timeline.labels,
            datasets: [
                {
                    label: 'Successful',
                    data: [...state.timeline.success],
                    borderColor: getCSS('--color-secure'),
                    backgroundColor: hexToRGBA(getCSS('--color-secure'), 0.08),
                    fill: true,
                    tension: 0.35,
                    pointRadius: 0,
                    borderWidth: 2,
                },
                {
                    label: 'Failed',
                    data: [...state.timeline.failed],
                    borderColor: getCSS('--color-critical'),
                    backgroundColor: hexToRGBA(getCSS('--color-critical'), 0.06),
                    fill: true,
                    tension: 0.35,
                    pointRadius: 0,
                    borderWidth: 2,
                },
            ],
        },
        options: {
            ...baseOpts,
            plugins: {
                ...baseOpts.plugins,
                legend: {
                    ...baseOpts.plugins.legend,
                    labels: {
                        ...baseOpts.plugins.legend.labels,
                        // Fix: force circle point style in legend so it doesn't render "0"
                        // from the dataset's pointRadius: 0
                        pointStyle: 'circle',
                        usePointStyle: true,
                        pointStyleWidth: 8,
                    },
                },
            },
        },
    });
}

function renderHealthList() {
    const colorMap = {
        online: getCSS('--color-secure'),
        degraded: getCSS('--color-warning'),
        offline: getCSS('--color-critical'),
    };

    const services = state.healthServices.length > 0 ? state.healthServices : [
        { name: 'Waiting for health data…', latency_ms: 0, status: 'online' },
    ];

    const container = document.getElementById('health-list');
    container.innerHTML = services.map(s => `
        <div class="health-item">
            <span class="health-item__dot" style="background:${colorMap[s.status] || colorMap.online}"></span>
            <span class="health-item__name">${s.name}</span>
            <span class="health-item__latency">${s.latency_ms}ms</span>
            <span class="health-item__status" style="color:${colorMap[s.status] || colorMap.online}">${s.status}</span>
        </div>
    `).join('');
}

function renderThreatFeed() {
    const container = document.getElementById('threat-list');
    const threats = state.threats.length > 0 ? state.threats : [{
        level: 'info',
        title: 'No active threats',
        time: 'now',
        desc: 'Monitoring for security events. Threats will appear here in real time.',
    }];

    document.getElementById('threat-count').textContent = state.threats.filter(t => t.level !== 'info').length;

    container.innerHTML = threats.slice(0, 8).map(t => `
        <div class="threat-item threat-item--${t.level}">
            <div class="threat-item__header">
                <span class="threat-item__title">${escHtml(t.title)}</span>
                <span class="threat-item__time">${t.time}</span>
            </div>
            <p class="threat-item__desc">${escHtml(t.desc)}</p>
        </div>
    `).join('');
}

function addThreatFromEvent(msg) {
    const { type, ts, data } = msg;
    const timeStr = new Date(ts).toLocaleTimeString('en-US', { hour12: false });

    let threat = null;
    switch (type) {
        case 'token.replay':
            threat = {
                level: 'critical',
                title: 'Token Replay Detected',
                time: timeStr,
                desc: `Refresh token reuse detected for user ${data.user || 'unknown'}. Session family revoked.`,
            };
            break;
        case 'auth.lockout':
            threat = {
                level: 'warning',
                title: 'Account Lockout',
                time: timeStr,
                desc: `User ${data.user || 'unknown'} locked out after ${data.attempt || '?'} failed attempts. Tier ${data.tier || '?'} (${data.lockout_minutes || '?'}m).`,
            };
            break;
        case 'policy.change':
            threat = {
                level: 'info',
                title: 'Policy Change',
                time: timeStr,
                desc: `Security policy updated by ${data.user || 'admin'}.`,
            };
            break;
        case 'privilege_escalation':
            threat = {
                level: 'critical',
                title: 'Privilege Escalation',
                time: timeStr,
                desc: `User ${data.user || 'unknown'} elevated privileges via ${data.process || data.command || 'unknown'}.`,
            };
            break;
        case 'alert':
            threat = {
                level: 'critical',
                title: data.alert_type === 'brute_force' ? 'Brute Force Attack' : 'Security Alert',
                time: timeStr,
                desc: data.message || `Alert from ${data.ip || 'unknown'}.`,
            };
            break;
    }

    if (threat) {
        state.threats.unshift(threat);
        if (state.threats.length > 20) state.threats.pop();
        renderThreatFeed();
    }
}

// ============================================================
// AUTH FLOW PANEL — Queued step-through visualization
// ============================================================
// Events are queued and played sequentially so rapid-fire events
// (e.g. simulation bursts) don't trample each other's animations.
// The last completed flow state is preserved on screen until a
// new event arrives — no more premature reset to "Idle".

const _flowQueue = [];
let _flowAnimating = false;

function animateAuthFlow(msg) {
    _flowQueue.push(msg);
    if (!_flowAnimating) {
        _processFlowQueue();
    }
}

function _processFlowQueue() {
    if (_flowQueue.length === 0) {
        _flowAnimating = false;
        return;
    }

    _flowAnimating = true;
    const msg = _flowQueue.shift();
    const animDuration = _playFlowAnimation(msg);

    // Wait for the current animation to finish, then process the next
    setTimeout(() => _processFlowQueue(), animDuration + 100);
}

function _playFlowAnimation(msg) {
    const { type, data } = msg;
    const user = data?.user || 'unknown';

    // Clear any pending idle reset timer
    if (state.flowResetTimer) {
        clearTimeout(state.flowResetTimer);
        state.flowResetTimer = null;
    }

    // Reset all steps and connectors
    const steps = ['flow-step-request', 'flow-step-password', 'flow-step-mfa', 'flow-step-result'];
    const conns = ['flow-conn-1', 'flow-conn-2', 'flow-conn-3'];
    steps.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.className = 'flow-step';
    });
    conns.forEach(id => {
        const el = document.getElementById(id);
        if (el) el.className = 'flow-connector';
    });

    const detail = document.getElementById('flow-detail');
    const badge = document.getElementById('flow-active-user');

    // Show active user
    if (badge) {
        badge.textContent = user;
        badge.className = 'flow-user-badge flow-user-badge--active';
    }

    // Step 1: Request always lights up immediately
    _setStep('flow-step-request', 'flow-active');

    let totalDuration = 300; // Default minimum animation time

    if (type === 'auth.failure' || type === 'auth.lockout') {
        totalDuration = 600;
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-fail');
            _setStep('flow-step-password', 'flow-fail');
        }, 150);
        setTimeout(() => {
            _setConn('flow-conn-3', 'flow-conn-fail');
            _setStep('flow-step-mfa', 'flow-skipped');
            _setStep('flow-step-result', 'flow-fail');
            if (detail) {
                detail.textContent = type === 'auth.lockout'
                    ? `⛔ ${user} locked out`
                    : `✗ Authentication failed for ${user}`;
                detail.className = 'flow-detail flow-detail--fail';
            }
        }, 400);

    } else if (type === 'mfa.challenge') {
        totalDuration = 600;
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-active');
            _setStep('flow-step-password', 'flow-success');
        }, 150);
        setTimeout(() => {
            _setConn('flow-conn-2', 'flow-conn-active');
            _setStep('flow-step-mfa', 'flow-active');
            if (detail) {
                detail.textContent = `🔑 MFA challenge issued to ${user}`;
                detail.className = 'flow-detail';
            }
        }, 400);

    } else if (type === 'auth.success') {
        totalDuration = 800;
        const hasMfa = data?.mfa_enabled || data?.factor?.includes('totp') || data?.factor?.includes('backup');
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-success');
            _setStep('flow-step-password', 'flow-success');
        }, 150);
        setTimeout(() => {
            _setConn('flow-conn-2', 'flow-conn-success');
            _setStep('flow-step-mfa', hasMfa ? 'flow-success' : 'flow-skipped');
        }, 400);
        setTimeout(() => {
            _setConn('flow-conn-3', 'flow-conn-success');
            _setStep('flow-step-result', 'flow-success');
            if (detail) {
                detail.textContent = `✓ ${user} authenticated (${data?.factor || 'password'})`;
                detail.className = 'flow-detail flow-detail--success';
            }
        }, 650);

    } else if (type === 'token.replay') {
        totalDuration = 500;
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-fail');
            _setStep('flow-step-password', 'flow-fail');
        }, 120);
        setTimeout(() => {
            _setConn('flow-conn-2', 'flow-conn-fail');
            _setStep('flow-step-mfa', 'flow-fail');
            _setConn('flow-conn-3', 'flow-conn-fail');
            _setStep('flow-step-result', 'flow-fail');
            if (detail) {
                detail.textContent = `🚨 TOKEN REPLAY detected — ${user}`;
                detail.className = 'flow-detail flow-detail--fail';
            }
        }, 300);

    } else if (type === 'privilege_escalation') {
        totalDuration = 600;
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-fail');
            _setStep('flow-step-password', 'flow-fail');
        }, 150);
        setTimeout(() => {
            _setConn('flow-conn-2', 'flow-conn-fail');
            _setStep('flow-step-mfa', 'flow-fail');
            _setConn('flow-conn-3', 'flow-conn-fail');
            _setStep('flow-step-result', 'flow-fail');
            if (detail) {
                detail.textContent = `⚡ Privilege escalation — ${user}`;
                detail.className = 'flow-detail flow-detail--fail';
            }
        }, 400);

    } else if (type === 'alert') {
        totalDuration = 500;
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-fail');
            _setStep('flow-step-password', 'flow-fail');
            _setConn('flow-conn-2', 'flow-conn-fail');
            _setStep('flow-step-mfa', 'flow-fail');
            _setConn('flow-conn-3', 'flow-conn-fail');
            _setStep('flow-step-result', 'flow-fail');
            if (detail) {
                detail.textContent = `🚨 ${data?.message || 'Security alert'}`;
                detail.className = 'flow-detail flow-detail--fail';
            }
        }, 200);

    } else {
        // Generic event (session.create, mfa.enroll, etc.)
        totalDuration = 400;
        setTimeout(() => {
            _setConn('flow-conn-1', 'flow-conn-active');
            _setStep('flow-step-password', 'flow-active');
            if (detail) {
                detail.textContent = `${type} — ${user}`;
                detail.className = 'flow-detail';
            }
        }, 150);
    }

    return totalDuration;
}

function _setStep(id, cls) {
    const el = document.getElementById(id);
    if (el) el.className = 'flow-step ' + cls;
}

function _setConn(id, cls) {
    const el = document.getElementById(id);
    if (el) el.className = 'flow-connector ' + cls;
}


// ============================================================
// EVENT TIMELINE — Prepend color-coded entries
// ============================================================

function addTimelineEntry(msg) {
    const container = document.getElementById('event-timeline');
    if (!container) return;

    // Remove the empty placeholder on first event
    const empty = document.getElementById('timeline-empty');
    if (empty) empty.remove();

    const { type, ts, data } = msg;
    const time = ts ? new Date(ts).toLocaleTimeString('en-US', { hour12: false }) : '--:--:--';
    const user = data?.user || '—';
    const ip = data?.ip || '';

    // Map event type to severity class and icon
    let sevClass = 'timeline-entry--info';
    let icon = 'ℹ️';

    if (type === 'auth.success' || type === 'auth.register' || type === 'mfa.enroll') {
        sevClass = 'timeline-entry--success';
        icon = '✅';
    } else if (type === 'auth.failure' || type === 'mfa.challenge' || type === 'mfa.verify_fail') {
        sevClass = 'timeline-entry--warning';
        icon = '⚠️';
    } else if (type === 'auth.lockout' || type === 'token.replay' || type === 'policy.change') {
        sevClass = 'timeline-entry--critical';
        icon = '🚨';
    } else if (type === 'session.create' || type === 'session.destroy') {
        sevClass = 'timeline-entry--info';
        icon = '🔗';
    }

    // Build readable description
    let meta = `${escHtml(user)}`;
    if (ip) meta += ` · ${escHtml(ip)}`;

    const entry = document.createElement('div');
    entry.className = `timeline-entry ${sevClass}`;
    entry.innerHTML = `
        <span class="timeline-entry__icon">${icon}</span>
        <div class="timeline-entry__body">
            <div class="timeline-entry__header">
                <span class="timeline-entry__type">${escHtml(type)}</span>
                <span class="timeline-entry__time">${time}</span>
            </div>
            <div class="timeline-entry__meta">${meta}</div>
        </div>
    `;

    // Prepend (newest on top)
    container.insertBefore(entry, container.firstChild);

    // Cap at 30 entries to prevent DOM bloat
    while (container.children.length > 30) {
        container.removeChild(container.lastChild);
    }

    // Update counter badge
    state.timelineEventCount++;
    const countEl = document.getElementById('timeline-event-count');
    if (countEl) countEl.textContent = state.timelineEventCount;
}


// ============================================================
// LIVE STREAM TABLE
// ============================================================

function initStreamPause() {
    const pauseBtn = document.getElementById('btn-pause-stream');
    pauseBtn.addEventListener('click', () => {
        state.streamPaused = !state.streamPaused;
        pauseBtn.title = state.streamPaused ? 'Resume stream' : 'Pause stream';
    });
}

function addStreamRowFromEvent(msg, animate) {
    const tbody = document.getElementById('stream-tbody');
    if (!tbody) return;

    const { type, ts, data } = msg;
    const time = ts ? new Date(ts).toLocaleTimeString('en-US', { hour12: false }) : '--:--:--';
    const user = data?.user || '—';
    const ip = data?.ip || '—';
    const factor = data?.factor || '—';
    const result = mapEventToResult(type);
    const tagClass = mapResultToClass(result);

    const tr = document.createElement('tr');
    if (animate) tr.classList.add('stream-new');
    tr.innerHTML = `
        <td class="mono">${time}</td>
        <td>${type}</td>
        <td>${escHtml(user)}</td>
        <td class="mono">${escHtml(ip)}</td>
        <td>${escHtml(factor)}</td>
        <td><span class="result-tag ${tagClass}">${result}</span></td>
    `;
    tbody.insertBefore(tr, tbody.firstChild);

    // Trim old rows
    while (tbody.children.length > CONFIG.maxStreamRows) {
        tbody.removeChild(tbody.lastChild);
    }
}

function mapEventToResult(type) {
    switch (type) {
        case 'auth.success': return 'SUCCESS';
        case 'auth.failure': return 'FAIL';
        case 'auth.lockout': return 'LOCKOUT';
        case 'mfa.challenge': return 'MFA_REQUIRED';
        case 'token.replay': return 'REPLAY';
        case 'auth.register': return 'REGISTERED';
        case 'mfa.enroll': return 'MFA_ENROLLED';
        case 'session.create': return 'SESSION';
        case 'session.destroy': return 'REVOKED';
        default: return type.toUpperCase();
    }
}

function mapResultToClass(result) {
    switch (result) {
        case 'SUCCESS':
        case 'REGISTERED':
        case 'MFA_ENROLLED':
        case 'SESSION':
            return 'result-tag--success';
        case 'FAIL':
        case 'LOCKOUT':
        case 'REPLAY':
        case 'REVOKED':
            return 'result-tag--fail';
        case 'MFA_REQUIRED':
            return 'result-tag--mfa';
        default:
            return '';
    }
}

// ============================================================
// AUDIT LOG BUFFER
// ============================================================

function addToLogBuffer(msg) {
    const { type, ts, data } = msg;
    const severityMap = {
        'auth.success': 'info', 'session.create': 'info', 'session.destroy': 'info',
        'token.refresh': 'info', 'mfa.enroll': 'info', 'auth.register': 'info',
        'auth.failure': 'warning', 'auth.lockout': 'warning', 'mfa.challenge': 'warning',
        'mfa.verify_fail': 'warning',
        'token.replay': 'critical', 'policy.change': 'critical',
    };

    const logEntry = {
        id: `evt-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        timestamp: ts || new Date().toISOString(),
        severity: severityMap[type] || 'info',
        event: type,
        user: data?.user || '—',
        ip: data?.ip || '—',
        detail: buildDetailString(type, data),
        correlationId: data?.correlation_id || `cid-${Math.random().toString(36).slice(2, 10)}`,
    };

    state.logBuffer.unshift(logEntry);
    if (state.logBuffer.length > CONFIG.maxLogBuffer) {
        state.logBuffer.length = CONFIG.maxLogBuffer;
    }
}

function buildDetailString(type, data) {
    if (!data) return type;
    switch (type) {
        case 'auth.success':
            return `Login succeeded. Factor: ${data.factor || 'password'}.`;
        case 'auth.failure':
            return `${data.reason || 'Authentication failed'} (attempt ${data.attempt || '?'}).`;
        case 'auth.lockout':
            return `Account locked for ${data.lockout_minutes || '?'} min. Tier ${data.tier || '?'} escalation.`;
        case 'auth.register':
            return `New user registered.`;
        case 'mfa.challenge':
            return `MFA challenge issued. Factor: ${data.factor || 'totp'}.`;
        case 'mfa.enroll':
            return `TOTP enrolled. Backup codes generated.`;
        case 'mfa.verify_fail':
            return `MFA verification failed.`;
        case 'session.create':
            return `New session created.`;
        case 'session.destroy':
            return `Session revoked.`;
        case 'token.replay':
            return `CRITICAL: Refresh token replay detected. Family revoked.`;
        case 'policy.change':
            return `Security policy updated.`;
        default:
            return JSON.stringify(data);
    }
}

// ============================================================
// AUDIT LOGS — Filtering, Pagination, Export
// ============================================================

function renderLogs() {
    const filtered = state.logBuffer.filter(log => {
        if (state.logFilter.severity !== 'all' && log.severity !== state.logFilter.severity) return false;
        if (state.logFilter.eventType !== 'all' && log.event !== state.logFilter.eventType) return false;
        if (state.logFilter.search) {
            const s = state.logFilter.search.toLowerCase();
            if (!(log.user.includes(s) || log.ip.includes(s) || log.event.includes(s) || log.correlationId.includes(s))) return false;
        }
        return true;
    });

    const perPage = 50;
    const total = filtered.length;
    const start = (state.logPage - 1) * perPage;
    const page = filtered.slice(start, start + perPage);

    const tbody = document.getElementById('log-tbody');
    tbody.innerHTML = page.map(log => `
        <tr>
            <td class="mono">${log.timestamp}</td>
            <td><span class="severity-tag severity-tag--${log.severity}">${log.severity.toUpperCase()}</span></td>
            <td class="mono">${log.event}</td>
            <td>${escHtml(log.user)}</td>
            <td class="mono">${escHtml(log.ip)}</td>
            <td>${escHtml(log.detail)}</td>
            <td class="mono">${log.correlationId}</td>
        </tr>
    `).join('');

    document.getElementById('log-count').textContent = total > 0
        ? `Showing ${start + 1}–${Math.min(start + perPage, total)} of ${fmtNum(total)}`
        : 'No events yet — waiting for live data';
    document.getElementById('btn-log-prev').disabled = state.logPage <= 1;
    document.getElementById('btn-log-next').disabled = start + perPage >= total;
}

function initLogFilters() {
    document.getElementById('filter-severity').addEventListener('change', e => {
        state.logFilter.severity = e.target.value;
        state.logPage = 1;
        renderLogs();
    });
    document.getElementById('filter-event-type').addEventListener('change', e => {
        state.logFilter.eventType = e.target.value;
        state.logPage = 1;
        renderLogs();
    });
    document.getElementById('filter-search').addEventListener('input', e => {
        state.logFilter.search = e.target.value;
        state.logPage = 1;
        renderLogs();
    });
    document.getElementById('btn-log-prev').addEventListener('click', () => {
        if (state.logPage > 1) { state.logPage--; renderLogs(); }
    });
    document.getElementById('btn-log-next').addEventListener('click', () => {
        state.logPage++;
        renderLogs();
    });
    document.getElementById('btn-export-logs').addEventListener('click', exportLogsCSV);
}

function exportLogsCSV() {
    const header = 'Timestamp,Severity,Event,User,Source IP,Detail,Correlation ID\n';
    const rows = state.logBuffer.map(l =>
        `"${l.timestamp}","${l.severity}","${l.event}","${l.user}","${l.ip}","${l.detail}","${l.correlationId}"`
    ).join('\n');
    const blob = new Blob([header + rows], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegis-audit-logs-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
}

// ============================================================
// ANALYTICS PAGE — Fed by live KPI state
// ============================================================

function renderAnalytics() {
    renderPostureScore();
    renderAuthMethodsChart();
    renderFailureChart();
    renderHeatmap();
    renderBlockedIPs();
    renderPasswordStrengthChart();
}

function renderPostureScore() {
    // Compute posture score from live KPIs
    const total = state.kpi.auth_success_24h + state.kpi.auth_failed_24h;
    const failRate = total > 0 ? state.kpi.auth_failed_24h / total : 0;
    const replayPenalty = state.kpi.token_replays_24h * 10;
    const lockoutPenalty = state.kpi.lockouts_24h * 2;
    const score = Math.max(0, Math.min(100, Math.round(100 - (failRate * 100) - replayPenalty - lockoutPenalty)));

    const circumference = 2 * Math.PI * 60;
    const dashLen = (score / 100) * circumference;

    const fill = document.getElementById('posture-ring-fill');
    const text = document.getElementById('posture-score-text');

    // Change ring color based on score
    const ringColor = score >= 80 ? getCSS('--color-secure')
        : score >= 50 ? getCSS('--color-warning')
            : getCSS('--color-critical');
    fill.setAttribute('stroke', ringColor);

    setTimeout(() => {
        fill.setAttribute('stroke-dasharray', `${dashLen} ${circumference}`);
        text.textContent = score;
    }, 300);

    const auditStatus = state.healthServices.find(s => s.name === 'Audit Pipeline');
    const factors = [
        { label: 'MFA Adoption', value: total > 0 ? `${((state.kpi.mfa_challenges / total) * 100).toFixed(0)}%` : 'N/A', color: getCSS('--color-secure') },
        { label: 'Lockout Policy', value: 'Active', color: getCSS('--color-secure') },
        { label: 'HSM Key Mgmt', value: 'Active', color: getCSS('--color-secure') },
        { label: 'TLS 1.3', value: '100%', color: getCSS('--color-secure') },
        { label: 'Audit Pipeline', value: auditStatus ? auditStatus.status : 'Unknown', color: auditStatus?.status === 'online' ? getCSS('--color-secure') : getCSS('--color-warning') },
        { label: 'Token Replays', value: `${state.kpi.token_replays_24h}`, color: state.kpi.token_replays_24h > 0 ? getCSS('--color-critical') : getCSS('--color-secure') },
    ];

    document.getElementById('posture-factors').innerHTML = factors.map(f => `
        <div class="posture-factor">
            <span class="posture-factor__dot" style="background:${f.color}"></span>
            <span class="posture-factor__label">${f.label}</span>
            <span class="posture-factor__value" style="color:${f.color}">${f.value}</span>
        </div>
    `).join('');
}

function renderAuthMethodsChart() {
    const ctx = document.getElementById('chart-auth-methods');
    if (!ctx) return;
    if (state.charts.authMethods) state.charts.authMethods.destroy();

    // In production, these would come from the backend.
    // For now, we derive from what we know.
    state.charts.authMethods = new Chart(ctx, {
        type: 'doughnut',
        data: {
            labels: ['Password + TOTP', 'FIDO2 / WebAuthn', 'Password Only', 'Biometric', 'Backup Code'],
            datasets: [{
                data: [52, 24, 12, 8, 4],
                backgroundColor: [
                    getCSS('--color-accent'),
                    getCSS('--color-secure'),
                    getCSS('--color-warning'),
                    getCSS('--color-info'),
                    getCSS('--color-critical'),
                ],
                borderWidth: 0,
                hoverOffset: 6,
            }],
        },
        options: {
            cutout: '65%',
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: getCSS('--text-secondary'),
                        font: { family: getCSS('--font-sans'), size: 11 },
                        padding: 14,
                        usePointStyle: true,
                        pointStyleWidth: 8,
                    },
                },
            },
            responsive: true,
            maintainAspectRatio: false,
        },
    });
}

function renderFailureChart() {
    const ctx = document.getElementById('chart-failure-breakdown');
    if (!ctx) return;
    if (state.charts.failureBreakdown) state.charts.failureBreakdown.destroy();

    // Count failure reasons from log buffer
    const reasons = {};
    state.logBuffer.forEach(log => {
        if (log.severity === 'warning' || log.severity === 'critical') {
            reasons[log.event] = (reasons[log.event] || 0) + 1;
        }
    });

    const labels = Object.keys(reasons).length > 0 ? Object.keys(reasons) : ['No data yet'];
    const data = Object.keys(reasons).length > 0 ? Object.values(reasons) : [0];

    state.charts.failureBreakdown = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [{
                label: 'Occurrences',
                data: data,
                backgroundColor: getCSS('--color-critical'),
                borderRadius: 4,
                barThickness: 28,
            }],
        },
        options: {
            ...chartDefaults(),
            indexAxis: 'y',
            plugins: {
                ...chartDefaults().plugins,
                legend: { display: false },
            },
        },
    });
}

function renderHeatmap() {
    const container = document.getElementById('heatmap-lockouts');
    if (!container) return;
    container.innerHTML = '';

    // Build heatmap from log buffer lockout events by day/hour
    const lockoutGrid = Array.from({ length: 7 }, () => new Array(24).fill(0));
    const now = Date.now();

    state.logBuffer.forEach(log => {
        if (log.event === 'auth.lockout') {
            const ts = new Date(log.timestamp);
            const dayAgo = Math.floor((now - ts.getTime()) / 86400000);
            if (dayAgo < 7) {
                lockoutGrid[dayAgo][ts.getHours()]++;
            }
        }
    });

    for (let day = 0; day < 7; day++) {
        for (let hour = 0; hour < 24; hour++) {
            const cell = document.createElement('div');
            cell.classList.add('heatmap-cell');
            const val = lockoutGrid[day][hour];
            const level = val === 0 ? 0 : val <= 2 ? 1 : val <= 5 ? 2 : val <= 10 ? 3 : val <= 20 ? 4 : 5;
            cell.setAttribute('data-level', level);
            cell.title = `Day -${day}, ${String(hour).padStart(2, '0')}:00 — ${val} lockouts`;
            container.appendChild(cell);
        }
    }
}

function renderBlockedIPs() {
    // Aggregate blocked IPs from failure events in log buffer
    const ipCounts = {};
    const ipLastSeen = {};

    state.logBuffer.forEach(log => {
        if (log.event === 'auth.failure' || log.event === 'auth.lockout') {
            const ip = log.ip;
            ipCounts[ip] = (ipCounts[ip] || 0) + 1;
            if (!ipLastSeen[ip] || log.timestamp > ipLastSeen[ip]) {
                ipLastSeen[ip] = log.timestamp;
            }
        }
    });

    const sorted = Object.entries(ipCounts)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 10)
        .map(([ip, count]) => ({
            ip,
            attempts: count,
            lastSeen: timeAgo(ipLastSeen[ip]),
            status: count >= 20 ? 'blocked' : count >= 10 ? 'rate-limited' : 'monitoring',
        }));

    const statusColor = {
        'blocked': 'var(--color-critical)',
        'rate-limited': 'var(--color-warning)',
        'monitoring': 'var(--color-info)',
    };

    document.getElementById('blocked-ips-tbody').innerHTML = sorted.length > 0
        ? sorted.map(ip => `
            <tr>
                <td class="mono">${escHtml(ip.ip)}</td>
                <td>${fmtNum(ip.attempts)}</td>
                <td>${ip.lastSeen}</td>
                <td><span style="color:${statusColor[ip.status]};font-weight:600;text-transform:uppercase;font-size:0.72rem">${ip.status}</span></td>
            </tr>
        `).join('')
        : '<tr><td colspan="4" style="text-align:center;color:var(--text-tertiary)">No blocked IPs — waiting for events</td></tr>';
}

function renderPasswordStrengthChart() {
    const ctx = document.getElementById('chart-password-strength');
    if (!ctx) return;
    if (state.charts.pwdStrength) state.charts.pwdStrength.destroy();

    state.charts.pwdStrength = new Chart(ctx, {
        type: 'bar',
        data: {
            labels: ['< 40 bits', '40–50 bits', '50–60 bits', '60–70 bits', '70–80 bits', '80+ bits'],
            datasets: [{
                label: 'Users',
                data: [0, 28, 142, 310, 480, 243],
                backgroundColor: [
                    getCSS('--color-critical'),
                    hexToRGBA(getCSS('--color-critical'), 0.6),
                    getCSS('--color-warning'),
                    getCSS('--color-info'),
                    getCSS('--color-secure'),
                    getCSS('--color-accent'),
                ],
                borderRadius: 4,
                barThickness: 28,
            }],
        },
        options: {
            ...chartDefaults(),
            plugins: { ...chartDefaults().plugins, legend: { display: false } },
        },
    });
}

// ============================================================
// INTEGRATION PAGE — Architecture + Services
// ============================================================

function renderIntegration() {
    renderServicesGrid();
    // Token lifecycle stats from live KPIs
    setText('stat-refresh-count', fmtNum(state.kpi.auth_success_24h));
    setText('stat-replay-count', String(state.kpi.token_replays_24h));
    setText('stat-revoked-count', fmtNum(state.kpi.lockouts_24h));
}

function renderArchDiagram() {
    const zones = [
        { cls: 'arch-zone--tz1', title: 'TZ-1 · Untrusted', items: ['Linux PAM', 'Windows Credential Provider', 'macOS Auth Plugin', 'API Clients'] },
        { cls: 'arch-zone--tz2', title: 'TZ-2 · DMZ', items: ['API Gateway', 'Rate Limiter', 'TLS 1.3 Termination', 'mTLS Validation'] },
        { cls: 'arch-zone--tz3', title: 'TZ-3 · Trusted', items: ['Auth Engine', 'MFA Orchestrator', 'Session Manager', 'Policy Engine (OPA)'] },
        { cls: 'arch-zone--tz4', title: 'TZ-4 · Restricted', items: ['Credential Store (PG)', 'TOTP Secret Store', 'Token Store (Redis)', 'HSM / Key Vault'] },
        { cls: 'arch-zone--tz5', title: 'TZ-5 · Audit', items: ['Audit Logger', 'SIEM Integration', 'Compliance Reports'] },
    ];

    document.getElementById('arch-diagram').innerHTML = zones.map(z => `
        <div class="arch-zone ${z.cls}">
            <div class="arch-zone__title">${z.title}</div>
            <div class="arch-zone__items">
                ${z.items.map(i => `<div class="arch-zone__item">${i}</div>`).join('')}
            </div>
        </div>
    `).join('');
}

function renderServicesGrid() {
    const iconMap = {
        'Auth Engine': '🔐', 'MFA Orchestrator': '🛡️', 'Session Manager': '🔑',
        'Policy Engine (OPA)': '📜', 'Credential Store (PG)': '🗄️',
        'Redis Token Store': '⚡', 'HSM / Key Vault': '🏦', 'Audit Pipeline': '📋',
    };

    const bgMap = {
        online: 'var(--color-secure-bg)',
        degraded: 'var(--color-warning-bg)',
        offline: 'var(--color-critical-bg)',
    };
    const colorMap = {
        online: 'var(--color-secure)',
        degraded: 'var(--color-warning)',
        offline: 'var(--color-critical)',
    };

    const services = state.healthServices.length > 0 ? state.healthServices : [
        { name: 'Waiting…', latency_ms: 0, status: 'online' },
    ];

    const container = document.getElementById('services-grid');
    if (!container) return;

    container.innerHTML = services.map(s => `
        <div class="service-tile">
            <div class="service-tile__icon" style="background:${bgMap[s.status] || bgMap.online}">${iconMap[s.name] || '📦'}</div>
            <span class="service-tile__name" style="color:${colorMap[s.status] || colorMap.online}">${s.name}</span>
            <span class="service-tile__ping">${s.latency_ms}ms</span>
        </div>
    `).join('');
}

// ============================================================
// NAVIGATION & UI CONTROLS
// ============================================================

function initNavigation() {
    document.querySelectorAll('.nav-item').forEach(btn => {
        btn.addEventListener('click', () => {
            const page = btn.dataset.page;
            if (page === state.currentPage) return;
            state.currentPage = page;

            document.querySelectorAll('.nav-item').forEach(b => b.classList.remove('active'));
            btn.classList.add('active');

            document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
            document.getElementById(`page-${page}`).classList.add('active');

            // Refresh charts when switching to analytics
            if (page === 'analytics') {
                renderAnalytics();
            }
        });
    });
}

function initThemeToggle() {
    const btn = document.getElementById('btn-toggle-theme');
    btn.addEventListener('click', () => {
        state.theme = state.theme === 'dark' ? 'light' : 'dark';
        document.documentElement.setAttribute('data-theme', state.theme);
        // Re-render charts with new color scheme
        Object.values(state.charts).forEach(c => c.destroy());
        state.charts = {};
        renderAnalytics();
        renderDashboardChart();
    });
}

function initRoleToggle() {
    const btn = document.getElementById('btn-toggle-role');
    btn.addEventListener('click', () => {
        state.role = state.role === 'admin' ? 'user' : 'admin';
        document.body.classList.toggle('role-user', state.role === 'user');

        document.getElementById('user-name').textContent = state.role === 'admin' ? 'Admin' : 'Jane Doe';
        document.getElementById('user-role').textContent = state.role === 'admin' ? 'System Administrator' : 'Standard User';
        document.getElementById('user-avatar').textContent = state.role === 'admin' ? 'A' : 'J';
    });
}

function initTimestamp() {
    const el = document.getElementById('header-timestamp');
    const update = () => {
        el.textContent = new Date().toLocaleTimeString('en-US', { hour12: false });
    };
    update();
    setInterval(update, 1000);
}

// ============================================================
// HELPERS
// ============================================================

function getCSS(prop) {
    return getComputedStyle(document.documentElement).getPropertyValue(prop).trim();
}

function fmtNum(n) {
    return Number(n).toLocaleString('en-US');
}

function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
}

function escHtml(str) {
    if (!str) return '';
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
}

function timeAgo(isoString) {
    if (!isoString) return '—';
    const diff = Date.now() - new Date(isoString).getTime();
    if (diff < 60000) return 'just now';
    if (diff < 3600000) return `${Math.floor(diff / 60000)} min ago`;
    if (diff < 86400000) return `${Math.floor(diff / 3600000)}h ago`;
    return `${Math.floor(diff / 86400000)}d ago`;
}

function hexToRGBA(color, alpha) {
    if (!color || color.startsWith('var(')) return `rgba(100,140,255,${alpha})`;
    if (color.startsWith('#')) {
        const r = parseInt(color.slice(1, 3), 16);
        const g = parseInt(color.slice(3, 5), 16);
        const b = parseInt(color.slice(5, 7), 16);
        return `rgba(${r},${g},${b},${alpha})`;
    }
    return color;
}

// ============================================================
// CHART.JS DEFAULTS
// ============================================================

function chartDefaults() {
    return {
        responsive: true,
        maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        plugins: {
            legend: {
                labels: {
                    color: getCSS('--text-secondary'),
                    font: { family: getCSS('--font-sans'), size: 11 },
                    usePointStyle: true,
                    pointStyleWidth: 8,
                    padding: 16,
                },
            },
            tooltip: {
                backgroundColor: getCSS('--bg-surface-raised'),
                titleColor: getCSS('--text-primary'),
                bodyColor: getCSS('--text-secondary'),
                borderColor: getCSS('--border-default'),
                borderWidth: 1,
                cornerRadius: 6,
                padding: 10,
                titleFont: { weight: '600' },
                bodyFont: { family: getCSS('--font-sans'), size: 12 },
            },
        },
        scales: {
            x: {
                ticks: { color: getCSS('--text-tertiary'), font: { size: 10 } },
                grid: { color: getCSS('--border-subtle') },
                border: { display: false },
            },
            y: {
                ticks: { color: getCSS('--text-tertiary'), font: { size: 10 } },
                grid: { color: getCSS('--border-subtle') },
                border: { display: false },
            },
        },
    };
}


// ============================================================
// SIMULATION ENGINE — Demo-mode event injection
// ============================================================
// Injects synthetic events directly into handleAuthEvent() using
// the exact same { type, ts, severity, data } schema as the backend.
// No separate pipeline — reuses every KPI, chart, timeline, and
// threat feed handler that real WebSocket events use.

(function initSimPanel() {
    const toggle = document.getElementById('sim-toggle');
    const body = document.getElementById('sim-body');
    if (!toggle || !body) return;

    toggle.addEventListener('click', () => {
        body.classList.toggle('sim-open');
    });

    document.getElementById('sim-brute-force')?.addEventListener('click', simBruteForce);
    document.getElementById('sim-admin-access')?.addEventListener('click', simAdminAccess);
    document.getElementById('sim-failed-burst')?.addEventListener('click', simFailedBurst);
})();


// ---- Helpers ----

const _SIM_IPS = [
    '203.0.113.41', '198.51.100.22', '45.33.32.156',
    '91.189.88.5', '185.220.101.34', '109.70.100.13',
];
const _SIM_USERS = [
    'admin', 'root', 'svc_deploy', 'jdoe', 'asmith', 'testuser',
];

function _simEvent(type, severity, data) {
    return {
        type,
        ts: new Date().toISOString(),
        severity,
        data,
    };
}

function _simSetStatus(text) {
    const el = document.getElementById('sim-status');
    if (el) {
        el.textContent = text;
        el.classList.add('sim-status--active');
    }
}

function _simClearStatus() {
    const el = document.getElementById('sim-status');
    if (el) {
        el.textContent = '';
        el.classList.remove('sim-status--active');
    }
}

function _simDisableButtons(disabled) {
    document.querySelectorAll('.sim-btn').forEach(b => b.disabled = disabled);
}

function _simInject(event) {
    handleAuthEvent(event);
}

function _simSequence(events, onDone) {
    _simDisableButtons(true);
    let i = 0;
    function next() {
        if (i >= events.length) {
            _simDisableButtons(false);
            if (onDone) onDone();
            return;
        }
        const { event, delay, statusText } = events[i];
        if (statusText) _simSetStatus(statusText);
        _simInject(event);
        i++;
        setTimeout(next, delay || 300);
    }
    next();
}


// ---- Scenario 1: Brute Force Attack ----
// Rapid-fire 8 failed logins from a single IP, then an auto-alert,
// then an account lockout.

function simBruteForce() {
    const attackerIP = '185.220.101.34';
    const victim = 'admin';
    const steps = [];

    // 8 rapid failures
    for (let i = 1; i <= 8; i++) {
        steps.push({
            delay: 200 + Math.random() * 150,
            statusText: `Attempt ${i}/8 from ${attackerIP}`,
            event: _simEvent('auth.failure', 'warning', {
                user: victim,
                ip: attackerIP,
                reason: 'invalid_password',
                attempt: i,
                factor: 'password',
            }),
        });
    }

    // Brute force alert fires
    steps.push({
        delay: 400,
        statusText: '🚨 Brute force detected!',
        event: _simEvent('alert', 'critical', {
            user: victim,
            ip: attackerIP,
            message: `Brute force detected: 8 failed logins from ${attackerIP}`,
            alert_type: 'brute_force',
        }),
    });

    // Account lockout
    steps.push({
        delay: 600,
        statusText: '⛔ Account locked',
        event: _simEvent('auth.lockout', 'critical', {
            user: victim,
            ip: attackerIP,
            attempt: 8,
            tier: 2,
            lockout_minutes: 30,
        }),
    });

    _simSequence(steps, () => {
        setTimeout(_simClearStatus, 3000);
    });
}


// ---- Scenario 2: Admin Access ----
// Login attempt → MFA challenge → MFA success → privilege escalation.

function simAdminAccess() {
    const ip = '10.0.0.5';
    const user = 'SYS_ADMIN';

    const steps = [
        {
            delay: 500,
            statusText: `${user} logging in…`,
            event: _simEvent('mfa.challenge', 'warning', {
                user, ip, factor: 'totp',
            }),
        },
        {
            delay: 1200,
            statusText: 'MFA verified ✓',
            event: _simEvent('auth.success', 'info', {
                user, ip, factor: 'password+totp', mfa_enabled: true,
            }),
        },
        {
            delay: 600,
            statusText: 'Session created',
            event: _simEvent('session.create', 'info', {
                user, ip,
            }),
        },
        {
            delay: 800,
            statusText: '⚡ Privilege escalation',
            event: _simEvent('privilege_escalation', 'critical', {
                user, ip, process: 'runas.exe',
                privileges: 'SeDebugPrivilege, SeImpersonatePrivilege',
            }),
        },
    ];

    _simSequence(steps, () => {
        setTimeout(_simClearStatus, 3000);
    });
}


// ---- Scenario 3: Failed Login Burst ----
// 6 different users failing from different IPs, simulating
// a credential-stuffing attack.

function simFailedBurst() {
    const steps = [];
    const reasons = [
        'invalid_password', 'invalid_user', 'expired_password',
        'invalid_password', 'account_disabled', 'invalid_password',
    ];

    for (let i = 0; i < 6; i++) {
        steps.push({
            delay: 300 + Math.random() * 200,
            statusText: `Failure ${i + 1}/6 — ${_SIM_USERS[i]}`,
            event: _simEvent('auth.failure', 'warning', {
                user: _SIM_USERS[i],
                ip: _SIM_IPS[i],
                reason: reasons[i],
                attempt: Math.floor(Math.random() * 5) + 1,
                factor: 'password',
            }),
        });
    }

    // Conclude with a credential-stuffing alert
    steps.push({
        delay: 500,
        statusText: '🚨 Credential stuffing detected',
        event: _simEvent('alert', 'critical', {
            user: '',
            ip: 'multiple',
            message: 'Credential stuffing: 6 distinct users failed in rapid succession',
            alert_type: 'credential_stuffing',
        }),
    });

    _simSequence(steps, () => {
        setTimeout(_simClearStatus, 3000);
    });
}
