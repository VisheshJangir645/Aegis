# Aegis Authentication Framework — Architecture Design

> **Version**: 1.0 · **Classification**: Security Architecture · **Date**: 2026-04-14

---

## 1. High-Level Architecture Diagram

```mermaid
graph TB
    subgraph TZ1["Trust Zone 1 — Untrusted (User-Facing)"]
        UI_LIN["Linux: PAM Module"]
        UI_WIN["Windows: Credential Provider"]
        UI_MAC["macOS: Authorization Plugin"]
        UI_API["Application API Clients"]
    end

    subgraph TZ2["Trust Zone 2 — DMZ (Gateway)"]
        GW["API Gateway / Rate Limiter"]
    end

    subgraph TZ3["Trust Zone 3 — Trusted (Core Services)"]
        AUTH["Authentication Engine"]
        MFA["MFA Orchestrator"]
        SESS["Session Manager"]
        POL["Policy Engine"]
    end

    subgraph TZ4["Trust Zone 4 — Restricted (Secrets)"]
        CRED["Credential Store"]
        HSM["HSM / Key Vault"]
        TOTP_S["TOTP Secret Store"]
    end

    subgraph TZ5["Trust Zone 5 — Audit"]
        AUDIT["Audit Logger"]
        SIEM["SIEM / Alerting"]
    end

    UI_LIN --> GW
    UI_WIN --> GW
    UI_MAC --> GW
    UI_API --> GW

    GW --> AUTH
    AUTH --> MFA
    AUTH --> CRED
    AUTH --> SESS
    AUTH --> POL
    MFA --> TOTP_S
    MFA --> HSM
    SESS --> HSM

    AUTH --> AUDIT
    MFA --> AUDIT
    SESS --> AUDIT
    POL --> AUDIT
    AUDIT --> SIEM
```

### Deployment Topology (Textual)

```
┌──────────────────────────────────────────────────────────────────────┐
│                        CLIENT TIER (TZ-1)                            │
│  ┌──────────┐  ┌───────────────────┐  ┌──────────────────────────┐  │
│  │ PAM      │  │ Windows Credential│  │ macOS Authorization      │  │
│  │ Module   │  │ Provider (DLL)    │  │ Plugin (.bundle)         │  │
│  └────┬─────┘  └────────┬──────────┘  └────────────┬─────────────┘  │
│       │                 │                           │                │
│       │    ┌────────────┴──────────┐                │                │
│       └────┤   OS Adapter Layer   ├────────────────┘                │
│            │  (Unified IPC/gRPC)  │                                 │
│            └──────────┬───────────┘                                  │
└───────────────────────┼──────────────────────────────────────────────┘
                        │ mTLS / Unix Socket / Named Pipe
┌───────────────────────┼──────────────────────────────────────────────┐
│                   GATEWAY TIER (TZ-2)                                │
│            ┌──────────┴───────────┐                                  │
│            │    API Gateway       │                                  │
│            │  • Rate Limiting     │                                  │
│            │  • TLS Termination   │                                  │
│            │  • Request Validation│                                  │
│            └──────────┬───────────┘                                  │
└───────────────────────┼──────────────────────────────────────────────┘
                        │ Internal mTLS
┌───────────────────────┼──────────────────────────────────────────────┐
│                  SERVICE TIER (TZ-3)                                  │
│  ┌────────────┐ ┌──────────┐ ┌─────────────┐ ┌──────────────────┐   │
│  │   Auth     │ │   MFA    │ │   Session   │ │   Policy         │   │
│  │  Engine    │ │Orchestr. │ │  Manager    │ │   Engine         │   │
│  └─────┬──────┘ └────┬─────┘ └──────┬──────┘ └────────┬─────────┘   │
└────────┼──────────────┼──────────────┼─────────────────┼─────────────┘
         │              │              │                 │
┌────────┼──────────────┼──────────────┼─────────────────┼─────────────┐
│                    DATA TIER (TZ-4)                                   │
│  ┌─────┴──────┐ ┌────┴─────┐ ┌──────┴──────┐ ┌────────┴─────────┐   │
│  │ Credential │ │  TOTP    │ │   Token     │ │   HSM / Key      │   │
│  │   Store    │ │  Secrets │ │   Store     │ │   Vault          │   │
│  │ (Postgres) │ │(Encrypted│ │  (Redis)    │ │ (PKCS#11/Cloud)  │   │
│  └────────────┘ └──────────┘ └─────────────┘ └──────────────────┘   │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 2. Component Breakdown with Responsibilities

### 2.1 OS Adapter Layer

Each OS adapter translates the native authentication interface into a unified internal protocol (gRPC with Protobuf).

| Platform | Component | Integration Point | Transport |
|----------|-----------|-------------------|-----------|
| **Linux** | `pam_aegis.so` — Shared library | PAM stack (`/etc/pam.d/`) | Unix domain socket |
| **Windows** | `AegisCredentialProvider.dll` | Credential Provider COM interface (registered via registry) | Named pipe / localhost gRPC |
| **macOS** | `AegisAuth.bundle` | Authorization Plugin (`/Library/Security/SecurityAgentPlugins/`) | Unix domain socket |

**Responsibilities:**
- Collect credentials from the OS login UI (password, biometric data handle, smart card assertion)
- Marshal authentication requests into Protobuf messages
- Relay authentication results back to the OS subsystem
- Handle OS-specific error codes and graceful degradation
- Implement local caching for offline authentication (encrypted, time-limited)

---

### 2.2 API Gateway

| Aspect | Detail |
|--------|--------|
| **Technology** | Envoy Proxy / NGINX with Lua scripting |
| **Protocol** | REST (application clients) + gRPC (OS adapters) |
| **TLS** | TLS 1.3 mandatory; mTLS for OS adapters |

**Responsibilities:**
- **Rate Limiting**: Token bucket per IP and per user (10 req/min for login, 100 req/min for token validation)
- **Request Validation**: Schema enforcement, payload size limits (16 KB max)
- **DDoS Protection**: Connection throttling, IP reputation checking
- **Routing**: Direct requests to appropriate backend service
- **Health Checking**: Circuit breaker pattern for backend services

---

### 2.3 Authentication Engine (Core)

The central orchestrator for all authentication flows.

```
┌───────────────────────────────────────────────────┐
│              Authentication Engine                 │
│                                                    │
│  ┌──────────────┐  ┌──────────────┐               │
│  │  Credential  │  │  Factor      │               │
│  │  Validator   │  │  Sequencer   │               │
│  │              │  │              │               │
│  │ • Password   │  │ • Determines │               │
│  │   verify     │  │   required   │               │
│  │ • Lockout    │  │   factors    │               │
│  │   check      │  │ • Orchestrat.│               │
│  └──────────────┘  └──────────────┘               │
│                                                    │
│  ┌──────────────┐  ┌──────────────┐               │
│  │  Identity    │  │  Risk        │               │
│  │  Resolver    │  │  Assessor    │               │
│  │              │  │              │               │
│  │ • User       │  │ • Geo/IP     │               │
│  │   lookup     │  │   anomaly    │               │
│  │ • Alias      │  │ • Device     │               │
│  │   resolution │  │   fingerprint│               │
│  └──────────────┘  └──────────────┘               │
└───────────────────────────────────────────────────┘
```

**Responsibilities:**
- Receive authentication requests, resolve user identity
- Verify primary credential (password) against Credential Store
- Invoke Factor Sequencer to determine which additional factors are required
- Delegate to MFA Orchestrator for secondary factor verification
- Compute risk score and escalate factor requirements dynamically
- Enforce account lockout policies (exponential backoff: 1, 2, 4, 8, 16 min)
- Return signed authentication assertion to Session Manager

---

### 2.4 MFA Orchestrator

Modular multi-factor engine — each factor type is a pluggable provider behind a common interface.

```
┌────────────────────────────────────────────┐
│            MFA Orchestrator                │
│                                            │
│  ┌────────────────────────────────────┐    │
│  │      Factor Provider Interface     │    │
│  │  challenge(userId) → Challenge     │    │
│  │  verify(userId, response) → bool   │    │
│  │  enroll(userId, data) → Enrollment │    │
│  └──────┬──────────┬──────────┬───────┘    │
│         │          │          │             │
│  ┌──────┴───┐ ┌────┴────┐ ┌──┴──────────┐  │
│  │   TOTP   │ │Biometric│ │  Hardware   │  │
│  │ Provider │ │Provider │ │Token (FIDO2)│  │
│  │          │ │         │ │  Provider   │  │
│  │• RFC 6238│ │• OS API │ │• WebAuthn   │  │
│  │• SHA-256 │ │  bridge │ │• CTAP 2.1   │  │
│  │• 6-digit │ │• Windows│ │• PKCS#11    │  │
│  │• 30s step│ │  Hello  │ │• YubiKey    │  │
│  │• Recovery│ │• Touch  │ │• Titan Key  │  │
│  │  codes   │ │  ID     │ │             │  │
│  └──────────┘ └─────────┘ └─────────────┘  │
└────────────────────────────────────────────┘
```

| Factor | Standard | Implementation Notes |
|--------|----------|---------------------|
| **TOTP** | RFC 6238 | SHA-256 HMAC, 6-digit, 30s window, ±1 step tolerance. Secrets stored AES-256-GCM encrypted at rest. |
| **Biometrics** | Platform-native | Windows Hello (WBF API), macOS Touch ID (LAContext), Linux FIDO2 biometric devices. Match-on-device only — no biometric templates stored server-side. |
| **Hardware Tokens** | FIDO2/WebAuthn | CTAP 2.1 protocol, resident keys supported. Attestation verification against FIDO Metadata Service (MDS3). |

**Recovery Mechanism:** 10 single-use recovery codes (256-bit entropy each), Argon2id hashed, displayed once at enrollment.

---

### 2.5 Credential Store

**Technology:** PostgreSQL 16 with pgcrypto extension, application-level encryption.

```
┌────────────────────────────────────────────────┐
│               Credential Store                  │
│                                                 │
│  ┌──────────────────────────────────────────┐   │
│  │  users                                   │   │
│  │  ├─ id           UUID (PK)              │   │
│  │  ├─ username     VARCHAR(255) UNIQUE     │   │
│  │  ├─ email        VARCHAR(255) ENCRYPTED  │   │
│  │  ├─ password_hash TEXT                   │   │
│  │  ├─ hash_algo    ENUM('argon2id')        │   │
│  │  ├─ status       ENUM(active,locked,...) │   │
│  │  ├─ failed_attempts INT DEFAULT 0        │   │
│  │  ├─ lockout_until TIMESTAMPTZ           │   │
│  │  ├─ created_at   TIMESTAMPTZ            │   │
│  │  └─ updated_at   TIMESTAMPTZ            │   │
│  └──────────────────────────────────────────┘   │
│                                                 │
│  ┌──────────────────────────────────────────┐   │
│  │  mfa_enrollments                         │   │
│  │  ├─ id           UUID (PK)              │   │
│  │  ├─ user_id      UUID (FK → users)      │   │
│  │  ├─ factor_type  ENUM(totp,fido2,bio)   │   │
│  │  ├─ credential   BYTEA (encrypted)      │   │
│  │  ├─ metadata     JSONB (encrypted)      │   │
│  │  ├─ is_primary   BOOLEAN                │   │
│  │  └─ enrolled_at  TIMESTAMPTZ            │   │
│  └──────────────────────────────────────────┘   │
└────────────────────────────────────────────────┘
```

**Password Hashing Configuration (Argon2id):**

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Memory | 64 MiB | Defends against GPU/ASIC attacks |
| Iterations | 3 | OWASP minimum for 64 MiB memory |
| Parallelism | 4 | Matches typical server core count |
| Salt | 16 bytes (crypto random) | Unique per password |
| Output | 32 bytes | 256-bit derived key |

> [!IMPORTANT]
> All password hashes use a **pepper** — a 32-byte secret stored exclusively in the HSM/Key Vault, never in the database. The pepper is applied as `Argon2id(password + pepper, salt)`.

---

### 2.6 Session Manager

Manages the full lifecycle of authenticated sessions.

**Dual-Token Architecture:**

| Token Type | Format | Lifetime | Storage | Purpose |
|------------|--------|----------|---------|---------|
| **Access Token** | JWT (JWS, EdDSA-signed) | 15 minutes | Client-side (memory only, never localStorage) | Short-lived, stateless authorization |
| **Refresh Token** | Opaque (256-bit random) | 7 days (sliding) | Server-side (Redis with encryption at rest) | Session renewal, revocable |
| **Session ID** | Opaque (128-bit random) | Bound to refresh token | Server-side (Redis) | Internal session state tracking |

**JWT Claims (Access Token):**
```json
{
  "iss": "aegis.auth.internal",
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "aud": ["os-login", "app-api"],
  "exp": 1713092400,
  "iat": 1713091500,
  "jti": "unique-token-id",
  "amr": ["pwd", "otp", "hwk"],
  "acr": "urn:aegis:mfa:level3",
  "sid": "session-id-ref",
  "roles": ["user"],
  "device_id": "device-fingerprint-hash"
}
```

**Session Lifecycle:**
```mermaid
stateDiagram-v2
    [*] --> Active : Login Success
    Active --> Active : Access Token Refresh (via Refresh Token)
    Active --> Elevated : Step-up Auth Required
    Elevated --> Active : Step-up Completed
    Active --> Expired : Access Token TTL Exceeded (no refresh)
    Active --> Revoked : Explicit Logout / Admin Revoke
    Active --> Revoked : Refresh Token Rotation Reuse Detected
    Expired --> [*]
    Revoked --> [*]
```

> [!WARNING]
> **Refresh Token Rotation** is mandatory. Each use of a refresh token issues a new one and invalidates the old. If a previously-used refresh token is presented (replay attack), the **entire session family** is revoked immediately.

---

### 2.7 Policy Engine

Declarative, rule-based engine for authentication and authorization decisions.

**Policy Areas:**

| Policy Type | Examples |
|-------------|----------|
| **Password Policy** | Min 12 chars, zxcvbn score ≥ 3, breach database check (k-Anonymity via HaveIBeenPwned API), max age 365 days |
| **MFA Policy** | Required for: admin roles (always), standard users (risk-based), external networks (always) |
| **Lockout Policy** | 5 failures → 1 min lock, exponential backoff, max 24h, admin unlock override |
| **Session Policy** | Max concurrent sessions: 5, idle timeout: 30 min, absolute timeout: 12h |
| **Geo/Network Policy** | Block authentication from sanctioned countries, flag logins from new geolocations |

**Policy Format:** Open Policy Agent (OPA) Rego rules, hot-reloadable without service restart.

```rego
# Example: Require MFA for admin users
package aegis.auth

default require_mfa = false

require_mfa {
    input.user.roles[_] == "admin"
}

require_mfa {
    input.risk_score > 0.7
}

require_mfa {
    not input.network.is_corporate
}
```

---

### 2.8 Audit Logger

**Responsibilities:**
- Immutable, append-only audit log of every authentication event
- Structured logging (JSON) with correlation IDs for tracing
- Real-time streaming to SIEM (Splunk, Elastic Security, or Sentinel)
- Tamper detection via hash chaining (each entry includes hash of previous)

**Logged Events:**

| Event | Severity | Data Captured |
|-------|----------|---------------|
| `auth.attempt` | INFO | user_id, source_ip, user_agent, timestamp |
| `auth.success` | INFO | + factors_used, session_id, risk_score |
| `auth.failure` | WARN | + failure_reason, attempt_count |
| `auth.lockout` | WARN | + lockout_duration, policy_triggered |
| `mfa.enroll` | INFO | user_id, factor_type, device_info |
| `mfa.challenge` | INFO | user_id, factor_type |
| `mfa.verify_fail` | WARN | user_id, factor_type |
| `session.create` | INFO | session_id, user_id, device_fingerprint |
| `session.revoke` | INFO | session_id, revoke_reason |
| `token.refresh` | INFO | session_id, old_jti, new_jti |
| `token.replay` | CRITICAL | session_id, replayed_token_hash |
| `policy.change` | CRITICAL | admin_id, old_policy_hash, new_policy_hash |

> [!CAUTION]
> **Never log**: passwords, TOTP codes, biometric data, raw tokens, or any credential material. Log only hashes, IDs, and metadata.

---

## 3. Data Flow — Login and Authentication

### 3.1 Primary Flow (Password + TOTP on Linux PAM)

```mermaid
sequenceDiagram
    actor User
    participant PAM as pam_aegis.so
    participant GW as API Gateway
    participant AE as Auth Engine
    participant CS as Credential Store
    participant PE as Policy Engine
    participant MFA as MFA Orchestrator
    participant SM as Session Manager
    participant AL as Audit Logger

    User->>PAM: Enter username + password
    PAM->>GW: AuthRequest(username, password) [mTLS]
    GW->>GW: Rate limit check, input validation
    GW->>AE: Forward AuthRequest

    AE->>CS: Lookup user by username
    CS-->>AE: User record (hash, salt, status)

    AE->>AE: Verify Argon2id(password + pepper, salt)

    alt Password Invalid
        AE->>CS: Increment failed_attempts
        AE->>AL: Log auth.failure
        AE->>PE: Check lockout policy
        PE-->>AE: Lockout decision
        AE-->>GW: AuthResult(FAIL, reason)
        GW-->>PAM: Reject
        PAM-->>User: Authentication failed
    end

    AE->>PE: Evaluate MFA policy(user, context)
    PE-->>AE: MFA required (TOTP)

    AE->>MFA: InitChallenge(userId, factor=TOTP)
    MFA-->>AE: ChallengeToken(challenge_id)
    AE-->>GW: AuthResult(MFA_REQUIRED, challenge_id)
    GW-->>PAM: Prompt for TOTP
    PAM-->>User: Enter TOTP code

    User->>PAM: Enter 6-digit TOTP
    PAM->>GW: MFAResponse(challenge_id, totp_code)
    GW->>AE: Forward MFAResponse
    AE->>MFA: Verify(challenge_id, totp_code)

    MFA->>MFA: HMAC-SHA256(secret, floor(time/30))
    MFA->>MFA: Compare with ±1 step tolerance

    alt TOTP Invalid
        MFA-->>AE: Verify FAIL
        AE->>AL: Log mfa.verify_fail
        AE-->>GW: AuthResult(FAIL)
        GW-->>PAM: Reject
        PAM-->>User: Authentication failed
    end

    MFA-->>AE: Verify OK
    AE->>SM: CreateSession(userId, factors=[pwd, otp])
    SM->>SM: Generate access JWT (EdDSA sign)
    SM->>SM: Generate refresh token (256-bit random)
    SM->>SM: Store session in Redis

    SM-->>AE: SessionBundle(access_token, refresh_token, session_id)
    AE->>AL: Log auth.success
    AE-->>GW: AuthResult(SUCCESS, session_info)
    GW-->>PAM: Accept + session ticket
    PAM-->>User: Login granted ✓
```

### 3.2 Token Refresh Flow

```mermaid
sequenceDiagram
    participant Client
    participant GW as API Gateway
    participant SM as Session Manager
    participant AL as Audit Logger

    Client->>GW: POST /token/refresh {refresh_token}
    GW->>SM: ValidateRefreshToken(token)

    SM->>SM: Lookup token in Redis

    alt Token Not Found / Expired
        SM-->>GW: INVALID
        GW-->>Client: 401 Unauthorized
    end

    alt Token Previously Used (Replay)
        SM->>SM: Revoke entire session family
        SM->>AL: Log token.replay [CRITICAL]
        SM-->>GW: REVOKED
        GW-->>Client: 401 Unauthorized (force re-login)
    end

    SM->>SM: Mark old refresh token as used
    SM->>SM: Generate new refresh token
    SM->>SM: Generate new access JWT
    SM->>AL: Log token.refresh
    SM-->>GW: NewTokenBundle
    GW-->>Client: 200 {access_token, refresh_token}
```

### 3.3 FIDO2/WebAuthn Authentication Flow

```mermaid
sequenceDiagram
    actor User
    participant Client as OS Adapter / Browser
    participant GW as API Gateway
    participant AE as Auth Engine
    participant MFA as MFA Orchestrator (FIDO2)
    participant Authenticator as Security Key

    Client->>GW: POST /auth/fido2/begin {username}
    GW->>AE: Resolve user, fetch registered credentials
    AE->>MFA: GenerateAssertionOptions(credentialIds)
    MFA-->>Client: PublicKeyCredentialRequestOptions (challenge, rpId, allowCredentials)

    Client->>Authenticator: navigator.credentials.get(options)
    User->>Authenticator: Touch / Biometric
    Authenticator-->>Client: AuthenticatorAssertionResponse (signature, authenticatorData, clientDataJSON)

    Client->>GW: POST /auth/fido2/complete {response}
    GW->>AE: Forward assertion
    AE->>MFA: VerifyAssertion(response, storedPublicKey)
    MFA->>MFA: Verify signature (ES256/EdDSA)
    MFA->>MFA: Validate rpIdHash, flags, sign count
    MFA-->>AE: Verification OK + updated sign count

    AE->>AE: Create session (amr: ["hwk"])
    AE-->>Client: AuthResult(SUCCESS, tokens)
```

---

## 4. Technology Recommendations

### 4.1 Protocols & Standards

| Area | Standard | Version | Rationale |
|------|----------|---------|-----------|
| Password Hashing | Argon2id | RFC 9106 | Winner of PHC; memory-hard, side-channel resistant |
| TOTP | RFC 6238 | — | Industry standard; broad authenticator app support |
| Hardware Tokens | FIDO2 / WebAuthn | Level 2 / CTAP 2.1 | Phishing-resistant; no shared secrets |
| Token Format | JWT (JWS) | RFC 7519 | Stateless validation; compact |
| Token Signing | EdDSA (Ed25519) | RFC 8037 | Faster than RS256, smaller keys, no padding oracle |
| Transport | TLS 1.3 | RFC 8446 | 0-RTT, forward secrecy, reduced cipher suites |
| Service-to-Service | mTLS | — | Mutual authentication for internal services |
| Authorization | OAuth 2.1 | Draft | Consolidates OAuth 2.0 best practices; PKCE mandatory |
| Policy | Open Policy Agent | — | Decoupled, auditable, hot-reloadable policies |
| API Schema | Protocol Buffers v3 | — | Type-safe, compact, cross-language for gRPC |
| Key Management | PKCS#11 / Cloud KMS | — | HSM abstraction; supports Azure Key Vault, AWS KMS, HashiCorp Vault |

### 4.2 Implementation Stack

| Layer | Recommended Technology | Alternative |
|-------|----------------------|-------------|
| **OS Adapters** | C/Rust (PAM/CredProv/macOS) | — |
| **API Gateway** | Envoy Proxy | NGINX + Lua |
| **Auth Engine** | Go (high perf, strong stdlib crypto) | Rust |
| **MFA Orchestrator** | Go | Rust |
| **Session Store** | Redis 7+ (Cluster mode, TLS) | DragonflyDB |
| **Credential DB** | PostgreSQL 16 | CockroachDB |
| **Key Management** | HashiCorp Vault (Transit secrets engine) | AWS KMS / Azure Key Vault |
| **Policy Engine** | Open Policy Agent (OPA) | Cedar (AWS) |
| **Audit Pipeline** | Vector → Elasticsearch → Kibana | Fluentd → Splunk |
| **Inter-Service Comms** | gRPC with mTLS | — |
| **Monitoring** | Prometheus + Grafana | Datadog |

### 4.3 Cryptographic Choices

| Purpose | Algorithm | Key Size | Notes |
|---------|-----------|----------|-------|
| Password hashing | Argon2id | 256-bit output | Memory: 64 MiB, Iterations: 3, Parallelism: 4 |
| JWT signing | Ed25519 | 256-bit | Keys rotated every 90 days; old keys kept for verification |
| TOTP secrets (at rest) | AES-256-GCM | 256-bit | KEK in HSM, per-secret DEK |
| Database field encryption | AES-256-GCM | 256-bit | Envelope encryption via KMS |
| Refresh token generation | CSPRNG | 256-bit | `crypto/rand` (Go), `os.urandom` (Python) |
| Session ID | CSPRNG | 128-bit | URL-safe base64 encoded |
| Pepper | CSPRNG | 256-bit | Stored exclusively in HSM |

---

## 5. Security Boundaries and Trust Zones

### 5.1 Trust Zone Map

```mermaid
graph LR
    subgraph TZ1["🔴 TZ-1: UNTRUSTED"]
        A["End-user devices<br/>OS Login screens<br/>Application clients"]
    end

    subgraph TZ2["🟠 TZ-2: SEMI-TRUSTED (DMZ)"]
        B["API Gateway<br/>Rate Limiter<br/>TLS Termination"]
    end

    subgraph TZ3["🟡 TZ-3: TRUSTED (Service Mesh)"]
        C["Auth Engine<br/>MFA Orchestrator<br/>Session Manager<br/>Policy Engine"]
    end

    subgraph TZ4["🟢 TZ-4: RESTRICTED (Data)"]
        D["Credential Store<br/>TOTP Secrets<br/>Token Store<br/>HSM / Key Vault"]
    end

    subgraph TZ5["🔵 TZ-5: ISOLATED (Audit)"]
        E["Audit Logger<br/>SIEM<br/>Compliance Reports"]
    end

    A -->|"TLS 1.3 / mTLS"| B
    B -->|"mTLS (internal)"| C
    C -->|"Encrypted channel<br/>service account only"| D
    C -->|"Append-only<br/>write-only access"| E
```

### 5.2 Boundary Security Controls

| Boundary | Direction | Controls |
|----------|-----------|----------|
| **TZ-1 → TZ-2** | Inbound | TLS 1.3, rate limiting (per IP+user), input validation, CAPTCHA after 3 failures, geo-blocking |
| **TZ-2 → TZ-3** | Inbound | mTLS with certificate pinning, request signing, schema validation, circuit breaker |
| **TZ-3 → TZ-4** | Inbound | Network-level isolation (private subnet/VLAN), service account auth (short-lived certs), query parameterization, connection pooling with max limits |
| **TZ-3 → TZ-5** | Outbound only | Write-only access (no read-back from audit), append-only storage, hash-chain integrity |
| **TZ-4 (Internal)** | Isolation | HSM/KMS boundary — encryption keys never leave hardware boundary; application receives only derived keys |

### 5.3 Attack Surface Mitigation

| Threat | Mitigation | Trust Zone |
|--------|------------|------------|
| **Credential Stuffing** | Rate limiting + account lockout + breached password check | TZ-2, TZ-3 |
| **Brute Force** | Exponential backoff, CAPTCHA, Argon2id computational cost | TZ-2, TZ-3 |
| **Phishing** | FIDO2 (origin-bound credentials), no shared secrets | TZ-1 |
| **Session Hijacking** | Token binding to device fingerprint, short-lived JWTs, refresh rotation | TZ-3 |
| **Replay Attacks** | Refresh token rotation with reuse detection → family revocation | TZ-3 |
| **Database Breach** | Argon2id + pepper (HSM) + envelope encryption for PII | TZ-4 |
| **Insider Threat** | Principle of least privilege, audit logging, separation of duties | TZ-3, TZ-5 |
| **Key Compromise** | HSM key storage, 90-day rotation, key versioning | TZ-4 |
| **Log Tampering** | Hash-chained audit log, write-only access, isolated network | TZ-5 |
| **Man-in-the-Middle** | TLS 1.3 + mTLS + cert pinning for OS adapters | All boundaries |

---

## 6. OS Integration — Deep Dive

### 6.1 Linux PAM Integration

```
# /etc/pam.d/common-auth
auth    required    pam_aegis.so    mode=primary    socket=/run/aegis/auth.sock
auth    required    pam_aegis.so    mode=mfa        socket=/run/aegis/auth.sock

# /etc/pam.d/common-session
session required    pam_aegis.so    mode=session    socket=/run/aegis/auth.sock
```

**`pam_aegis.so` Internals:**
- Written in **Rust** for memory safety (no buffer overflows in auth path)
- Communicates with local `aegis-agent` daemon over Unix socket
- The `aegis-agent` manages gRPC connection to the Auth Engine
- Supports PAM conversation function for interactive MFA prompts
- Offline fallback: if Auth Engine unreachable, validates against locally cached (encrypted, HMAC-protected) credential snapshot with limited TTL (72h)

### 6.2 Windows Credential Provider

```
Registry Path: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{AEGIS-GUID}

Interface: ICredentialProvider / ICredentialProviderCredential (COM)
```

- **Language**: C++ (COM requirement) with Rust core logic via FFI
- Renders custom login tile with username, password, and MFA fields
- Communicates with `AegisAuthService.exe` (Windows Service) via named pipe
- Integrates with Windows Hello via WBF (Windows Biometric Framework)
- Supports pre-logon access provider (PLAP) for VPN-before-logon scenarios

### 6.3 macOS Authorization Plugin

```
Bundle Path: /Library/Security/SecurityAgentPlugins/AegisAuth.bundle

Info.plist: Registers mechanisms for loginwindow authorization right
```

- **Language**: Swift + Rust core via C FFI
- Implements `AuthorizationPlugin` protocol
- Registers custom mechanism in the `system.login.console` authorization right
- Integrates with Touch ID via `LocalAuthentication` framework (`LAContext`)
- Falls back to password + TOTP if biometric unavailable

---

## 7. API Layer for Applications

### 7.1 REST API Endpoints

| Method | Endpoint | Purpose | Auth Required |
|--------|----------|---------|---------------|
| `POST` | `/v1/auth/login` | Primary authentication (password) | No |
| `POST` | `/v1/auth/mfa/challenge` | Request MFA challenge | Partial (pre-auth token) |
| `POST` | `/v1/auth/mfa/verify` | Submit MFA response | Partial (pre-auth token) |
| `POST` | `/v1/auth/token/refresh` | Refresh access token | Refresh token |
| `POST` | `/v1/auth/logout` | Revoke session | Access token |
| `GET`  | `/v1/auth/session` | Introspect current session | Access token |
| `POST` | `/v1/auth/fido2/register/begin` | Begin FIDO2 registration | Access token |
| `POST` | `/v1/auth/fido2/register/complete` | Complete FIDO2 registration | Access token |
| `POST` | `/v1/auth/fido2/authenticate/begin` | Begin FIDO2 auth | No |
| `POST` | `/v1/auth/fido2/authenticate/complete` | Complete FIDO2 auth | No |
| `POST` | `/v1/auth/totp/enroll` | Begin TOTP enrollment | Access token |
| `POST` | `/v1/auth/totp/confirm` | Confirm TOTP enrollment | Access token + TOTP code |
| `POST` | `/v1/auth/password/change` | Change password | Access token + current password |
| `GET`  | `/v1/auth/validate` | Validate access token (for services) | Service mTLS |

### 7.2 gRPC Service Definition (for OS Adapters)

```protobuf
syntax = "proto3";
package aegis.auth.v1;

service AuthService {
  rpc Authenticate(AuthRequest) returns (AuthResponse);
  rpc SubmitMFA(MFASubmission) returns (AuthResponse);
  rpc ValidateSession(SessionValidationRequest) returns (SessionValidationResponse);
  rpc RevokeSession(RevokeRequest) returns (RevokeResponse);
}

message AuthRequest {
  string username = 1;
  bytes credential = 2;           // password bytes (zeroed after use)
  string client_ip = 3;
  string device_fingerprint = 4;
  string os_type = 5;             // LINUX | WINDOWS | MACOS
}

message AuthResponse {
  enum Status {
    SUCCESS = 0;
    MFA_REQUIRED = 1;
    FAILED = 2;
    LOCKED = 3;
  }
  Status status = 1;
  string challenge_id = 2;        // populated if MFA_REQUIRED
  string access_token = 3;        // populated if SUCCESS
  string refresh_token = 4;       // populated if SUCCESS
  string session_id = 5;
  string failure_reason = 6;
  int32 lockout_remaining_sec = 7;
}
```

---

## 8. Deployment & Operational Considerations

### 8.1 High Availability

| Component | HA Strategy |
|-----------|-------------|
| Auth Engine | 3+ replicas behind load balancer, stateless |
| MFA Orchestrator | 3+ replicas, stateless |
| Session Manager | 2+ replicas + Redis Cluster (6-node minimum) |
| Credential Store | PostgreSQL with streaming replication (1 primary + 2 read replicas) |
| HSM | Cloud-managed HSM (multi-AZ) or on-prem HA pair |

### 8.2 Performance Targets

| Metric | Target | Notes |
|--------|--------|-------|
| Auth latency (P99) | < 500ms | Includes Argon2id computation (~250ms) |
| Token validation (P99) | < 10ms | JWT signature verification (local) |
| Token refresh (P99) | < 50ms | Redis round-trip |
| Throughput | 10,000 auth/sec | Per Auth Engine instance |
| Availability | 99.99% | Measured monthly |

### 8.3 Compliance Alignment

| Standard | Relevant Requirements Addressed |
|----------|-------------------------------|
| **NIST SP 800-63B** | Authenticator assurance levels (AAL1–AAL3), memorized secret guidelines |
| **FIPS 140-3** | HSM certification for key storage |
| **SOC 2 Type II** | Audit logging, access controls, encryption at rest |
| **GDPR** | PII encryption, data minimization, right to erasure |
| **PCI DSS 4.0** | MFA for administrative access, strong cryptography |

---

> [!TIP]
> **Recommended Phased Rollout:**
> 1. **Phase 1**: Core Auth Engine + Password auth + Session management + Audit logging
> 2. **Phase 2**: TOTP MFA + Policy Engine + Linux PAM adapter
> 3. **Phase 3**: FIDO2/WebAuthn + Windows Credential Provider + macOS plugin
> 4. **Phase 4**: Biometric integration + Risk-based adaptive MFA + Advanced analytics
