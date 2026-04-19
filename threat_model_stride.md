# Aegis Authentication Framework — STRIDE Threat Model

> **Version**: 1.0 · **Classification**: CONFIDENTIAL — Security Analysis · **Date**: 2026-04-14  
> **Methodology**: STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)  
> **Scope**: Full Aegis architecture across all 5 trust zones, all OS integration surfaces, all data flows

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [STRIDE Threat Tables by Component](#2-stride-threat-tables-by-component)
3. [Focus Area Deep Dives](#3-focus-area-deep-dives)
4. [Attack Surface Analysis](#4-attack-surface-analysis)
5. [Attack Tree — Full Authentication Bypass](#5-attack-tree--full-authentication-bypass)
6. [Secure Design Principles](#6-secure-design-principles)
7. [Hardening Recommendations](#7-hardening-recommendations)
8. [Risk Matrix Summary](#8-risk-matrix-summary)

---

## 1. Executive Summary

This threat model applies the STRIDE methodology against the Aegis Authentication Framework's 8 components, 5 trust zones, and 3 OS integration surfaces. The analysis identified **47 distinct threats** across 6 STRIDE categories, with **9 rated Critical**, **15 High**, **14 Medium**, and **9 Low**.

The five most dangerous attack paths identified are:

| Rank | Attack Path | Risk | Section |
|------|------------|------|---------|
| 1 | Native OS adapter memory corruption → arbitrary code execution at SYSTEM/root | **Critical** | §3.1 |
| 2 | Offline credential cache extraction → password recovery + lateral movement | **Critical** | §3.4 |
| 3 | PAM module replacement / DLL hijacking → credential interception backdoor | **Critical** | §3.3 |
| 4 | JWT signing key extraction from memory → session forgery at scale | **Critical** | §3.5 |
| 5 | Privilege escalation via named pipe impersonation (Windows) | **Critical** | §3.2 |

---

## 2. STRIDE Threat Tables by Component

### 2.1 OS Adapter Layer (TZ-1 — `pam_aegis.so` / `AegisCredentialProvider.dll` / `AegisAuth.bundle`)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| OS-01 | **S** | Attacker replaces `pam_aegis.so` with a trojanized version that captures credentials before forwarding to the real auth service | Full credential interception for all authenticating users; persistent backdoor | Medium | **Critical** | File integrity monitoring (AIDE/OSSEC), immutable filesystem for `/lib/security/`, code signing verification on load, SELinux/AppArmor mandatory access control restricting write access |
| OS-02 | **T** | Buffer overflow in Protobuf deserialization within the native adapter during AuthResponse processing | Arbitrary code execution at SYSTEM/root privilege level; complete host compromise | Medium | **Critical** | Rust implementation (memory-safe by default), fuzz testing with AFL++/LibFuzzer on all Protobuf parsing paths, stack canaries, ASLR, DEP/NX bit enforcement, W^X memory policy |
| OS-03 | **T** | Integer overflow in TOTP display code or PAM conversation buffer handling | Code execution or crash during interactive login, potentially locking users out | Low | **High** | Bounded buffer sizes with compile-time asserts, safe integer arithmetic (`checked_add` in Rust), input length validation before PAM conversation calls |
| OS-04 | **I** | Credential exposure through swap/pagefile — plaintext password remains in adapter process memory and is paged to disk | Password recovery from disk forensics on compromised host | Medium | **High** | `mlock()` / `VirtualLock()` on credential buffers, explicit zeroing (`SecureZeroMemory` / `explicit_bzero`) after use, disable core dumps for auth processes, encrypted swap |
| OS-05 | **I** | Named pipe / Unix socket eavesdropping — attacker process on same host reads IPC traffic between adapter and local agent | Credential or token interception in transit on the local host | Low | **Medium** | Strict socket permissions (`0600`, owner = aegis service account), named pipe DACL restricting to SYSTEM + aegis service SID, `SO_PEERCRED` / `GetNamedPipeClientProcessId` for client validation |
| OS-06 | **D** | Crash loop in adapter locks out all OS authentication — users cannot log in | Complete denial of service to the host; requires physical console or SSH with fallback auth | Medium | **High** | Fail-open mode with fallback to native OS auth (configurable per deployment policy), watchdog timer, automatic adapter bypass after N consecutive crashes within T seconds |
| OS-07 | **E** | Attacker exploits vulnerability in adapter running as SYSTEM/root to escalate from unprivileged process | Full system compromise; pivot point for lateral movement | Medium | **Critical** | Minimize adapter code surface area (thin shim pattern), drop privileges immediately after initialization, seccomp-bpf (Linux) / Protected Process Light (Windows), capability-based execution |
| OS-08 | **S** | DLL search-order hijacking for `AegisCredentialProvider.dll` — attacker places malicious DLL earlier in search path | Credential interception via spoofed credential provider | Low | **High** | Full absolute path in registry, DLL signature validation via Authenticode, `SetDllDirectory("")` to remove CWD from search, Protected Process Light |

---

### 2.2 API Gateway (TZ-2)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| GW-01 | **S** | Attacker presents forged/stolen mTLS client certificate to bypass OS adapter authentication | Direct access to Auth Engine APIs, bypassing client trust | Low | **High** | Short-lived certificates (24h), certificate pinning, OCSP stapling, CRL checking, certificate transparency logging |
| GW-02 | **T** | HTTP request smuggling via header manipulation exploiting discrepancy between Envoy and backend parsing | Bypass rate limiting, inject requests into other users' connections | Medium | **High** | Strict HTTP/2 only (no HTTP/1.1 downgrade), disable connection reuse for auth requests, consistent parser configuration, regular smuggling tests (smuggler.py) |
| GW-03 | **D** | Volumetric DDoS targeting the TLS handshake (SSL/TLS exhaustion) | Gateway overwhelmed, legitimate users cannot authenticate | High | **High** | TLS session resumption (0-RTT), hardware TLS offload, CDN/WAF front-end (Cloudflare, AWS Shield Advanced), SYN cookies, connection limits per source IP |
| GW-04 | **D** | Slowloris / slow POST attacks holding connections open | Thread pool exhaustion in gateway, authentication unavailable | Medium | **Medium** | Aggressive timeouts (header: 5s, body: 10s), minimum data rate enforcement (100 bytes/sec), connection draining |
| GW-05 | **R** | Attacker routes through anonymizing proxies; source IP in audit logs is meaningless | Cannot attribute attacks to real origin; forensic investigation hampered | High | **Medium** | Log all X-Forwarded-For chain, device fingerprinting (TLS fingerprint via JA3/JA4), behavioral biometrics correlation, require device attestation for high-assurance logins |
| GW-06 | **I** | TLS certificate private key compromise exposes all in-transit data | Complete confidentiality breach for all sessions until key rotation | Low | **Critical** | HSM-stored TLS keys (never exportable), automated rotation via ACME, perfect forward secrecy (ECDHE mandatory), TLS 1.3 only (no vulnerable cipher suites) |

---

### 2.3 Authentication Engine (TZ-3)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| AE-01 | **S** | Timing side-channel in password comparison reveals password length or partial content | Reduces brute-force search space; enables targeted attacks | Medium | **Medium** | Constant-time comparison (`crypto/subtle.ConstantTimeCompare`), Argon2id inherently constant-time for same parameters, add random jitter (50-150ms) to all auth responses |
| AE-02 | **T** | Race condition in `failed_attempts` counter — concurrent requests bypass lockout | Attacker parallelizes brute force across multiple connections, lockout threshold never triggers | Medium | **High** | Atomic counter increment (Redis `INCR` or PostgreSQL `UPDATE ... RETURNING` with `FOR UPDATE`), distributed rate limiting at gateway level as defense-in-depth |
| AE-03 | **S** | Username enumeration via differential response timing or error messages between valid/invalid usernames | Confirms existence of user accounts; enables targeted credential attacks | High | **Medium** | Constant-time response regardless of user existence (always compute Argon2id against dummy hash for non-existent users), generic error messages ("Invalid credentials"), identical response structure |
| AE-04 | **E** | Auth Engine compromise grants ability to forge authentication assertions | Complete authentication bypass; attacker can create sessions for any user | Low | **Critical** | Auth assertion signing keys in HSM (never in process memory), mutual verification between Auth Engine and Session Manager, defense-in-depth: Session Manager independently validates assertion signatures |
| AE-05 | **T** | Policy Engine bypass — attacker manipulates context data (e.g., spoofed IP claims `is_corporate: true`) to skip MFA | MFA skipped for high-risk logins; reduced authentication assurance | Medium | **High** | Gateway is sole authority for network context (client IP, TLS info); Auth Engine never trusts client-supplied network metadata; sign context at gateway with HMAC |
| AE-06 | **R** | Admin disables MFA policy and denies action; no attribution to specific admin identity | Accountability gap; policy changes cannot be traced | Low | **Medium** | Require MFA for all policy changes, dual-approval for critical policy modifications, signed audit entries with admin's Ed25519 key, immutable audit log |

---

### 2.4 MFA Orchestrator (TZ-3)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| MFA-01 | **S** | TOTP seed exfiltration from encrypted store — attacker decrypts TOTP secrets and generates valid codes | Complete MFA bypass for all affected users | Low | **Critical** | Envelope encryption with DEK per secret + KEK in HSM, TZ-4 network isolation, encryption key rotation without re-enrollment (re-encrypt in background) |
| MFA-02 | **T** | TOTP time-step manipulation — attacker sends requests with crafted timestamps to exploit ±1 step tolerance window | Extends brute force window from 30s to 90s; 3× more attempts per lockout cycle | Medium | **Medium** | Server-side time only (never accept client time), NTP with authentication (NTS), TOTP used-code cache to prevent reuse within tolerance window |
| MFA-03 | **S** | FIDO2 authenticator cloning — attacker replicates a hardware key by extracting private key material | Second factor completely compromised; transparent impersonation | Very Low | **Medium** | Verify attestation against FIDO MDS3, check signCount strictly (reject if ≤ previous), alert on signCount anomalies, prefer keys with FIPS 140-2 L2+ certification |
| MFA-04 | **D** | MFA challenge flooding — attacker triggers thousands of TOTP/push challenges for a target user | User harassment (push fatigue), potential accidental approval, service resource consumption | Medium | **Medium** | Rate limit challenge generation (3 per 5 min per user), challenge cooldown after failure, no push notifications (TOTP is pull-based), FIDO2 requires user-initiated ceremony |
| MFA-05 | **E** | Recovery code brute force — attacker guesses 10 recovery codes to bypass MFA entirely | Full MFA bypass if recovery code entropy is insufficient | Low | **Low** | 256-bit entropy per code (>10^77 combinations), Argon2id hashed (same cost as password), recovery code usage triggers account review alert, max 3 recovery attempts before lockout |
| MFA-06 | **S** | Biometric replay — captured biometric data (e.g., fingerprint image) replayed to biometric sensor | Second factor bypass on devices with weak liveness detection | Low | **Medium** | Match-on-device only (no server-side templates), rely on OS-level liveness detection (Windows Hello IR camera, Touch ID Secure Enclave), attestation of biometric subsystem integrity |

---

### 2.5 Session Manager (TZ-3)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| SM-01 | **S** | JWT forgery via signing key theft — attacker obtains Ed25519 private key from process memory dump | Forge valid access tokens for any user; undetectable impersonation until key rotation | Low | **Critical** | Signing keys in HSM (PKCS#11 `C_Sign` — key never leaves hardware), short-lived JWTs (15 min) limit blast radius, key rotation every 90 days with `kid` versioning |
| SM-02 | **T** | Refresh token theft from Redis via unauthorized access | Attacker mints new access tokens; persistent session hijack | Medium | **High** | Redis AUTH + TLS, network-level isolation (TZ-4 VLAN), Redis ACLs (separate user for read vs. write), encrypt refresh tokens at rest in Redis with envelope encryption |
| SM-03 | **S** | Session fixation — attacker pre-sets a session ID before victim authenticates | Attacker gains authenticated session without knowing credentials | Low | **Low** | Generate all session IDs server-side post-authentication, never accept client-supplied session IDs, bind session to device fingerprint |
| SM-04 | **T** | JWT claim manipulation after signature verification (confused deputy) — downstream service parses JWT without re-verifying signature | Privilege escalation via modified `roles` or `acr` claims | Medium | **High** | Every service MUST independently verify JWT signature before trusting claims, standardized JWT verification library across all services, `aud` claim enforcement |
| SM-05 | **I** | Access token leakage via logs, error messages, or HTTP Referer headers | Session hijacking using leaked token | Medium | **Medium** | Never log token values (log only `jti`), token transmitted only in `Authorization` header (never URL), `Referrer-Policy: no-referrer`, short token lifetime (15 min) limits exposure window |
| SM-06 | **D** | Redis cluster failure causes loss of all active sessions | All users must re-authenticate simultaneously (thundering herd) | Low | **High** | Redis Cluster with 6+ nodes across AZs, persistence (AOF fsync every second), graceful degradation: extend access token validity by 5 min if refresh unavailable, staggered re-auth with jitter |

---

### 2.6 Credential Store (TZ-4)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| CS-01 | **I** | Full database dump via SQL injection in Auth Engine queries | Exposure of all password hashes, emails, MFA enrollment data | Low | **Critical** | Parameterized queries only (zero string concatenation), ORM with prepared statements, database user with minimal privileges (SELECT on users, UPDATE only on specific columns), WAF SQL injection rules |
| CS-02 | **I** | Offline attack on Argon2id hashes from stolen database backup | Password cracking if Argon2id parameters are insufficient | Low | **High** | Pepper stored in HSM makes offline attack infeasible without HSM compromise, Argon2id parameters exceed OWASP minimums, regular parameter escalation as hardware improves, re-hash on next login |
| CS-03 | **T** | Database admin modifies `status` field to unlock a locked account or sets `failed_attempts` to 0 | Bypasses lockout protection; enables ongoing brute force | Low | **Medium** | Separate DBA and Auth Engine service accounts, column-level audit triggers in PostgreSQL, all schema changes require dual approval, database activity monitoring (DAM) |
| CS-04 | **I** | Backup media theft — unencrypted database backups expose all credential data | Full credential exposure equivalent to CS-01 | Medium | **High** | Encrypt backups with KMS-managed key (AES-256-GCM), backup encryption verification in CI/CD, backup access audit logging, backup retention policy (90 days max) |
| CS-05 | **D** | Database corruption or ransomware renders credential store unavailable | No user can authenticate; complete system outage | Low | **High** | Streaming replication to 2+ replicas, point-in-time recovery (WAL archiving), automated failover (Patroni), regular backup restoration testing, offline fallback cache in OS adapters |

---

### 2.7 Policy Engine (TZ-3)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| PE-01 | **T** | Malicious policy injection — attacker modifies OPA Rego rules to disable MFA or set lockout threshold to infinity | Complete security policy bypass; MFA disabled silently | Low | **Critical** | Policy files signed with Ed25519 by authorized policy admin, OPA verifies signature before loading, policy changes require Git-based review + dual approval, policy hash logged in audit |
| PE-02 | **E** | OPA sandbox escape — crafted Rego policy exploits OPA runtime vulnerability to execute arbitrary code | Code execution within TZ-3 service mesh; lateral movement to other services | Very Low | **Medium** | Pin OPA version with known-good hash, minimal OPA permissions (network access blocked), resource limits on policy evaluation (max 100ms, 10MB memory), regular CVE monitoring |
| PE-03 | **D** | Policy evaluation latency spike — complex or malicious Rego rules cause timeout in auth pipeline | Authentication latency exceeds SLA; user-facing timeouts | Medium | **Medium** | Policy evaluation timeout (100ms hard limit), policy complexity linting in CI, circuit breaker: default-deny if policy engine unresponsive, pre-compiled policy bundles |

---

### 2.8 Audit Logger (TZ-5)

| ID | STRIDE | Threat | Impact | Likelihood | Risk | Mitigation |
|----|--------|--------|--------|------------|------|------------|
| AL-01 | **T** | Log tampering — attacker with TZ-5 access modifies or deletes audit entries to cover tracks | Loss of forensic evidence; attacker activity undetectable post-compromise | Low | **High** | Hash-chained log entries, write-once storage (S3 Object Lock / WORM), multi-destination logging (local + remote SIEM + cold storage), log integrity verification cron job |
| AL-02 | **R** | Log injection — attacker crafts username or user-agent containing log directives that corrupt structured logging | Spoofed log entries, log parser confusion, potential log-based injection (e.g., JNDI in vulnerable log frameworks) | Medium | **Medium** | Strict JSON encoding for all log fields, no template interpolation of user input, parameterized structured logging only, input sanitization before logging |
| AL-03 | **I** | Audit log over-exposure — logs contain PII (email, IP) accessible to operations team without need | Privacy violation; GDPR non-compliance; insider threat enablement | Medium | **Medium** | PII pseudonymization in logs (hash email, truncate IP to /24), role-based access to raw vs. pseudonymized logs, automated PII detection scanning, log retention aligned with GDPR (max 2 years) |
| AL-04 | **D** | Audit pipeline backpressure — log volume exceeds SIEM ingestion rate, causing log loss | Missing audit entries during peak attack periods (exactly when they're most needed) | Medium | **High** | Buffered write with disk-backed queue (Vector), backpressure-aware pipeline, critical events (token.replay, policy.change) use synchronous write path, alerting on log ingestion lag |

---

## 3. Focus Area Deep Dives

### 3.1 Buffer Overflow Risks

```mermaid
graph TD
    subgraph HIGH_RISK["🔴 High-Risk Native Code Surfaces"]
        A["pam_aegis.so<br/>PAM conversation buffer"]
        B["AegisCredentialProvider.dll<br/>COM interface marshaling"]
        C["AegisAuth.bundle<br/>Authorization callback data"]
        D["Protobuf deserialization<br/>in all adapters"]
        E["gRPC frame parsing<br/>in local agent daemon"]
    end

    subgraph MEDIUM_RISK["🟡 Medium-Risk Surfaces"]
        F["Argon2id implementation<br/>memory allocation"]
        G["FIDO2 CBOR parsing<br/>authenticator data"]
        H["X.509 certificate parsing<br/>in mTLS validation"]
    end

    subgraph LOW_RISK["🟢 Low-Risk Surfaces (Managed Languages)"]
        I["Go Auth Engine<br/>string handling"]
        J["Go Session Manager<br/>JWT parsing"]
        K["OPA Rego interpreter"]
    end
```

#### Specific Buffer Overflow Threat Vectors

| Vector | Location | Exploitability | Impact |
|--------|----------|----------------|--------|
| **PAM conversation callback** | `pam_aegis.so` — `pam_conv.conv()` receives user input with no OS-enforced length limit | High (attacker controls input length at login prompt) | Stack-based overflow → RCE as root |
| **COM `ICredentialProviderCredential::GetStringValue`** | `AegisCredentialProvider.dll` — credential field marshaling between COM and internal buffer | Medium (requires specific field length exceeding internal buffer) | Heap overflow → RCE as SYSTEM |
| **Protobuf varint parsing** | All OS adapters — malformed varint in crafted Protobuf message | Low (requires control of IPC channel) | Integer overflow → heap corruption |
| **CBOR map parsing (FIDO2)** | MFA Orchestrator — deeply nested CBOR in authenticator attestation object | Low (attacker needs to craft malicious authenticator response) | Stack exhaustion or heap overflow in CBOR decoder |
| **X.509 Subject Alternative Name** | API Gateway — excessively long SAN in client certificate | Very Low (requires CA compromise or rogue CA) | Buffer overflow in cert parsing library |

#### Comprehensive Mitigations

```
┌─────────────────────────────────────────────────────────────────┐
│              BUFFER OVERFLOW DEFENSE-IN-DEPTH                    │
│                                                                  │
│  Layer 1: Language-Level Safety                                  │
│  ├─ Rust for all native adapters (ownership + borrow checker)    │
│  ├─ #[forbid(unsafe_code)] where possible                       │
│  ├─ Safe Protobuf libraries (prost for Rust, not C-based)       │
│  └─ Go's memory-safe runtime for core services                  │
│                                                                  │
│  Layer 2: Compiler & OS Hardening                                │
│  ├─ Stack canaries (-fstack-protector-strong)                    │
│  ├─ ASLR (full ASLR, PIE binaries)                              │
│  ├─ DEP / NX bit (W^X enforcement)                              │
│  ├─ Control Flow Integrity (CFI) — Clang CFI or Intel CET       │
│  ├─ RELRO (full RELRO for ELF binaries)                         │
│  └─ Shadow stacks (Intel CET-SS where available)                │
│                                                                  │
│  Layer 3: Runtime Protection                                     │
│  ├─ AddressSanitizer (ASan) in CI/CD test builds                │
│  ├─ MemorySanitizer (MSan) for uninitialized memory detection   │
│  ├─ Continuous fuzzing (OSS-Fuzz / ClusterFuzz integration)     │
│  ├─ Input size hard limits at every deserialization boundary     │
│  └─ seccomp-bpf restricting syscalls to minimal set             │
│                                                                  │
│  Layer 4: Architectural Containment                              │
│  ├─ Thin adapter pattern (minimal native code)                   │
│  ├─ Separate process for credential handling vs. UI rendering    │
│  ├─ Privilege separation (drop to unprivileged after init)       │
│  └─ Minimal attack surface (no unnecessary library linkage)      │
└─────────────────────────────────────────────────────────────────┘
```

> [!CAUTION]
> The Windows Credential Provider **requires C++** for COM interop. This is the single most dangerous surface. Mandate: C++ COM shim (< 500 LOC) calls into a Rust DLL via `extern "C"` FFI. All parsing, cryptography, and business logic must live in Rust. The C++ layer handles only COM lifecycle and UI field marshaling with hardcoded maximum lengths.

---

### 3.2 Privilege Escalation Paths

```mermaid
graph BT
    subgraph PRIV_LEVELS["Privilege Levels"]
        U["Unprivileged User"]
        A["Authenticated User"]
        S["Service Account<br/>(aegis-agent)"]
        R["Root / SYSTEM /<br/>Admin"]
        H["HSM / Key Material"]
    end

    U -->|"PE-PATH-1:<br/>OS adapter exploit<br/>(OS-02, OS-07)"| R
    U -->|"PE-PATH-2:<br/>Named pipe<br/>impersonation (Win)"| S
    A -->|"PE-PATH-3:<br/>JWT role claim<br/>manipulation (SM-04)"| R
    A -->|"PE-PATH-4:<br/>Policy bypass →<br/>skip MFA (AE-05)"| A
    S -->|"PE-PATH-5:<br/>Service account<br/>→ DB access (CS-03)"| H
    R -->|"PE-PATH-6:<br/>Host compromise<br/>→ HSM PIN extraction"| H

    style H fill:#ff4444,color:#fff
    style R fill:#ff8800,color:#fff
    style S fill:#ffcc00,color:#000
    style A fill:#44aa44,color:#fff
    style U fill:#4488cc,color:#fff
```

#### Path-by-Path Analysis

| Path | Vector | Starting Privilege | Target Privilege | Likelihood | Mitigation |
|------|--------|--------------------|------------------|------------|------------|
| **PE-PATH-1** | Buffer overflow in `pam_aegis.so` or `AegisCredentialProvider.dll` during login | Unauthenticated (physical/network access to login prompt) | root / SYSTEM | Medium | Rust implementation, fuzzing, seccomp, privilege drop, PPL (Windows) |
| **PE-PATH-2** | Windows named pipe impersonation — `ImpersonateNamedPipeClient` on `AegisAuthService` pipe allows any local process to impersonate the connecting user | Local unprivileged user | aegis service account (SYSTEM if misconfigured) | Medium | Set pipe DACL to restrict connecting clients, `RevertToSelf()` immediately after auth, run service as dedicated low-privilege MSA, never impersonate client |
| **PE-PATH-3** | Downstream service trusts JWT claims without signature verification; attacker modifies `roles: ["admin"]` in a valid JWT payload | Authenticated standard user | Admin-level API access | Medium | Mandatory signature verification in every service (enforced via shared library), JWT parsing library that rejects unsigned/alg=none tokens |
| **PE-PATH-4** | Spoofed network context (`is_corporate: true`) tricks Policy Engine into skipping MFA | Authenticated user (external network) | Authenticated user (lower auth assurance) | Medium | Network context determined exclusively by API Gateway (signed HMAC), Auth Engine ignores client-supplied context fields |
| **PE-PATH-5** | Compromised Auth Engine service account queries DB directly, bypassing application-level access controls | Service account | Direct database read (all credential data) | Low | Minimal DB permissions (only `SELECT` on required columns, no `pg_dump` rights), column-level encryption (email field), separate DB users per service |
| **PE-PATH-6** | Root-level attacker on host running `aegis-agent` extracts HSM PIN/token from process memory or config file | root/SYSTEM on aegis host | HSM key material | Low | HSM PIN delivered via secure bootstrap (never on disk), session-based HSM auth (timeout after 5 min idle), HSM audit logging of all key operations |

> [!WARNING]
> **PE-PATH-2 (Named Pipe Impersonation)** is a Windows-specific threat frequently overlooked. The `AegisAuthService.exe` MUST:
> 1. Create the pipe with `PIPE_REJECT_REMOTE_CLIENTS`
> 2. Set DACL to allow connection only from `SYSTEM` and the credential provider process SID
> 3. Never call `ImpersonateNamedPipeClient()` — authenticate via protocol-level tokens instead
> 4. Run as a Group Managed Service Account (gMSA), not `LocalSystem`

---

### 3.3 Backdoors / Trapdoors

| ID | Threat Vector | Insertion Point | Detection Difficulty | Impact | Mitigation |
|----|---------------|-----------------|---------------------|--------|------------|
| BD-01 | **Supply chain compromise** — malicious code injected into a dependency (Protobuf library, Argon2 implementation, gRPC runtime) | Build pipeline | Very High (obfuscated in upstream code) | Any severity depending on payload | Dependency pinning with hash verification, SBOM generation, reproducible builds, Sigstore/cosign for artifact signatures, periodic dependency audit (`cargo audit`, `govulncheck`) |
| BD-02 | **Trojanized OS adapter binary** — attacker replaces `pam_aegis.so` / DLL with backdoored version on the deployment target | OS adapter installation path | High if code-signed; Low if not | Full credential capture | Code signing (Authenticode for Windows, GPG for Linux packages), installation only via signed packages, runtime signature verification, file integrity monitoring |
| BD-03 | **Hardcoded bypass credential** — developer accidentally or deliberately embeds a master password or debug backdoor | Auth Engine source code | Medium (detectable in code review) | Complete auth bypass | Mandatory code review by 2+ reviewers for auth-path code, static analysis rules prohibiting hardcoded credentials (Semgrep/CodeQL rulesets), secrets scanning in CI (TruffleHog, GitLeaks) |
| BD-04 | **OPA policy backdoor** — Rego rule with an intentionally obscure condition that always evaluates to `require_mfa = false` for a specific "magic" user-agent or IP | Policy Engine configuration | High (Rego rules can be complex/opaque) | MFA bypass for anyone knowing the trigger condition | Policy diffing and review on every change, policy unit tests with 100% condition coverage, automated policy linting for suspicious patterns (e.g., string literals matching IPs or user-agents) |
| BD-05 | **HSM firmware backdoor** — compromised HSM firmware leaks key material via covert channel | HSM hardware/firmware | Very High | All cryptographic guarantees void | Source HSMs from FIPS 140-3 Level 3 certified vendors only, firmware update audit trail, air-gapped HSM management, HSM vendor security assessment |
| BD-06 | **Rogue insider: DBA adds shadow admin account** — database admin directly inserts a user record with admin role | Credential Store (direct DB access) | Medium (detectable via DB auditing) | Persistent unauthorized admin access | Database activity monitoring (DAM), row-count verification alerts, Credential Store user creation only through Auth Engine API (never direct SQL), nightly reconciliation of user accounts |

#### Anti-Backdoor Architecture Controls

```
┌──────────────────────────────────────────────────────────────┐
│               ANTI-BACKDOOR DEFENSE FRAMEWORK                 │
│                                                               │
│  BUILD TIME                                                   │
│  ├─ Reproducible builds (Bazel / Nix)                         │
│  ├─ SBOM generation (CycloneDX / SPDX)                       │
│  ├─ Dependency hash pinning (go.sum, Cargo.lock)              │
│  ├─ Binary signing (Sigstore cosign)                          │
│  ├─ Static analysis (Semgrep, CodeQL — auth-specific rules)   │
│  └─ Secrets scanning (TruffleHog pre-commit hook)             │
│                                                               │
│  DEPLOY TIME                                                  │
│  ├─ Signature verification on all artifacts before install     │
│  ├─ Immutable infrastructure (container images, read-only FS)  │
│  ├─ No SSH access to production (break-glass only)            │
│  └─ Infrastructure-as-Code with mandatory review              │
│                                                               │
│  RUNTIME                                                      │
│  ├─ File integrity monitoring (AIDE, osquery)                 │
│  ├─ Binary attestation (Google BinaryAuthorization)           │
│  ├─ Network segmentation (no unexpected outbound from TZ-3/4) │
│  ├─ Anomaly detection in authentication patterns              │
│  └─ Regular penetration testing (quarterly) + red team (annual)│
└──────────────────────────────────────────────────────────────┘
```

---

### 3.4 Credential Theft

```mermaid
graph TD
    subgraph THEFT_VECTORS["Credential Theft Attack Vectors"]
        direction TB
        V1["🔴 In-Transit Interception"]
        V2["🟠 At-Rest Extraction"]
        V3["🟡 In-Memory Scraping"]
        V4["🔵 Social Engineering"]
        V5["🟣 Side-Channel Leakage"]
    end

    V1 --> V1A["TLS downgrade attack"]
    V1 --> V1B["IPC eavesdropping<br/>(Unix socket / named pipe)"]
    V1 --> V1C["Network tap between<br/>TZ-2 and TZ-3"]

    V2 --> V2A["Database dump<br/>(SQL injection)"]
    V2 --> V2B["Backup media theft"]
    V2 --> V2C["Offline cache extraction<br/>from OS adapter"]
    V2 --> V2D["TOTP secret store<br/>decryption"]

    V3 --> V3A["Process dump of Auth Engine<br/>(pre-hash password in memory)"]
    V3 --> V3B["Swap/pagefile forensics"]
    V3 --> V3C["Cold boot attack<br/>(DRAM persistence)"]
    V3 --> V3D["/proc/[pid]/mem read<br/>(Linux ptrace)"]

    V4 --> V4A["Phishing for password"]
    V4 --> V4B["Real-time phishing proxy<br/>(evilginx2) capturing TOTP"]
    V4 --> V4C["Vishing for recovery codes"]

    V5 --> V5A["Timing attack on<br/>password comparison"]
    V5 --> V5B["Cache timing on<br/>Argon2id computation"]
    V5 --> V5C["Power analysis on<br/>HSM operations"]
```

#### Critical Credential Theft Scenario: Offline Cache Attack

This is the **most novel and dangerous** threat specific to the Aegis architecture:

```
ATTACK SCENARIO: Offline Credential Cache Extraction

1. Attacker gains physical or root access to a Linux workstation running pam_aegis.so
2. The aegis-agent caches encrypted credential snapshots for offline login (72h TTL)
3. Cache location: /var/lib/aegis/cache/credentials.enc

Attack Steps:
├─ Step 1: Extract /var/lib/aegis/cache/credentials.enc
├─ Step 2: Extract cache decryption key from:
│   ├─ Option A: aegis-agent process memory (if agent running)
│   ├─ Option B: TPM-sealed storage (requires TPM PCR replay)
│   └─ Option C: Derive from machine-specific secrets (hostname + MAC + disk serial)
├─ Step 3: Decrypt cache → obtain {username, password_hash, hash_params}
├─ Step 4: Offline brute-force (no lockout, no rate limit, no pepper!)
│           ⚠️ CRITICAL: If cache stores Argon2id(password, salt) WITHOUT pepper,
│           offline attack is feasible for weak passwords
└─ Step 5: Recovered password used for lateral movement to other systems
```

> [!CAUTION]
> **The offline cache is the single weakest point in the design.** The pepper stored in the central HSM is NOT available for offline verification, which means the cached hash uses Argon2id WITHOUT the pepper — significantly reducing offline attack difficulty.

**Mitigation Requirements for Offline Cache:**

| Control | Implementation |
|---------|---------------|
| **TPM-bound encryption** | Cache key is TPM-sealed to specific PCR values (boot chain); extraction requires identical boot environment |
| **Scrypt overlay** | Apply additional Scrypt (N=2^20) on top of pepperless Argon2id hash in cache, increasing offline attack cost to ~10s per guess |
| **Hardware-bound cache** | Tie cache decryption to non-exportable TPM key; cache is useless on any other machine |
| **Minimal TTL** | Default 24h, max 72h; configurable per policy; cache auto-purged on expiry |
| **Cache invalidation** | Central password change → push invalidation to all cached nodes via secure channel |
| **Attempt limiting** | Even in offline mode, enforce attempt counter persisted to disk (not bypassable without disk modification) |
| **MFA still required** | Offline cache validates password only; TOTP offline verification requires cached TOTP seed (separate, shorter TTL: 8h) |

---

### 3.5 Session Hijacking

#### Attack Taxonomy

| Type | Vector | Architecture Impact | Likelihood | Mitigation |
|------|--------|---------------------|------------|------------|
| **Token Theft** | XSS stealing access token from browser memory | Application clients (not OS adapters) | Medium | CSP headers, HttpOnly refresh cookie, access token in closure/Web Worker (not accessible to XSS), short 15-min lifetime |
| **Token Theft** | Log exfiltration containing raw tokens | Any service that accidentally logs token values | Medium | Log sanitization middleware that auto-redacts JWT patterns (`eyJ...`), log review in CI |
| **Cookie Theft** | Cross-site request exploiting refresh token cookie | Application clients using cookie-based refresh | Medium | `SameSite=Strict`, `Secure`, `HttpOnly`, `__Host-` prefix, CSRF double-submit token |
| **Relay Attack** | Real-time phishing proxy (evilginx2) relays both password and TOTP, captures session tokens | All auth factors except FIDO2 | High | FIDO2 as primary MFA (origin-bound, relay-proof), token binding to TLS channel (Token Binding RFC 8471) |
| **Token Replay** | Stolen refresh token used from different device | Session Manager (Redis) | Medium | Refresh token rotation + family revocation on replay detection, device fingerprint binding |
| **Session Confusion** | Concurrent sessions on multiple devices; attacker invalidates legitimate session while maintaining stolen one | Session Manager | Low | Max 5 concurrent sessions, session listing UI for users, push notification on new session creation |

#### Session Hijacking Kill Chain and Defenses

```
KILL CHAIN:                          DEFENSE AT EACH STAGE:

1. Reconnaissance                    → Device fingerprinting, JA3/JA4 TLS fingerprint
   (identify target session)            anomaly detection

2. Token Acquisition                 → Short-lived tokens (15 min), no localStorage,
   (steal access or refresh token)      HttpOnly cookies, CSP preventing XSS

3. Token Replay                      → Refresh rotation + reuse detection,
   (use stolen token)                   device fingerprint binding, IP consistency check

4. Session Persistence               → Idle timeout (30 min), absolute timeout (12h),
   (maintain hijacked session)          anomaly alert on behavioral change

5. Lateral Movement                  → Session scoping (aud claim), least privilege
   (use session to access resources)    RBAC, step-up auth for sensitive operations
```

---

## 4. Attack Surface Analysis

### 4.1 External Attack Surface (Network-Reachable)

| Surface | Protocol | Exposure | Risk Rating | Annual Pentest Priority |
|---------|----------|----------|-------------|------------------------|
| API Gateway — `/v1/auth/login` | HTTPS | Internet / Corporate LAN | **Critical** | Mandatory — every cycle |
| API Gateway — `/v1/auth/fido2/*` | HTTPS | Internet / Corporate LAN | **High** | Mandatory — every cycle |
| API Gateway — `/v1/auth/token/refresh` | HTTPS | Internet / Corporate LAN | **High** | Mandatory — every cycle |
| API Gateway — gRPC endpoint (OS adapters) | gRPC+mTLS | Corporate LAN only | **High** | Annual |
| API Gateway — Health/metrics endpoints | HTTP(S) | Internal monitoring network | **Medium** | Annual |

### 4.2 Local Attack Surface (Host-Level)

| Surface | Access Required | Platform | Risk Rating |
|---------|-----------------|----------|-------------|
| `pam_aegis.so` — PAM conversation interface | Physical access to login prompt | Linux | **Critical** |
| `AegisCredentialProvider.dll` — Login UI | Physical access or RDP | Windows | **Critical** |
| `AegisAuth.bundle` — loginwindow plugin | Physical access | macOS | **Critical** |
| Unix socket `/run/aegis/auth.sock` | Local user (permission-gated) | Linux/macOS | **High** |
| Named pipe `\\.\pipe\AegisAuth` | Local user (DACL-gated) | Windows | **High** |
| Offline credential cache file | Root / physical access | All platforms | **High** |
| `aegis-agent` process memory | Root / ptrace | Linux/macOS | **High** |
| `AegisAuthService.exe` service | SYSTEM / admin | Windows | **High** |

### 4.3 Internal Attack Surface (Service Mesh)

| Surface | Trust Zone | Access Required | Risk Rating |
|---------|------------|-----------------|-------------|
| Auth Engine gRPC API | TZ-3 | TZ-2 (Gateway) mTLS cert | **High** |
| MFA Orchestrator gRPC API | TZ-3 | TZ-3 (Auth Engine) mTLS cert | **Medium** |
| Session Manager Redis | TZ-4 | TZ-3 service account + Redis AUTH | **High** |
| Credential Store PostgreSQL | TZ-4 | TZ-3 service account + DB credentials | **Critical** |
| HSM PKCS#11 interface | TZ-4 | TZ-3/TZ-4 (PIN + session) | **Critical** |
| OPA policy bundle endpoint | TZ-3 | TZ-3 internal network | **Medium** |
| Audit log pipeline (Vector) | TZ-5 | TZ-3 write-only credential | **Low** |

### 4.4 Attack Surface Reduction Scorecard

| Principle | Current Status | Gap | Recommendation |
|-----------|---------------|-----|----------------|
| Minimize entry points | ✅ Single API Gateway | — | Maintain; no direct TZ-3 exposure |
| Reduce protocol diversity | ⚠️ REST + gRPC + IPC (3 protocols) | Moderate | Acceptable due to different client requirements; ensure each protocol has dedicated security review |
| Minimize privileged code | ⚠️ OS adapters run as root/SYSTEM | Significant | Implement thin shim + privilege drop architecture (§3.1) |
| Remove debug interfaces | ❓ Unknown | Must verify | Compile out all debug endpoints in release builds; `#[cfg(not(debug_assertions))]` gates |
| Minimize data retention | ⚠️ Offline cache stores credential data | Significant | Reduce cache TTL, implement TPM-binding (§3.4) |
| Harden default config | ❓ Not yet defined | Must verify | Ship with strictest defaults; fail-closed; admin must explicitly relax |

---

## 5. Attack Tree — Full Authentication Bypass

```mermaid
graph TD
    ROOT["🎯 GOAL: Authenticate as<br/>target user without<br/>knowing credentials"]

    ROOT --> A["Bypass Password<br/>Verification"]
    ROOT --> B["Bypass MFA<br/>Verification"]
    ROOT --> C["Forge/Steal<br/>Session Token"]
    ROOT --> D["Exploit OS<br/>Integration"]

    A --> A1["SQL injection in<br/>user lookup query<br/>(CS-01)"]
    A --> A2["Timing oracle leaks<br/>password hash<br/>(AE-01)"]
    A --> A3["Offline cache<br/>password recovery<br/>(§3.4)"]
    A --> A4["Steal password via<br/>trojanized adapter<br/>(OS-01)"]

    B --> B1["TOTP seed extraction<br/>from encrypted store<br/>(MFA-01)"]
    B --> B2["Policy manipulation<br/>to disable MFA<br/>(PE-01)"]
    B --> B3["Real-time phishing<br/>proxy relay<br/>(evilginx2)"]
    B --> B4["Recovery code<br/>brute force<br/>(MFA-05)"]

    C --> C1["JWT signing key<br/>theft from memory<br/>(SM-01)"]
    C --> C2["Refresh token theft<br/>from Redis<br/>(SM-02)"]
    C --> C3["XSS → token<br/>exfiltration from<br/>browser client"]
    C --> C4["Log file containing<br/>raw tokens<br/>(SM-05)"]

    D --> D1["Buffer overflow →<br/>code execution →<br/>forge auth response<br/>(OS-02)"]
    D --> D2["DLL hijacking →<br/>credential capture<br/>(OS-08)"]
    D --> D3["Named pipe<br/>impersonation<br/>(PE-PATH-2)"]
    D --> D4["Replace PAM module<br/>with backdoor<br/>(BD-02)"]

    style ROOT fill:#cc0000,color:#fff
    style A fill:#ff6600,color:#fff
    style B fill:#ff6600,color:#fff
    style C fill:#ff6600,color:#fff
    style D fill:#ff6600,color:#fff
```

---

## 6. Secure Design Principles

### 6.1 Mandatory Principles

| # | Principle | Application in Aegis | Violation Consequences |
|---|-----------|---------------------|----------------------|
| **P1** | **Defense in Depth** | Every trust zone boundary enforces independent security controls; no single control failure causes system compromise | Single-layer designs → complete bypass on single exploit |
| **P2** | **Least Privilege** | Each component runs with minimum required permissions; DB users have column-level grants; OS adapters drop root after init | Over-privileged services → blast radius of any compromise encompasses entire system |
| **P3** | **Fail Secure (Closed)** | If Policy Engine is unreachable → deny authentication (default-deny); if HSM is unreachable → deny token signing | Fail-open → authentication bypass during outages |
| **P4** | **Complete Mediation** | Every API call, every token use, every session access is verified; no cached authorization decisions without re-validation | Bypassed checks → unauthorized access via stale permissions |
| **P5** | **Separation of Duties** | Auth Engine cannot read audit logs; DBA cannot create user accounts via SQL; policy changes require dual approval | Concentrated authority → insider threat, single point of compromise |
| **P6** | **Zero Trust Internal Network** | All inter-service communication uses mTLS; no implicit trust based on network location | Flat network trust → lateral movement after single service compromise |
| **P7** | **Minimize Attack Surface** | Thin OS adapter shim pattern; no unnecessary endpoints; compiled-out debug code in production; minimal dependency tree | Bloated surface → more vulnerability surface, slower patching |
| **P8** | **Secure by Default** | Strictest configuration out of the box; MFA required; TLS 1.3 only; no deprecated algorithms; admin must explicitly weaken | Insecure defaults → deployments running with known-vulnerable configurations |
| **P9** | **Cryptographic Agility** | HSM abstraction allows algorithm rotation without architecture change; `hash_algo` field in DB supports future algorithms | Hardcoded algorithms → unable to rotate when cryptographic breaks occur |
| **P10** | **Tamper Evidence** | Hash-chained audit logs; signed policy bundles; code-signed binaries; HMAC-protected cache files | Undetected tampering → attacker operates silently post-compromise |

### 6.2 Principle Enforcement Map

```mermaid
graph LR
    subgraph PRINCIPLES["Design Principles"]
        P1["Defense in Depth"]
        P2["Least Privilege"]
        P3["Fail Secure"]
        P6["Zero Trust"]
        P10["Tamper Evidence"]
    end

    subgraph ENFORCEMENT["Enforcement Mechanisms"]
        E1["mTLS at every boundary"]
        E2["seccomp-bpf / AppArmor"]
        E3["Default-deny OPA policy"]
        E4["Column-level DB grants"]
        E5["Hash-chained audit"]
        E6["HSM key isolation"]
        E7["Code signing"]
        E8["File integrity monitoring"]
    end

    P1 --> E1
    P1 --> E6
    P2 --> E2
    P2 --> E4
    P3 --> E3
    P6 --> E1
    P10 --> E5
    P10 --> E7
    P10 --> E8
```

---

## 7. Hardening Recommendations

### 7.1 Critical Priority (Must Implement Before Production)

| # | Recommendation | Threat(s) Addressed | Implementation Detail |
|---|---------------|---------------------|----------------------|
| **H-01** | **Implement the thin C++ shim + Rust core pattern for Windows Credential Provider** | OS-02, OS-07, OS-08 | C++ COM layer < 500 LOC; all parsing/crypto in Rust DLL; `extern "C"` FFI boundary with hardcoded max buffer sizes; COM shim validates all output lengths from Rust before passing to Windows |
| **H-02** | **TPM-bind the offline credential cache** | §3.4 credential theft | Use TPM 2.0 `TPM2_Seal` with PCR policy (PCRs 0,1,2,4,7); cache becomes undecryptable outside original boot environment; implement Scrypt overlay for additional offline brute-force resistance |
| **H-03** | **Move all cryptographic signing keys to HSM** | SM-01, AE-04, GW-06 | JWT Ed25519 signing via PKCS#11 `C_Sign`; TLS private keys via PKCS#11 engine; pepper retrieval via HSM `C_Decrypt` (never exported); zero key material in process memory |
| **H-04** | **Implement constant-time auth responses with dummy computation** | AE-01, AE-03 | If username not found → compute Argon2id against a static dummy hash (same parameters); add 50-150ms random jitter to all responses; identical error messages and response structures for valid/invalid users |
| **H-05** | **Enforce atomic lockout counter with distributed locking** | AE-02 | Redis `INCR` with `EXPIRE` for distributed counter; PostgreSQL `UPDATE users SET failed_attempts = failed_attempts + 1 WHERE id = $1 RETURNING failed_attempts` with `FOR UPDATE SKIP LOCKED`; both checked in sequence |
| **H-06** | **Sign context at API Gateway with HMAC** | AE-05 | Gateway generates `context_signature = HMAC-SHA256(gateway_secret, client_ip || timestamp || tls_fingerprint)`; Auth Engine verifies before trusting any network context; prevents context spoofing from anywhere except the Gateway |
| **H-07** | **Mandatory JWT signature verification middleware** | SM-04 | Ship a shared library (`aegis-jwt-verifier`) used by all consuming services; library rejects `alg: none`, requires `kid` lookup, validates `iss`, `aud`, `exp`; make it impossible to read claims without verified=true |
| **H-08** | **Implement Windows named pipe security hardening** | PE-PATH-2 | `PIPE_REJECT_REMOTE_CLIENTS` flag; DACL restricting to `SYSTEM` SID + aegis service SID; `PIPE_TYPE_MESSAGE`; never call `ImpersonateNamedPipeClient`; run service as gMSA with minimal privileges |

### 7.2 High Priority (Implement During Phase 1-2 Rollout)

| # | Recommendation | Threat(s) Addressed | Implementation Detail |
|---|---------------|---------------------|----------------------|
| **H-09** | **Continuous fuzzing pipeline for all native code** | OS-02, OS-03 | Integrate with ClusterFuzz/OSS-Fuzz; fuzz targets for: Protobuf deserialization, PAM conversation input, CBOR parsing, X.509 SAN parsing; minimum 10M iterations before release |
| **H-10** | **Deploy file integrity monitoring on all OS adapter hosts** | OS-01, BD-02 | AIDE (Linux) or osquery (cross-platform); alert on any modification to: `/lib/security/pam_aegis.so`, `C:\Windows\System32\AegisCredentialProvider.dll`, `/Library/Security/SecurityAgentPlugins/AegisAuth.bundle` |
| **H-11** | **Implement policy signing and verification** | PE-01, BD-04 | All OPA Rego bundles signed with Ed25519 by authorized policy admin; OPA configured with `--verification-key`; reject unsigned or modified policies; policy admin key stored in HSM with usage logging |
| **H-12** | **Database activity monitoring (DAM)** | CS-03, BD-06 | Deploy pgAudit for PostgreSQL; alert on: direct INSERT to `users` table, UPDATE to `status` column, any DDL operation, queries not originating from aegis service account; integrate alerts with SIEM |
| **H-13** | **Encrypted backup verification pipeline** | CS-04 | Automated weekly backup restoration test in isolated environment; verify backup encryption (reject unencrypted); verify data integrity (row counts match, hash verification); alert on failure |
| **H-14** | **Rate-limit MFA challenge generation** | MFA-04 | Maximum 3 challenges per factor per user per 5 minutes; exponential cooldown on challenge failures; dedicated rate limiter separate from login rate limiter |
| **H-15** | **TOTP code reuse prevention** | MFA-02 | Server-side cache of last 3 accepted TOTP codes per user (store as HMAC, not plaintext); reject any code matching cache; cache entry TTL = 90 seconds (3 × 30s step) |
| **H-16** | **Memory safety for credential handling** | OS-04 | `mlock()` all credential buffers at allocation; `explicit_bzero()` / `SecureZeroMemory()` immediately after use; disable core dumps (`RLIMIT_CORE = 0`, `MiniDumpWriteDump` blocked); encrypted swap mandatory on all hosts |

### 7.3 Medium Priority (Implement During Phase 3-4)

| # | Recommendation | Threat(s) Addressed | Implementation Detail |
|---|---------------|---------------------|----------------------|
| **H-17** | **Deploy Control Flow Integrity (CFI)** | OS-02 (defense in depth) | Build Rust binaries with Clang CFI (`-C llvm-args=-sanitizer=cfi`); enable Intel CET (shadow stacks) on supported hardware; verify with CFI violation test suite |
| **H-18** | **Implement token binding (RFC 8471)** | Session hijacking relay attack | Bind access tokens to TLS channel via Token Binding; tokens become non-transferable between TLS connections; phishing proxies cannot reuse captured tokens |
| **H-19** | **Network egress filtering for TZ-3/TZ-4** | BD-01 (supply chain) | Block all outbound internet access from TZ-3 and TZ-4; exception-based allowlist for: FIDO MDS3 endpoint, HaveIBeenPwned API (via proxy), NTP servers; alert on any blocked egress attempt |
| **H-20** | **Implement behavioral biometrics** | Session hijacking persistence | Analyze typing rhythm, mouse movement patterns during session; flag anomalies for re-authentication; non-blocking (alert-only) for first 6 months, then enforceable |
| **H-21** | **Supply chain security hardening** | BD-01, BD-05 | Reproducible builds (Bazel/Nix); SLSA Level 3 compliance; dependency vendoring; binary attestation in deployment pipeline; quarterly third-party dependency review |
| **H-22** | **Log pipeline reliability hardening** | AL-04 | Critical events (`token.replay`, `policy.change`, `auth.lockout`) use synchronous, guaranteed-delivery write path; disk-backed queue for all other events; separate fast-path for critical alerts that bypasses main pipeline; alert if log ingestion lag exceeds 60 seconds |
| **H-23** | **PII pseudonymization in audit logs** | AL-03 | Hash email addresses with HMAC-SHA256 (key in KMS — reversible by authorized analyst only); truncate IPs to /24; never log full user-agent (hash instead); separate high-privilege "raw log" access role |

---

## 8. Risk Matrix Summary

### 8.1 Risk Heat Map

```
                    IMPACT
            Low    Medium    High    Critical
         ┌────────┬─────────┬───────┬──────────┐
  High   │        │ GW-05   │ GW-03 │          │
         │        │         │       │          │
         ├────────┼─────────┼───────┼──────────┤
LIKELI-  │        │ AE-01   │ AE-02 │ OS-02    │
HOOD     │        │ AE-03   │ OS-04 │ OS-07    │
 Medium  │        │ MFA-02  │ SM-02 │ AE-04    │
         │        │ MFA-04  │ AE-05 │ SM-01    │
         │        │ AL-02   │ CS-04 │ CS-01    │
         │        │ PE-03   │ SM-04 │ PE-01    │
         │        │ OS-05   │ GW-02 │ MFA-01   │
         │        │         │ AL-04 │          │
         ├────────┼─────────┼───────┼──────────┤
  Low    │ SM-03  │ AE-06   │ OS-03 │ OS-01    │
         │ MFA-05 │ CS-03   │ OS-06 │ GW-06    │
         │        │ PE-02   │ OS-08 │          │
         │        │ MFA-03  │ SM-06 │          │
         │        │ MFA-06  │ CS-02 │          │
         │        │ AL-03   │ CS-05 │          │
         │        │         │ AL-01 │          │
         └────────┴─────────┴───────┴──────────┘
```

### 8.2 Risk Summary by STRIDE Category

| Category | Total Threats | Critical | High | Medium | Low |
|----------|---------------|----------|------|--------|-----|
| **S**poofing | 11 | 2 (OS-01, SM-01) | 3 (OS-08, GW-01, MFA-01) | 4 | 2 |
| **T**ampering | 11 | 1 (PE-01) | 4 (OS-02, AE-02, GW-02, SM-04) | 4 | 2 |
| **R**epudiation | 3 | 0 | 0 | 3 (GW-05, AE-06, AL-02) | 0 |
| **I**nformation Disclosure | 9 | 2 (CS-01, GW-06) | 3 (OS-04, CS-02, CS-04) | 3 | 1 |
| **D**enial of Service | 8 | 0 | 4 (OS-06, GW-03, SM-06, CS-05) | 3 | 1 |
| **E**levation of Privilege | 5 | 2 (OS-07, AE-04) | 1 (AE-05) | 1 | 1 |
| **Total** | **47** | **7** | **15** | **18** | **7** |

### 8.3 Top 10 Risks Requiring Immediate Action

| Rank | Threat ID | Description | Risk | Hardening | Owner |
|------|-----------|-------------|------|-----------|-------|
| 1 | OS-02 | Buffer overflow in native OS adapter | Critical | H-01, H-09, H-17 | Platform Engineering |
| 2 | OS-07 | Privilege escalation via OS adapter at root/SYSTEM | Critical | H-01, H-16 | Platform Engineering |
| 3 | SM-01 | JWT signing key extraction from memory | Critical | H-03 | Security Engineering |
| 4 | CS-01 | SQL injection → full credential dump | Critical | H-12, parameterized queries | Backend Engineering |
| 5 | OS-01 | Trojanized OS adapter binary replacement | Critical | H-10, code signing | DevSecOps |
| 6 | PE-01 | Malicious OPA policy injection | Critical | H-11 | Security Engineering |
| 7 | AE-04 | Auth Engine compromise → assertion forging | Critical | H-03, H-07 | Security Architecture |
| 8 | GW-06 | TLS private key compromise | Critical | H-03 | Infrastructure |
| 9 | MFA-01 | TOTP secret store decryption | Critical | H-03, TZ-4 isolation | Security Engineering |
| 10 | §3.4 | Offline cache credential extraction | Critical | H-02 | Platform Engineering |

---

> [!IMPORTANT]
> **Recommended Review Cadence:**
> - **Quarterly**: Re-assess Critical and High risks, update mitigations  
> - **Semi-annually**: Full STRIDE re-evaluation including new features  
> - **Annually**: Full red-team engagement targeting top 5 attack paths  
> - **On every architecture change**: Delta threat model for modified components
