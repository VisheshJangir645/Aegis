# Secure Session Management Architecture

> **Version**: 1.0  
> **Status**: APPROVED  
> **Target**: Aegis Auth Framework (Session Manager & API Gateway) 

This document outlines the design and defensive mitigations for the session lifecycle within the application. It establishes the "Dual-Token" strategy and defines strict boundaries for credential handling post-authentication.

---

## 1. Token Strategy Justification

Aegis employs a **Hybrid JWT + Opaque Token Strategy**. 

### The Access Token: JWT (JSON Web Token)
- **Choice:** JWT (Format) signed via Ed25519 (EdDSA).
- **Lifespan:** **15 Minutes** (Strictly short-lived).
- **Justification:** APIs process thousands of requests per second. Having every microservice query Redis to validate a session scales poorly and adds massive latency. JWTs allow **stateless verification**, meaning any internal microservice can verify cryptography to prove the token is authentic without hitting the database. Because they cannot be individually revoked efficiently, the lifetime is aggressively short.

### The Refresh Token: Opaque Token
- **Choice:** 64-byte High-Entropy Random String (`secrets.token_urlsafe(64)`).
- **Lifespan:** **7 Days** (Rolling window).
- **Justification:** Because Refresh Tokens are long-lived, we *must* retain the ability to instantly revoke them if a user logs out, device is lost, or compromise is detected. An opaque token is essentially a pointer to a database/Redis record. By deleting the Redis record, the token instantly becomes useless. 

---

## 2. Token Delivery & Cookie Handling

Properly storing tokens on the client is critical to mitigate XSS and CSRF attacks.

| Token | Delivery Mechanism | Security Flags | Rationale |
|-------|--------------------|----------------|-----------|
| **Access Token** | JSON Response Body | N/A | Stored entirely in memory by the SPA/Client. (Closure or WebWorker). **Never** in `localStorage`. Protects against XSS scraping. |
| **Refresh Token** | `Set-Cookie` Header | `HttpOnly`, `Secure`, `SameSite=Strict` | `HttpOnly` completely blinds malicious JavaScript (XSS) from reading the token. The browser automatically attaches it for the `/refresh` endpoint. |
| **CSRF Token** | `Set-Cookie` Header | `Secure`, `SameSite=Strict` | Explicitly **NOT** `HttpOnly`. JS must read it to attach it to the `X-CSRF-Token` header. |

---

## 3. Session Flow Diagrams

### 3.1 Initial Login & Session Establishment

```mermaid
sequenceDiagram
    participant C as Client (SPA)
    participant G as API Gateway
    participant A as Auth Engine
    participant R as Redis (Session Store)

    C->>G: POST /login (username, pw, totp)
    G->>A: Validate Payload
    A->>A: Verify Argon2 Hash & MFA
    A->>A: Generate Access Token (JWT)
    A->>A: Generate Full Refresh Token (Opaque)
    A->>R: Store: Hash(Refresh_Token) -> SessionData
    A-->>G: Access Token + Set-Cookie (Refresh & CSRF)
    G-->>C: 200 OK
```

### 3.2 Secure API Request (Stateless Validation)

```mermaid
sequenceDiagram
    participant C as Client
    participant G as API Gateway
    participant S as Downstream Service

    C->>G: POST /api/data (Header: Bearer <JWT>, X-CSRF-Token: <val>)
    G->>G: Verify X-CSRF-Token == Cookie(csrf_token)
    G->>G: Verify JWT EdDSA Signature & Expiration
    G->>G: Verify aud (Audience), iss (Issuer)
    G->>S: Forward Request (User Identity Intact)
    S-->>C: 200 OK
```

### 3.3 Refresh Token Rotation & Replay Detection

Refresh token rotation issues a brand new Refresh Token every time an Access Token is refreshed. This creates a moving target.

```mermaid
sequenceDiagram
    participant C as Client
    participant G as API Gateway
    participant R as Redis (Session Store)

    C->>G: POST /refresh (Cookie: refresh_token=Token_A)
    G->>R: Lookup Hash(Token_A)
    
    alt Token is Valid & Unrevoked
        R-->>G: Session Valid
        G->>R: Mark Token_A as Revoked
        G->>G: Generate Token_B
        G->>R: Store Hash(Token_B) (Same Family ID)
        G-->>C: New Access Token + Set-Cookie: Token_B
    else Token is Revoked (Theft Detected!)
        R-->>G: Session Revoked! (Token Replay Attempt)
        G->>R: Delete ALL tokens with matching Family ID
        G-->>C: 401 Unauthorized (Session Terminated)
    end
```

---

## 4. Attack Mitigation Explanations

### 4.1 Cross-Site Scripting (XSS)
- **Attack:** An attacker injects malicious JS into the frontend. The script tries to read `localStorage` or `document.cookie` to steal the user's session and exfiltrate it.
- **Mitigation:**
  - The high-value **Refresh Token** is flagged `HttpOnly`. The browser blocks Javascript from reading it entirely. 
  - The **Access Token** is stored in volatile JavaScript memory (variables). An XSS attack could execute a request, but cannot easily exfiltrate the token itself across page reloads.

### 4.2 Cross-Site Request Forgery (CSRF)
- **Attack:** The user visits `evil-site.com`, which automatically fires a hidden POST request to `our-api.com/transfer-funds`. Because the user is logged in, the browser blindly sends the `refresh_token` cookie.
- **Mitigation 1 (Primary):** The `SameSite=Strict` cookie attribute explicitly blocks the browser from sending cookies on cross-origin requests.
- **Mitigation 2 (Double Submit):** The API requires an `X-CSRF-Token` header that matches a `csrf_token` cookie. `evil-site.com` cannot read the `csrf_token` cookie (Due to Same Origin Policy), and thus cannot attach the correct header.

### 4.3 Database Breach (Refresh Token Leak)
- **Attack:** An attacker gains read-access to the Redis Session store, attempting to use the stored tokens to hijack active sessions.
- **Mitigation:** We **never** store the Refresh Token in plaintext. The database only holds `Hash(Refresh_Token)`. An attacker looking at the database cannot reverse the hash to obtain the usable cookie value.

### 4.4 Token Replay & Theft (Malware / Session Hijacking)
- **Attack:** An attacker compromises a machine with malware and steals the `HttpOnly` Refresh Token cookie file, importing it to their own machine.
- **Mitigation:** **Refresh Token Rotation (Family Trees)**. 
  - When the attacker uses the stolen token to get an Access Token, a new token is issued to them, and the stolen token is marked `revoked`. 
  - Later, when the legitimate user's machine automatically attempts to use the *original* (now revoked) token to refresh, the backend detects a **Token Replay Anomaly**. 
  - The backend instantly invalidates the entire "token family", destroying the attacker's active session and simultaneously forcing the legitimate user to safely re-authenticate.

### 4.5 Device / Session Tracking
Every session inside Redis is mapped with a `device_fingerprint` and `last_ip`. 
- Users can view a dashboard of their active sessions (e.g., "MacBook Pro in New York").
- Users can individually revoke remote sessions by deleting the corresponding token hashes from Redis.
- If the `device_fingerprint` drastically changes mid-session, the backend steps up authentication to verify the user.
