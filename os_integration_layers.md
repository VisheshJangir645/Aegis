# OS-Level Authentication Integration Layers

> **Version**: 1.0 · **Target**: Linux, Windows, macOS · **Architecture**: Client Adapters

This document details how the Aegis Authentication Framework hooks directly into the core operating system login routines across Linux, Windows, and macOS. These layers act as adapters, intercepting the login flow to mandate MFA and validate credentials against our remote backend.

---

## 1. Linux (Pluggable Authentication Modules - PAM)

**Implementation File:** `os_integration/linux_pam/pam_aegis.c`

### How the Flow Works
Linux utilizes PAM (Pluggable Authentication Modules) for almost all authentication (Local TTY, Desktop GUI, SSH).
1. When a user logs in, the active PAM stack (`/etc/pam.d/system-auth` or `/etc/pam.d/sshd`) sequentially executes required modules. 
2. We inject `pam_aegis.so` into this stack as `auth required`.
3. The function `pam_sm_authenticate` is invoked. It extracts the `username` and the pre-entered `password_hash` from the internal PAM memory state (`pam_get_authtok`).
4. Our module initiates an interactive sub-prompt via the `pam_conv` (conversation) mechanism, halting the normal flow to ask the user: `"Enter Aegis MFA Code:"`.
5. The combined payload (Username, Password, TOTP) is dispatched to our backend.
6. The module returns `PAM_SUCCESS` to allow the user in, or `PAM_AUTH_ERR` to reject them.

### Security Considerations
- **Memory Safety (Buffer Overruns):** Because PAM runs with `root` privileges (e.g. within the `sshd` process), any buffer overflow during network serialization represents a critical RCE vulnerability. (In production, replace C with Rust).
- **Graceful Offlining:** If the network drops, PAM halts login. A secure offline cache is necessary to prevent locking root out of server hardware during outages.
- **Data Wiping:** `memset` and `free` must rigorously scrub passwords and TOTP codes off the heap to prevent RAM scraping.

---

## 2. Windows (Credential Provider Framework)

**Implementation File:** `os_integration/windows_cp/AegisProvider.cpp`

### How the Flow Works
Windows completely overhauled its Graphical Identification and Authentication (GINA) in Vista, replacing it with COM-based **Credential Providers**.
1. During boot, the `LogonUI.exe` process enumerates registered Credential Providers in the Windows Registry (`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers`).
2. Our `AegisProvider.dll` instructs Windows to draw a custom login tile on the lock screen containing three fields: Username, Password, and a custom TOTP text box.
3. Upon clicking submit, `GetSerialization()` is invoked.
4. Instead of LSA handling the password blindly, we capture the plaintext strings and transmit them to our background `AegisAuthService` via Inter-Process Communication (Named Pipes).
5. If the auth server approves the request, we serialize a payload matching the `KERB_INTERACTIVE_LOGON` struct. We pass this back to Windows, and LSA logs the desktop session in natively.

### Security Considerations
- **LogonUI Sandbox:** The `LogonUI.exe` runs in an isolated Session 0 context as SYSTEM. We are not allowed to open raw TLS sockets directly from this UI thread. That is why credentials *must* be marshaled to a separate background service.
- **Fail Securely (`SEC_E_LOGON_DENIED`):** Returning this standard HRESULT explicitly denies the login attempt, forcing Windows to reject access securely.
- **Memory Protection:** Using standard `memset` will be stripped by the Windows compiler optimizer. You must use `SecureZeroMemory` to purge credential data out of local variables.

---

## 3. macOS (Authorization Services Framework)

**Implementation File:** `os_integration/macos_auth/AegisAuthPlugin.c`

### How the Flow Works
While macOS *has* PAM under the hood for terminal tools (`sudo`), the graphical lock screen (`loginwindow`) completely ignores it. It relies on the **Authorization Services** framework.
1. macOS builds a security rule chain inside `/etc/authorization`.
2. Our `AegisAuth.bundle` registers itself as a mandatory evaluator plugin via `AuthorizationPluginCreate`.
3. macOS invokes the `MechanismInvoke` function.
4. Apple's engine supplies the username/password via `GetContextValue`.
5. Because there is no simple "console prompt" on a Mac lock screen, we must launch a privileged helper UI overlay using Apple’s Agent UI API to pause the lock screen and collect the MFA code.
6. Returning `kAuthorizationResultAllow` unlocks the Mac. Returning `kAuthorizationResultDeny` violently shakes the login window and rejects entry.

### Security Considerations
- **Sandboxing the UI:** Launching UI out of `loginwindow` is notoriously dangerous because the UI inherits `root` privileges on a raw desktop context. The MFA prompt must be an isolated, unprivileged XPC helper process.
- **Touch ID Integration:** You can supplement passwords by querying the `LocalAuthentication` framework (`LAContext`), binding the MFA verification directly to the Mac's Secure Enclave biometrics.
- **Fail-Closed Mechanics:** If the Aegis plugin crashes, macOS defaults to blocking all logins to protect the target machine. This is desirable defensively, but requires a safe-mode recovery bypass in case of persistent crashes.
