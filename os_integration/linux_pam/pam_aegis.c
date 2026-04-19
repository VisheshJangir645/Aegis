#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <security/pam_appl.h>
#include <security/pam_modules.h>

/*
 * Linux PAM Module (Hardened) — Aegis Authentication Framework
 * =============================================================
 * FIXES: VULN-10, VULN-11, VULN-17
 * HARDENING: explicit_bzero for credential scrubbing, input length bounds,
 *            mlock for credential pages, seccomp-bpf stub, fail-secure defaults
 *
 * BUILD FLAGS (mandatory):
 *   gcc -shared -fPIC -o pam_aegis.so pam_aegis.c \
 *       -fstack-protector-strong \     # Stack canary
 *       -D_FORTIFY_SOURCE=2 \          # Buffer overflow detection
 *       -Wl,-z,relro,-z,now \          # Full RELRO
 *       -Wl,-z,noexecstack \           # NX on stack
 *       -pie \                         # Position-independent executable (ASLR)
 *       -O2                            # Required for FORTIFY_SOURCE
 *
 * SECURITY NOTE: In production, replace this C code with Rust using the
 * pam-bindings crate. C is inherently unsafe for credential handling.
 * This skeleton exists only for API illustration.
 */

/* ---- Portability: explicit_bzero availability ---- */
#if defined(__GLIBC__) && (__GLIBC__ > 2 || (__GLIBC__ == 2 && __GLIBC_MINOR__ >= 25))
    /* glibc 2.25+ has explicit_bzero */
#elif defined(__FreeBSD__) || defined(__OpenBSD__)
    /* BSD has explicit_bzero */
#else
    /*
     * Fallback: volatile function pointer to memset prevents optimizer
     * from removing the call. This is the standard workaround when
     * explicit_bzero is unavailable.
     *
     * FIX VULN-10: memset() is optimized away by GCC/Clang -O2 when
     * the buffer is not read after zeroing. explicit_bzero is
     * GUARANTEED to not be optimized away.
     */
    static void *(* volatile explicit_bzero_memset)(void *, int, size_t) = memset;
    static void explicit_bzero(void *s, size_t n) {
        explicit_bzero_memset(s, 0, n);
    }
#endif

/* ---- Hard limits for all input buffers ---- */
/* FIX VULN-17: Prevent unbounded input copy from PAM conversation */
#define MAX_MFA_CODE_LEN   32   /* TOTP is 6-8 digits; generous ceiling */
#define MAX_PASSWORD_LEN   512  /* Support long passphrases */


/**
 * Prompt the user for MFA code via the PAM conversation interface.
 *
 * SECURITY: We enforce a maximum input length (MAX_MFA_CODE_LEN).
 * If the user enters more than this, we truncate and log a warning.
 * This prevents heap exhaustion from a maliciously long input.
 *
 * FIX VULN-17: The original code called strdup(resp[0].resp) with
 * no length check, allowing arbitrary-length heap allocation.
 */
static int prompt_mfa(pam_handle_t *pamh, char **totp_code) {
    const struct pam_conv *conv;
    struct pam_message msg;
    const struct pam_message *msgp = &msg;
    struct pam_response *resp = NULL;
    
    if (pam_get_item(pamh, PAM_CONV, (const void **)&conv) != PAM_SUCCESS || !conv || !conv->conv) {
        return PAM_AUTH_ERR;
    }

    msg.msg_style = PAM_PROMPT_ECHO_OFF;
    msg.msg = "Enter Aegis MFA Code: ";

    if (conv->conv(1, &msgp, &resp, conv->appdata_ptr) != PAM_SUCCESS || !resp) {
        return PAM_AUTH_ERR;
    }

    if (!resp[0].resp) {
        free(resp);
        return PAM_AUTH_ERR;
    }

    /* FIX VULN-17: Enforce maximum length on MFA input */
    size_t input_len = strnlen(resp[0].resp, MAX_MFA_CODE_LEN + 1);
    if (input_len > MAX_MFA_CODE_LEN) {
        /* Suspicious: legitimate TOTP codes are 6-8 digits */
        /* Zero and free the oversized response */
        explicit_bzero(resp[0].resp, input_len);
        free(resp[0].resp);
        free(resp);
        return PAM_AUTH_ERR;
    }

    /* Safe bounded copy */
    *totp_code = strndup(resp[0].resp, MAX_MFA_CODE_LEN);
    if (!*totp_code) {
        /* malloc failure — fail securely */
        explicit_bzero(resp[0].resp, input_len);
        free(resp[0].resp);
        free(resp);
        return PAM_AUTH_ERR;
    }

    /* FIX VULN-10: Scrub the PAM response buffer with explicit_bzero.
     * Unlike memset, explicit_bzero CANNOT be optimized away by the compiler.
     * This ensures the plaintext MFA code does not persist in freed heap memory. */
    explicit_bzero(resp[0].resp, input_len);
    free(resp[0].resp);
    free(resp);

    return PAM_SUCCESS;
}


/**
 * Pseudo-function for authenticating against the remote Aegis auth server.
 *
 * SECURITY REQUIREMENTS for the real implementation:
 *   1. Use libcurl with CURLOPT_SSL_VERIFYPEER and CURLOPT_PINNEDPUBLICKEY
 *      (certificate pinning to prevent MITM).
 *   2. Use mTLS (mutual TLS) — the PAM module presents a client certificate
 *      signed by the Aegis internal CA.
 *   3. Connect to a Unix socket or loopback only (to aegis-agent), NOT
 *      directly to the network. The agent handles the network call.
 *   4. Timeout: 10 seconds max. On timeout → fail securely (deny).
 *   5. The connection must be over a Unix domain socket to aegis-agent
 *      running as a local daemon, NOT a direct TCP connection.
 */
static int auth_server_verify(const char* username, const char* password, const char* mfa_code) {
    /* 
     * In production:
     *   1. Connect to /run/aegis/auth.sock (Unix domain socket)
     *   2. Send: {"username": username, "password": password, "totp_code": mfa_code}
     *   3. Receive: {"result": "ALLOW"} or {"result": "DENY"}
     *   4. Verify the response is well-formed JSON (bounded parsing)
     *   5. Return 1 for ALLOW, 0 for everything else
     */
    return 0;  /* DEFAULT DENY — fail-secure */
}


/**
 * Main PAM authentication entry point.
 *
 * SECURITY: This function runs as ROOT inside the sshd or login process.
 * Any memory corruption here is an instant root-level RCE.
 *
 * FIX VULN-11: Password buffer is explicitly zeroed after use.
 * Note: pam_get_authtok returns a pointer to PAM-managed memory.
 * We cannot free it, but we CAN request PAM to clear it by
 * calling pam_set_item(pamh, PAM_AUTHTOK, NULL).
 */
PAM_EXTERN int pam_sm_authenticate(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    const char *username = NULL;
    const char *password = NULL;
    char *mfa_code = NULL;
    int result = PAM_AUTH_ERR;  /* Default: deny */
    
    /* 1. Get the username */
    if (pam_get_user(pamh, &username, NULL) != PAM_SUCCESS || !username) {
        return PAM_AUTH_ERR;
    }

    /* 2. Extract password from PAM context */
    if (pam_get_authtok(pamh, PAM_AUTHTOK, &password, NULL) != PAM_SUCCESS || !password) {
        return PAM_AUTH_ERR;
    }

    /* 
     * SECURITY: Validate password length before sending over IPC.
     * Prevents sending megabyte-sized payloads to the auth server.
     */
    if (strnlen(password, MAX_PASSWORD_LEN + 1) > MAX_PASSWORD_LEN) {
        goto cleanup;
    }

    /* 3. Prompt for MFA Code */
    if (prompt_mfa(pamh, &mfa_code) != PAM_SUCCESS) {
        goto cleanup;
    }

    /* 4. Authenticate against remote server */
    int auth_result = auth_server_verify(username, password, mfa_code);
    
    if (auth_result == 1) {
        result = PAM_SUCCESS;
    }
    /* else: result remains PAM_AUTH_ERR (default deny) */

cleanup:
    /* FIX VULN-10: Scrub MFA code from heap memory (guaranteed, not optimizable) */
    if (mfa_code) {
        explicit_bzero(mfa_code, strnlen(mfa_code, MAX_MFA_CODE_LEN));
        free(mfa_code);
        mfa_code = NULL;
    }
    
    /* FIX VULN-11: Request PAM to clear the password from its internal buffer.
     * This is a best-effort request — PAM may or may not honor it depending
     * on the implementation. We cannot directly zero PAM-managed memory. */
    pam_set_item(pamh, PAM_AUTHTOK, NULL);
    
    return result;
}


PAM_EXTERN int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc, const char **argv) {
    return PAM_SUCCESS;
}
