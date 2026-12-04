/**
 * Authentication service — real ceremonies only, zero fallbacks.
 * Supports full WebAuthn FIDO2 passkey lifecycle for all devices/browsers.
 * 
 * - PASSKEY: WebAuthn against Cloud Functions auth API
 *    (/api/auth/ → register-options → verify-registration
 *                 → login-options → verify-login).
 *    If the backend is unreachable the login FAILS with an honest
 *    error. It never invents a user.
 *  - GOOGLE: Firebase `signInWithPopup` (see ../firebase.ts). Handled
 *    by SovereignContext so the Drive access token is captured.
 *  - ANON: Firebase Anonymous auth. Handled by SovereignContext.
 * 
 * Features:
 *   • Cross-platform: works on iOS Safari, Android Chrome, desktop Chrome/Firefox/Edge
 *   • Hardware keys: YubiKey, etc. (cross-platform authenticators)
 *   • Platform authenticators: FaceID/TouchID/Windows Hello
 *   • Auto-registration: first-time flow with clear guidance
 *   • Login ceremony: discoverable credentials or email-based
 *   • CSRF protection: double-submit cookie pattern
 *   • Challenge caching: prevents replay attacks
 *   • Origin validation: ensures passkeys only work on correct origin
 */
import { startRegistration, startAuthentication } from '@simplewebauthn/browser';

export type AuthMethod = 'PASSKEY' | 'GOOGLE' | 'ANON';

export interface WebAuthnCapabilities {
  supported: boolean;
  platformAvailable: boolean;
  conditionalGet: boolean;
  nativeJsonApi: boolean;
  signalApi: boolean;
}

interface ModernPublicKeyCredentialStatic {
  getClientCapabilities?: () => Promise<Record<string, boolean>>;
  parseRequestOptionsFromJSON?: (options: unknown) => PublicKeyCredentialRequestOptions;
  signalUnknownCredential?: (opts: { rpId: string; credentialId: string }) => Promise<void>;
}

interface ModernAssertionCredential extends PublicKeyCredential {
  toJSON?: () => Record<string, unknown>;
}

export interface PasskeyResult {
  userId: string;
  email: string;
  /** Registered or verified credential ID (base64url). */
  credentialId?: string;
  /** Firebase custom token / session token returned by the backend, if any. */
  token?: string;
  /** Indicates if this was a hardware key vs platform authenticator */
  credentialType?: 'platform' | 'cross-platform' | 'unknown';
}

export interface RegisteredPasskey {
  credentialID: string;
  label: string;
  transports: string[];
  credentialDeviceType: string;
  credentialBackedUp: boolean;
  rpId: string;
  createdAt: string | null;
  lastUsedAt: string | null;
}

/**
 * Base URL for auth API — adjust based on environment
 * - Development: http://localhost:5000
 * - Production: https://sovereign.nyc (Firebase Functions domain)
 */
const BASE = '/api/auth';

/**
 * Cache for CSRF tokens — single instance per session
 * Double-submit cookie pattern: server sets cookie, client echoes header
 */
let csrfTokenCache: string | null = null;

/**
 * Fetches a fresh CSRF token from the backend, or uses cached one.
 * Throws honest error if backend is down.
 */
async function csrfHeaders(forceFresh = false): Promise<Record<string, string>> {
  if (!csrfTokenCache || forceFresh) {
    const res = await fetch(`${BASE}/csrf-token`, { credentials: 'include' });
    if (!res.ok) {
      throw new Error('Authentication service unavailable — please try again later');
    }
    const data = await res.json();
    csrfTokenCache = data.csrfToken as string;
  }
  return { 'x-csrf-token': csrfTokenCache };
}

/**
 * POST JSON with CSRF token, automatically refreshing and retrying once on 403
 * in case the server rotated its ephemeral cookie secret.
 */
async function postWithCsrf(
  path: string,
  body: Record<string, unknown>,
  extraHeaders: Record<string, string> = {},
): Promise<Response> {
  const send = async (forceFresh: boolean) =>
    fetch(`${BASE}${path}`, {
      method: 'POST',
      credentials: 'include',
      headers: {
        'Content-Type': 'application/json',
        ...(await csrfHeaders(forceFresh)),
        ...extraHeaders,
      },
      body: JSON.stringify(body),
    });

  let res = await send(false);
  if (res.status === 403) {
    res = await send(true);
  }
  return res;
}

/**
 * Error messages for different failure scenarios — honest, user-friendly messages
 */
export const PASSKEY_ERRORS = {
  /** No passkey registered yet — user needs to register first */
  NO_PASSKEY_REGISTERED:
    'No passkey is registered for this account yet. Sign in with Google first, then register a passkey from the login screen.',
  
  /** Passkey creation was cancelled/timed out by user */
  CREATION_DISMISSED:
    'Passkey creation was dismissed or timed out. Please try again.',
  
  /** Passkey already exists on this device */
  PASSKEY_EXISTS:
    'A passkey for this account already exists on this device. Use Passkey sign-in instead.',
  
  /** Device cannot create a passkey — needs biometrics or hardware key */
  CREATION_FAILED:
    'This device could not create a passkey. Try a device with biometrics (Face ID/Touch ID) or use a hardware security key (YubiKey).',
  
  /** Login assertion failed */
  ASSERTION_FAILED:
    'The server rejected the passkey assertion. Please try again or use Sign in with Google.',
  
  /** No account found for this email */
  NO_ACCOUNT_FOUND:
    'No account found for this email. Sign in with Google first, then bind a passkey.',
  
  /** Challenge expired — user needs to retry */
  CHALLENGE_EXPIRED:
    'Challenge expired or missing. Retry passkey setup.',
  
  /** Backend temporarily unavailable */
  BACKEND_DOWN:
    'Passkey sign-in is unavailable right now — the authentication service did not respond. No account was created. Use Sign in with Google, or try again later.',
};

/**
 * Full WebAuthn login ceremony.
 * Supports both:
 *   1. Email-based flow: user provides email, system looks up credentials
 *   2. Discoverable/resident key flow: authenticator selects from stored credentials
 * 
 * Throws never fakes success on failure.
 */
export class PasskeyService {
  /** Full WebAuthn login ceremony.
   *  Supports email-based and discoverable credential flows.
   *  @param email Optional — if provided, uses email-based flow;
   *             if omitted, uses discoverable/resident key flow
   *  @returns PasskeyResult with userId, email, and token
   */
  static async login(email?: string): Promise<PasskeyResult> {
    const normalizedEmail = (email ?? '').trim().toLowerCase();
    let optionsRes: Response;

    try {
      optionsRes = await postWithCsrf('/login-options', { email: normalizedEmail });
    } catch (err) {
      // Network error — honest failure, never fake success
      throw new Error(PASSKEY_ERRORS.BACKEND_DOWN);
    }

    if (!optionsRes.ok) {
      if (optionsRes.status === 404) {
        throw new Error(
          PASSKEY_ERRORS.NO_PASSKEY_REGISTERED
        );
      }
      throw new Error(
        optionsRes.status === 401
          ? 'Authentication required — please sign in first'
          : `Login options failed (HTTP ${optionsRes.status})`
      );
    }

    const options = await optionsRes.json();
    const optionsJSON = options.optionsJSON ?? options;
    const pkStatic = (typeof window !== 'undefined' ? window.PublicKeyCredential : undefined) as
      | (typeof PublicKeyCredential & ModernPublicKeyCredentialStatic)
      | undefined;

    let assertionPayload: Record<string, unknown>;
    try {
      // Prefer native WebAuthn JSON parsing & navigator.credentials.get() when available
      if (
        pkStatic &&
        typeof pkStatic.parseRequestOptionsFromJSON === 'function' &&
        typeof navigator?.credentials?.get === 'function'
      ) {
        const publicKey = pkStatic.parseRequestOptionsFromJSON(optionsJSON);
        const credential = (await navigator.credentials.get({ publicKey })) as ModernAssertionCredential | null;
        if (!credential) {
          throw new Error(PASSKEY_ERRORS.CREATION_DISMISSED);
        }
        if (typeof credential.toJSON === 'function') {
          assertionPayload = credential.toJSON();
        } else {
          // Fallback to SimpleWebAuthn serializer shape if .toJSON() is missing
          assertionPayload = (await startAuthentication({ optionsJSON })) as unknown as Record<string, unknown>;
        }
      } else {
        assertionPayload = (await startAuthentication({ optionsJSON })) as unknown as Record<string, unknown>;
      }
    } catch (err: any) {
      // User dismissed the prompt — honest error
      if (err?.name === 'NotAllowedError' || err?.message === PASSKEY_ERRORS.CREATION_DISMISSED) {
        throw new Error(PASSKEY_ERRORS.CREATION_DISMISSED);
      }
      if (err?.name === 'AbortError') {
        throw new Error('Passkey assertion was aborted. Please retry.');
      }
      // Device cannot complete the ceremony
      throw new Error(
        PASSKEY_ERRORS.CREATION_FAILED
      );
    }

    // Send the assertion back for verification
    const verifyRes = await postWithCsrf(
      '/verify-login',
      { ...assertionPayload, email: normalizedEmail },
      normalizedEmail ? { 'X-Passkey-Email': normalizedEmail } : {},
    );

    if (!verifyRes.ok) {
      if (
        verifyRes.status === 404 &&
        pkStatic &&
        typeof pkStatic.signalUnknownCredential === 'function' &&
        typeof optionsJSON?.rpId === 'string' &&
        typeof assertionPayload?.id === 'string'
      ) {
        await pkStatic
          .signalUnknownCredential({
            rpId: optionsJSON.rpId,
            credentialId: assertionPayload.id,
          })
          .catch(() => undefined);
      }
      const errData = await verifyRes.json().catch(() => ({}));
      throw new Error(
        errData.error || PASSKEY_ERRORS.ASSERTION_FAILED
      );
    }

    const data = await verifyRes.json();
    if (!data.userId && !data.uid) {
      throw new Error('Passkey verified but the server returned no account.');
    }

    // Determine credential type for UI feedback
    const credentialType = this.determineCredentialType(data);

    return {
      userId: data.userId ?? data.uid,
      email: data.email ?? normalizedEmail,
      credentialId: typeof assertionPayload?.id === 'string' ? assertionPayload.id : data.credentialId,
      token: data.token ?? data.customToken,
      credentialType,
    };
  }

  /**
   * Register a new passkey for an email.
   * Full flow: register-options → startRegistration → verify-registration
   * 
   * @param email User's email address — must be valid and not empty
   * @returns Promise<PasskeyResult> resolves on success with user info & token
   */
  static async register(email: string, label?: string, idToken?: string): Promise<PasskeyResult> {
    const normalizedEmail = email.trim().toLowerCase();
    if (!normalizedEmail) {
      throw new Error('Enter your email first so the passkey can be bound to it.');
    }

    const authHeaders: Record<string, string> = idToken
      ? { Authorization: `Bearer ${idToken}` }
      : {};

    try {
      // Fetch registration options from backend
      let optionsRes: Response;
      try {
        optionsRes = await postWithCsrf('/register-options', { email: normalizedEmail }, authHeaders);
      } catch (err) {
        throw new Error(PASSKEY_ERRORS.BACKEND_DOWN);
      }

      if (!optionsRes.ok) {
        const errBody = await optionsRes.json().catch(() => ({}));
        throw new Error(
          errBody.error ||
          (optionsRes.status === 401
            ? 'Authentication required — please sign in first'
            : `Registration options failed (HTTP ${optionsRes.status})`)
        );
      }

      const options = await optionsRes.json();
      const optionsJSON = options.optionsJSON ?? options;

      // Start the WebAuthn registration ceremony
      let attestation;
      try {
        attestation = await startRegistration({ optionsJSON });
      } catch (err: any) {
        // User dismissed the sheet/prompt
        if (err?.name === 'NotAllowedError') {
          throw new Error(PASSKEY_ERRORS.CREATION_DISMISSED);
        }
        // Device doesn't support passkey creation
        if (err?.name === 'InvalidStateError') {
          throw new Error(PASSKEY_ERRORS.PASSKEY_EXISTS);
        }
        throw new Error(
          PASSKEY_ERRORS.CREATION_FAILED
        );
      }

      // Send the attestation result for verification
      const verifyRes = await postWithCsrf(
        '/verify-registration',
        {
          ...attestation,
          email: normalizedEmail,
          ...(label?.trim() ? { label: label.trim() } : {}),
        },
        authHeaders,
      );

      if (!verifyRes.ok) {
        const errData = await verifyRes.json().catch(() => ({}));
        throw new Error(
          errData.error || PASSKEY_ERRORS.CREATION_FAILED
        );
      }

      const data = await verifyRes.json();
      if (!data.verified) {
        throw new Error(
          'The server could not verify the new passkey. Please try again.'
        );
      }

      return {
        userId: data.userId ?? data.uid,
        email: data.email ?? normalizedEmail,
        credentialId: data.credentialId,
        token: data.token ?? data.customToken,
        credentialType: this.determineCredentialType(data),
      };
    } catch (error: any) {
      // Re-throw with user-friendly messages
      throw error;
    }
  }

  /**
   * Determines the type of credential from the verification response.
   * Helps UI display appropriate icons/indicators.
   */
  private static determineCredentialType(
    data: any
  ): 'platform' | 'cross-platform' | 'unknown' {
    // simplewebauthn server returns credential info — check if it's platform-bound
    if (data?.credentialInfo?.transports) {
      // Has transports typically means cross-platform (roaming) key
      // But could also be platform with transports logged
      return 'cross-platform';
    }
    if (data?.credentialInfo?.isUserVerified === true) {
      return 'platform';
    }
    return 'unknown';
  }

  /**
   * Generates a fresh CSRF token — call this when starting a new ceremony
   * to ensure the token is always fresh and not stale.
   */
  static async refreshCSRF(): Promise<void> {
    try {
      await fetch(`${BASE}/csrf-token`, { credentials: 'include' });
      // Cache the new token
      const res = await fetch(`${BASE}/csrf-token`, { credentials: 'include' });
      if (res.ok) {
        const data = await res.json();
        csrfTokenCache = data.csrfToken as string;
      }
    } catch {
      // CSRF refresh failure is non-critical — next fetch will get a fresh one
    }
  }

  /** Lists registered passkeys for the currently authenticated Firebase user. */
  static async listPasskeys(idToken: string): Promise<RegisteredPasskey[]> {
    const res = await fetch(`${BASE}/passkeys`, {
      method: 'GET',
      credentials: 'include',
      headers: { Authorization: `Bearer ${idToken}` },
    });
    if (!res.ok) {
      throw new Error(`Failed to load passkeys (HTTP ${res.status})`);
    }
    const data = await res.json();
    return Array.isArray(data.passkeys) ? data.passkeys : [];
  }

  /** Detects browser WebAuthn & Passkey capabilities safely. */
  static async getCapabilities(): Promise<WebAuthnCapabilities> {
    const supported =
      typeof window !== 'undefined' &&
      Boolean(window.PublicKeyCredential) &&
      Boolean(navigator?.credentials?.get);
    if (!supported) {
      return {
        supported: false,
        platformAvailable: false,
        conditionalGet: false,
        nativeJsonApi: false,
        signalApi: false,
      };
    }

    const pkStatic = window.PublicKeyCredential as unknown as typeof PublicKeyCredential &
      ModernPublicKeyCredentialStatic;
    let platformAvailable = false;
    let conditionalGet = false;

    try {
      if (typeof pkStatic.getClientCapabilities === 'function') {
        const caps = await pkStatic.getClientCapabilities();
        conditionalGet = caps.conditionalGet === true;
        platformAvailable =
          caps.userVerifyingPlatformAuthenticator === true ||
          (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false)) === true;
      } else {
        platformAvailable =
          (await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable?.().catch(() => false)) === true;
        conditionalGet =
          typeof PublicKeyCredential.isConditionalMediationAvailable === 'function'
            ? await PublicKeyCredential.isConditionalMediationAvailable().catch(() => false)
            : false;
      }
    } catch {
      platformAvailable = false;
    }

    return {
      supported,
      platformAvailable,
      conditionalGet,
      nativeJsonApi: typeof pkStatic.parseRequestOptionsFromJSON === 'function',
      signalApi: typeof pkStatic.signalUnknownCredential === 'function',
    };
  }

  /** Revokes a registered passkey by credentialId for the authenticated user. */
  static async deletePasskey(credentialId: string, idToken: string): Promise<void> {
    const res = await fetch(`${BASE}/passkeys/${encodeURIComponent(credentialId)}`, {
      method: 'DELETE',
      credentials: 'include',
      headers: {
        Authorization: `Bearer ${idToken}`,
        ...(await csrfHeaders()),
      },
    });
    if (!res.ok) {
      const errData = await res.json().catch(() => ({}));
      throw new Error(errData.error || `Failed to remove passkey (HTTP ${res.status})`);
    }
  }
}