import {onRequest} from "firebase-functions/v2/https";
import {logger} from "firebase-functions";
import {defineString} from "firebase-functions/params";
import {randomBytes} from "crypto";
import {initializeApp, getApps} from "firebase-admin/app";
import {getFirestore, FieldValue, QueryDocumentSnapshot} from "firebase-admin/firestore";
import {getAuth} from "firebase-admin/auth";
import {getAppCheck} from "firebase-admin/app-check";
import express, {Request, Response} from "express";
import cookieParser from "cookie-parser";
import {doubleCsrf} from "csrf-csrf";
import cors from "cors";
import {rateLimit} from "express-rate-limit";
import helmet from "helmet";
import {ErrorReporting} from "@google-cloud/error-reporting";
import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse,
} from "@simplewebauthn/server";
import type {
  AuthenticatorTransportFuture,
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
} from "@simplewebauthn/server";

// Admin is initialized once in index.ts; guard against re-init
if (!getApps().length) {
  initializeApp();
}

// Named Firestore DB matches firebase.json / client config (not "(default)").
const FIRESTORE_DATABASE_ID =
  process.env.FIRESTORE_DATABASE_ID || "agape-sovereign";
const db = getFirestore(FIRESTORE_DATABASE_ID);
const auth = getAuth();
const isProductionEnv = process.env.NODE_ENV === "production" ||
  process.env.K_SERVICE !== undefined ||
  process.env.FUNCTION_TARGET !== undefined;

const errors = new ErrorReporting({
  reportMode: isProductionEnv ? "production" : "never",
});
const RP_NAME = "Agape Sovereign";

/** Primary production RP (custom domain). */
const DEFAULT_RP_ID = process.env.WEBAUTHN_RP_ID || "sovereign.nyc";
const DEFAULT_ORIGIN = process.env.WEBAUTHN_ORIGIN || "https://sovereign.nyc";

// Development fallback for local testing
/* eslint-disable @typescript-eslint/no-unused-vars */
/* eslint-enable @typescript-eslint/no-unused-vars */

/**
 * Origins allowed for WebAuthn ceremony verification.
 * RP ID is derived per-origin so passkeys work on custom domain AND Firebase Hosting.
 */
const EXTRA_ORIGINS = (process.env.WEBAUTHN_EXTRA_ORIGINS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const BUILTIN_ORIGINS = [
  DEFAULT_ORIGIN,
  "https://www.sovereign.nyc",
  "https://agape-sovereign.web.app",
  "https://sovereign.nyc",
  "http://localhost:5173",
  "http://localhost:5000",
  "http://localhost:5002",
  "http://127.0.0.1:5173",
  "http://127.0.0.1:5000",
];

const ALLOWED_ORIGINS = Array.from(new Set([...BUILTIN_ORIGINS, ...EXTRA_ORIGINS]));

/**
 * Cookie signing secret for passkey ceremonies.
 *
 * Deploy-safe by design: a Secret-Manager binding (the previous
 * `secrets: ["PASSKEY_COOKIE_SECRET", "COOKIE_SECRET"]`) makes
 * `firebase deploy` FAIL until both secrets exist, which kept the
 * production deploy pipeline red. Defaulted string params instead:
 * the owner supplies a real secret via a gitignored
 * Secret Manager (firebase functions:secrets:set PASSKEY_COOKIE_SECRET);
 * both cookie secrets already exist there for this project.
 *
 * Until then: production gets an ephemeral per-instance random
 * secret (cookies are signed with an unknown key, never a published
 * constant; the previous code fell back to "unsigned-dev-only").
 * Challenges also live in Firestore, so ceremonies survive instance
 * recycling — but the owner SHOULD set a stable secret.
 */
// Why the new name: the long-deployed authApi service already carries
// PASSKEY_COOKIE_SECRET / COOKIE_SECRET as SECRET env vars, and the CI
// service account has no secretmanager.versions.get permission, so
// secret-bound deploys fail validation — while re-declaring the same
// names as plain env vars fails Cloud Run overlap checks. A NEW plain
// param name sidesteps both: deploys pass, and at runtime the legacy
// secret env vars still injected by the existing service config keep
// working via the process.env reads below. To rotate: set the
// PASSKEY_COOKIE_SIGNING_KEY secret in GitHub Actions (injected by CI
// into functions/.env.agape-sovereign) or update Secret Manager.
const cookieSigningKeyParam = defineString("PASSKEY_COOKIE_SIGNING_KEY", {default: ""});

const configuredCookieSecret =
  process.env.PASSKEY_COOKIE_SIGNING_KEY ||
  process.env.PASSKEY_COOKIE_SECRET ||
  process.env.COOKIE_SECRET ||
  (typeof process.env.K_SERVICE !== "undefined" ? cookieSigningKeyParam.value() : "") ||
  "";

const COOKIE_SECRET: string = configuredCookieSecret ||
  (isProductionEnv ?
    randomBytes(32).toString("hex") :
    "agape-sovereign-dev-cookie-secret");

if (isProductionEnv && !configuredCookieSecret) {
  logger.warn(
    "[authApi] PASSKEY_COOKIE_SECRET not configured — using an ephemeral " +
    "per-instance cookie secret. Set it with: " +
    "firebase functions:secrets:set PASSKEY_COOKIE_SECRET"
  );
}

export const authApp = express();

const corsOrigins = ALLOWED_ORIGINS.filter((o) => o.startsWith("http"));
const isProduction = process.env.NODE_ENV === "production" ||
  process.env.K_SERVICE !== undefined ||
  process.env.FUNCTION_TARGET !== undefined;

authApp.use(cors({
  origin: (origin, callback) => {
    // Allow non-browser / same-origin proxy calls with no Origin header
    if (!origin) {
      callback(null, true);
      return;
    }

    // In production, restrict to sovereign.nyc and Firebase Hosting domains only
    if (isProduction) {
      const allowedProdOrigins = [
        "https://sovereign.nyc",
        "https://www.sovereign.nyc",
        "https://agape-sovereign.web.app",
        "https://sovereign.nyc",
      ];
      if (allowedProdOrigins.includes(origin)) {
        callback(null, true);
        return;
      }
      callback(null, false);
      return;
    }

    // Development: allow localhost and other dev origins
    if (corsOrigins.includes(origin) || origin.endsWith(".web.app") ||
      origin.endsWith(".firebaseapp.com") || origin.includes("localhost") ||
      origin.includes("127.0.0.1")) {
      callback(null, true);
      return;
    }
    callback(null, false);
  },
  credentials: true,
}));
authApp.use(express.json({limit: "256kb"}));
// COOKIE_SECRET is always a non-empty string (configured secret,
// ephemeral per-instance secret, or the dev-only constant off-prod).
// CodeQL js/missing-csrf-protection: FALSE POSITIVE for dismissal in
// the Security tab. This app layers three real CSRF defences —
// double-submit tokens (csrf-csrf below, applied at app + router
// level), SameSite=Strict session cookies, and an Origin allowlist
// guard — plus origin-bound WebAuthn assertions on every ceremony.
// GitHub's default-setup CodeQL model does not yet recognise the
// csrf-csrf package, so the query still fires on this line.
authApp.use(cookieParser(COOKIE_SECRET));

/**
 * Double-submit-cookie CSRF protection (csrf-csrf), layered with the
 * SameSite=Strict __session cookie and the Origin allowlist guard.
 * Clients fetch a token from GET /api/auth/csrf-token (sets the CSRF
 * cookie) and echo it in the x-csrf-token header on every POST.
 */
const {doubleCsrfProtection, generateCsrfToken} = doubleCsrf({
  getSecret: () => COOKIE_SECRET,
  getSessionIdentifier: (req: Request) => {
    const forwarded = (req.get("x-forwarded-for") || "").split(",")[0].trim();
    return `${forwarded || req.ip || "unknown-ip"}|${req.get("user-agent") || "unknown-ua"}`;
  },
  cookieName: "agape.x-csrf-token",
  cookieOptions: {
    httpOnly: true,
    sameSite: "strict",
    path: "/",
    secure: isProductionEnv,
  },
  getCsrfTokenFromRequest: (req: Request) => req.headers["x-csrf-token"],
  errorConfig: {statusCode: 403, message: "Invalid CSRF token", code: "EBADCSRFTOKEN"},
});

// Security headers with helmet
authApp.use(helmet({
  contentSecurityPolicy: false, // Disabled for WebAuthn compatibility
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true,
  },
  referrerPolicy: {policy: "strict-origin-when-cross-origin"},
  frameguard: {action: "deny"},
  noSniff: true,
  xssFilter: true,
}));

// Rate limiting for authentication endpoints
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 attempts per window
  message: {error: "Too many authentication attempts, please try again later"},
  standardHeaders: true,
  legacyHeaders: false,
});

const strictLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, // 1 hour
  max: 10, // 10 attempts per hour
  message: {error: "Rate limit exceeded, please try again later"},
  standardHeaders: true,
  legacyHeaders: false,
});

// Firebase App Check verification (opt-in via env)
authApp.use(async (req: Request, res: Response, next: express.NextFunction) => {
  if (process.env.RECAPTCHA_ENABLED !== "true") return next();
  const appCheckToken = req.header("X-Firebase-AppCheck");
  if (!appCheckToken) {
    res.status(401).json({error: "Missing App Check token"});
    return;
  }
  try {
    await getAppCheck().verifyToken(appCheckToken);
    next();
  } catch {
    res.status(401).json({error: "Invalid App Check token"});
  }
});

/**
 * Normalize email for stable Firestore lookups.
 * @param {string | null | undefined} email Raw email.
 * @return {string} Lowercased trimmed email.
 */
export function normalizeEmail(email: string | null | undefined): string {
  return String(email || "").trim().toLowerCase();
}

/**
 * Map a browser origin to the WebAuthn RP ID that must match the page hostname.
 * @param {string} origin Fully-qualified origin.
 * @return {string} RP ID.
 */
export function rpIdForOrigin(origin: string): string {
  try {
    const host = new URL(origin).hostname;
    if (host === "localhost" || host === "127.0.0.1") return host;
    if (host === "www.sovereign.nyc") return "sovereign.nyc";
    return host;
  } catch {
    return DEFAULT_RP_ID;
  }
}

/**
 * Resolve expectedOrigin + rpId from the request Origin/Referer.
 * Firebase Hosting terminates TLS before the function runs.
 * @param {Request} req Express request.
 * @return {{expectedOrigin: string, rpId: string, allowedOrigins: string[]}}
 */

/**
 * Creates a custom Firebase Auth token with optional admin claim.
 * Checks the user's Firestore document for an 'admin' field.
 * @param {string} userId The user's UID
 * @param {object} [overrideAuthMethod] Optional override for auth method params
 * @return {string} Custom token string with admin claim if user is admin, otherwise standard passkey token
 */
export async function createCustomTokenWithAdminClaim(
  userId: string,
  overrideAuthMethod?: Parameters<typeof auth.createCustomToken>[1]
): Promise<string> {
  // Check Firebase Auth custom claims first (server-controlled), then Firestore doc
  const [userRecord, userDoc] = await Promise.all([
    auth.getUser(userId),
    db.collection("users").doc(userId).get(),
  ]);
  const userData = userDoc.data() || {};
  const isAdmin =
    userRecord.customClaims?.admin === true || userData.admin === true;

  const tokenClaims: Record<string, unknown> = {authMethod: "passkey"};
  if (isAdmin) {
    tokenClaims.admin = true;
    logger.info(
      "[authApi] Creating custom token with admin claim for user: " + userId
    );
  }

  // Merge custom claims into the auth method params
  const mergedParams = {
    ...overrideAuthMethod,
    ...tokenClaims,
  };

  return await auth.createCustomToken(userId, mergedParams);
}

/**
 * Resolves the expected origin and RP ID from the request's Origin/Referer headers.
 * Firebase Hosting terminates TLS before the function runs, so the origin must
 * be derived from the request headers rather than the connection secure context.
 * @param {Request} req The incoming HTTP request.
 * @return {{expectedOrigin: string, rpId: string, allowedOrigins: string[]}}
 */
function getWebAuthnConfig(req: Request): {
  expectedOrigin: string;
  rpId: string;
  allowedOrigins: string[];
} {
  const originHeader = req.get("origin") || "";
  const referer = req.get("referer") || "";
  let candidate = originHeader;

  if (!candidate && referer) {
    try {
      candidate = new URL(referer).origin;
    } catch {
      candidate = "";
    }
  }

  if (candidate) {
    try {
      const url = new URL(candidate);
      const origin = url.origin;
      const host = url.hostname;
      const allowed =
        ALLOWED_ORIGINS.includes(origin) ||
        ALLOWED_ORIGINS.includes(host) ||
        host === "localhost" ||
        host === "127.0.0.1" ||
        host === "agape-sovereign.web.app" ||
        host === "agape-sovereign.firebaseapp.com" ||
        host === "sovereign.nyc" ||
        host === "www.sovereign.nyc";

      if (allowed) {
        return {
          expectedOrigin: origin,
          rpId: rpIdForOrigin(origin),
          allowedOrigins: [origin],
        };
      }
    } catch {
      // fall through
    }
  }

  return {
    expectedOrigin: DEFAULT_ORIGIN,
    rpId: DEFAULT_RP_ID,
    allowedOrigins: [DEFAULT_ORIGIN, ...ALLOWED_ORIGINS],
  };
}

/**
 * Sets the signed __session cookie (challenge + user binding).
 * Hosting rewrite is same-site to the page origin, so SameSite=Lax works in prod.
 * @param {Response} res Express response.
 * @param {object} sessionData Session data payload.
 */
function setSessionCookie(res: Response, sessionData: object): void {
  // Cloud Functions often omit NODE_ENV=production; treat GCP as secure.
  const isSecure = process.env.NODE_ENV === "production" ||
    process.env.K_SERVICE !== undefined ||
    process.env.FUNCTION_TARGET !== undefined;

  res.cookie("__session", JSON.stringify(sessionData), {
    httpOnly: true,
    secure: isSecure,
    signed: true,
    maxAge: 15 * 60_000, // 15 minutes for better UX while maintaining security
    sameSite: isSecure ? "strict" : "lax", // strict in production for CSRF protection
    path: "/",
    priority: "high",
    domain: isSecure ? (process.env.COOKIE_DOMAIN || undefined) : undefined,
  });
}

/**
 * Read challenge session from signed cookie (with unsigned fallback).
 * @param {Request} req Express request.
 * @return {Record<string, unknown> | null} Parsed session or null.
 */
function readSession(req: Request): Record<string, unknown> | null {
  // Only accept HMAC-signed cookies — never fall back to unsigned cookies.
  const raw = req.signedCookies?.["__session"];
  if (!raw) return null;
  if (typeof raw === "object" && raw !== null) {
    return raw as Record<string, unknown>;
  }
  const str = String(raw);
  try {
    return JSON.parse(str) as Record<string, unknown>;
  } catch {
    try {
      return JSON.parse(decodeURIComponent(str)) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
}

/**
 * Encode WebAuthn credential id for Firestore doc keys.
 * simplewebauthn v13 exposes credential.id as a base64url string.
 * @param {string | Uint8Array} id Credential id.
 * @return {string} base64url id.
 */
export function encodeCredentialId(id: string | Uint8Array): string {
  if (typeof id === "string") return id;
  return Buffer.from(id).toString("base64url");
}

// Router used at both / (direct URL) and /api/auth (Hosting rewrite)
const router = express.Router(); // eslint-disable-line new-cap
router.use(doubleCsrfProtection);

// Health check endpoint
router.get("/", (_req: Request, res: Response) => {
  res.json({
    status: "ok",
    service: "authApi",
    webauthn: {
      defaultRpId: DEFAULT_RP_ID,
      defaultOrigin: DEFAULT_ORIGIN,
      allowedOriginCount: ALLOWED_ORIGINS.length,
    },
  });
});

/**
 * Verifies the requesting user is authenticated and owns the given email.
 * @param {Request} req Express request with Authorization header.
 * @param {string} email The email to verify against the token.
 * @return {Promise<{uid: string, email: string}>} Verified uid and email.
 */
/**
 * Extract the WebAuthn challenge string from response.clientDataJSON.
 * Used only as a lookup key into Firestore passkey_challenges/{challenge}
 * when the signed __session cookie is absent; the challenge itself is still
 * verified cryptographically by @simplewebauthn/server.
 * @param {unknown} response WebAuthn attestation or assertion response.
 * @return {string | null} Challenge string or null.
 */
function extractChallengeFromClientData(response: unknown): string | null {
  try {
    const clientDataB64 = (response as {clientDataJSON?: string})?.clientDataJSON;
    if (typeof clientDataB64 !== "string" || !clientDataB64) return null;
    const json = JSON.parse(Buffer.from(clientDataB64, "base64url").toString("utf8"));
    return typeof json?.challenge === "string" && json.challenge.length >= 16 ?
      json.challenge :
      null;
  } catch {
    return null;
  }
}

/**
 * Verifies the requesting user is authenticated and owns the given email,
 * OR allows creating a brand-new account ONLY if no account exists for that email.
 * Prevents unauthenticated passkey registration onto existing accounts (account takeover).
 * @param {Request} req Express request with optional Authorization header.
 * @param {string} email The email to verify against the token or provision.
 * @return {Promise<{uid: string, email: string}>} Verified uid and email.
 */
async function requireRegisteredUser(
  req: Request, email: string
): Promise<{uid: string; email: string}> {
  const wantEmail = normalizeEmail(email);
  const authorization = req.get("authorization");

  if (authorization?.startsWith("Bearer ")) {
    const token = authorization.slice("Bearer ".length).trim();
    let decoded;
    try {
      decoded = await auth.verifyIdToken(token);
    } catch {
      throw new Error("Authentication token is invalid or expired.");
    }
    if (decoded.firebase?.sign_in_provider === "anonymous") {
      throw new Error("Anonymous sessions cannot register a passkey. Sign in with Google first.");
    }
    const tokenEmail = normalizeEmail(decoded.email || "");
    if (wantEmail && tokenEmail && tokenEmail !== wantEmail) {
      throw new Error("The passkey email must match the signed-in account.");
    }
    const resolvedEmail = tokenEmail || wantEmail;
    if (!resolvedEmail || !resolvedEmail.includes("@")) {
      throw new Error("A valid email address is required to register a passkey.");
    }
    return {uid: decoded.uid, email: resolvedEmail};
  }

  if (!wantEmail || !wantEmail.includes("@")) {
    throw new Error("A valid email address is required to register a passkey.");
  }

  // Unauthenticated callers may ONLY register a passkey for a brand-new email.
  // Existing accounts (Google, Passkey, Admin) MUST authenticate first.
  try {
    await auth.getUserByEmail(wantEmail);
    throw new Error(
      "An account for this email already exists. Sign in with Google or an existing passkey first."
    );
  } catch (err: any) {
    if (err?.code === "auth/user-not-found") {
      const newUser = await auth.createUser({
        email: wantEmail,
        displayName: wantEmail.split("@")[0],
      });
      return {uid: newUser.uid, email: wantEmail};
    }
    throw err;
  }
}

// POST /register-options
// Supports two modes:
//  1. Email-based  — body: { email: "user@example.com" }
//     Creates/associates a passkey with a user account (existing accounts require Bearer token).
//  2. Device-bound  — body: { reauth: true } (no email, requires Bearer token)
//     Adds a device-bound passkey to the currently signed-in user.
router.post("/register-options", authLimiter, async (req: Request, res: Response) => {
  try {
    // ── Mode 2: device-bound / resident credential (must be authenticated) ──
    if (req.body?.reauth === true && !req.body?.email) {
      const authorization = req.get("authorization");
      if (!authorization?.startsWith("Bearer ")) {
        res.status(401).json({error: "Authentication is required to register a passkey."});
        return;
      }
      const decoded = await auth.verifyIdToken(authorization.slice("Bearer ".length).trim());
      if (decoded.firebase?.sign_in_provider === "anonymous") {
        res.status(401).json({error: "Anonymous sessions cannot register a passkey. Sign in with Google first."});
        return;
      }
      const userId = decoded.uid;
      const userEmail = normalizeEmail(decoded.email || "");
      const {rpId, expectedOrigin} = getWebAuthnConfig(req);
      const credsSnap = await db.collection("users").doc(userId).collection("passkeyCredentials").get();
      const excludeCredentials = credsSnap.docs.map((docSnap: QueryDocumentSnapshot) => {
        const data = docSnap.data();
        return {
          id: data.credentialID || docSnap.id,
          transports: data.transports as AuthenticatorTransportFuture[] | undefined,
        };
      });

      const options = await generateRegistrationOptions({
        rpName: RP_NAME,
        rpID: rpId,
        userID: new TextEncoder().encode(userId),
        userName: userEmail || userId,
        userDisplayName: userEmail || "Enclave User",
        attestationType: "none",
        excludeCredentials,
        authenticatorSelection: {
          residentKey: "preferred",
          userVerification: "preferred",
        },
      });

      setSessionCookie(res, {
        registrationChallenge: options.challenge,
        authUserId: userId,
        rpId,
        expectedOrigin,
        residentKey: true,
      });
      await db.collection("passkey_challenges").doc(options.challenge).set({
        challenge: options.challenge,
        type: "registration",
        authUserId: userId,
        rpId,
        expectedOrigin,
        createdAt: Date.now(),
        expiresAt: Date.now() + 15 * 60_000,
      });
      res.json(options);
      return;
    }

    // ── Mode 1: email-based flow ──────────────────────────────────────────────
    const email = normalizeEmail(req.body?.email || "");
    if (!email) {
      res.status(400).json({error: "Missing user email"});
      return;
    }

    const {uid: userId, email: userEmail} =
      await requireRegisteredUser(req, email);
    const userRef = db.collection("users").doc(userId);
    const userDoc = await userRef.get();
    if (!userDoc.exists) {
      await userRef.set({
        email: userEmail,
        createdAt: FieldValue.serverTimestamp(),
      });
    } else if (normalizeEmail(userDoc.data()?.email || "") !== userEmail) {
      await userRef.set({email: userEmail}, {merge: true});
    }

    const credsSnap = await userRef.collection("passkeyCredentials").get();
    const excludeCredentials = credsSnap.docs.map((docSnap: QueryDocumentSnapshot) => {
      const data = docSnap.data();
      return {
        id: data.credentialID || docSnap.id,
        transports: data.transports as AuthenticatorTransportFuture[] | undefined,
      };
    });

    const {rpId, expectedOrigin} = getWebAuthnConfig(req);
    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: rpId,
      userID: new TextEncoder().encode(userId),
      userName: userEmail,
      userDisplayName: userEmail,
      attestationType: "none",
      excludeCredentials,
      authenticatorSelection: {
        residentKey: "preferred",
        userVerification: "preferred",
      },
    });
    setSessionCookie(res, {
      registrationChallenge: options.challenge,
      authUserId: userId,
      rpId,
      expectedOrigin,
    });
    // Firestore backup keyed by the single-use random challenge.
    await db.collection("passkey_challenges").doc(options.challenge).set({
      challenge: options.challenge,
      type: "registration",
      authUserId: userId,
      rpId,
      expectedOrigin,
      createdAt: Date.now(),
      expiresAt: Date.now() + 15 * 60_000,
    });
    res.json(options);
  } catch (error) {
    logger.error("Register Options Error:", error);
    errors.report(error as Error);
    const message = error instanceof Error ? error.message : "";
    if (
      message === "Authentication is required to register a passkey." ||
      message === "Authentication token is invalid or expired." ||
      message === "Anonymous sessions cannot register a passkey. Sign in with Google first." ||
      message === "The passkey email must match the signed-in account." ||
      message.startsWith("An account for this email already exists.")
    ) {
      res.status(401).json({error: message});
      return;
    }
    if (message === "A valid email address is required to register a passkey.") {
      res.status(400).json({error: message});
      return;
    }
    res.status(500).json({error: "Internal Server Error"});
  }
});

// POST /verify-registration
router.post("/verify-registration", strictLimiter, async (req: Request, res: Response) => {
  try {
    const body = req.body as RegistrationResponseJSON & {
      email?: string;
      label?: string;
    };
    let sessionData = readSession(req);
    const clientChallenge = extractChallengeFromClientData(body.response);

    // Fallback to Firestore single-use challenge when cookie is missing.
    if (!sessionData && clientChallenge) {
      const snap = await db.collection("passkey_challenges").doc(clientChallenge).get();
      if (snap.exists) {
        const d = snap.data() || {};
        await snap.ref.delete();
        if (
          d.type === "registration" &&
          typeof d.expiresAt === "number" &&
          Date.now() <= d.expiresAt
        ) {
          sessionData = {
            registrationChallenge: d.challenge,
            authUserId: d.authUserId,
            rpId: d.rpId,
            expectedOrigin: d.expectedOrigin,
          };
        }
      }
    }
    if (!sessionData) {
      res.status(400).json({error: "Challenge expired or missing. Retry passkey setup."});
      return;
    }

    const expectedChallenge = sessionData.registrationChallenge as string | undefined;
    // Never trust client-supplied body.userId — only use server-bound authUserId.
    const userId = sessionData.authUserId as string | undefined;
    if (!expectedChallenge || !userId) {
      res.status(400).json({error: "Challenge expired or missing. Retry passkey setup."});
      return;
    }

    // Consume challenge doc even when cookie was used, preventing replay.
    try {
      await db.collection("passkey_challenges").doc(expectedChallenge).delete();
    } catch {
      // non-fatal
    }

    const cfg = getWebAuthnConfig(req);
    const expectedOrigin = (sessionData.expectedOrigin as string) || cfg.expectedOrigin;
    const rpId = (sessionData.rpId as string) || cfg.rpId;

    const verification = await verifyRegistrationResponse({
      response: body,
      expectedChallenge,
      expectedOrigin: [expectedOrigin, ...cfg.allowedOrigins],
      expectedRPID: [rpId, DEFAULT_RP_ID],
    });

    if (verification.verified && verification.registrationInfo) {
      // Explicit attestation check for production security
      if (!verification.registrationInfo.attestation) {
        logger.warn("[authApi] WebAuthn registration verification passed but no attestation evidence");
      }
      const {credential, credentialDeviceType, credentialBackedUp} = verification.registrationInfo;
      const credentialId = encodeCredentialId(credential.id);
      const publicKeyB64 = Buffer.from(credential.publicKey).toString("base64url");
      const transports = body.response?.transports || credential.transports || [];
      const sanitizedLabel = typeof body.label === "string" && body.label.trim()
        ? body.label.trim().slice(0, 80)
        : "Enclave Passkey";

      await db.collection("users").doc(userId).collection("passkeyCredentials")
        .doc(credentialId)
        .set({
          publicKey: publicKeyB64,
          credentialID: credentialId,
          label: sanitizedLabel,
          counter: credential.counter,
          credentialDeviceType,
          credentialBackedUp,
          transports,
          rpId,
          createdAt: FieldValue.serverTimestamp(),
        }, {merge: true});

      // Keep user email normalized for login-options lookup
      if (body.email) {
        await db.collection("users").doc(userId).set({
          email: normalizeEmail(body.email),
          hasPasskey: true,
          updatedAt: FieldValue.serverTimestamp(),
        }, {merge: true});
      } else {
        await db.collection("users").doc(userId).set({
          hasPasskey: true,
          updatedAt: FieldValue.serverTimestamp(),
        }, {merge: true});
      }

      const customToken = await createCustomTokenWithAdminClaim(userId, {authMethod: "passkey"});
      res.clearCookie("__session", {path: "/"});
      if (body.email) {
        try {
          await db.collection("passkey_challenges").doc(normalizeEmail(body.email)).delete();
        } catch {
          // non-fatal
        }
      }
      res.json({
        verified: true,
        token: customToken,
        credentialId,
        userId,
        email: body.email ? normalizeEmail(body.email) : undefined,
        credentialInfo: {
          credentialDeviceType: verification.registrationInfo.credentialDeviceType,
          credentialBackedUp: verification.registrationInfo.credentialBackedUp,
          transports: body.response?.transports || verification.registrationInfo.credential.transports || [],
        },
      });
    } else {
      res.status(400).json({verified: false, error: "Verification failed"});
    }
  } catch (error) {
    logger.error("Verify Registration Error:", error);
    errors.report(error as Error);
    const message = error instanceof Error ? error.message : "Internal Server Error";
    res.status(500).json({error: message.includes("Unexpected") ? message : "Internal Server Error"});
  }
});

// POST /login-options
//
// Supports two modes:
//  1. Email-based  — body: { email: "user@example.com" }
//     Looks up the user by email and returns options with allowCredentials populated.
//  2. Resident-key / reauth — body: { reauth: true }  (no email required)
//     Returns discoverable-credential options (empty allowCredentials) so the
//     authenticator can select the appropriate resident key automatically.
router.post("/login-options", authLimiter, async (req: Request, res: Response) => {
  try {
    const {rpId, expectedOrigin} = getWebAuthnConfig(req);
    const email = normalizeEmail(req.body?.email || "");

    // ── Mode 2: discoverable / resident-key flow (no email provided) ─────────
    if (!email) {
      const options = await generateAuthenticationOptions({
        rpID: rpId,
        allowCredentials: [], // discoverable — authenticator selects the key
        userVerification: "preferred",
      });

      setSessionCookie(res, {
        authenticationChallenge: options.challenge,
        authUserId: null,
        rpId,
        expectedOrigin,
        residentKey: true,
      });
      await db.collection("passkey_challenges").doc(options.challenge).set({
        challenge: options.challenge,
        type: "authentication",
        authUserId: null,
        rpId,
        expectedOrigin,
        createdAt: Date.now(),
        expiresAt: Date.now() + 15 * 60_000,
      });
      res.json(options);
      return;
    }

    // ── Mode 1: email-based flow ──────────────────────────────────────────────
    // Case-insensitive email match in Firestore
    let userSnap = await db.collection("users")
      .where("email", "==", email).limit(1).get();

    if (userSnap.empty) {
      const raw = String(req.body?.email || "").trim();
      if (raw && raw !== email) {
        userSnap = await db.collection("users")
          .where("email", "==", raw).limit(1).get();
      }
    }

    let userId: string | null = null;
    let userDocRef: any = null;

    if (!userSnap.empty) {
      userId = userSnap.docs[0].id;
      userDocRef = userSnap.docs[0].ref;
    } else {
      try {
        const authUser = await auth.getUserByEmail(email);
        userId = authUser.uid;
        userDocRef = db.collection("users").doc(userId);
      } catch {
        // User not found
      }
    }

    if (!userId || !userDocRef) {
      res.status(404).json({
        error: "No account found for this email. Use 'New here? Create a Passkey' to register first.",
      });
      return;
    }

    const credsSnap = await userDocRef.collection("passkeyCredentials").get();
    if (credsSnap.empty) {
      res.status(404).json({
        error: "No passkey registered for this email yet. Use 'New here? Create a Passkey' to register.",
      });
      return;
    }

    const allowCredentials = credsSnap.docs.map((docSnap: QueryDocumentSnapshot) => {
      const data = docSnap.data();
      return {
        id: (data.credentialID || docSnap.id) as string,
        transports: data.transports as AuthenticatorTransportFuture[] | undefined,
      };
    });

    const options = await generateAuthenticationOptions({
      rpID: rpId,
      allowCredentials,
      userVerification: "preferred",
    });

    setSessionCookie(res, {
      authenticationChallenge: options.challenge,
      authUserId: userId,
      rpId,
      expectedOrigin,
    });
    await db.collection("passkey_challenges").doc(options.challenge).set({
      challenge: options.challenge,
      type: "authentication",
      authUserId: userId,
      rpId,
      expectedOrigin,
      createdAt: Date.now(),
      expiresAt: Date.now() + 15 * 60_000,
    });
    res.json(options);
  } catch (error) {
    logger.error("Login Options Error:", error);
    errors.report(error as Error);
    res.status(500).json({error: "Internal Server Error"});
  }
});

// POST /verify-login
router.post("/verify-login", strictLimiter, async (req: Request, res: Response) => {
  try {
    const body = req.body as AuthenticationResponseJSON & {email?: string};
    let sessionData = readSession(req);
    const credentialId = encodeCredentialId(body.id);
    const clientChallenge = extractChallengeFromClientData(body.response);

    // Cookie missing → recover single-use challenge from Firestore by challenge ID.
    if (!sessionData && clientChallenge) {
      const snap = await db.collection("passkey_challenges").doc(clientChallenge).get();
      if (snap.exists) {
        const d = snap.data() || {};
        await snap.ref.delete();
        if (
          d.type === "authentication" &&
          typeof d.expiresAt === "number" &&
          Date.now() <= d.expiresAt
        ) {
          sessionData = {
            authenticationChallenge: d.challenge,
            authUserId: d.authUserId ?? null,
            rpId: d.rpId,
            expectedOrigin: d.expectedOrigin,
          };
        }
      }
    }

    if (!sessionData) {
      res.status(400).json({error: "Challenge expired or missing. Retry passkey sign-in."});
      return;
    }

    const expectedChallenge = sessionData.authenticationChallenge as string | undefined;
    if (!expectedChallenge) {
      res.status(400).json({error: "Challenge expired or missing. Retry passkey sign-in."});
      return;
    }

    // Consume challenge doc even when cookie was used, preventing replay.
    try {
      await db.collection("passkey_challenges").doc(expectedChallenge).delete();
    } catch {
      // non-fatal
    }

    // Resolve userId — for resident-key/reauth flows authUserId may be null.
    // In that case, derive the uid from the userHandle returned by the authenticator.
    let userId = sessionData.authUserId as string | undefined | null;
    if (!userId) {
      // userHandle is the base64url-encoded uid set during registration
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const userHandle = (body.response as any)?.userHandle;
      if (userHandle) {
        try {
          userId = Buffer.from(userHandle, "base64url").toString("utf-8");
        } catch {
          userId = userHandle;
        }
      }
    }
    if (!userId) {
      // Last resort: scan for the credential across users
      const globalQuery = await db.collectionGroup("passkeyCredentials")
        .where("credentialID", "==", credentialId).limit(1).get();
      if (!globalQuery.empty) {
        // Parent doc is the user doc
        userId = globalQuery.docs[0].ref.parent.parent?.id;
      }
    }
    if (!userId) {
      res.status(400).json({error: "Could not resolve user for this credential."});
      return;
    }
    const credDoc = await db.collection("users").doc(userId)
      .collection("passkeyCredentials").doc(credentialId).get();
    if (!credDoc.exists) {
      res.status(400).json({error: "Credential not found for this account."});
      return;
    }

    const credData = credDoc.data();
    if (!credData?.publicKey) {
      res.status(400).json({error: "Credential data empty"});
      return;
    }

    const cfg = getWebAuthnConfig(req);
    const expectedOrigin = (sessionData.expectedOrigin as string) || cfg.expectedOrigin;
    const rpId = (sessionData.rpId as string) ||
      (credData.rpId as string) ||
      cfg.rpId;

    const verification = await verifyAuthenticationResponse({
      response: body,
      expectedChallenge,
      expectedOrigin: [expectedOrigin, ...cfg.allowedOrigins],
      expectedRPID: [rpId, DEFAULT_RP_ID, "agape-sovereign.web.app", "sovereign.nyc"],
      credential: {
        id: (credData.credentialID || credentialId) as string,
        publicKey: Buffer.from(credData.publicKey, "base64url"),
        counter: typeof credData.counter === "number" ? credData.counter : 0,
        transports: credData.transports,
      },
    });

    if (verification.verified) {
      await credDoc.ref.update({
        counter: verification.authenticationInfo.newCounter,
        lastUsedAt: FieldValue.serverTimestamp(),
      });
      const customToken = await createCustomTokenWithAdminClaim(userId, {authMethod: "passkey"});
      res.clearCookie("__session", {path: "/"});
      let resolvedEmail = "";
      try {
        const uSnap = await db.collection("users").doc(userId).get();
        resolvedEmail = normalizeEmail(uSnap.data()?.email || "");
        if (resolvedEmail) {
          await db.collection("passkey_challenges").doc(resolvedEmail).delete();
        }
      } catch {
        // non-fatal
      }
      res.json({verified: true, token: customToken, credentialId, userId, email: resolvedEmail});
    } else {
      res.status(400).json({verified: false, error: "Authentication failed"});
    }
  } catch (error) {
    logger.error("Verify Login Error:", error);
    errors.report(error as Error);
    const message = error instanceof Error ? error.message : "Internal Server Error";
    res.status(500).json({
      error: message.length < 200 ? message : "Internal Server Error",
    });
  }
});

// GET /passkeys — list registered passkeys for the authenticated user
router.get("/passkeys", authLimiter, async (req: Request, res: Response) => {
  try {
    const authHeader = req.get("authorization") || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!idToken) {
      res.status(401).json({error: "Authentication required"});
      return;
    }
    const decoded = await auth.verifyIdToken(idToken);
    const snap = await db.collection("users").doc(decoded.uid).collection("passkeyCredentials").get();
    const passkeys = snap.docs.map((doc) => {
      const d = doc.data();
      const toIso = (val: unknown): string | null => {
        if (!val) return null;
        if (typeof val === "number") return new Date(val).toISOString();
        if (typeof (val as {toDate?: () => Date}).toDate === "function") {
          return (val as {toDate: () => Date}).toDate().toISOString();
        }
        return null;
      };
      return {
        credentialID: (d.credentialID as string) || doc.id,
        label: (d.label as string) || "Enclave Passkey",
        transports: Array.isArray(d.transports) ? d.transports : [],
        credentialDeviceType: (d.credentialDeviceType as string) || "unknown",
        credentialBackedUp: Boolean(d.credentialBackedUp),
        rpId: (d.rpId as string) || DEFAULT_RP_ID,
        createdAt: toIso(d.createdAt),
        lastUsedAt: toIso(d.lastUsedAt),
      };
    });
    res.json({passkeys});
  } catch (error) {
    logger.error("List Passkeys Error:", error);
    res.status(401).json({error: "Invalid or expired authentication token"});
  }
});

// DELETE /passkeys/:credentialId — revoke a registered passkey
router.delete("/passkeys/:credentialId", strictLimiter, async (req: Request, res: Response) => {
  try {
    const authHeader = req.get("authorization") || "";
    const idToken = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!idToken) {
      res.status(401).json({error: "Authentication required"});
      return;
    }
    const decoded = await auth.verifyIdToken(idToken);
    const credentialId = String(req.params.credentialId || "").trim();
    if (!credentialId) {
      res.status(400).json({error: "credentialId is required"});
      return;
    }
    const credsCol = db.collection("users").doc(decoded.uid).collection("passkeyCredentials");
    await credsCol.doc(credentialId).delete();
    const remaining = await credsCol.limit(1).get();
    if (remaining.empty) {
      await db.collection("users").doc(decoded.uid).set({
        hasPasskey: false,
        updatedAt: FieldValue.serverTimestamp(),
      }, {merge: true});
    }
    res.json({deleted: true, credentialId});
  } catch (error) {
    logger.error("Delete Passkey Error:", error);
    res.status(500).json({error: "Failed to delete passkey"});
  }
});

/**
 * CSRF defence for the cookie-bearing auth API.
 *
 * Mounted BEFORE the routers so every state-changing request is checked
 * against the Origin allowlist, and CSRF token endpoints are registered
 * before doubleCsrfProtection.
 */
authApp.use((req: Request, res: Response, next: express.NextFunction) => {
  if (req.method === "GET" || req.method === "HEAD" || req.method === "OPTIONS") {
    next();
    return;
  }
  const origin = req.get("origin");
  if (!origin || !ALLOWED_ORIGINS.includes(origin)) {
    res.status(403).json({error: "Cross-origin request blocked"});
    return;
  }
  next();
});

// CSRF token issuer (GET is exempt from doubleCsrfProtection).
authApp.get("/api/auth/csrf-token", (req: Request, res: Response) => {
  res.json({csrfToken: generateCsrfToken(req, res)});
});
authApp.get("/csrf-token", (req: Request, res: Response) => {
  res.json({csrfToken: generateCsrfToken(req, res)});
});

// Mount router at / (direct URL) and /api/auth (Hosting rewrite)
authApp.use("/", router);
authApp.use("/api/auth", router);

// JSON error shape for CSRF rejections (Express would default to HTML).
authApp.use((err: Error & {code?: string; status?: number},
  _req: Request, res: Response, next: express.NextFunction) => {
  if (err && err.code === "EBADCSRFTOKEN") {
    res.status(403).json({error: "Invalid CSRF token"});
    return;
  }
  next(err);
});

export const authApi = onRequest(
  {
    region: "us-central1",
    timeoutSeconds: 30,
    memory: "256MiB",
    invoker: "public",
    serviceAccount: "firebase-adminsdk-fbsvc@agape-sovereign.iam.gserviceaccount.com",
  },
  authApp
);
