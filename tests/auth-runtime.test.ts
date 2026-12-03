import { describe, it, expect, beforeAll, afterAll, beforeEach, vi } from 'vitest';
import http from 'node:http';
import type { AddressInfo } from 'node:net';

// ── In-memory Firestore & Firebase Auth mocks for real HTTP integration testing ──
const store = new Map<string, Record<string, any>>();
const usersByEmail = new Map<string, { uid: string; email: string; customClaims?: Record<string, any> }>();
const usersByUid = new Map<string, { uid: string; email: string; customClaims?: Record<string, any> }>();
const tokens = new Map<string, { uid: string; email?: string; firebase?: { sign_in_provider?: string } }>();
const customTokensCreated: Array<{ uid: string; claims: Record<string, any> }> = [];

function makeDocRef(path: string): any {
  return {
    id: path.split('/').pop()!,
    path,
    parent: {
      parent: path.split('/').length >= 4
        ? makeDocRef(path.split('/').slice(0, -2).join('/'))
        : null,
    },
    async get() {
      const data = store.get(path);
      return {
        id: path.split('/').pop()!,
        exists: data !== undefined,
        ref: makeDocRef(path),
        data: () => (data ? { ...data } : undefined),
      };
    },
    async set(data: Record<string, any>, opts?: { merge?: boolean }) {
      if (opts?.merge && store.has(path)) {
        store.set(path, { ...store.get(path), ...data });
      } else {
        store.set(path, { ...data });
      }
    },
    async update(data: Record<string, any>) {
      const prev = store.get(path) || {};
      store.set(path, { ...prev, ...data });
    },
    async delete() {
      store.delete(path);
    },
    collection(sub: string) {
      return makeColRef(`${path}/${sub}`);
    },
  };
}

function makeColRef(prefix: string): any {
  const listDocs = () => {
    const depth = prefix.split('/').length + 1;
    const docs: any[] = [];
    for (const [k, v] of store.entries()) {
      if (k.startsWith(prefix + '/') && k.split('/').length === depth) {
        docs.push({
          id: k.split('/').pop()!,
          exists: true,
          ref: makeDocRef(k),
          data: () => ({ ...v }),
        });
      }
    }
    return docs;
  };
  return {
    doc(id: string) {
      return makeDocRef(`${prefix}/${id}`);
    },
    async get() {
      const docs = listDocs();
      return { empty: docs.length === 0, docs };
    },
    limit(n: number) {
      return {
        async get() {
          const docs = listDocs().slice(0, n);
          return { empty: docs.length === 0, docs };
        },
      };
    },
    where(field: string, _op: string, val: any) {
      return {
        limit(n: number) {
          return {
            async get() {
              const docs = listDocs().filter((d) => d.data()[field] === val).slice(0, n);
              return { empty: docs.length === 0, docs };
            },
          };
        },
      };
    },
  };
}

const appMock = () => ({
  initializeApp: vi.fn(),
  getApps: vi.fn(() => [{ name: '[DEFAULT]' }]),
});
vi.mock('firebase-admin/app', appMock);
vi.mock('../functions/node_modules/firebase-admin/lib/app/index.js', appMock);

const firestoreMock = () => ({
  getFirestore: vi.fn(() => ({
    collection: (name: string) => makeColRef(name),
    collectionGroup: (sub: string) => ({
      where(field: string, _op: string, val: any) {
        return {
          limit(n: number) {
            return {
              async get() {
                const docs: any[] = [];
                for (const [k, v] of store.entries()) {
                  const parts = k.split('/');
                  if (parts.length >= 4 && parts[parts.length - 2] === sub && v[field] === val) {
                    docs.push({
                      id: parts[parts.length - 1],
                      exists: true,
                      ref: makeDocRef(k),
                      data: () => ({ ...v }),
                    });
                  }
                }
                return { empty: docs.length === 0, docs: docs.slice(0, n) };
              },
            };
          },
        };
      },
    }),
  })),
  FieldValue: {
    serverTimestamp: vi.fn(() => new Date().toISOString()),
  },
});
vi.mock('firebase-admin/firestore', firestoreMock);
vi.mock('../functions/node_modules/firebase-admin/lib/firestore/index.js', firestoreMock);

const authMock = () => ({
  getAuth: vi.fn(() => ({
    async verifyIdToken(token: string) {
      const decoded = tokens.get(token);
      if (!decoded) throw new Error('Invalid token');
      return decoded;
    },
    async getUserByEmail(email: string) {
      const u = usersByEmail.get(email.toLowerCase());
      if (!u) {
        const err: any = new Error('User not found');
        err.code = 'auth/user-not-found';
        throw err;
      }
      return u;
    },
    async createUser({ email }: { email: string }) {
      const uid = `uid-${Math.random().toString(36).slice(2, 10)}`;
      const u = { uid, email: email.toLowerCase(), customClaims: {} };
      usersByEmail.set(u.email, u);
      usersByUid.set(uid, u);
      return u;
    },
    async getUser(uid: string) {
      return usersByUid.get(uid) || { uid, email: '', customClaims: {} };
    },
    async createCustomToken(uid: string, claims: Record<string, any>) {
      customTokensCreated.push({ uid, claims });
      return `custom-token::${uid}::${JSON.stringify(claims)}`;
    },
  })),
});
vi.mock('firebase-admin/auth', authMock);
vi.mock('../functions/node_modules/firebase-admin/lib/auth/index.js', authMock);

const appCheckMock = () => ({
  getAppCheck: vi.fn(() => ({ verifyToken: vi.fn() })),
});
vi.mock('firebase-admin/app-check', appCheckMock);
vi.mock('../functions/node_modules/firebase-admin/lib/app-check/index.js', appCheckMock);

const errorReportingMock = () => ({
  ErrorReporting: vi.fn().mockImplementation(function (this: any) {
    this.report = vi.fn();
  }),
});
vi.mock('@google-cloud/error-reporting', errorReportingMock);
vi.mock('../functions/node_modules/@google-cloud/error-reporting/build/src/index.js', errorReportingMock);

// Import after mocks
import { authApp, createCustomTokenWithAdminClaim } from '../functions/src/auth';
import {
  generateDEK,
  generateRecoveryCode,
  wrapDEKWithRecoveryCode,
  unwrapDEKFromRecoveryCode,
  sealEntry,
  verifyEntryHash,
  sovereignIdFor,
} from '../frontend/services/sha256Vault';

describe('Runtime Auth Protocol & Security Verification', () => {
  let server: http.Server;
  let baseUrl: string;
  const ORIGIN = 'http://localhost:5173';

  beforeAll(async () => {
    server = http.createServer(authApp);
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const port = (server.address() as AddressInfo).port;
    baseUrl = `http://127.0.0.1:${port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  });

  beforeEach(() => {
    store.clear();
    usersByEmail.clear();
    usersByUid.clear();
    tokens.clear();
    customTokensCreated.length = 0;

    // Seed an existing victim/admin user and an attacker user
    const victim = { uid: 'victim-uid', email: 'victim@sovereign.nyc', customClaims: { admin: true } };
    usersByEmail.set(victim.email, victim);
    usersByUid.set(victim.uid, victim);
    store.set('users/victim-uid', { email: victim.email, admin: true });

    const attacker = { uid: 'attacker-uid', email: 'attacker@sovereign.nyc', customClaims: {} };
    usersByEmail.set(attacker.email, attacker);
    usersByUid.set(attacker.uid, attacker);
    tokens.set('attacker-token', {
      uid: 'attacker-uid',
      email: 'attacker@sovereign.nyc',
      firebase: { sign_in_provider: 'google.com' },
    });
    tokens.set('anon-token', {
      uid: 'anon-uid',
      firebase: { sign_in_provider: 'anonymous' },
    });
    tokens.set('victim-token', {
      uid: 'victim-uid',
      email: 'victim@sovereign.nyc',
      firebase: { sign_in_provider: 'google.com' },
    });
  });

  async function fetchCsrf() {
    const res = await fetch(`${baseUrl}/api/auth/csrf-token`, {
      headers: { Origin: ORIGIN, 'User-Agent': 'vitest' },
    });
    expect(res.status).toBe(200);
    const data = (await res.json()) as { csrfToken: string };
    const setCookies = res.headers.getSetCookie?.() ?? [res.headers.get('set-cookie') || ''];
    const cookieHeader = setCookies.map((c) => c.split(';')[0]).filter(Boolean).join('; ');
    return { csrfToken: data.csrfToken, cookieHeader };
  }

  it('enforces Bearer token auth on GET /passkeys', async () => {
    const unauth = await fetch(`${baseUrl}/api/auth/passkeys`, {
      headers: { Origin: ORIGIN, 'User-Agent': 'vitest' },
    });
    expect(unauth.status).toBe(401);

    store.set('users/victim-uid/passkeyCredentials/cred-abc', {
      credentialID: 'cred-abc',
      label: 'MacBook Touch ID',
      transports: ['internal'],
    });
    const authed = await fetch(`${baseUrl}/api/auth/passkeys`, {
      headers: {
        Origin: ORIGIN,
        Authorization: 'Bearer victim-token',
        'User-Agent': 'vitest',
      },
    });
    expect(authed.status).toBe(200);
    const data = (await authed.json()) as { passkeys: Array<{ credentialID: string }> };
    expect(data.passkeys).toHaveLength(1);
    expect(data.passkeys[0].credentialID).toBe('cred-abc');
  });

  it('blocks state-changing requests from untrusted or missing Origin', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example.com',
        'Content-Type': 'application/json',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ email: 'new@sovereign.nyc' }),
    });
    expect(res.status).toBe(403);
  });

  it('blocks state-changing requests without a valid CSRF token', async () => {
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ email: 'new@sovereign.nyc' }),
    });
    expect(res.status).toBe(403);
  });

  it('blocks unauthenticated passkey registration onto an existing account (account takeover)', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ email: 'victim@sovereign.nyc' }),
    });
    expect(res.status).toBe(401);
  });

  it('blocks unauthenticated reauth:true passkey registration', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ reauth: true }),
    });
    expect(res.status).toBe(401);
  });

  it('blocks cross-account passkey registration even with a valid Bearer token', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        Authorization: 'Bearer attacker-token',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ email: 'victim@sovereign.nyc' }),
    });
    expect(res.status).toBe(401);
  });

  it('blocks anonymous sessions from registering passkeys', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        Authorization: 'Bearer anon-token',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ email: 'anon@sovereign.nyc' }),
    });
    expect(res.status).toBe(401);
  });

  it('allows brand-new email passkey registration and stores single-use challenge', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const res = await fetch(`${baseUrl}/api/auth/register-options`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ email: 'brandnew@sovereign.nyc' }),
    });
    expect(res.status).toBe(200);
    const options = (await res.json()) as { challenge: string };
    expect(typeof options.challenge).toBe('string');
    expect(store.has(`passkey_challenges/${options.challenge}`)).toBe(true);
  });

  it('rejects unsigned __session cookies on verify-registration', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const forgedSession = encodeURIComponent(
      JSON.stringify({ registrationChallenge: 'fake-chal', authUserId: 'victim-uid' })
    );
    const res = await fetch(`${baseUrl}/api/auth/verify-registration`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'x-csrf-token': csrfToken,
        Cookie: `${cookieHeader}; __session=${forgedSession}`,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ id: 'cred-1', response: {} }),
    });
    expect(res.status).toBe(400);
    const body = (await res.json()) as { error: string };
    expect(body.error).toMatch(/Challenge expired or missing/);
  });

  it('rejects expired Firestore challenges on verify-login and deletes them', async () => {
    const { csrfToken, cookieHeader } = await fetchCsrf();
    const challenge = 'expired-challenge-1234567890';
    store.set(`passkey_challenges/${challenge}`, {
      challenge,
      type: 'authentication',
      authUserId: 'victim-uid',
      expiresAt: Date.now() - 10_000,
    });
    const clientDataJSON = Buffer.from(JSON.stringify({ challenge })).toString('base64url');
    const res = await fetch(`${baseUrl}/api/auth/verify-login`, {
      method: 'POST',
      headers: {
        Origin: ORIGIN,
        'Content-Type': 'application/json',
        'x-csrf-token': csrfToken,
        Cookie: cookieHeader,
        'User-Agent': 'vitest',
      },
      body: JSON.stringify({ id: 'cred-1', response: { clientDataJSON } }),
    });
    expect(res.status).toBe(400);
    expect(store.has(`passkey_challenges/${challenge}`)).toBe(false);
  });

  it('issues top-level admin claim only for admins in createCustomTokenWithAdminClaim', async () => {
    await createCustomTokenWithAdminClaim('victim-uid');
    await createCustomTokenWithAdminClaim('attacker-uid');
    expect(customTokensCreated[0].claims).toEqual({ authMethod: 'passkey', admin: true });
    expect(customTokensCreated[1].claims).toEqual({ authMethod: 'passkey' });
  });

  it('verifies zero-knowledge AES-256-GCM DEK wrapping, sealing, and tamper rejection', async () => {
    const dek = await generateDEK();
    const recoveryCode = generateRecoveryCode();
    const wrongCode = generateRecoveryCode();

    const wrapped = await wrapDEKWithRecoveryCode(dek, recoveryCode);
    const unwrapped = await unwrapDEKFromRecoveryCode(recoveryCode, wrapped);

    // Wrong recovery code must fail AES-GCM authentication tag verification
    await expect(unwrapDEKFromRecoveryCode(wrongCode, wrapped)).rejects.toThrow();

    const entry = { email: 'user@sovereign.nyc', domain: 'sovereign.nyc' };
    const sealed = await sealEntry('victim-uid', 'V-01', entry, unwrapped);
    expect(await verifyEntryHash('V-01', entry, sealed.sha256Id)).toBe(true);
    expect(await verifyEntryHash('V-01', { email: 'tampered@evil.com', domain: 'sovereign.nyc' }, sealed.sha256Id)).toBe(false);

    const id1 = await sovereignIdFor('uid-1', 'User@Sovereign.nyc', 'PASSKEY');
    const id2 = await sovereignIdFor('uid-1', 'user@sovereign.nyc', 'PASSKEY');
    expect(id1).toBe(id2);
    expect(id1).toMatch(/^[a-f0-9]{64}$/);
  });
});
