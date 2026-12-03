import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

const root = resolve(__dirname, '..');

describe('Authentication & Firestore Security Invariants', () => {
  it('exports authApi and architectApi from functions/src/index.ts', () => {
    const indexSrc = readFileSync(resolve(root, 'functions/src/index.ts'), 'utf8');
    expect(indexSrc).toMatch(/export\s*\{[^}]*authApi[^}]*\}\s*from\s*["']\.\/auth["']/);
    expect(indexSrc).toMatch(/export\s*\{[^}]*architectApi[^}]*\}\s*from\s*["']\.\/architect-ai["']/);
  });

  it('enforces least-privilege Firestore rules (no blanket auth read/write)', () => {
    const rules = readFileSync(resolve(root, 'firestore.rules'), 'utf8');
    expect(rules).not.toMatch(/allow read, write: if request\.auth != null;/);
    expect(rules).toMatch(/match \/\{document=\*\*\}\s*\{\s*allow read, write: if false;/);
    expect(rules).toMatch(/match \/passkey_challenges\/\{challengeId\}/);
    expect(rules).toMatch(/match \/enclave\/\{docId\}/);
  });

  it('prevents unauthenticated passkey registration onto existing accounts and unsigned session cookies', () => {
    const authSrc = readFileSync(resolve(root, 'functions/src/auth.ts'), 'utf8');
    // Must not fall back to unsigned cookies
    expect(authSrc).not.toMatch(/req\.signedCookies\?\.\["__session"\]\s*\?\?\s*req\.cookies/);
    // Must not trust client-supplied body.userId in verify-registration
    expect(authSrc).not.toMatch(/sessionData\.authUserId.*\|\|\s*body\.userId/);
    // Must reject existing accounts when unauthenticated
    expect(authSrc).toMatch(/An account for this email already exists/);
    // Must reject anonymous sessions from registering passkeys
    expect(authSrc).toMatch(/sign_in_provider === "anonymous"/);
    // Must put admin claim at top level of custom token claims, not nested under customClaims
    expect(authSrc).not.toMatch(/customClaims:\s*tokenClaims/);
  });

  it('requires verified Firebase custom-token sign-in and server admin claims on the frontend', () => {
    const ctxSrc = readFileSync(resolve(root, 'frontend/context/SovereignContext.tsx'), 'utf8');
    expect(ctxSrc).not.toMatch(/ADMIN_EMAILS/);
    expect(ctxSrc).not.toMatch(/PASSKEY_SESSION_KEY/);
    expect(ctxSrc).toMatch(/getIdTokenResult\(\)/);
    expect(ctxSrc).toMatch(/claims\?\.admin === true/);
  });

  it('does not use hardcoded global wrapping keys for new DEK passkey wraps', () => {
    const vaultSrc = readFileSync(resolve(root, 'frontend/services/sha256Vault.ts'), 'utf8');
    expect(vaultSrc).toMatch(/getOrCreateDeviceWrappingKey/);
    expect(vaultSrc).toMatch(/v:\s*2/);
  });
});
