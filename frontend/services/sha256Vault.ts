/**
 * SHA-256 Vault — zero-knowledge sealing for every identity vector.
 *
 * Real cryptography (Web Crypto), nothing simulated:
 *  - Every module entry is SHA-256 hashed on-device. The hash is the
 *    entry's public "SHA-256 ID" shown lit-up across the whole app.
 *  - The plaintext entry is AES-256-GCM encrypted on-device with a key
 *    derived (PBKDF2-SHA256, 150k iterations) from the user's uid and a
 *    per-user random salt kept only in this browser.
 *  - Only { sha256Id, ciphertext, iv, receipt metadata } ever leave the
 *    device (Firestore `users/{uid}/receipts`). Plaintext never does.
 *
 * Honest limit: SHA-256 is a one-way hash, not encryption by itself —
 * that is why entries get BOTH a SHA-256 ID (integrity/identity) and
 * AES-GCM encryption (confidentiality).
 */

export async function sha256Hex(data: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(data));
  return Array.from(new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/** Session Sovereign ID — the lit-up SHA-256 identity for this user. */
export function sovereignIdFor(uid: string, email: string, method: string): Promise<string> {
  return sha256Hex(`agape-sovereign::${uid}::${email.toLowerCase()}::${method}`);
}

function b64(bytes: Uint8Array): string {
  let s = '';
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s);
}

function saltFor(uid: string): Uint8Array<ArrayBuffer> {
  const key = `agape-vault-salt::${uid}`;
  const existing = localStorage.getItem(key);
  if (existing) return new Uint8Array(Uint8Array.from(atob(existing), (c) => c.charCodeAt(0)));
  const salt = crypto.getRandomValues(new Uint8Array(16));
  localStorage.setItem(key, b64(salt));
  return salt;
}

/**
 * PBKDF2 floor. New wraps must use at least this many iterations; older wraps
 * (v1) are still readable at their historical 100k so upgrades never strand a
 * user's sealed data.
 */
const MIN_PBKDF2_ITERATIONS = 210_000;
const LEGACY_RECOVERY_ITERATIONS = 100_000;
const LEGACY_RECOVERY_SALT = new TextEncoder().encode('agape-dek-recovery-salt');

async function vaultKey(uid: string): Promise<CryptoKey> {
  const material = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(`agape-sovereign-vault::${uid}`),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: saltFor(uid), iterations: MIN_PBKDF2_ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export interface SealedEntry {
  /** SHA-256 of the canonical plaintext — the public, lit-up ID. */
  sha256Id: string;
  /** AES-256-GCM ciphertext (base64). Plaintext never leaves the device. */
  ciphertext: string;
  iv: string;
  sealedAt: string;
}

/** Hash + encrypt one module entry. Values are canonicalised first. */
export async function generateDEK(): Promise<CryptoKey> {
  return crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    true,
    ['encrypt', 'decrypt'],
  );
}

export async function sealEntry(
  uid: string,
  moduleId: string,
  values: Record<string, string>,
  dek: CryptoKey,
): Promise<SealedEntry> {
  const canonical = JSON.stringify(
    Object.fromEntries(Object.entries(values).sort(([a], [b]) => a.localeCompare(b))),
  );
  const sha256Id = await sha256Hex(`${moduleId}::${canonical}`);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    dek,
    new TextEncoder().encode(canonical),
  );
  return {
    sha256Id,
    ciphertext: b64(new Uint8Array(cipher)),
    iv: b64(iv),
    sealedAt: new Date().toISOString(),
  };
}

/** Re-hash plaintext and compare — proves an entry matches its SHA-256 ID. */
export async function verifyEntryHash(
  moduleId: string,
  values: Record<string, string>,
  expectedSha256Id: string,
): Promise<boolean> {
  const canonical = JSON.stringify(
    Object.fromEntries(Object.entries(values).sort(([a], [b]) => a.localeCompare(b))),
  );
  return (await sha256Hex(`${moduleId}::${canonical}`)) === expectedSha256Id;
}

/** Short display form: ABCD1234…WXYZ (full hash stays one click away). */
export function shortHash(hash: string): string {
  return hash.length > 16 ? `${hash.slice(0, 8)}…${hash.slice(-6)}`.toUpperCase() : hash.toUpperCase();
}

/**
 * Envelope Encryption — "two padlocks" model (client-side only).
 * DEK (Data Encryption Key) encrypts the DIFF module data.
 * Two independent wraps:
 *   1. Device/Passkey wrap (v2): DEK wrapped by a per-user, non-extractable
 *      AES-GCM-256 CryptoKey held locally in IndexedDB (never leaves the device,
 *      never stored in Firestore). Legacy v1 wraps remain readable for migration.
 *   2. Recovery code wrap: DEK wrapped via one-time 120-bit plaintext Recovery Code.
 * Server never sees the naked DEK, device wrapping key, or recovery code.
 */

const KEYSTORE_DB = 'agape-sovereign-keystore';
const KEYSTORE_STORE = 'deviceKeys';

async function openKeystoreDB(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(KEYSTORE_DB, 1);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(KEYSTORE_STORE)) {
        db.createObjectStore(KEYSTORE_STORE);
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function getOrCreateDeviceWrappingKey(uid: string): Promise<CryptoKey> {
  const keyId = `device-wrap::${uid}`;
  const db = await openKeystoreDB();
  const existing = await new Promise<CryptoKey | undefined>((resolve, reject) => {
    const tx = db.transaction(KEYSTORE_STORE, 'readonly');
    const req = tx.objectStore(KEYSTORE_STORE).get(keyId);
    req.onsuccess = () => resolve(req.result as CryptoKey | undefined);
    req.onerror = () => reject(req.error);
  });
  if (existing) return existing;

  // Non-extractable AES-GCM key: raw key material can never be exported from WebCrypto.
  const newKey = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
  await new Promise<void>((resolve, reject) => {
    const tx = db.transaction(KEYSTORE_STORE, 'readwrite');
    const req = tx.objectStore(KEYSTORE_STORE).put(newKey, keyId);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
  return newKey;
}

export interface EnvelopeKeys {
  /** DEK wrapped by passkey (base64 JSON: {iv, data}) */
  passkeyWrap: string;
  /** DEK wrapped by recovery code (base64 JSON: {iv, data}) */
  recoveryCodeWrap: string;
}

/** Generate a random 120-bit recovery code (15 bytes) for envelope unwrapping. */
export function generateRecoveryCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(15));
  return b64(bytes);
}

/** Wrap DEK with the per-user non-extractable device key (v2). */
export async function wrapDEKWithPasskey(dek: CryptoKey, uid = 'default'): Promise<string> {
  const wrappingKey = await getOrCreateDeviceWrappingKey(uid);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrappingKey,
    await crypto.subtle.exportKey('raw', dek),
  );
  return btoa(JSON.stringify({ v: 2, iv: b64(iv), data: b64(new Uint8Array(encrypted)) }));
}

/** Wrap DEK with recovery code-derived key (PBKDF2, v2: per-wrap random salt). */
export async function wrapDEKWithRecoveryCode(dek: CryptoKey, recoveryCodeB64: string): Promise<string> {
  const codeBytes = atob(recoveryCodeB64).split('').map(c => c.charCodeAt(0));
  const codeKey = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(codeBytes),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const wrappedKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: MIN_PBKDF2_ITERATIONS, hash: 'SHA-256' },
    codeKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    wrappedKey,
    await crypto.subtle.exportKey('raw', dek)
  );
  return btoa(JSON.stringify({ v: 2, iv: b64(iv), data: b64(new Uint8Array(encrypted)), salt: b64(salt) }));
}

/** Unwrap DEK from device/passkey wrap (v2 device key, with legacy v1 fallback). */
export async function unwrapDEKFromPasskey(passkeyWrapB64: string, uid = 'default'): Promise<CryptoKey> {
  const wrap = JSON.parse(atob(passkeyWrapB64)) as { v?: number; iv: string; data: string };
  const encrypted = new Uint8Array(atob(wrap.data).split('').map(c => c.charCodeAt(0)));
  const iv = new Uint8Array(atob(wrap.iv).split('').map(c => c.charCodeAt(0)));

  let unwrappingKey: CryptoKey;
  if (wrap.v === 2) {
    unwrappingKey = await getOrCreateDeviceWrappingKey(uid);
  } else {
    const material = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode('agape-dek-master-key'),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    unwrappingKey = await crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: new TextEncoder().encode('agape-dek-passkey-salt'), iterations: 150_000, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  }

  const dekRaw = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    unwrappingKey,
    encrypted
  );
  return crypto.subtle.importKey(
    'raw',
    dekRaw,
    'AES-GCM',
    false,
    ['encrypt', 'decrypt']
  );
}

/** Unwrap DEK from recovery code wrap (called when user presents recovery code). */
export async function unwrapDEKFromRecoveryCode(recoveryCodeB64: string, recoveryCodeWrapB64: string): Promise<CryptoKey> {
  const wrap = JSON.parse(atob(recoveryCodeWrapB64)) as {
    v?: number;
    iv: string;
    data: string;
    salt?: string;
  };
  const encrypted = new Uint8Array(atob(wrap.data).split('').map(c => c.charCodeAt(0)));
  const iv = new Uint8Array(atob(wrap.iv).split('').map(c => c.charCodeAt(0)));

  // v2 wraps carry their own random salt; legacy (v1) wraps used a constant.
  const isV2 = wrap.v === 2 && typeof wrap.salt === 'string';
  const salt = isV2
    ? new Uint8Array(atob(wrap.salt!).split('').map(c => c.charCodeAt(0)))
    : LEGACY_RECOVERY_SALT;
  const iterations = isV2 ? MIN_PBKDF2_ITERATIONS : LEGACY_RECOVERY_ITERATIONS;

  const codeBytes = atob(recoveryCodeB64).split('').map(c => c.charCodeAt(0));
  const codeKey = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(codeBytes),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const recoveredKey = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
    codeKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const dekRaw = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv },
    recoveredKey,
    encrypted
  );
  return crypto.subtle.importKey(
    'raw',
    dekRaw,
    'AES-GCM',
    false,
    ['encrypt', 'decrypt']
  );
}
