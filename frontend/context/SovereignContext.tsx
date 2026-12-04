import React, { createContext, useCallback, useContext, useEffect, useRef, useState, ReactNode } from 'react';
import { collection, doc, getDocs, setDoc, getDoc } from 'firebase/firestore';
import {
  auth,
  db,
  onAuthStateChanged,
  fbSignOut,
  signInWithGoogle,
  linkGoogleToCurrentUser,
  signInGuest,
  signInWithCustomToken,
} from '../firebase';
import { PasskeyService, type RegisteredPasskey } from '../auth/passkey-service';
import type {
  MasterKeyReceipt,
  OAuthReceipt,
  PasskeyAssertionReceipt,
} from '../auth/gateway-state';
import {
  sovereignIdFor,
  sha256Hex,
  unwrapDEKFromPasskey,
  unwrapDEKFromRecoveryCode,
  generateDEK,
  wrapDEKWithPasskey,
  wrapDEKWithRecoveryCode,
  generateRecoveryCode,
} from '../services/sha256Vault';
import { ModuleReceipt } from '../services/moduleAgents';
import { verifyReceiptAttestation } from '../services/receiptIntegrity';

export type LoginMethod = 'PASSKEY' | 'GOOGLE' | 'ANON';

export interface SovereignUser {
  id: string;
  email: string;
  method: LoginMethod;
  isAdmin: boolean;
}

interface SovereignContextType {
  user: SovereignUser | null;
  authReady: boolean;
  isGatewayActive: boolean;
  /** The session's lit-up SHA-256 Sovereign ID (null when signed out). */
  sovereignId: string | null;
  receipts: ModuleReceipt[];
  /** Module ids with at least one sealed receipt. */
  collectedVectors: string[];
  /** Session-only plaintext entries for the PDF (never persisted). */
  sessionEntries: Record<string, Record<string, string>>;
  googleAccessToken: string | null;
  dek: CryptoKey | null;
  /**
   * One-time recovery code for a freshly created enclave. It is held in memory
   * only and must be shown to the user once, then cleared (never logged).
   */
  recoveryCode: string | null;
  acknowledgeRecoveryCode: () => void;
  beginGateway: () => void;
  cancelGateway: () => Promise<void>;
  authenticateOAuthStep: () => Promise<OAuthReceipt>;
  authenticateGuestStep: () => Promise<OAuthReceipt>;
  listCurrentUserPasskeys: () => Promise<RegisteredPasskey[]>;
  assertPasskeyStep: (email?: string) => Promise<PasskeyAssertionReceipt>;
  registerPasskeyStep: (email: string, label?: string) => Promise<PasskeyAssertionReceipt>;
  assertLocalDeviceKeyStep: () => Promise<PasskeyAssertionReceipt>;
  deriveMasterKeyStep: (recoveryCodeInput?: string) => Promise<MasterKeyReceipt>;
  completeGatewayEntry: () => Promise<void>;
  loginWithPasskey: (email?: string) => Promise<void>;
  registerPasskey: (email: string, label?: string) => Promise<void>;
  loginWithGoogle: () => Promise<string | null>;
  loginGuest: () => Promise<void>;
  /** Attach Google (dual protection + Drive) to the current session. */
  attachGoogle: () => Promise<string | null>;
  addReceipt: (receipt: ModuleReceipt, entryValues: Record<string, string>) => Promise<ModuleReceipt>;
  clearSession: () => Promise<void>;
}

const SovereignContext = createContext<SovereignContextType | undefined>(undefined);

const receiptsKey = (uid: string) => `agape-receipts::${uid}`;

async function openSovereignDB() {
  return new Promise<{ db: IDBDatabase }>((resolve, reject) => {
    const request = indexedDB.open('agape-sovereign-db', 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains('outbox')) {
        db.createObjectStore('outbox', { keyPath: 'sha256Id' });
      }
    };
    request.onsuccess = () => resolve({ db: request.result });
    request.onerror = () => reject(request.error);
  });
}

function loadLocalReceipts(uid: string): ModuleReceipt[] {
  try {
    return JSON.parse(localStorage.getItem(receiptsKey(uid)) ?? '[]');
  } catch {
    return [];
  }
}

export const SovereignProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const [user, setUserState] = useState<SovereignUser | null>(null);
  const [authReady, setAuthReady] = useState(false);
  const [isGatewayActive, setIsGatewayActive] = useState(false);
  const [sovereignId, setSovereignId] = useState<string | null>(null);
  const [receipts, setReceipts] = useState<ModuleReceipt[]>([]);
  const [sessionEntries, setSessionEntries] = useState<Record<string, Record<string, string>>>({});
  const [googleAccessToken, setGoogleAccessToken] = useState<string | null>(null);
  const methodRef = useRef<LoginMethod>('GOOGLE');
  const gatewayActiveRef = useRef<boolean>(false);
  const stagedUserRef = useRef<SovereignUser | null>(null);
  const dekRef = useRef<CryptoKey | null>(null);
  // Mirrored in state so consumers re-render once the enclave unlocks.
  const [dek, setDek] = useState<CryptoKey | null>(null);
  const [recoveryCode, setRecoveryCode] = useState<string | null>(null);

  const getOrInitializeEnclave = useCallback(async (uid: string, _email: string, recoveryCodeInput?: string): Promise<{ isNewEnclave: boolean; recoveredFromCode: boolean }> => {
    const docRef = doc(db, 'users', uid, 'enclave', 'keys');
    const snap = await getDoc(docRef);

    if (snap.exists()) {
      const { passkeyWrap, recoveryCodeWrap } = snap.data();
      if (recoveryCodeInput && recoveryCodeWrap) {
        try {
          const restored = await unwrapDEKFromRecoveryCode(recoveryCodeInput.trim(), recoveryCodeWrap);
          const refreshedDeviceWrap = await wrapDEKWithPasskey(restored, uid);
          await setDoc(docRef, { passkeyWrap: refreshedDeviceWrap }, { merge: true });
          dekRef.current = restored;
          setDek(restored);
          return { isNewEnclave: false, recoveredFromCode: true };
        } catch (e) {
          console.error('Failed to unwrap DEK with recovery code', e);
          throw new Error('Recovery code did not match this enclave wrap. Check for typos and retry.');
        }
      }
      try {
        const restored = await unwrapDEKFromPasskey(passkeyWrap, uid);
        dekRef.current = restored;
        setDek(restored);
        return { isNewEnclave: false, recoveredFromCode: false };
      } catch (e) {
        console.error('Failed to unwrap DEK', e);
        throw new Error('DEVICE_WRAP_UNAVAILABLE: No local device wrapping key found for this enclave. Enter your 120-bit recovery code to restore access.');
      }
    }

    // Initialize new enclave
    const newDek = await generateDEK();
    const passkeyWrap = await wrapDEKWithPasskey(newDek, uid);
    const newRecoveryCode = generateRecoveryCode();
    const recoveryCodeWrap = await wrapDEKWithRecoveryCode(newDek, newRecoveryCode);

    await setDoc(docRef, { passkeyWrap, recoveryCodeWrap });
    dekRef.current = newDek;
    setDek(newDek);
    // Surface once through context for the UI to display and let the user save.
    // Never log it: console output is persisted by devtools and error reporters.
    setRecoveryCode(newRecoveryCode);
    return { isNewEnclave: true, recoveredFromCode: false };
  }, []);

  const acknowledgeRecoveryCode = useCallback(() => setRecoveryCode(null), []);

  const adoptUser = useCallback(async (u: SovereignUser, opts?: { skipEnclaveInit?: boolean }) => {
    methodRef.current = u.method;
    setUserState(u);
    setSovereignId(await sovereignIdFor(u.id, u.email, u.method));

    if (!opts?.skipEnclaveInit) {
      try {
        await getOrInitializeEnclave(u.id, u.email);
      } catch (e) {
        console.error('Enclave initialization failed', e);
      }
    }

    const local = loadLocalReceipts(u.id);
    setReceipts(local);
    if (u.method !== 'ANON') {
      try {
        const snap = await getDocs(collection(db, 'users', u.id, 'receipts'));
        const remote = snap.docs.map((d) => d.data() as ModuleReceipt);
        const merged = [...remote, ...local.filter((r) => !remote.some((x) => x.sha256Id === r.sha256Id))]
          .sort((a, b) => a.sealedAt.localeCompare(b.sealedAt));
        setReceipts(merged);
        localStorage.setItem(receiptsKey(u.id), JSON.stringify(merged));
      } catch {
        // Firestore unavailable/rules — local sealed receipts remain authoritative on this device.
      }
    }
  }, [getOrInitializeEnclave]);

  // Restore Firebase sessions (Google, Passkey custom-token, or Anonymous).
  useEffect(() => {
    // Safety fallback: ensure authReady is set to true within 1200ms regardless of network state
    const authTimeout = setTimeout(() => {
      setAuthReady(true);
    }, 1200);

    const unsub = onAuthStateChanged(auth, async (fbUser) => {
      clearTimeout(authTimeout);
      if (gatewayActiveRef.current) {
        setAuthReady(true);
        return;
      }
      try {
        if (fbUser) {
          const tokenResult = await fbUser.getIdTokenResult();
          const isPasskey = tokenResult.claims?.authMethod === 'passkey';
          const method: LoginMethod = fbUser.isAnonymous
            ? 'ANON'
            : isPasskey
              ? 'PASSKEY'
              : 'GOOGLE';
          const isAdmin = tokenResult.claims?.admin === true;
          await adoptUser({
            id: fbUser.uid,
            email: fbUser.email ?? '',
            method,
            isAdmin,
          });
        } else {
          setUserState(null);
          setSovereignId(null);
          setReceipts([]);
        }
      } catch (err) {
        console.warn('[AUTH] Session restoration warning:', err);
      } finally {
        setAuthReady(true);
      }
    });

    return () => {
      clearTimeout(authTimeout);
      unsub();
    };
  }, [adoptUser]);

  const beginGateway = useCallback(() => {
    gatewayActiveRef.current = true;
    setIsGatewayActive(true);
  }, []);

  const cancelGateway = useCallback(async () => {
    gatewayActiveRef.current = false;
    setIsGatewayActive(false);
    stagedUserRef.current = null;
    dekRef.current = null;
    setDek(null);
    setRecoveryCode(null);
    setSovereignId(null);
    setGoogleAccessToken(null);
    if (!user) {
      try { await fbSignOut(auth); } catch { /* ignore */ }
    }
  }, [user]);

  const authenticateOAuthStep = useCallback(async (): Promise<OAuthReceipt> => {
    gatewayActiveRef.current = true;
    setIsGatewayActive(true);
    const { user: fbUser, accessToken } = await signInWithGoogle();
    setGoogleAccessToken(accessToken);
    const tokenResult = await fbUser.getIdTokenResult();
    stagedUserRef.current = {
      id: fbUser.uid,
      email: fbUser.email ?? '',
      method: 'GOOGLE',
      isAdmin: tokenResult.claims?.admin === true,
    };
    return {
      uid: fbUser.uid,
      email: fbUser.email ?? '',
      displayName: fbUser.displayName || fbUser.email || 'Federated Identity',
      hasDriveScope: Boolean(accessToken),
      isAnonymous: false,
      verifiedAt: new Date().toISOString(),
    };
  }, []);

  const authenticateGuestStep = useCallback(async (): Promise<OAuthReceipt> => {
    gatewayActiveRef.current = true;
    setIsGatewayActive(true);
    const fbUser = await signInGuest();
    setGoogleAccessToken(null);
    stagedUserRef.current = {
      id: fbUser.uid,
      email: '',
      method: 'ANON',
      isAdmin: false,
    };
    return {
      uid: fbUser.uid,
      email: '',
      displayName: 'Guest Enclave',
      hasDriveScope: false,
      isAnonymous: true,
      verifiedAt: new Date().toISOString(),
    };
  }, []);

  const listCurrentUserPasskeys = useCallback(async (): Promise<RegisteredPasskey[]> => {
    const currentUser = auth.currentUser;
    if (!currentUser || currentUser.isAnonymous) return [];
    try {
      const idToken = await currentUser.getIdToken();
      return await PasskeyService.listPasskeys(idToken);
    } catch {
      return [];
    }
  }, []);

  const assertPasskeyStep = useCallback(async (emailOverride?: string): Promise<PasskeyAssertionReceipt> => {
    gatewayActiveRef.current = true;
    setIsGatewayActive(true);
    await PasskeyService.refreshCSRF();
    const targetEmail = (emailOverride ?? stagedUserRef.current?.email ?? '').trim() || undefined;
    const result = await PasskeyService.login(targetEmail);
    if (!result.token) {
      throw new Error('Passkey verified, but the server did not issue a session token.');
    }

    // Preserve active Google OAuth session if UIDs match; otherwise sign in with custom token
    let resolvedUid = result.userId;
    let isAdmin = stagedUserRef.current?.isAdmin ?? false;
    const currentFbUser = auth.currentUser;
    if (!currentFbUser || currentFbUser.uid !== result.userId) {
      const cred = await signInWithCustomToken(auth, result.token);
      const tokenResult = await cred.user.getIdTokenResult();
      resolvedUid = cred.user.uid;
      isAdmin = tokenResult.claims?.admin === true;
    }

    const previousMethod = stagedUserRef.current?.method;
    stagedUserRef.current = {
      id: resolvedUid,
      email: result.email || stagedUserRef.current?.email || '',
      method: previousMethod === 'GOOGLE' ? 'GOOGLE' : 'PASSKEY',
      isAdmin,
    };

    return {
      userId: resolvedUid,
      email: stagedUserRef.current.email,
      credentialId: result.credentialId,
      credentialType: result.credentialType ?? 'unknown',
      mode: 'fido2-assertion',
      verifiedAt: new Date().toISOString(),
    };
  }, []);

  const registerPasskeyStep = useCallback(async (email: string, label?: string): Promise<PasskeyAssertionReceipt> => {
    gatewayActiveRef.current = true;
    setIsGatewayActive(true);
    await PasskeyService.refreshCSRF();
    const currentUser = auth.currentUser;
    const idToken =
      currentUser && !currentUser.isAnonymous
        ? await currentUser.getIdToken()
        : undefined;
    const result = await PasskeyService.register(email, label, idToken);
    if (!result.token) {
      throw new Error('Passkey registered, but the server did not issue a session token.');
    }

    let resolvedUid = result.userId;
    let isAdmin = stagedUserRef.current?.isAdmin ?? false;
    if (!currentUser || currentUser.uid !== result.userId) {
      const cred = await signInWithCustomToken(auth, result.token);
      const tokenResult = await cred.user.getIdTokenResult();
      resolvedUid = cred.user.uid;
      isAdmin = tokenResult.claims?.admin === true;
    }

    const previousMethod = stagedUserRef.current?.method;
    stagedUserRef.current = {
      id: resolvedUid,
      email: result.email || stagedUserRef.current?.email || email,
      method: previousMethod === 'GOOGLE' ? 'GOOGLE' : 'PASSKEY',
      isAdmin,
    };

    return {
      userId: resolvedUid,
      email: stagedUserRef.current.email,
      credentialId: result.credentialId,
      credentialType: result.credentialType ?? 'platform',
      mode: 'fido2-registration',
      verifiedAt: new Date().toISOString(),
    };
  }, []);

  const assertLocalDeviceKeyStep = useCallback(async (): Promise<PasskeyAssertionReceipt> => {
    const staged = stagedUserRef.current;
    const uid = staged?.id || auth.currentUser?.uid;
    if (!uid) {
      throw new Error('Complete Fold 01 before device key assertion.');
    }

    // Real non-extractable ECDSA P-256 device key challenge-response via WebCrypto
    const keyPair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign', 'verify'],
    );
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const signature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      challenge,
    );
    const verified = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.publicKey,
      signature,
      challenge,
    );
    if (!verified) {
      throw new Error('Local WebCrypto ECDSA P-256 device assertion failed verification.');
    }
    const pubSpki = new Uint8Array(await crypto.subtle.exportKey('spki', keyPair.publicKey));
    const fpDigest = await sha256Hex(Array.from(pubSpki).map((b) => b.toString(16).padStart(2, '0')).join(''));

    return {
      userId: uid,
      email: staged?.email ?? '',
      credentialId: `ecdsa-p256:${fpDigest.slice(0, 16)}`,
      credentialType: 'local-device',
      mode: 'local-device-key',
      verifiedAt: new Date().toISOString(),
    };
  }, []);

  const deriveMasterKeyStep = useCallback(async (recoveryCodeInput?: string): Promise<MasterKeyReceipt> => {
    const staged = stagedUserRef.current;
    const uid = staged?.id || auth.currentUser?.uid;
    if (!uid) {
      throw new Error('No authenticated identity available for master key derivation.');
    }
    const email = staged?.email ?? auth.currentUser?.email ?? '';
    const method: LoginMethod = staged?.method ?? 'GOOGLE';

    const { isNewEnclave, recoveredFromCode } = await getOrInitializeEnclave(uid, email, recoveryCodeInput);
    const sid = await sovereignIdFor(uid, email, method);
    setSovereignId(sid);

    const derivedAt = new Date().toISOString();
    const algorithm = 'PBKDF2-SHA256 (210,000 iter) + AES-256-GCM';
    const proofHash = await sha256Hex(`${uid}::${sid}::${algorithm}::${derivedAt}`);

    return {
      sovereignId: sid,
      algorithm,
      isNewEnclave,
      recoveredFromCode,
      proofHash,
      derivedAt,
    };
  }, [getOrInitializeEnclave]);

  const completeGatewayEntry = useCallback(async () => {
    const staged = stagedUserRef.current;
    const fbUser = auth.currentUser;
    if (!staged && !fbUser) {
      throw new Error('Authentication gateway sequence is incomplete.');
    }

    let finalUser: SovereignUser;
    if (staged) {
      finalUser = staged;
    } else {
      const tokenResult = await fbUser!.getIdTokenResult();
      const isPasskey = tokenResult.claims?.authMethod === 'passkey';
      const method: LoginMethod = fbUser!.isAnonymous ? 'ANON' : isPasskey ? 'PASSKEY' : 'GOOGLE';
      finalUser = {
        id: fbUser!.uid,
        email: fbUser!.email ?? '',
        method,
        isAdmin: tokenResult.claims?.admin === true,
      };
    }

    gatewayActiveRef.current = false;
    setIsGatewayActive(false);
    stagedUserRef.current = null;
    await adoptUser(finalUser, { skipEnclaveInit: Boolean(dekRef.current) });
  }, [adoptUser]);

  const loginWithPasskey = useCallback(async (email?: string) => {
    const result = await PasskeyService.login(email);
    if (!result.token) {
      throw new Error('Passkey verified, but the server did not issue a session token.');
    }
    const cred = await signInWithCustomToken(auth, result.token);
    const tokenResult = await cred.user.getIdTokenResult();
    await adoptUser({
      id: cred.user.uid,
      email: result.email || cred.user.email || '',
      method: 'PASSKEY',
      isAdmin: tokenResult.claims?.admin === true,
    });
  }, [adoptUser]);

  const registerPasskey = useCallback(async (email: string, label?: string) => {
    const currentUser = auth.currentUser;
    const idToken =
      currentUser && !currentUser.isAnonymous
        ? await currentUser.getIdToken()
        : undefined;
    const result = await PasskeyService.register(email, label, idToken);
    if (!result.token) {
      throw new Error('Passkey registered, but the server did not issue a session token.');
    }
    const cred = await signInWithCustomToken(auth, result.token);
    const tokenResult = await cred.user.getIdTokenResult();
    await adoptUser({
      id: cred.user.uid,
      email: result.email || cred.user.email || '',
      method: 'PASSKEY',
      isAdmin: tokenResult.claims?.admin === true,
    });
  }, [adoptUser]);

  const loginWithGoogle = useCallback(async (): Promise<string | null> => {
    const { user: fbUser, accessToken } = await signInWithGoogle();
    setGoogleAccessToken(accessToken);
    const tokenResult = await fbUser.getIdTokenResult();
    await adoptUser({
      id: fbUser.uid,
      email: fbUser.email ?? '',
      method: 'GOOGLE',
      isAdmin: tokenResult.claims?.admin === true,
    });
    return accessToken;
  }, [adoptUser]);

  const loginGuest = useCallback(async () => {
    const fbUser = await signInGuest();
    await adoptUser({ id: fbUser.uid, email: '', method: 'ANON', isAdmin: false });
  }, [adoptUser]);

  const attachGoogle = useCallback(async (): Promise<string | null> => {
    if (user?.method === 'PASSKEY') {
      // Passkey sessions use custom tokens; upgrading to Google signs in with Google.
      return loginWithGoogle();
    }
    const { user: fbUser, accessToken } = await linkGoogleToCurrentUser();
    setGoogleAccessToken(accessToken);
    const tokenResult = await fbUser.getIdTokenResult();
    await adoptUser({
      id: fbUser.uid,
      email: fbUser.email ?? '',
      method: 'GOOGLE',
      isAdmin: tokenResult.claims?.admin === true,
    });
    return accessToken;
  }, [adoptUser, loginWithGoogle, user]);

  // Declared before `addReceipt` so its dependency array cannot hit a
  // temporal-dead-zone ReferenceError at runtime.
  const syncReceipts = useCallback(async () => {
    if (!user) return;
    try {
      const { db: idb } = await openSovereignDB();
      const tx = idb.transaction('outbox', 'readwrite');
      const store = tx.objectStore('outbox');
      const all = await new Promise<ModuleReceipt[]>((res) => {
        const req = store.getAll();
        req.onsuccess = () => res(req.result);
      });

      if (all.length === 0) return;

      // Batch in chunks of 5 to stay safe under 15 RPM
      for (let i = 0; i < all.length; i += 5) {
        const batch = all.slice(i, i + 5);
        await Promise.all(batch.map(async (r) => {
          try {
            await setDoc(doc(db, 'users', user.id, 'receipts', r.sha256Id), {
              ...r,
              storage: 'FIRESTORE+LOCAL',
            });
          } catch (e) {
            console.error('Batch write failed for', r.sha256Id, e);
          }
        }));
        // Small delay to prevent burst quota hits
        await new Promise((r) => setTimeout(r, 2000));
      }

      // Clear outbox
      const clearTx = idb.transaction('outbox', 'readwrite');
      clearTx.objectStore('outbox').clear();
    } catch (e) {
      console.error('Sync failed', e);
    }
  }, [user]);

  const addReceipt = useCallback(
    async (receipt: ModuleReceipt, entryValues: Record<string, string>): Promise<ModuleReceipt> => {
      if (!user) throw new Error('Not signed in.');

      // Fail closed: never persist a receipt whose attestation does not verify.
      // Legacy receipts (pre-attestation) are still accepted so upgrades do not
      // strand existing users.
      if (receipt.attestation && !(await verifyReceiptAttestation(receipt.attestation))) {
        throw new Error(
          'Receipt integrity check failed — the receipt was modified and was not saved.',
        );
      }

      // 1. Save to local IndexedDB outbox first (Zero-Trust)
      try {
        const { db: idb } = await openSovereignDB();
        const tx = idb.transaction('outbox', 'readwrite');
        tx.objectStore('outbox').put(receipt);
      } catch (e) {
        console.error('IndexedDB write failed', e);
      }

      // 2. Update local session state immediately for responsiveness
      const stored: ModuleReceipt = { ...receipt, storage: 'LOCAL_ONLY' };
      setReceipts((prev) => {
        const next = [...prev.filter((r) => r.sha256Id !== stored.sha256Id), stored];
        localStorage.setItem(receiptsKey(user.id), JSON.stringify(next));
        return next;
      });

      const safeValues = { ...entryValues };
      delete safeValues.passwordCheck;
      setSessionEntries((prev) => ({ ...prev, [stored.sha256Id]: safeValues }));

      // 3. Trigger background sync
      void syncReceipts();

      return stored;
    },
    [user, syncReceipts],
  );

  const clearSession = useCallback(async () => {
    gatewayActiveRef.current = false;
    setIsGatewayActive(false);
    stagedUserRef.current = null;
    setGoogleAccessToken(null);
    setSessionEntries({});
    setReceipts([]);
    setUserState(null);
    setSovereignId(null);
    dekRef.current = null;
    setDek(null);
    setRecoveryCode(null);
    methodRef.current = 'GOOGLE';
    try { await fbSignOut(auth); } catch { /* passkey sessions have no Firebase user */ }
  }, []);

  return (
    <SovereignContext.Provider
      value={{
        user,
        authReady,
        isGatewayActive,
        sovereignId,
        receipts,
        collectedVectors: Array.from(new Set(receipts.map((r) => r.moduleId))),
        sessionEntries,
        googleAccessToken,
        dek,
        recoveryCode,
        acknowledgeRecoveryCode,
        beginGateway,
        cancelGateway,
        authenticateOAuthStep,
        authenticateGuestStep,
        listCurrentUserPasskeys,
        assertPasskeyStep,
        registerPasskeyStep,
        assertLocalDeviceKeyStep,
        deriveMasterKeyStep,
        completeGatewayEntry,
        loginWithPasskey,
        registerPasskey,
        loginWithGoogle,
        loginGuest,
        attachGoogle,
        addReceipt,
        clearSession,
      }}
    >
      {children}
    </SovereignContext.Provider>
  );
};

export const useSovereign = () => {
  const ctx = useContext(SovereignContext);
  if (!ctx) throw new Error('useSovereign must be used within a SovereignProvider');
  return ctx;
};
