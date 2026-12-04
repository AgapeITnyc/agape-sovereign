/**
 * Sequential state machine for the Tri-Fold Authentication Gateway.
 *
 * Enforces the cryptographic order of operations before entering the enclave:
 *   Fold 1: Federated OAuth (Google OAuth 2.0 / Guest boundary)
 *   Fold 2: Biometric WebAuthn Passkey Assertion (FIDO2 or Guest device key)
 *   Fold 3: Master Key Derivation (AES-256-GCM DEK + PBKDF2-SHA256)
 */

export type GatewayStage = 1 | 2 | 3;

export type FoldStatus = 'locked' | 'active' | 'completed';

export interface OAuthReceipt {
  uid: string;
  email: string;
  displayName: string;
  hasDriveScope: boolean;
  isAnonymous: boolean;
  verifiedAt: string;
}

export interface PasskeyAssertionReceipt {
  userId: string;
  email: string;
  credentialId?: string;
  credentialType: 'platform' | 'cross-platform' | 'local-device' | 'unknown';
  mode: 'fido2-assertion' | 'fido2-registration' | 'local-device-key';
  verifiedAt: string;
}

export interface MasterKeyReceipt {
  sovereignId: string;
  algorithm: string;
  isNewEnclave: boolean;
  recoveredFromCode: boolean;
  proofHash: string;
  derivedAt: string;
}

export interface TriFoldGatewayState {
  activeStage: GatewayStage;
  inspectedStage: GatewayStage;
  oauth: OAuthReceipt | null;
  passkey: PasskeyAssertionReceipt | null;
  masterKey: MasterKeyReceipt | null;
  motionPaused: boolean;
}

export function createInitialGatewayState(): TriFoldGatewayState {
  return {
    activeStage: 1,
    inspectedStage: 1,
    oauth: null,
    passkey: null,
    masterKey: null,
    motionPaused: false,
  };
}

export function canAccessStage(state: TriFoldGatewayState, stage: GatewayStage): boolean {
  if (stage === 1) return true;
  if (stage === 2) return state.oauth !== null;
  return state.oauth !== null && state.passkey !== null;
}

export function getFoldStatus(state: TriFoldGatewayState, stage: GatewayStage): FoldStatus {
  if (stage === 1) {
    if (state.oauth !== null) {
      return state.inspectedStage === 1 ? 'active' : 'completed';
    }
    return state.activeStage === 1 ? 'active' : 'locked';
  }
  if (stage === 2) {
    if (state.oauth === null) return 'locked';
    if (state.passkey !== null) {
      return state.inspectedStage === 2 ? 'active' : 'completed';
    }
    return 'active';
  }
  if (state.oauth === null || state.passkey === null) return 'locked';
  if (state.masterKey !== null) {
    return state.inspectedStage === 3 ? 'active' : 'completed';
  }
  return 'active';
}

export function isFoldCompleted(state: TriFoldGatewayState, stage: GatewayStage): boolean {
  if (stage === 1) return state.oauth !== null;
  if (stage === 2) return state.passkey !== null;
  return state.masterKey !== null;
}

export function isEnclaveReady(state: TriFoldGatewayState): boolean {
  return state.oauth !== null && state.passkey !== null && state.masterKey !== null;
}

export function applyOAuthSuccess(
  state: TriFoldGatewayState,
  oauth: OAuthReceipt,
): TriFoldGatewayState {
  return {
    ...state,
    oauth,
    passkey: null,
    masterKey: null,
    activeStage: 2,
    inspectedStage: 2,
  };
}

export function applyPasskeySuccess(
  state: TriFoldGatewayState,
  passkey: PasskeyAssertionReceipt,
): TriFoldGatewayState {
  if (!state.oauth) {
    throw new Error('Cannot complete biometric WebAuthn assertion before Federated OAuth.');
  }
  return {
    ...state,
    passkey,
    masterKey: null,
    activeStage: 3,
    inspectedStage: 3,
  };
}

export function applyMasterKeySuccess(
  state: TriFoldGatewayState,
  masterKey: MasterKeyReceipt,
): TriFoldGatewayState {
  if (!state.oauth || !state.passkey) {
    throw new Error('Cannot derive master key before OAuth and WebAuthn passkey verification.');
  }
  return {
    ...state,
    masterKey,
    activeStage: 3,
    inspectedStage: 3,
  };
}

export function selectInspectedStage(
  state: TriFoldGatewayState,
  stage: GatewayStage,
): TriFoldGatewayState {
  if (!canAccessStage(state, stage)) {
    return state;
  }
  return {
    ...state,
    inspectedStage: stage,
  };
}
