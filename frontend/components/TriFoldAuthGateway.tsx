import React, { useEffect, useId, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  EyeOff,
  Fingerprint,
  KeyRound,
  Lock,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Unlock,
} from 'lucide-react';
import { useSovereign } from '../context/SovereignContext';
import { GOOGLE_CANCELLED } from '../firebase';
import { PasskeyService, type RegisteredPasskey, type WebAuthnCapabilities } from '../auth/passkey-service';
import { shortHash } from '../services/sha256Vault';
import {
  applyMasterKeySuccess,
  applyOAuthSuccess,
  applyPasskeySuccess,
  canAccessStage,
  createInitialGatewayState,
  getFoldStatus,
  isEnclaveReady,
  isFoldCompleted,
  selectInspectedStage,
  type GatewayStage,
  type TriFoldGatewayState,
} from '../auth/gateway-state';
import './TriFoldAuthGateway.css';

interface TriFoldAuthGatewayProps {
  onEnterEnclave?: () => void;
}

const GoogleMark = () => (
  <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
    <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
    <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
    <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
    <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" />
  </svg>
);

export const TriFoldAuthGateway: React.FC<TriFoldAuthGatewayProps> = ({ onEnterEnclave }) => {
  const {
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
  } = useSovereign();

  const [gateway, setGateway] = useState<TriFoldGatewayState>(createInitialGatewayState);
  const [busyStage, setBusyStage] = useState<GatewayStage | 'enter' | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [liveAnnouncement, setLiveAnnouncement] = useState<string>(
    'Tri-fold authentication gateway ready. Fold 01: Federated OAuth active.',
  );
  const [isIncognito, setIsIncognito] = useState(false);

  // Fold 02 state
  const [capabilities, setCapabilities] = useState<WebAuthnCapabilities | null>(null);
  const [registeredPasskeys, setRegisteredPasskeys] = useState<RegisteredPasskey[]>([]);
  const [passkeyEmail, setPasskeyEmail] = useState('');
  const [passkeyLabel, setPasskeyLabel] = useState('');
  const [showRegisterForm, setShowRegisterForm] = useState(false);

  // Fold 03 state
  const [needsRecoveryInput, setNeedsRecoveryInput] = useState(false);
  const [recoveryInput, setRecoveryInput] = useState('');
  const [savedRecoveryAck, setSavedRecoveryAck] = useState(false);
  const [copiedField, setCopiedField] = useState<'sid' | 'recovery' | null>(null);

  const emailInputId = useId();
  const labelInputId = useId();
  const recoveryInputId = useId();
  const ackCheckboxId = useId();

  useEffect(() => {
    beginGateway();
    PasskeyService.getCapabilities().then(setCapabilities).catch(() => undefined);
    try {
      if ('storage' in navigator && 'estimate' in navigator.storage) {
        navigator.storage.estimate().then((estimate) => {
          if (estimate.quota && estimate.quota < 120_000_000) {
            setIsIncognito(true);
          }
        }).catch(() => undefined);
      }
    } catch {
      // ignore storage estimate errors
    }
  }, [beginGateway]);

  const formatAuthError = (err: unknown): string => {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg === GOOGLE_CANCELLED) {
      return 'Google sign-in was cancelled before completion. No enclave session was created.';
    }
    if (msg.includes('auth/operation-not-allowed')) {
      return 'This sign-in provider is not enabled in Firebase Authentication for agape-sovereign.';
    }
    if (msg.includes('auth/unauthorized-domain')) {
      return 'This domain is not authorized in Firebase Authentication Settings.';
    }
    return msg || 'Authentication step failed. Please retry.';
  };

  const handleOAuthGoogle = async () => {
    setErrorMsg(null);
    setBusyStage(1);
    try {
      const receipt = await authenticateOAuthStep();
      setPasskeyEmail(receipt.email);
      const list = await listCurrentUserPasskeys();
      setRegisteredPasskeys(list);
      setShowRegisterForm(list.length === 0);
      setGateway((prev) => applyOAuthSuccess(prev, receipt));
      setLiveAnnouncement(
        'Fold 01 Federated OAuth verified. Fold 02 Biometric WebAuthn Passkey Assertion unlocked.',
      );
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusyStage(null);
    }
  };

  const handleGuestBypass = async () => {
    setErrorMsg(null);
    setBusyStage(1);
    try {
      const receipt = await authenticateGuestStep();
      setRegisteredPasskeys([]);
      setShowRegisterForm(false);
      setGateway((prev) => applyOAuthSuccess(prev, receipt));
      setLiveAnnouncement(
        'Fold 01 Guest Enclave anchored. Fold 02 Local Device Key Assertion unlocked.',
      );
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusyStage(null);
    }
  };

  const handleAssertPasskey = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setErrorMsg(null);
    setBusyStage(2);
    try {
      const receipt = await assertPasskeyStep(passkeyEmail || gateway.oauth?.email);
      setGateway((prev) => applyPasskeySuccess(prev, receipt));
      setLiveAnnouncement(
        'Fold 02 Biometric WebAuthn assertion verified. Fold 03 Master Key Derivation unlocked.',
      );
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusyStage(null);
    }
  };

  const handleRegisterPasskey = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    const targetEmail = (passkeyEmail || gateway.oauth?.email || '').trim();
    if (!targetEmail) {
      setErrorMsg('Provide an email address to bind the new FIDO2 passkey.');
      return;
    }
    setBusyStage(2);
    try {
      const receipt = await registerPasskeyStep(
        targetEmail,
        passkeyLabel.trim() || 'Sovereign Gateway Passkey',
      );
      setGateway((prev) => applyPasskeySuccess(prev, receipt));
      setLiveAnnouncement(
        'Fold 02 Biometric Passkey bound and verified. Fold 03 Master Key Derivation unlocked.',
      );
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusyStage(null);
    }
  };

  const handleGuestDeviceAssertion = async () => {
    setErrorMsg(null);
    setBusyStage(2);
    try {
      const receipt = await assertLocalDeviceKeyStep();
      setGateway((prev) => applyPasskeySuccess(prev, receipt));
      setLiveAnnouncement(
        'Fold 02 Local WebCrypto device key verified. Fold 03 Master Key Derivation unlocked.',
      );
    } catch (err) {
      setErrorMsg(formatAuthError(err));
    } finally {
      setBusyStage(null);
    }
  };

  const handleDeriveMasterKey = async (e?: React.FormEvent) => {
    if (e) e.preventDefault();
    setErrorMsg(null);
    setBusyStage(3);
    try {
      const receipt = await deriveMasterKeyStep(
        needsRecoveryInput && recoveryInput.trim() ? recoveryInput.trim() : undefined,
      );
      setNeedsRecoveryInput(false);
      setSavedRecoveryAck(!receipt.isNewEnclave);
      setGateway((prev) => applyMasterKeySuccess(prev, receipt));
      setLiveAnnouncement(
        'Fold 03 Master Key derived and DEK unsealed. Ready to enter the Sovereign Enclave.',
      );
    } catch (err) {
      const msg = formatAuthError(err);
      if (msg.startsWith('DEVICE_WRAP_UNAVAILABLE')) {
        setNeedsRecoveryInput(true);
        setErrorMsg(
          'No local device wrapping key found on this browser. Enter your one-time 120-bit Recovery Code below to unwrap your DEK.',
        );
      } else {
        setErrorMsg(msg);
      }
    } finally {
      setBusyStage(null);
    }
  };

  const handleEnterEnclave = async () => {
    if (!isEnclaveReady(gateway)) return;
    if (gateway.masterKey?.isNewEnclave && recoveryCode && !savedRecoveryAck) {
      setErrorMsg('Confirm that you saved your one-time recovery code before entering the enclave.');
      return;
    }
    setErrorMsg(null);
    setBusyStage('enter');
    try {
      if (recoveryCode && savedRecoveryAck) {
        acknowledgeRecoveryCode();
      }
      await completeGatewayEntry();
      onEnterEnclave?.();
    } catch (err) {
      setErrorMsg(formatAuthError(err));
      setBusyStage(null);
    }
  };

  const handleResetGateway = async () => {
    setErrorMsg(null);
    await cancelGateway();
    beginGateway();
    setGateway(createInitialGatewayState());
    setRegisteredPasskeys([]);
    setShowRegisterForm(false);
    setNeedsRecoveryInput(false);
    setRecoveryInput('');
    setSavedRecoveryAck(false);
    setLiveAnnouncement('Gateway reset to Fold 01: Federated OAuth.');
  };

  const copyValue = async (text: string, field: 'sid' | 'recovery') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1800);
    } catch {
      // clipboard blocked
    }
  };

  const fold1Status = getFoldStatus(gateway, 1);
  const fold2Status = getFoldStatus(gateway, 2);
  const fold3Status = getFoldStatus(gateway, 3);
  const fold1Done = isFoldCompleted(gateway, 1);
  const fold2Done = isFoldCompleted(gateway, 2);
  const fold3Done = isFoldCompleted(gateway, 3);

  const stageLabel = (s: GatewayStage) =>
    s === 1 ? '01 · FEDERATED OAUTH' : s === 2 ? '02 · WEBAUTHN PASSKEY' : '03 · MASTER KEY';

  return (
    <section
      className="trifold-root"
      aria-label="Tri-Fold Authentication Gateway"
      data-motion-paused={gateway.motionPaused ? 'true' : 'false'}
    >
      {/* Screen-reader live region for stage transitions */}
      <div className="sr-only" aria-live="polite">
        {liveAnnouncement}
      </div>

      {/* Top Gateway Header */}
      <div className="trifold-header">
        <div className="trifold-brand-cluster">
          <div className="trifold-hex-badge" aria-hidden="true">
            <svg viewBox="0 0 80 80" width="44" height="44" style={{ filter: 'drop-shadow(0 0 12px #00D4FF)' }}>
              <polygon points="40,4 76,24 76,56 40,76 4,56 4,24" fill="none" stroke="#00D4FF" strokeWidth="2" />
              <polygon points="40,16 66,29 66,51 40,64 14,51 14,29" fill="none" stroke="#FF2E9F" strokeWidth="1.2" opacity="0.85" />
              <polygon points="40,28 52,36 52,44 40,52 28,44 28,36" fill="#FF7A18" fillOpacity="0.85" stroke="#FF7A18" strokeWidth="0.6" />
              <text x="40" y="45" textAnchor="middle" fill="#F8FAFC" fontFamily="Orbitron, sans-serif" fontSize="13" fontWeight="900">AI</text>
            </svg>
          </div>
          <div>
            <h1 className="trifold-title">AGAPE SOVEREIGN · TRI-FOLD GATEWAY</h1>
            <div className="trifold-subtitle">OAUTH 2.0 ➔ WEBAUTHN FIDO2 ➔ AES-256-GCM DEK</div>
          </div>
        </div>

        <div className="trifold-header-controls">
          <button
            type="button"
            className="trifold-control-btn"
            onClick={() =>
              setGateway((prev) => ({ ...prev, motionPaused: !prev.motionPaused }))
            }
          >
            {gateway.motionPaused ? <Play size={12} /> : <Pause size={12} />}
            {gateway.motionPaused ? 'Resume Glow' : 'Pause Glow'}
          </button>

          {fold1Done && (
            <button
              type="button"
              className="trifold-control-btn"
              onClick={() => void handleResetGateway()}
            >
              <RefreshCw size={12} />
              Reset Sequence
            </button>
          )}
        </div>
      </div>

      {/* Sequential Stepper */}
      <nav className="trifold-stepper" aria-label="Authentication Gateway Stages">
        {([1, 2, 3] as GatewayStage[]).map((stage, index) => {
          const accessible = canAccessStage(gateway, stage);
          const done = isFoldCompleted(gateway, stage);
          const pillState =
            gateway.inspectedStage === stage
              ? 'active'
              : done
              ? 'completed'
              : accessible
              ? 'active'
              : 'locked';

          return (
            <React.Fragment key={stage}>
              <button
                type="button"
                className="trifold-step-pill"
                data-state={pillState}
                disabled={!accessible}
                aria-current={gateway.inspectedStage === stage ? 'step' : undefined}
                onClick={() => setGateway((prev) => selectInspectedStage(prev, stage))}
              >
                {done ? <CheckCircle2 size={13} /> : accessible ? <Unlock size={13} /> : <Lock size={13} />}
                <span>{stageLabel(stage)}</span>
              </button>
              {index < 2 && (
                <div
                  className="trifold-step-connector"
                  data-lit={done ? 'true' : 'false'}
                  aria-hidden="true"
                />
              )}
            </React.Fragment>
          );
        })}
      </nav>

      {/* Incognito Notice */}
      {isIncognito && (
        <div className="trifold-banner-warn" role="status">
          <EyeOff size={15} color="#FF7A18" style={{ flexShrink: 0, marginTop: 2 }} />
          <span>
            PRIVATE BROWSING DETECTED — Ephemeral browser storage active; save your 120-bit recovery code if initializing a new enclave.
          </span>
        </div>
      )}

      {/* Honest Error Alert */}
      {errorMsg && (
        <div className="trifold-banner-error" role="alert">
          <AlertTriangle size={16} color="#FF2E9F" style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* ================================================================
          3D Tri-Fold Hinged Panels
         ================================================================ */}
      <div className="trifold-stage">
        {/* ──────────────────── FOLD 01: FEDERATED OAUTH ──────────────────── */}
        <article
          className="trifold-panel-shell"
          data-fold="1"
          data-status={fold1Status}
          aria-label="Fold 01: Federated OAuth"
        >
          <div className="trifold-panel-border" aria-hidden="true" />
          <div className="trifold-panel-aura" aria-hidden="true" />
          <div className="trifold-panel-inner">
            <div>
              <button
                type="button"
                className="trifold-fold-trigger"
                aria-expanded={fold1Status === 'active'}
                onClick={() => setGateway((prev) => selectInspectedStage(prev, 1))}
              >
                <div>
                  <div className="trifold-fold-kicker">
                    <span>FOLD 01</span>
                    <span>·</span>
                    <span>IDENTITY ANCHOR</span>
                  </div>
                  <h2 className="trifold-fold-title">Federated OAuth</h2>
                </div>
                <span className="trifold-status-chip" data-status={fold1Done ? 'completed' : fold1Status}>
                  {fold1Done ? <CheckCircle2 size={11} /> : <Sparkles size={11} />}
                  {fold1Done ? 'VERIFIED' : 'ACTIVE'}
                </span>
              </button>

              {fold1Status === 'active' ? (
                <div className="trifold-fold-body">
                  <p className="trifold-copy">
                    Anchor your session via Google OAuth 2.0 to bind your federated UID and optional{' '}
                    <span style={{ color: '#00D4FF', fontWeight: 700 }}>drive.file</span> audit-ledger scope before biometric assertion.
                  </p>

                  {gateway.oauth && (
                    <div className="trifold-meta-box">
                      <div className="trifold-meta-row">
                        <span className="trifold-meta-label">IDENTITY</span>
                        <span className="trifold-meta-value">
                          {gateway.oauth.email || gateway.oauth.displayName}
                        </span>
                      </div>
                      <div className="trifold-meta-row">
                        <span className="trifold-meta-label">DRIVE SCOPE</span>
                        <span className="trifold-meta-value" style={{ color: gateway.oauth.hasDriveScope ? '#00FF87' : '#FF7A18' }}>
                          {gateway.oauth.hasDriveScope ? 'GRANTED (drive.file)' : 'LOCAL VAULT ONLY'}
                        </span>
                      </div>
                    </div>
                  )}

                  <button
                    type="button"
                    id="gateway-btn-oauth-google"
                    className="trifold-action-btn"
                    disabled={busyStage !== null}
                    onClick={() => void handleOAuthGoogle()}
                  >
                    <GoogleMark />
                    <span>
                      {busyStage === 1
                        ? 'AUTHORIZING FEDERATED OAUTH…'
                        : gateway.oauth
                        ? 'RE-AUTHENTICATE GOOGLE OAUTH 2.0'
                        : 'AUTHENTICATE VIA GOOGLE OAUTH 2.0'}
                    </span>
                  </button>

                  <button
                    type="button"
                    id="gateway-btn-guest"
                    className="trifold-secondary-btn"
                    disabled={busyStage !== null}
                    onClick={() => void handleGuestBypass()}
                  >
                    <KeyRound size={14} color="#FF7A18" />
                    <span>Guest / Anonymous Enclave (No Drive Backup)</span>
                  </button>

                  {fold1Done && (
                    <button
                      type="button"
                      className="trifold-secondary-btn"
                      onClick={() => setGateway((prev) => selectInspectedStage(prev, 2))}
                    >
                      <span>Proceed to Fold 02</span>
                      <ArrowRight size={14} />
                    </button>
                  )}
                </div>
              ) : (
                <div className="trifold-compact-summary">
                  <div className="trifold-meta-box">
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">ANCHOR</span>
                      <span className="trifold-meta-value" style={{ color: '#00FF87' }}>
                        {gateway.oauth?.isAnonymous
                          ? 'GUEST ANONYMOUS'
                          : gateway.oauth?.email || 'GOOGLE OAUTH'}
                      </span>
                    </div>
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">UID</span>
                      <span className="trifold-meta-value">
                        {gateway.oauth ? shortHash(gateway.oauth.uid) : '—'}
                      </span>
                    </div>
                  </div>
                  <p className="trifold-copy" style={{ fontSize: 12, color: '#7DD3FC' }}>
                    Click header to unfold &amp; inspect OAuth credentials.
                  </p>
                </div>
              )}
            </div>

            <div className="trifold-fold-footer">
              <span>STAGE 1 / 3</span>
              <span>FIREBASE OAUTH 2.0</span>
            </div>
          </div>
        </article>

        {/* Hinge 1 -> 2 */}
        <div className="trifold-hinge" data-lit={fold1Done ? 'true' : 'false'} aria-hidden="true">
          <div className="trifold-hinge-rail" />
          <div className="trifold-hinge-pin" />
          <div className="trifold-hinge-rail" />
        </div>

        {/* ──────────────── FOLD 02: BIOMETRIC WEBAUTHN PASSKEY ──────────────── */}
        <article
          className="trifold-panel-shell"
          data-fold="2"
          data-status={fold2Status}
          aria-label="Fold 02: Biometric WebAuthn Passkey Assertion"
        >
          <div className="trifold-panel-border" aria-hidden="true" />
          <div className="trifold-panel-aura" aria-hidden="true" />
          <div className="trifold-panel-inner">
            <div>
              <button
                type="button"
                className="trifold-fold-trigger"
                aria-disabled={!canAccessStage(gateway, 2)}
                aria-expanded={fold2Status === 'active'}
                onClick={() => {
                  if (!canAccessStage(gateway, 2)) {
                    setErrorMsg('Complete Fold 01 (Federated OAuth) before unfolding WebAuthn Passkey Assertion.');
                    return;
                  }
                  setGateway((prev) => selectInspectedStage(prev, 2));
                }}
              >
                <div>
                  <div className="trifold-fold-kicker">
                    <span>FOLD 02</span>
                    <span>·</span>
                    <span>HARDWARE PROOF</span>
                  </div>
                  <h2 className="trifold-fold-title">Biometric Passkey</h2>
                </div>
                <span className="trifold-status-chip" data-status={fold2Done ? 'completed' : fold2Status}>
                  {fold2Done ? <CheckCircle2 size={11} /> : fold2Status === 'locked' ? <Lock size={11} /> : <Fingerprint size={11} />}
                  {fold2Done ? 'ASSERTED' : fold2Status === 'locked' ? 'LOCKED' : 'ACTIVE'}
                </span>
              </button>

              {fold2Status === 'locked' ? (
                <div className="trifold-lock-veil">
                  <Lock size={26} color="#00D4FF" />
                  <div className="trifold-lock-label">AWAITING FOLD 01 · FEDERATED OAUTH</div>
                  <p className="trifold-copy" style={{ fontSize: 12, color: 'rgba(248, 250, 252, 0.72)' }}>
                    Biometric FIDO2 assertion unlocks automatically once your identity anchor is verified.
                  </p>
                </div>
              ) : fold2Status === 'active' ? (
                <div className="trifold-fold-body">
                  <div className="trifold-meta-box">
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">WEBAUTHN API</span>
                      <span className="trifold-meta-value" style={{ color: capabilities?.supported ? '#00FF87' : '#FF7A18' }}>
                        {capabilities?.supported ? 'AVAILABLE' : 'UNAVAILABLE'}
                      </span>
                    </div>
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">BIOMETRICS</span>
                      <span className="trifold-meta-value">
                        {capabilities?.platformAvailable ? 'PLATFORM UV READY' : 'ROAMING / KEY'}
                      </span>
                    </div>
                    {!gateway.oauth?.isAnonymous && (
                      <div className="trifold-meta-row">
                        <span className="trifold-meta-label">BOUND KEYS</span>
                        <span className="trifold-meta-value">
                          {registeredPasskeys.length > 0 ? `${registeredPasskeys.length} REGISTERED` : 'NONE DETECTED'}
                        </span>
                      </div>
                    )}
                  </div>

                  {gateway.oauth?.isAnonymous ? (
                    <>
                      <p className="trifold-copy">
                        Anonymous guest sessions cannot register server-side FIDO2 passkeys. Assert a local non-extractable WebCrypto ECDSA P-256 device key, or return to Fold 01 for Google OAuth.
                      </p>
                      <button
                        type="button"
                        id="gateway-btn-local-device-key"
                        className="trifold-action-btn"
                        disabled={busyStage !== null}
                        onClick={() => void handleGuestDeviceAssertion()}
                      >
                        <Fingerprint size={17} color="#00D4FF" />
                        <span>
                          {busyStage === 2 ? 'VERIFYING DEVICE KEY…' : 'ASSERT LOCAL WEBCRYPTO DEVICE KEY'}
                        </span>
                      </button>
                    </>
                  ) : (
                    <>
                      <form onSubmit={(e) => void handleAssertPasskey(e)} className="trifold-fold-body">
                        <div className="trifold-field">
                          <label htmlFor={emailInputId} className="trifold-label">
                            PASSKEY ACCOUNT EMAIL (OPTIONAL FOR DISCOVERABLE)
                          </label>
                          <input
                            id={emailInputId}
                            name="passkeyEmail"
                            type="email"
                            autoComplete="username webauthn"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            value={passkeyEmail}
                            onChange={(e) => setPasskeyEmail(e.target.value)}
                            placeholder="you@sovereign.nyc"
                            className="trifold-input"
                          />
                        </div>

                        <button
                          type="submit"
                          id="gateway-btn-assert-passkey"
                          className="trifold-action-btn"
                          disabled={busyStage !== null || capabilities?.supported === false}
                        >
                          <Fingerprint size={18} color="#00D4FF" />
                          <span>
                            {busyStage === 2 ? 'AWAITING BIOMETRIC ASSERTION…' : 'ASSERT BIOMETRIC PASSKEY'}
                          </span>
                        </button>
                      </form>

                      <button
                        type="button"
                        className="trifold-secondary-btn"
                        onClick={() => setShowRegisterForm((v) => !v)}
                      >
                        <KeyRound size={14} color="#00FF87" />
                        <span>
                          {showRegisterForm ? 'Hide Passkey Enrollment' : 'First time on this device? Bind New Passkey'}
                        </span>
                      </button>

                      {showRegisterForm && (
                        <form onSubmit={(e) => void handleRegisterPasskey(e)} className="trifold-meta-box" style={{ gap: 10 }}>
                          <div className="trifold-field">
                            <label htmlFor={labelInputId} className="trifold-label">
                              DEVICE PASSKEY LABEL
                            </label>
                            <input
                              id={labelInputId}
                              name="passkeyLabel"
                              type="text"
                              value={passkeyLabel}
                              onChange={(e) => setPasskeyLabel(e.target.value)}
                              placeholder="MacBook Touch ID / YubiKey"
                              className="trifold-input"
                            />
                          </div>
                          <button
                            type="submit"
                            id="gateway-btn-bind-passkey"
                            className="trifold-secondary-btn"
                            disabled={busyStage !== null || capabilities?.supported === false}
                          >
                            <ShieldCheck size={14} color="#00FF87" />
                            <span>
                              {busyStage === 2 ? 'BINDING FIDO2 CREDENTIAL…' : 'BIND & ASSERT NEW PASSKEY'}
                            </span>
                          </button>
                        </form>
                      )}
                    </>
                  )}

                  {fold2Done && (
                    <button
                      type="button"
                      className="trifold-secondary-btn"
                      onClick={() => setGateway((prev) => selectInspectedStage(prev, 3))}
                    >
                      <span>Proceed to Fold 03</span>
                      <ArrowRight size={14} />
                    </button>
                  )}
                </div>
              ) : (
                <div className="trifold-compact-summary">
                  <div className="trifold-meta-box">
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">PROOF</span>
                      <span className="trifold-meta-value" style={{ color: '#00FF87' }}>
                        {gateway.passkey?.mode === 'local-device-key' ? 'ECDSA P-256' : 'FIDO2 WEBAUTHN'}
                      </span>
                    </div>
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">CREDENTIAL</span>
                      <span className="trifold-meta-value">
                        {gateway.passkey?.credentialId ? shortHash(gateway.passkey.credentialId) : 'VERIFIED'}
                      </span>
                    </div>
                  </div>
                  <p className="trifold-copy" style={{ fontSize: 12, color: '#7DD3FC' }}>
                    Click header to inspect biometric assertion details.
                  </p>
                </div>
              )}
            </div>

            <div className="trifold-fold-footer">
              <span>STAGE 2 / 3</span>
              <span>FIDO2 / WEBAUTHN L3</span>
            </div>
          </div>
        </article>

        {/* Hinge 2 -> 3 */}
        <div className="trifold-hinge" data-lit={fold2Done ? 'true' : 'false'} aria-hidden="true">
          <div className="trifold-hinge-rail" />
          <div className="trifold-hinge-pin" />
          <div className="trifold-hinge-rail" />
        </div>

        {/* ──────────────── FOLD 03: MASTER KEY DERIVATION ──────────────── */}
        <article
          className="trifold-panel-shell"
          data-fold="3"
          data-status={fold3Status}
          aria-label="Fold 03: Master Key Derivation"
        >
          <div className="trifold-panel-border" aria-hidden="true" />
          <div className="trifold-panel-aura" aria-hidden="true" />
          <div className="trifold-panel-inner">
            <div>
              <button
                type="button"
                className="trifold-fold-trigger"
                aria-disabled={!canAccessStage(gateway, 3)}
                aria-expanded={fold3Status === 'active'}
                onClick={() => {
                  if (!canAccessStage(gateway, 3)) {
                    setErrorMsg('Complete Fold 01 and Fold 02 before Master Key Derivation.');
                    return;
                  }
                  setGateway((prev) => selectInspectedStage(prev, 3));
                }}
              >
                <div>
                  <div className="trifold-fold-kicker">
                    <span>FOLD 03</span>
                    <span>·</span>
                    <span>ENCLAVE SEAL</span>
                  </div>
                  <h2 className="trifold-fold-title">Master Key Derivation</h2>
                </div>
                <span className="trifold-status-chip" data-status={fold3Done ? 'completed' : fold3Status}>
                  {fold3Done ? <CheckCircle2 size={11} /> : fold3Status === 'locked' ? <Lock size={11} /> : <Cpu size={11} />}
                  {fold3Done ? 'DERIVED' : fold3Status === 'locked' ? 'LOCKED' : 'ACTIVE'}
                </span>
              </button>

              {fold3Status === 'locked' ? (
                <div className="trifold-lock-veil">
                  <Lock size={26} color="#FF2E9F" />
                  <div className="trifold-lock-label">AWAITING FOLD 02 · BIOMETRIC PASSKEY</div>
                  <p className="trifold-copy" style={{ fontSize: 12, color: 'rgba(248, 250, 252, 0.72)' }}>
                    Client-side AES-256-GCM DEK unwrapping activates only after Federated OAuth and Biometric Passkey verification.
                  </p>
                </div>
              ) : (
                <div className="trifold-fold-body">
                  <div className="trifold-meta-box">
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">KDF ENGINE</span>
                      <span className="trifold-meta-value">PBKDF2-SHA256 · 210K</span>
                    </div>
                    <div className="trifold-meta-row">
                      <span className="trifold-meta-label">ENVELOPE CIPHER</span>
                      <span className="trifold-meta-value">AES-256-GCM (NON-EXTRACTABLE)</span>
                    </div>
                    {gateway.masterKey && (
                      <>
                        <div className="trifold-meta-row">
                          <span className="trifold-meta-label">SOVEREIGN ID</span>
                          <span className="trifold-meta-value" style={{ color: '#00FF87' }}>
                            {shortHash(gateway.masterKey.sovereignId)}
                            <button
                              type="button"
                              className="trifold-copy-btn"
                              style={{ marginLeft: 8 }}
                              onClick={() => void copyValue(gateway.masterKey!.sovereignId, 'sid')}
                            >
                              {copiedField === 'sid' ? <Check size={10} /> : <Copy size={10} />}
                              {copiedField === 'sid' ? 'COPIED' : 'COPY'}
                            </button>
                          </span>
                        </div>
                        <div className="trifold-meta-row">
                          <span className="trifold-meta-label">PROOF HASH</span>
                          <span className="trifold-meta-value">{shortHash(gateway.masterKey.proofHash)}</span>
                        </div>
                      </>
                    )}
                  </div>

                  {!fold3Done ? (
                    <form onSubmit={(e) => void handleDeriveMasterKey(e)} className="trifold-fold-body">
                      {needsRecoveryInput && (
                        <div className="trifold-field">
                          <label htmlFor={recoveryInputId} className="trifold-label">
                            120-BIT ENCLAVE RECOVERY CODE (BASE64)
                          </label>
                          <input
                            id={recoveryInputId}
                            name="recoveryCode"
                            type="text"
                            autoComplete="off"
                            autoCorrect="off"
                            autoCapitalize="none"
                            spellCheck={false}
                            required
                            value={recoveryInput}
                            onChange={(e) => setRecoveryInput(e.target.value)}
                            placeholder="Paste your saved 120-bit recovery code..."
                            className="trifold-input"
                          />
                        </div>
                      )}

                      <button
                        type="submit"
                        id="gateway-btn-derive-key"
                        className="trifold-action-btn"
                        disabled={busyStage !== null}
                      >
                        <KeyRound size={17} color="#00D4FF" />
                        <span>
                          {busyStage === 3 ? 'DERIVING MASTER KEY…' : 'DERIVE MASTER KEY & UNSEAL DEK'}
                        </span>
                      </button>

                      {!needsRecoveryInput && (
                        <button
                          type="button"
                          className="trifold-secondary-btn"
                          onClick={() => setNeedsRecoveryInput(true)}
                        >
                          <KeyRound size={13} color="#FF7A18" />
                          <span>New browser? Unwrap DEK with 120-bit Recovery Code</span>
                        </button>
                      )}
                    </form>
                  ) : (
                    <>
                      {gateway.masterKey?.isNewEnclave && recoveryCode && (
                        <div className="trifold-recovery-box">
                          <div className="trifold-meta-label" style={{ color: '#FF7A18' }}>
                            ONE-TIME 120-BIT RECOVERY CODE · SAVE OFFLINE NOW
                          </div>
                          <div className="trifold-recovery-code">
                            <code>{recoveryCode}</code>
                            <button
                              type="button"
                              className="trifold-copy-btn"
                              onClick={() => void copyValue(recoveryCode, 'recovery')}
                            >
                              {copiedField === 'recovery' ? <Check size={11} /> : <Copy size={11} />}
                              {copiedField === 'recovery' ? 'COPIED' : 'COPY'}
                            </button>
                          </div>
                          <label htmlFor={ackCheckboxId} className="trifold-checkbox-row">
                            <input
                              id={ackCheckboxId}
                              type="checkbox"
                              className="trifold-checkbox"
                              checked={savedRecoveryAck}
                              onChange={(e) => setSavedRecoveryAck(e.target.checked)}
                            />
                            <span>I have saved this recovery code offline. It cannot be shown again.</span>
                          </label>
                        </div>
                      )}

                      <button
                        type="button"
                        id="gateway-btn-enter-enclave"
                        className="trifold-action-btn"
                        data-variant="enclave"
                        disabled={busyStage !== null}
                        onClick={() => void handleEnterEnclave()}
                      >
                        <ShieldCheck size={18} color="#00FF87" />
                        <span>{busyStage === 'enter' ? 'ENTERING ENCLAVE…' : 'ENTER SOVEREIGN ENCLAVE'}</span>
                        <ArrowRight size={16} />
                      </button>
                    </>
                  )}
                </div>
              )}
            </div>

            <div className="trifold-fold-footer">
              <span>STAGE 3 / 3</span>
              <span>ZERO-KNOWLEDGE DEK</span>
            </div>
          </div>
        </article>
      </div>
    </section>
  );
};
