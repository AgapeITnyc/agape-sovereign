/**
 * Automated DSAR & GDPR Article 17 Response Tracker Service
 *
 * Zero-knowledge, on-device statutory compliance monitoring across dispatched
 * data brokers:
 *  - Tracks statutory response windows (GDPR Art. 17 / Art. 12(3): 30 days;
 *    CCPA §1798.105 / §1798.130: 45 days; General Deletion: 30 days).
 *  - Records signed broker response receipts bound with SHA-256 digests.
 *  - Automatically detects lapsed deadlines and triggers formal escalation
 *    notices paired with a tamper-evident, hash-chained Penal Enforcement Log.
 *
 * Security & privacy invariants:
 *  - CSPRNG identifiers (`crypto.randomUUID()`), never `Math.random()`.
 *  - Raw PII (names, emails, raw response bodies) is never stored in
 *    metadata or logs — only non-PII references and SHA-256 digests.
 */
import type { ModuleReceipt } from './moduleAgents';
import { canonicalJson } from './receiptIntegrity';
import { sha256Hex } from './sha256Vault';

export type StatutoryBasis =
  | 'GDPR Article 17 (EU/UK)'
  | 'CCPA §1798.105 (California)'
  | 'General Deletion Request';

export type DispatchStatus =
  | 'PENDING_RESPONSE'
  | 'DUE_SOON'
  | 'LAPSED'
  | 'ESCALATED'
  | 'COMPLIANT_RECEIPT_RECORDED';

export type ResponseOutcome =
  | 'ERASURE_CONFIRMED'
  | 'PARTIAL_SUPPRESSION'
  | 'REFUSED_EXEMPTION_CLAIMED';

export type PenalTriggerMode =
  | 'AUTO_DEADLINE_LAPSE'
  | 'MANUAL_ESCALATION'
  | 'EXEMPTION_CHALLENGE';

export interface BrokerCatalogEntry {
  name: string;
  dpoChannel: string;
  category: string;
}

export const KNOWN_DATA_BROKERS: readonly BrokerCatalogEntry[] = [
  { name: 'Acxiom', dpoChannel: 'privacy@acxiom.com · Consumer Opt-Out Portal', category: 'Marketing & Identity Graph' },
  { name: 'Experian Marketing', dpoChannel: 'optout@experian.com · DPO Compliance Desk', category: 'Credit & Consumer Dossier' },
  { name: 'LexisNexis', dpoChannel: 'privacy.information@lexisnexis.com · Risk Solutions DPO', category: 'Public Records & Risk' },
  { name: 'LiveRamp', dpoChannel: 'privacy@liveramp.com · IdentityLink Opt-Out', category: 'AdTech Identity Resolution' },
  { name: 'Spokeo', dpoChannel: 'privacy@spokeo.com · People Search Suppression', category: 'People Search Aggregator' },
  { name: 'Whitepages', dpoChannel: 'support@whitepages.com · Privacy & Suppression Desk', category: 'Directory & Background' },
] as const;

export const STATUTORY_BASIS_OPTIONS: readonly StatutoryBasis[] = [
  'GDPR Article 17 (EU/UK)',
  'CCPA §1798.105 (California)',
  'General Deletion Request',
] as const;

export interface SignedResponseReceipt {
  receiptId: string;
  recordedAt: string;
  responderRef: string;
  outcome: ResponseOutcome;
  signatureAlgorithm: 'SHA-256-ENVELOPE-ATTESTATION';
  /** SHA-256 digest of the raw broker confirmation / signature artifact (never raw PII). */
  payloadDigest: string;
  /** SHA-256 digest binding dispatch, broker, statute, responderRef, outcome, and payloadDigest. */
  receiptDigest: string;
  notes: string;
}

export interface BrokerDsarDispatch {
  id: string;
  broker: string;
  dpoChannel: string;
  statute: string;
  statutoryDays: number;
  dispatchedAt: string;
  deadlineAt: string;
  dispatchReceiptHash: string;
  sourceReceiptId?: string;
  status: DispatchStatus;
  signedReceipt?: SignedResponseReceipt;
  escalationNoticeId?: string;
  escalatedAt?: string;
  lastEvaluatedAt: string;
}

export interface PenalEnforcementLogEntry {
  logId: string;
  dispatchId: string;
  broker: string;
  statute: string;
  triggeredAt: string;
  deadlineAt: string;
  daysOverdue: number;
  triggerMode: PenalTriggerMode;
  supervisoryAuthority: string;
  statutoryPenaltyCeiling: string;
  legalCitation: string;
  escalationNoticeText: string;
  noticeSha256: string;
  prevChainHash: string;
  chainHash: string;
}

export interface DsarTrackerState {
  version: 1;
  dispatches: BrokerDsarDispatch[];
  penalLogs: PenalEnforcementLogEntry[];
  lastSweepAt: string;
}

export interface StatutoryPenalProfile {
  days: number;
  authority: string;
  penaltyCeiling: string;
  legalCitation: string;
}

const DAY_MS = 86_400_000;
const DUE_SOON_WINDOW_DAYS = 7;
const GENESIS_CHAIN_HASH = '0'.repeat(64);
const STORAGE_PREFIX = 'agape-dsar-tracker::';

function csprngId(prefix: string): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return `${prefix}_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
  }
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${hex}`;
}

export function statutoryWindowDays(statute: string): number {
  const s = statute.toUpperCase();
  if (s.includes('CCPA') || s.includes('CPRA') || s.includes('1798')) return 45;
  return 30;
}

export function statutoryPenalProfile(statute: string): StatutoryPenalProfile {
  const s = statute.toUpperCase();
  if (s.includes('GDPR') || s.includes('ART. 17') || s.includes('ARTICLE 17')) {
    return {
      days: 30,
      authority: 'EU/UK Lead Supervisory Authority (GDPR Art. 77)',
      penaltyCeiling: 'GDPR Art. 83(5)(b): Up to €20,000,000 or 4% of worldwide annual turnover',
      legalCitation: 'GDPR Art. 17(1), Art. 12(3), Art. 77 & Art. 83(5)(b)',
    };
  }
  if (s.includes('CCPA') || s.includes('CPRA') || s.includes('1798')) {
    return {
      days: 45,
      authority: 'California Privacy Protection Agency (CPPA) & CA Attorney General',
      penaltyCeiling: 'Cal. Civ. Code §1798.155 / §1798.199.90: $2,500 per violation ($7,500 intentional)',
      legalCitation: 'Cal. Civ. Code §1798.105, §1798.130(a)(2)(A) & §1798.155',
    };
  }
  return {
    days: 30,
    authority: 'FTC Bureau of Consumer Protection / Applicable State Attorney General',
    penaltyCeiling: '15 U.S.C. §45 (FTC Act §5) & State Privacy Statute Civil Penalties',
    legalCitation: '15 U.S.C. §45 & Statutory Consumer Deletion Demand',
  };
}

export function resolveBrokerChannel(brokerName: string): string {
  const match = KNOWN_DATA_BROKERS.find(
    (b) => b.name.toLowerCase() === brokerName.trim().toLowerCase(),
  );
  return match?.dpoChannel ?? `${brokerName.trim()} Privacy / Data Protection Officer`;
}

export function computeDeadlineMetrics(
  dispatch: Pick<BrokerDsarDispatch, 'deadlineAt' | 'status' | 'signedReceipt' | 'escalationNoticeId'>,
  nowMs = Date.now(),
): {
  computedStatus: DispatchStatus;
  msRemaining: number;
  daysRemaining: number;
  daysOverdue: number;
} {
  const deadlineMs = new Date(dispatch.deadlineAt).getTime();
  const msRemaining = deadlineMs - nowMs;
  const daysRemaining = Math.ceil(msRemaining / DAY_MS);
  const daysOverdue = msRemaining < 0 ? Math.max(1, Math.ceil(Math.abs(msRemaining) / DAY_MS)) : 0;

  if (
    dispatch.signedReceipt &&
    (dispatch.signedReceipt.outcome === 'ERASURE_CONFIRMED' ||
      dispatch.signedReceipt.outcome === 'PARTIAL_SUPPRESSION')
  ) {
    return {
      computedStatus: 'COMPLIANT_RECEIPT_RECORDED',
      msRemaining,
      daysRemaining,
      daysOverdue: 0,
    };
  }

  if (dispatch.escalationNoticeId || dispatch.status === 'ESCALATED') {
    return { computedStatus: 'ESCALATED', msRemaining, daysRemaining, daysOverdue };
  }

  if (msRemaining < 0) {
    return { computedStatus: 'LAPSED', msRemaining, daysRemaining: 0, daysOverdue };
  }

  if (daysRemaining <= DUE_SOON_WINDOW_DAYS) {
    return { computedStatus: 'DUE_SOON', msRemaining, daysRemaining, daysOverdue: 0 };
  }

  return { computedStatus: 'PENDING_RESPONSE', msRemaining, daysRemaining, daysOverdue: 0 };
}

export function buildEscalationNoticeText(params: {
  dispatch: BrokerDsarDispatch;
  sovereignId: string;
  daysOverdue: number;
  triggeredAt: string;
  triggerMode: PenalTriggerMode;
}): string {
  const profile = statutoryPenalProfile(params.dispatch.statute);
  const reason =
    params.triggerMode === 'EXEMPTION_CHALLENGE'
      ? 'UNSUBSTANTIATED EXEMPTION REFUSAL — FORMAL SUPERVISORY CHALLENGE'
      : `STATUTORY DEADLINE LAPSED (${params.daysOverdue} DAY(S) OVERDUE)`;

  return [
    'AGAPE SOVEREIGN ENCLAVE — FORMAL DSAR / ERASURE ESCALATION & PENAL NOTICE',
    '========================================================================',
    `Notice Timestamp (UTC): ${params.triggeredAt}`,
    `Trigger Classification: ${reason}`,
    `Sovereign Subject SHA-256 ID: ${params.sovereignId}`,
    `Target Data Broker: ${params.dispatch.broker}`,
    `DPO / Compliance Channel: ${params.dispatch.dpoChannel}`,
    `Statutory Basis Invoked: ${params.dispatch.statute}`,
    `Legal Citation: ${profile.legalCitation}`,
    `Original Dispatch ID: ${params.dispatch.id}`,
    `Original Dispatch Timestamp: ${params.dispatch.dispatchedAt}`,
    `Statutory Response Deadline: ${params.dispatch.deadlineAt} (${params.dispatch.statutoryDays} calendar days)`,
    `Dispatch SHA-256 Receipt Digest: ${params.dispatch.dispatchReceiptHash}`,
    '',
    '1. NOTICE OF NON-COMPLIANCE',
    `You have failed to provide a verified, compliant erasure confirmation within the`,
    `mandatory ${params.dispatch.statutoryDays}-day statutory period governing ${params.dispatch.statute}.`,
    `As of ${params.triggeredAt}, this request is ${params.daysOverdue} day(s) past statutory deadline.`,
    '',
    '2. REGULATORY & PENAL EXPOSURE',
    `Supervisory Authority: ${profile.authority}`,
    `Applicable Administrative Penalty Ceiling: ${profile.penaltyCeiling}`,
    '',
    '3. DEMAND FOR IMMEDIATE REMEDIATION',
    `Confirm complete erasure and downstream sub-processor propagation in writing`,
    `and furnish a signed confirmation reference immediately to cure ongoing non-compliance.`,
    `This notice is sealed on-device with SHA-256 integrity for supervisory submission.`,
  ].join('\n');
}

async function computeChainHash(entry: Omit<PenalEnforcementLogEntry, 'chainHash'>): Promise<string> {
  return sha256Hex(canonicalJson(entry));
}

export async function verifyPenalLogChain(logs: PenalEnforcementLogEntry[]): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenLogId?: string;
}> {
  // Stored newest-first or arbitrary; sort oldest-first by prevChainHash chain order.
  const ordered = [...logs].reverse();
  let expectedPrev = GENESIS_CHAIN_HASH;

  for (const entry of ordered) {
    const computedNoticeHash = await sha256Hex(entry.escalationNoticeText);
    if (computedNoticeHash !== entry.noticeSha256) {
      return { valid: false, checkedCount: ordered.length, brokenLogId: entry.logId };
    }
    if (entry.prevChainHash !== expectedPrev) {
      return { valid: false, checkedCount: ordered.length, brokenLogId: entry.logId };
    }
    const { chainHash, ...rest } = entry;
    const expectedChain = await computeChainHash(rest);
    if (expectedChain !== chainHash) {
      return { valid: false, checkedCount: ordered.length, brokenLogId: entry.logId };
    }
    expectedPrev = chainHash;
  }

  return { valid: true, checkedCount: ordered.length };
}

export async function evaluateComplianceDeadlines(
  state: DsarTrackerState,
  sovereignId: string,
  nowDate = new Date(),
): Promise<{
  state: DsarTrackerState;
  newlyEscalatedCount: number;
  lapsedCount: number;
}> {
  const nowIso = nowDate.toISOString();
  const nowMs = nowDate.getTime();
  let newlyEscalatedCount = 0;
  let lapsedCount = 0;

  let nextLogs = [...state.penalLogs];
  const nextDispatches: BrokerDsarDispatch[] = [];

  for (const d of state.dispatches) {
    const metrics = computeDeadlineMetrics(d, nowMs);

    if (metrics.computedStatus === 'LAPSED' && !d.escalationNoticeId) {
      // Automatically trigger escalation notice + penal enforcement log entry.
      const profile = statutoryPenalProfile(d.statute);
      const logId = csprngId('penal');
      const escalationNoticeText = buildEscalationNoticeText({
        dispatch: d,
        sovereignId,
        daysOverdue: metrics.daysOverdue,
        triggeredAt: nowIso,
        triggerMode: 'AUTO_DEADLINE_LAPSE',
      });
      const noticeSha256 = await sha256Hex(escalationNoticeText);
      const prevChainHash = nextLogs[0]?.chainHash ?? GENESIS_CHAIN_HASH;
      const unsigned: Omit<PenalEnforcementLogEntry, 'chainHash'> = {
        logId,
        dispatchId: d.id,
        broker: d.broker,
        statute: d.statute,
        triggeredAt: nowIso,
        deadlineAt: d.deadlineAt,
        daysOverdue: metrics.daysOverdue,
        triggerMode: 'AUTO_DEADLINE_LAPSE',
        supervisoryAuthority: profile.authority,
        statutoryPenaltyCeiling: profile.penaltyCeiling,
        legalCitation: profile.legalCitation,
        escalationNoticeText,
        noticeSha256,
        prevChainHash,
      };
      const chainHash = await computeChainHash(unsigned);
      nextLogs = [{ ...unsigned, chainHash }, ...nextLogs];
      newlyEscalatedCount++;
      lapsedCount++;

      nextDispatches.push({
        ...d,
        status: 'ESCALATED',
        escalationNoticeId: logId,
        escalatedAt: nowIso,
        lastEvaluatedAt: nowIso,
      });
      continue;
    }

    if (metrics.computedStatus === 'ESCALATED' || metrics.computedStatus === 'LAPSED') {
      lapsedCount++;
    }

    nextDispatches.push({
      ...d,
      status: metrics.computedStatus,
      lastEvaluatedAt: nowIso,
    });
  }

  return {
    state: {
      version: 1,
      dispatches: nextDispatches,
      penalLogs: nextLogs,
      lastSweepAt: nowIso,
    },
    newlyEscalatedCount,
    lapsedCount,
  };
}

export async function createBrokerDispatch(
  state: DsarTrackerState,
  params: {
    broker: string;
    statute: string;
    sovereignId: string;
    dispatchedAt?: string;
    dispatchReceiptHash?: string;
    sourceReceiptId?: string;
    now?: Date;
  },
): Promise<{ state: DsarTrackerState; dispatch: BrokerDsarDispatch; newlyEscalatedCount: number }> {
  const broker = params.broker.trim();
  if (!broker) throw new Error('Broker name is required.');
  const statute = params.statute.trim() || STATUTORY_BASIS_OPTIONS[0];
  const statutoryDays = statutoryWindowDays(statute);
  const dispatchedDate = params.dispatchedAt ? new Date(params.dispatchedAt) : new Date();
  if (Number.isNaN(dispatchedDate.getTime())) {
    throw new Error('Dispatched date is invalid.');
  }

  const deadlineDate = new Date(dispatchedDate.getTime() + statutoryDays * DAY_MS);
  const id = csprngId('dsar');
  const dispatchedAt = dispatchedDate.toISOString();
  const dispatchReceiptHash =
    params.dispatchReceiptHash ||
    (await sha256Hex(
      canonicalJson({
        id,
        broker,
        statute,
        sovereignId: params.sovereignId,
        dispatchedAt,
      }),
    ));

  const newDispatch: BrokerDsarDispatch = {
    id,
    broker,
    dpoChannel: resolveBrokerChannel(broker),
    statute,
    statutoryDays,
    dispatchedAt,
    deadlineAt: deadlineDate.toISOString(),
    dispatchReceiptHash,
    sourceReceiptId: params.sourceReceiptId,
    status: 'PENDING_RESPONSE',
    lastEvaluatedAt: new Date().toISOString(),
  };

  const preState: DsarTrackerState = {
    ...state,
    dispatches: [newDispatch, ...state.dispatches],
  };

  const evaluated = await evaluateComplianceDeadlines(
    preState,
    params.sovereignId,
    params.now ?? new Date(),
  );
  const finalDispatch =
    evaluated.state.dispatches.find((d) => d.id === id) ?? newDispatch;

  return {
    state: evaluated.state,
    dispatch: finalDispatch,
    newlyEscalatedCount: evaluated.newlyEscalatedCount,
  };
}

export async function recordSignedResponseReceipt(
  state: DsarTrackerState,
  params: {
    dispatchId: string;
    sovereignId: string;
    responderRef: string;
    outcome: ResponseOutcome;
    rawReceiptEvidence: string;
    notes?: string;
    now?: Date;
  },
): Promise<{
  state: DsarTrackerState;
  receipt: SignedResponseReceipt;
  escalationTriggered: boolean;
}> {
  const target = state.dispatches.find((d) => d.id === params.dispatchId);
  if (!target) throw new Error('Dispatch record not found.');

  const responderRef = params.responderRef.trim();
  const evidence = params.rawReceiptEvidence.trim();
  if (!responderRef) throw new Error('Broker confirmation / DPO reference ID is required.');
  if (!evidence) throw new Error('Signed response payload, header, or confirmation hash is required.');

  const recordedAt = (params.now ?? new Date()).toISOString();
  const payloadDigest = await sha256Hex(evidence);
  const receiptId = csprngId('rcp');
  const receiptDigest = await sha256Hex(
    canonicalJson({
      receiptId,
      dispatchId: target.id,
      broker: target.broker,
      statute: target.statute,
      sovereignId: params.sovereignId,
      responderRef,
      outcome: params.outcome,
      payloadDigest,
      recordedAt,
    }),
  );

  const signedReceipt: SignedResponseReceipt = {
    receiptId,
    recordedAt,
    responderRef,
    outcome: params.outcome,
    signatureAlgorithm: 'SHA-256-ENVELOPE-ATTESTATION',
    payloadDigest,
    receiptDigest,
    notes: (params.notes ?? '').trim(),
  };

  let nextLogs = [...state.penalLogs];
  let escalationTriggered = false;
  let escalationNoticeId = target.escalationNoticeId;
  let escalatedAt = target.escalatedAt;
  let nextStatus: DispatchStatus =
    params.outcome === 'REFUSED_EXEMPTION_CLAIMED'
      ? 'ESCALATED'
      : 'COMPLIANT_RECEIPT_RECORDED';

  if (params.outcome === 'REFUSED_EXEMPTION_CLAIMED') {
    const metrics = computeDeadlineMetrics(target, (params.now ?? new Date()).getTime());
    const profile = statutoryPenalProfile(target.statute);
    const logId = csprngId('penal');
    const escalationNoticeText = buildEscalationNoticeText({
      dispatch: target,
      sovereignId: params.sovereignId,
      daysOverdue: metrics.daysOverdue,
      triggeredAt: recordedAt,
      triggerMode: 'EXEMPTION_CHALLENGE',
    });
    const noticeSha256 = await sha256Hex(escalationNoticeText);
    const prevChainHash = nextLogs[0]?.chainHash ?? GENESIS_CHAIN_HASH;
    const unsigned: Omit<PenalEnforcementLogEntry, 'chainHash'> = {
      logId,
      dispatchId: target.id,
      broker: target.broker,
      statute: target.statute,
      triggeredAt: recordedAt,
      deadlineAt: target.deadlineAt,
      daysOverdue: metrics.daysOverdue,
      triggerMode: 'EXEMPTION_CHALLENGE',
      supervisoryAuthority: profile.authority,
      statutoryPenaltyCeiling: profile.penaltyCeiling,
      legalCitation: profile.legalCitation,
      escalationNoticeText,
      noticeSha256,
      prevChainHash,
    };
    const chainHash = await computeChainHash(unsigned);
    nextLogs = [{ ...unsigned, chainHash }, ...nextLogs];
    escalationNoticeId = logId;
    escalatedAt = recordedAt;
    escalationTriggered = true;
    nextStatus = 'ESCALATED';
  }

  const nextDispatches = state.dispatches.map((d) =>
    d.id === target.id
      ? {
          ...d,
          status: nextStatus,
          signedReceipt,
          escalationNoticeId,
          escalatedAt,
          lastEvaluatedAt: recordedAt,
        }
      : d,
  );

  return {
    state: {
      ...state,
      dispatches: nextDispatches,
      penalLogs: nextLogs,
      lastSweepAt: recordedAt,
    },
    receipt: signedReceipt,
    escalationTriggered,
  };
}

export async function triggerManualEscalation(
  state: DsarTrackerState,
  dispatchId: string,
  sovereignId: string,
  now = new Date(),
): Promise<{ state: DsarTrackerState; logEntry: PenalEnforcementLogEntry }> {
  const target = state.dispatches.find((d) => d.id === dispatchId);
  if (!target) throw new Error('Dispatch record not found.');
  if (target.status === 'COMPLIANT_RECEIPT_RECORDED') {
    throw new Error('Cannot escalate a dispatch with a compliant erasure receipt.');
  }

  const nowIso = now.toISOString();
  const metrics = computeDeadlineMetrics(target, now.getTime());
  const profile = statutoryPenalProfile(target.statute);
  const logId = csprngId('penal');
  const escalationNoticeText = buildEscalationNoticeText({
    dispatch: target,
    sovereignId,
    daysOverdue: metrics.daysOverdue,
    triggeredAt: nowIso,
    triggerMode: metrics.daysOverdue > 0 ? 'AUTO_DEADLINE_LAPSE' : 'MANUAL_ESCALATION',
  });
  const noticeSha256 = await sha256Hex(escalationNoticeText);
  const prevChainHash = state.penalLogs[0]?.chainHash ?? GENESIS_CHAIN_HASH;
  const unsigned: Omit<PenalEnforcementLogEntry, 'chainHash'> = {
    logId,
    dispatchId: target.id,
    broker: target.broker,
    statute: target.statute,
    triggeredAt: nowIso,
    deadlineAt: target.deadlineAt,
    daysOverdue: metrics.daysOverdue,
    triggerMode: metrics.daysOverdue > 0 ? 'AUTO_DEADLINE_LAPSE' : 'MANUAL_ESCALATION',
    supervisoryAuthority: profile.authority,
    statutoryPenaltyCeiling: profile.penaltyCeiling,
    legalCitation: profile.legalCitation,
    escalationNoticeText,
    noticeSha256,
    prevChainHash,
  };
  const chainHash = await computeChainHash(unsigned);
  const logEntry: PenalEnforcementLogEntry = { ...unsigned, chainHash };

  const nextDispatches = state.dispatches.map((d) =>
    d.id === target.id
      ? {
          ...d,
          status: 'ESCALATED' as const,
          escalationNoticeId: d.escalationNoticeId ?? logId,
          escalatedAt: d.escalatedAt ?? nowIso,
          lastEvaluatedAt: nowIso,
        }
      : d,
  );

  return {
    state: {
      ...state,
      dispatches: nextDispatches,
      penalLogs: [logEntry, ...state.penalLogs],
      lastSweepAt: nowIso,
    },
    logEntry,
  };
}

export async function syncDispatchesFromModuleReceipts(
  state: DsarTrackerState,
  receipts: ModuleReceipt[],
  sessionEntries: Record<string, Record<string, string>>,
  sovereignId: string,
): Promise<{ state: DsarTrackerState; importedCount: number; newlyEscalatedCount: number }> {
  const existingReceiptIds = new Set(
    state.dispatches.map((d) => d.sourceReceiptId).filter(Boolean),
  );
  let working = state;
  let importedCount = 0;
  let newlyEscalatedCount = 0;

  const reclaimReceipts = receipts.filter((r) => r.moduleId === 'privacy_reclaim');
  for (const r of reclaimReceipts) {
    if (existingReceiptIds.has(r.sha256Id)) continue;
    const sessionData = sessionEntries[r.sha256Id];
    const brokerFinding = r.verification.findings.find((f) => f.label === 'Target Broker')?.value;
    const statuteFinding = r.verification.findings.find((f) => f.label === 'Statutory Basis')?.value;

    const broker = sessionData?.broker || brokerFinding || 'Dispatched Data Broker';
    const statute = sessionData?.statute || statuteFinding || 'GDPR Article 17 (EU/UK)';

    const res = await createBrokerDispatch(working, {
      broker,
      statute,
      sovereignId,
      dispatchedAt: r.sealedAt,
      dispatchReceiptHash: r.sha256Id,
      sourceReceiptId: r.sha256Id,
    });
    working = res.state;
    importedCount++;
    newlyEscalatedCount += res.newlyEscalatedCount;
    existingReceiptIds.add(r.sha256Id);
  }

  return { state: working, importedCount, newlyEscalatedCount };
}

export function emptyDsarTrackerState(): DsarTrackerState {
  return {
    version: 1,
    dispatches: [],
    penalLogs: [],
    lastSweepAt: new Date().toISOString(),
  };
}

export function loadDsarTrackerState(uid: string): DsarTrackerState {
  if (typeof localStorage === 'undefined') return emptyDsarTrackerState();
  try {
    const raw = localStorage.getItem(`${STORAGE_PREFIX}${uid}`);
    if (!raw) return emptyDsarTrackerState();
    const parsed = JSON.parse(raw) as Partial<DsarTrackerState>;
    if (!Array.isArray(parsed.dispatches) || !Array.isArray(parsed.penalLogs)) {
      return emptyDsarTrackerState();
    }
    return {
      version: 1,
      dispatches: parsed.dispatches,
      penalLogs: parsed.penalLogs,
      lastSweepAt: parsed.lastSweepAt ?? new Date().toISOString(),
    };
  } catch {
    return emptyDsarTrackerState();
  }
}

export function saveDsarTrackerState(uid: string, state: DsarTrackerState): void {
  if (typeof localStorage === 'undefined') return;
  try {
    localStorage.setItem(`${STORAGE_PREFIX}${uid}`, JSON.stringify(state));
  } catch {
    // Quota exceeded or private mode — keep running in memory.
  }
}
