import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileCheck2,
  Gavel,
  Lock,
  Plus,
  RefreshCw,
  Scale,
  Send,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { useSovereign } from '../context/SovereignContext';
import { NEON } from '../theme';
import {
  KNOWN_DATA_BROKERS,
  STATUTORY_BASIS_OPTIONS,
  computeDeadlineMetrics,
  createBrokerDispatch,
  emptyDsarTrackerState,
  evaluateComplianceDeadlines,
  loadDsarTrackerState,
  recordSignedResponseReceipt,
  saveDsarTrackerState,
  syncDispatchesFromModuleReceipts,
  triggerManualEscalation,
  verifyPenalLogChain,
  type BrokerDsarDispatch,
  type DispatchStatus,
  type DsarTrackerState,
  type PenalEnforcementLogEntry,
  type ResponseOutcome,
} from '../services/dsarTrackerService';
import { downloadStructuredPdf, downloadTextArtifact } from '../services/localVaultService';
import { shortHash } from '../services/sha256Vault';
import { GlassCard, NeonButton, SovereignDialog } from './ui';

type TrackerTab = 'DISPATCHES' | 'RECEIPTS' | 'PENAL_LOGS';
type StatusFilter = 'ALL' | 'ACTIONABLE' | 'LAPSED' | 'COMPLIANT';

interface Props {
  open: boolean;
  onClose: () => void;
  /** Optional pre-selected broker or tab when opened from Privacy Reclaim. */
  initialTab?: TrackerTab;
  initialBroker?: string;
}

const STATUS_BADGE: Record<
  DispatchStatus,
  { label: string; color: string; bg: string; border: string }
> = {
  PENDING_RESPONSE: {
    label: 'MONITORING',
    color: NEON.blue,
    bg: 'rgba(0, 212, 255, 0.12)',
    border: 'rgba(0, 212, 255, 0.45)',
  },
  DUE_SOON: {
    label: 'DUE SOON',
    color: NEON.orange,
    bg: 'rgba(255, 122, 24, 0.14)',
    border: 'rgba(255, 122, 24, 0.5)',
  },
  LAPSED: {
    label: 'DEADLINE LAPSED',
    color: NEON.magenta,
    bg: 'rgba(255, 46, 159, 0.16)',
    border: 'rgba(255, 46, 159, 0.6)',
  },
  ESCALATED: {
    label: 'ESCALATED · PENAL LOG',
    color: NEON.magenta,
    bg: 'rgba(255, 46, 159, 0.18)',
    border: 'rgba(255, 46, 159, 0.65)',
  },
  COMPLIANT_RECEIPT_RECORDED: {
    label: 'SIGNED RECEIPT VERIFIED',
    color: NEON.green,
    bg: 'rgba(0, 255, 135, 0.12)',
    border: 'rgba(0, 255, 135, 0.48)',
  },
};

const OUTCOME_OPTIONS: { value: ResponseOutcome; label: string }[] = [
  { value: 'ERASURE_CONFIRMED', label: 'Erasure Confirmed (Compliant)' },
  { value: 'PARTIAL_SUPPRESSION', label: 'Partial Suppression Confirmed' },
  { value: 'REFUSED_EXEMPTION_CLAIMED', label: 'Refused / Exemption Claimed (Triggers Challenge)' },
];

function todayDateInput(): string {
  return new Date().toISOString().slice(0, 10);
}

export const DsarTrackerModal: React.FC<Props> = ({
  open,
  onClose,
  initialTab = 'DISPATCHES',
  initialBroker,
}) => {
  const { user, sovereignId, receipts, sessionEntries } = useSovereign();

  const [trackerState, setTrackerState] = useState<DsarTrackerState>(emptyDsarTrackerState);
  const [activeTab, setActiveTab] = useState<TrackerTab>(initialTab);
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [showNewForm, setShowNewForm] = useState(false);

  // New dispatch form state
  const [brokerChoice, setBrokerChoice] = useState<string>(initialBroker || KNOWN_DATA_BROKERS[0].name);
  const [customBroker, setCustomBroker] = useState('');
  const [statuteChoice, setStatuteChoice] = useState<string>(STATUTORY_BASIS_OPTIONS[0]);
  const [dispatchedDate, setDispatchedDate] = useState<string>(todayDateInput);

  // Signed receipt recording form state
  const [receiptDispatchId, setReceiptDispatchId] = useState<string>('');
  const [responderRef, setResponderRef] = useState('');
  const [responseOutcome, setResponseOutcome] = useState<ResponseOutcome>('ERASURE_CONFIRMED');
  const [rawReceiptEvidence, setRawReceiptEvidence] = useState('');
  const [receiptNotes, setReceiptNotes] = useState('');

  // Status, error, chain integrity, and previewed escalation notice
  const [bannerStatus, setBannerStatus] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [chainValid, setChainValid] = useState<{ valid: boolean; checkedCount: number }>({
    valid: true,
    checkedCount: 0,
  });
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const persistAndSet = useCallback(
    (next: DsarTrackerState) => {
      setTrackerState(next);
      if (user?.id) saveDsarTrackerState(user.id, next);
    },
    [user?.id],
  );

  const runMonitorSweep = useCallback(async () => {
    if (!user?.id || !sovereignId) return;
    const loaded = loadDsarTrackerState(user.id);
    const synced = await syncDispatchesFromModuleReceipts(
      loaded,
      receipts,
      sessionEntries,
      sovereignId,
    );
    const evaluated = await evaluateComplianceDeadlines(synced.state, sovereignId);
    persistAndSet(evaluated.state);

    const chain = await verifyPenalLogChain(evaluated.state.penalLogs);
    setChainValid({ valid: chain.valid, checkedCount: chain.checkedCount });

    const totalEscalated = synced.newlyEscalatedCount + evaluated.newlyEscalatedCount;
    if (totalEscalated > 0) {
      setBannerStatus(
        `Automated compliance monitor detected ${totalEscalated} lapsed statutory deadline(s), issued formal escalation notice(s), and appended SHA-256 chained penal enforcement log(s).`,
      );
    } else if (synced.importedCount > 0) {
      setBannerStatus(
        `Synchronized ${synced.importedCount} sealed Privacy Reclaim dispatch receipt(s) into the statutory deadline monitor.`,
      );
    }
  }, [user?.id, sovereignId, receipts, sessionEntries, persistAndSet]);

  useEffect(() => {
    if (!open) return;
    setActiveTab(initialTab);
    if (initialBroker) setBrokerChoice(initialBroker);
    void runMonitorSweep();

    const interval = setInterval(() => {
      void runMonitorSweep();
    }, 60_000);
    return () => clearInterval(interval);
  }, [open, initialTab, initialBroker, runMonitorSweep]);

  useEffect(() => {
    let active = true;
    void verifyPenalLogChain(trackerState.penalLogs).then((res) => {
      if (active) setChainValid({ valid: res.valid, checkedCount: res.checkedCount });
    });
    return () => {
      active = false;
    };
  }, [trackerState.penalLogs]);

  // Select default pending dispatch when opening Signed Receipts tab
  useEffect(() => {
    if (!receiptDispatchId && trackerState.dispatches.length > 0) {
      const firstOpen =
        trackerState.dispatches.find((d) => d.status !== 'COMPLIANT_RECEIPT_RECORDED') ??
        trackerState.dispatches[0];
      setReceiptDispatchId(firstOpen.id);
    }
  }, [receiptDispatchId, trackerState.dispatches]);

  const counts = useMemo(() => {
    let active = 0;
    let dueSoon = 0;
    let lapsedOrEscalated = 0;
    let compliant = 0;

    for (const d of trackerState.dispatches) {
      if (d.status === 'COMPLIANT_RECEIPT_RECORDED') compliant++;
      else if (d.status === 'LAPSED' || d.status === 'ESCALATED') lapsedOrEscalated++;
      else if (d.status === 'DUE_SOON') {
        dueSoon++;
        active++;
      } else {
        active++;
      }
    }
    return {
      total: trackerState.dispatches.length,
      active,
      dueSoon,
      lapsedOrEscalated,
      compliant,
      penalLogs: trackerState.penalLogs.length,
    };
  }, [trackerState]);

  const filteredDispatches = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return trackerState.dispatches.filter((d) => {
      if (statusFilter === 'COMPLIANT' && d.status !== 'COMPLIANT_RECEIPT_RECORDED') return false;
      if (statusFilter === 'LAPSED' && d.status !== 'LAPSED' && d.status !== 'ESCALATED') {
        return false;
      }
      if (
        statusFilter === 'ACTIONABLE' &&
        d.status !== 'PENDING_RESPONSE' &&
        d.status !== 'DUE_SOON'
      ) {
        return false;
      }
      if (q) {
        return (
          d.broker.toLowerCase().includes(q) ||
          d.statute.toLowerCase().includes(q) ||
          d.id.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [trackerState.dispatches, statusFilter, searchQuery]);

  const handleCreateDispatch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sovereignId || busy) return;
    setErrorMsg(null);
    setBannerStatus(null);
    setBusy(true);
    try {
      const targetBroker = brokerChoice === '__CUSTOM__' ? customBroker.trim() : brokerChoice;
      const isoDate = `${dispatchedDate}T12:00:00.000Z`;
      const result = await createBrokerDispatch(trackerState, {
        broker: targetBroker,
        statute: statuteChoice,
        sovereignId,
        dispatchedAt: isoDate,
      });
      persistAndSet(result.state);
      setShowNewForm(false);
      setCustomBroker('');
      setReceiptDispatchId(result.dispatch.id);
      if (result.newlyEscalatedCount > 0) {
        setBannerStatus(
          `Logged ${result.dispatch.broker} (${result.dispatch.statute}) — statutory deadline already lapsed! Escalation notice & penal enforcement log entry triggered automatically.`,
        );
      } else {
        setBannerStatus(
          `Logged ${result.dispatch.broker} (${result.dispatch.statute}). Statutory deadline set to ${result.dispatch.deadlineAt.slice(0, 10)} (${result.dispatch.statutoryDays} days).`,
        );
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to register broker dispatch.');
    } finally {
      setBusy(false);
    }
  };

  const handleRecordSignedReceipt = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sovereignId || busy) return;
    setErrorMsg(null);
    setBannerStatus(null);
    setBusy(true);
    try {
      const result = await recordSignedResponseReceipt(trackerState, {
        dispatchId: receiptDispatchId,
        sovereignId,
        responderRef,
        outcome: responseOutcome,
        rawReceiptEvidence,
        notes: receiptNotes,
      });
      persistAndSet(result.state);
      setResponderRef('');
      setRawReceiptEvidence('');
      setReceiptNotes('');
      if (result.escalationTriggered) {
        setBannerStatus(
          `Signed response recorded (${shortHash(result.receipt.receiptDigest)}), but broker claimed an exemption. Supervisory challenge logged in Penal Enforcement Logs.`,
        );
        setActiveTab('PENAL_LOGS');
      } else {
        setBannerStatus(
          `Signed response receipt sealed (${shortHash(result.receipt.receiptDigest)}). Broker marked compliant.`,
        );
      }
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to record signed response receipt.');
    } finally {
      setBusy(false);
    }
  };

  const handleManualEscalate = async (dispatch: BrokerDsarDispatch) => {
    if (!sovereignId || busy) return;
    setErrorMsg(null);
    setBannerStatus(null);
    setBusy(true);
    try {
      const res = await triggerManualEscalation(trackerState, dispatch.id, sovereignId);
      persistAndSet(res.state);
      setExpandedLogId(res.logEntry.logId);
      setActiveTab('PENAL_LOGS');
      setBannerStatus(
        `Escalation notice ${res.logEntry.logId} generated and sealed into the Penal Enforcement Log.`,
      );
    } catch (err: unknown) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not escalate dispatch.');
    } finally {
      setBusy(false);
    }
  };

  const handleExportPenalDossierPdf = async () => {
    if (!sovereignId) return;
    await downloadStructuredPdf(
      `agape-dsar-compliance-dossier-${todayDateInput()}.pdf`,
      'AGAPE SOVEREIGN — DSAR & GDPR ARTICLE 17 COMPLIANCE DOSSIER',
      `Sovereign SHA-256: ${sovereignId} · Generated: ${new Date().toISOString()} · Penal Chain Valid: ${chainValid.valid ? 'YES' : 'TAMPERED'}`,
      [
        {
          heading: '1. Statutory Monitoring Summary',
          lines: [
            `Total Dispatched Data Brokers: ${counts.total}`,
            `Active / Due Soon: ${counts.active} (${counts.dueSoon} due within 7 days)`,
            `Compliant Signed Receipts: ${counts.compliant}`,
            `Lapsed / Escalated Notices: ${counts.lapsedOrEscalated}`,
            `Penal Enforcement Log Entries: ${counts.penalLogs}`,
          ],
        },
        {
          heading: '2. Dispatched Data Brokers & Signed Response Receipts',
          lines:
            trackerState.dispatches.length === 0
              ? ['No broker dispatches recorded yet.']
              : trackerState.dispatches.flatMap((d) => [
                  `${d.broker} [${d.status}] — ${d.statute} (${d.statutoryDays}d)`,
                  `  Dispatched: ${d.dispatchedAt.slice(0, 10)} · Deadline: ${d.deadlineAt.slice(0, 10)} · Dispatch SHA-256: ${d.dispatchReceiptHash}`,
                  d.signedReceipt
                    ? `  Signed Receipt: ${d.signedReceipt.receiptId} · Outcome: ${d.signedReceipt.outcome} · Ref: ${d.signedReceipt.responderRef} · Digest: ${d.signedReceipt.receiptDigest}`
                    : '  Signed Receipt: None recorded',
                ]),
        },
        {
          heading: '3. Penal Enforcement Logs (Hash-Chained)',
          lines:
            trackerState.penalLogs.length === 0
              ? ['No penal enforcement escalations triggered.']
              : trackerState.penalLogs.flatMap((log) => [
                  `${log.logId} — ${log.broker} (${log.triggerMode}, ${log.daysOverdue}d overdue)`,
                  `  Authority: ${log.supervisoryAuthority}`,
                  `  Penalty Ceiling: ${log.statutoryPenaltyCeiling}`,
                  `  Notice SHA-256: ${log.noticeSha256}`,
                  `  Chain Hash: ${log.chainHash}`,
                ]),
        },
      ],
    );
  };

  const openReceiptFormFor = (dispatchId: string) => {
    setReceiptDispatchId(dispatchId);
    setActiveTab('RECEIPTS');
  };

  const viewLogForDispatch = (escalationNoticeId?: string) => {
    if (escalationNoticeId) setExpandedLogId(escalationNoticeId);
    setActiveTab('PENAL_LOGS');
  };

  return (
    <SovereignDialog
      open={open}
      onClose={onClose}
      labelledBy="dsar-tracker-title"
      className="w-full max-w-6xl p-2 sm:p-4"
    >
      <GlassCard className="flex max-h-[90dvh] w-full flex-col overflow-hidden bg-[#060D1F]">
        {/* Modal Header */}
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#00D4FF]/25 bg-[#081228] px-5 py-4 sm:px-6">
          <div className="flex items-start gap-3">
            <div className="mt-0.5 flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[#FF2E9F]/45 bg-[#FF2E9F]/10 text-[#FF2E9F]">
              <Scale className="h-5 w-5" />
            </div>
            <div>
              <div className="font-mono-tech text-[10px] tracking-[0.18em] text-[#FF7A18]">
                GDPR ART. 17 · CCPA §1798.105 · AUTOMATED COMPLIANCE ENGINE
              </div>
              <h1
                id="dsar-tracker-title"
                className="font-orbitron mt-0.5 text-base font-black tracking-wider text-[#F8FAFC] sm:text-lg"
              >
                DSAR &amp; GDPR ARTICLE 17 <span className="text-[#00D4FF]">RESPONSE TRACKER</span>
              </h1>
              <p className="font-mono-tech mt-0.5 text-[11px] text-[#7B9BB5]">
                Zero-knowledge statutory deadline monitor, signed response receipt ledger, &amp; penal enforcement escalations
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <NeonButton
              size="sm"
              color={NEON.blue}
              disabled={busy}
              onClick={() => void runMonitorSweep()}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              SWEEP DEADLINES
            </NeonButton>
            <NeonButton
              size="sm"
              color={NEON.orange}
              onClick={() => void handleExportPenalDossierPdf()}
            >
              <Download className="h-3.5 w-3.5" />
              EXPORT DOSSIER PDF
            </NeonButton>
            <button
              type="button"
              onClick={onClose}
              autoFocus
              aria-label="Close DSAR tracker"
              className="rounded-lg border border-[#FF2E9F]/40 bg-[#FF2E9F]/10 p-2 text-[#FF2E9F] transition-colors hover:bg-[#FF2E9F]/20"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 space-y-5 overflow-y-auto p-5 sm:p-6">
          {/* KPI Telemetry Strip */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
            <div className="rounded-xl border border-[#00D4FF]/25 bg-[#081228] p-3">
              <div className="font-mono-tech text-[10px] tracking-wider text-[#7B9BB5]">
                BROKERS TRACKED
              </div>
              <div className="font-orbitron mt-1 text-xl font-black text-[#00D4FF]">
                {counts.total}
              </div>
              <div className="font-mono-tech text-[10px] text-[#7B9BB5]">
                {counts.active} active ({counts.dueSoon} due ≤7d)
              </div>
            </div>

            <div className="rounded-xl border border-[#00FF87]/25 bg-[#081228] p-3">
              <div className="font-mono-tech text-[10px] tracking-wider text-[#7B9BB5]">
                SIGNED RECEIPTS
              </div>
              <div className="font-orbitron mt-1 text-xl font-black text-[#00FF87]">
                {counts.compliant}
              </div>
              <div className="font-mono-tech text-[10px] text-[#7B9BB5]">
                SHA-256 verified erasure
              </div>
            </div>

            <div className="rounded-xl border border-[#FF2E9F]/35 bg-[#081228] p-3">
              <div className="font-mono-tech text-[10px] tracking-wider text-[#7B9BB5]">
                LAPSED / ESCALATED
              </div>
              <div className="font-orbitron mt-1 text-xl font-black text-[#FF2E9F]">
                {counts.lapsedOrEscalated}
              </div>
              <div className="font-mono-tech text-[10px] text-[#7B9BB5]">
                Statutory window expired
              </div>
            </div>

            <div className="rounded-xl border border-[#FF7A18]/30 bg-[#081228] p-3">
              <div className="font-mono-tech text-[10px] tracking-wider text-[#7B9BB5]">
                PENAL LOG ENTRIES
              </div>
              <div className="font-orbitron mt-1 text-xl font-black text-[#FF7A18]">
                {counts.penalLogs}
              </div>
              <div className="font-mono-tech text-[10px] text-[#7B9BB5]">
                Art. 83 / CCPA §1798.155
              </div>
            </div>

            <div className="col-span-2 rounded-xl border border-[#00D4FF]/25 bg-[#081228] p-3 sm:col-span-1">
              <div className="font-mono-tech text-[10px] tracking-wider text-[#7B9BB5]">
                LOG INTEGRITY
              </div>
              <div
                className="font-orbitron mt-1 flex items-center gap-1.5 text-sm font-black"
                style={{ color: chainValid.valid ? NEON.green : NEON.magenta }}
              >
                <ShieldCheck className="h-4 w-4 shrink-0" />
                {chainValid.valid ? 'CHAIN VALID' : 'CHAIN MISMATCH'}
              </div>
              <div className="font-mono-tech text-[10px] text-[#7B9BB5]">
                {chainValid.checkedCount} SHA-256 link(s)
              </div>
            </div>
          </div>

          {/* Alerts / Status Banners */}
          {bannerStatus && (
            <div
              role="status"
              className="flex items-start justify-between gap-3 rounded-xl border border-[#00D4FF]/45 bg-[#00D4FF]/10 px-4 py-3 text-xs text-[#F8FAFC]"
            >
              <div className="flex items-start gap-2.5">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[#00FF87]" />
                <span>{bannerStatus}</span>
              </div>
              <button
                type="button"
                onClick={() => setBannerStatus(null)}
                aria-label="Dismiss status notice"
                className="text-[#7B9BB5] hover:text-[#F8FAFC]"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-[#FF2E9F]/60 bg-[#FF2E9F]/12 px-4 py-3 text-xs text-[#F8FAFC]"
            >
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#FF2E9F]" />
              <span>{errorMsg}</span>
            </div>
          )}

          {/* Navigation Tabs */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#00D4FF]/15 pb-3">
            <div className="flex flex-wrap gap-2" role="tablist" aria-label="DSAR tracker sections">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'DISPATCHES'}
                onClick={() => setActiveTab('DISPATCHES')}
                className="font-orbitron inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-bold tracking-wider transition-colors"
                style={{
                  borderColor: activeTab === 'DISPATCHES' ? NEON.blue : 'rgba(0,212,255,0.2)',
                  background: activeTab === 'DISPATCHES' ? 'rgba(0,212,255,0.14)' : 'transparent',
                  color: activeTab === 'DISPATCHES' ? NEON.blue : '#7B9BB5',
                }}
              >
                <Clock className="h-3.5 w-3.5" />
                COMPLIANCE MONITOR ({counts.total})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'RECEIPTS'}
                onClick={() => setActiveTab('RECEIPTS')}
                className="font-orbitron inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-bold tracking-wider transition-colors"
                style={{
                  borderColor: activeTab === 'RECEIPTS' ? NEON.green : 'rgba(0,212,255,0.2)',
                  background: activeTab === 'RECEIPTS' ? 'rgba(0,255,135,0.14)' : 'transparent',
                  color: activeTab === 'RECEIPTS' ? NEON.green : '#7B9BB5',
                }}
              >
                <FileCheck2 className="h-3.5 w-3.5" />
                SIGNED RECEIPTS ({counts.compliant})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === 'PENAL_LOGS'}
                onClick={() => setActiveTab('PENAL_LOGS')}
                className="font-orbitron inline-flex items-center gap-2 rounded-lg border px-3.5 py-2 text-xs font-bold tracking-wider transition-colors"
                style={{
                  borderColor: activeTab === 'PENAL_LOGS' ? NEON.magenta : 'rgba(0,212,255,0.2)',
                  background: activeTab === 'PENAL_LOGS' ? 'rgba(255,46,159,0.16)' : 'transparent',
                  color: activeTab === 'PENAL_LOGS' ? NEON.magenta : '#7B9BB5',
                }}
              >
                <Gavel className="h-3.5 w-3.5" />
                PENAL ENFORCEMENT LOGS ({counts.penalLogs})
              </button>
            </div>

            {activeTab === 'DISPATCHES' && (
              <NeonButton
                size="sm"
                color={NEON.green}
                onClick={() => setShowNewForm((prev) => !prev)}
              >
                <Plus className="h-3.5 w-3.5" />
                {showNewForm ? 'HIDE DISPATCH FORM' : 'LOG BROKER DSAR'}
              </NeonButton>
            )}
          </div>

          {/* TAB 1: DISPATCHES & DEADLINE MONITOR */}
          {activeTab === 'DISPATCHES' && (
            <div className="space-y-4">
              {showNewForm && (
                <form
                  onSubmit={(e) => void handleCreateDispatch(e)}
                  className="space-y-4 rounded-xl border border-[#00FF87]/35 bg-[#081329] p-4"
                >
                  <div className="flex items-center justify-between">
                    <h2 className="font-orbitron text-xs font-bold tracking-wider text-[#00FF87]">
                      REGISTER DISPATCHED DATA BROKER DSAR / ART. 17 NOTICE
                    </h2>
                    <span className="font-mono-tech text-[10px] text-[#7B9BB5]">
                      SHA-256 SEALED ON-DEVICE · ZERO PII
                    </span>
                  </div>

                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        TARGET DATA BROKER
                      </span>
                      <select
                        value={brokerChoice}
                        onChange={(e) => setBrokerChoice(e.target.value)}
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      >
                        {KNOWN_DATA_BROKERS.map((b) => (
                          <option key={b.name} value={b.name} className="bg-[#060D1F] text-[#F8FAFC]">
                            {b.name} — {b.category}
                          </option>
                        ))}
                        <option value="__CUSTOM__" className="bg-[#060D1F] text-[#F8FAFC]">
                          Custom Data Broker / Controller…
                        </option>
                      </select>
                    </label>

                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        STATUTORY BASIS (WINDOW)
                      </span>
                      <select
                        value={statuteChoice}
                        onChange={(e) => setStatuteChoice(e.target.value)}
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      >
                        {STATUTORY_BASIS_OPTIONS.map((opt) => (
                          <option key={opt} value={opt} className="bg-[#060D1F] text-[#F8FAFC]">
                            {opt} ({opt.includes('CCPA') ? '45d' : '30d'})
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        DATE DISPATCHED (BACKFILL OR TODAY)
                      </span>
                      <input
                        type="date"
                        value={dispatchedDate}
                        onChange={(e) => setDispatchedDate(e.target.value)}
                        required
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      />
                    </label>
                  </div>

                  {brokerChoice === '__CUSTOM__' && (
                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#FF7A18]">
                        CUSTOM BROKER / CONTROLLER NAME
                      </span>
                      <input
                        type="text"
                        value={customBroker}
                        onChange={(e) => setCustomBroker(e.target.value)}
                        placeholder="e.g. Radaris, BeenVerified, Epsilon…"
                        required
                        className="w-full rounded-lg border border-[#FF7A18]/40 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#FF7A18]"
                      />
                    </label>
                  )}

                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <p className="font-mono-tech text-[11px] text-[#7B9BB5]">
                      Tip: Selecting a date &gt;30 days ago (GDPR) or &gt;45 days ago (CCPA) immediately verifies automated lapse escalation.
                    </p>
                    <NeonButton type="submit" color={NEON.green} size="sm" disabled={busy}>
                      <Send className="h-3.5 w-3.5" />
                      SEAL &amp; START DEADLINE MONITOR
                    </NeonButton>
                  </div>
                </form>
              )}

              {/* Filter & Search Bar */}
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      { id: 'ALL', label: `ALL (${counts.total})` },
                      { id: 'ACTIONABLE', label: `ACTIVE (${counts.active})` },
                      { id: 'LAPSED', label: `LAPSED / ESCALATED (${counts.lapsedOrEscalated})` },
                      { id: 'COMPLIANT', label: `COMPLIANT (${counts.compliant})` },
                    ] as { id: StatusFilter; label: string }[]
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setStatusFilter(f.id)}
                      className="font-mono-tech rounded-full border px-3 py-1 text-[11px] transition-colors"
                      style={{
                        borderColor: statusFilter === f.id ? NEON.blue : 'rgba(0,212,255,0.2)',
                        background: statusFilter === f.id ? 'rgba(0,212,255,0.14)' : 'transparent',
                        color: statusFilter === f.id ? NEON.blue : '#7B9BB5',
                      }}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>

                <input
                  type="search"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter broker, statute, or ID…"
                  aria-label="Filter dispatched data brokers"
                  className="w-full rounded-lg border border-[#00D4FF]/25 bg-[#081228] px-3 py-1.5 text-xs text-[#F8FAFC] outline-none focus:border-[#00D4FF] sm:w-64"
                />
              </div>

              {/* Responsive Compliance Table */}
              {filteredDispatches.length === 0 ? (
                <div className="rounded-xl border border-dashed border-[#00D4FF]/35 bg-[#081228]/60 p-6 text-center">
                  <p className="font-orbitron text-xs font-bold text-[#00D4FF]">
                    NO BROKER DISPATCHES MATCH THIS FILTER
                  </p>
                  <p className="mt-1.5 text-xs text-[#7B9BB5]">
                    Generate a statutory erasure letter in <strong className="text-[#F8FAFC]">Privacy Reclaim</strong> or click{' '}
                    <strong className="text-[#00FF87]">LOG BROKER DSAR</strong> above to start monitoring statutory 30/45-day compliance deadlines.
                  </p>
                </div>
              ) : (
                <div
                  tabIndex={0}
                  role="region"
                  aria-labelledby="dsar-brokers-table-caption"
                  className="dsar-table-wrapper"
                >
                  <table className="dsar-table">
                    <caption id="dsar-brokers-table-caption" className="sr-only">
                      Dispatched data broker DSAR and GDPR Article 17 compliance deadlines
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Data Broker</th>
                        <th scope="col">Statutory Basis</th>
                        <th scope="col">Compliance Window</th>
                        <th scope="col">Receipt / Digest</th>
                        <th scope="col">Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredDispatches.map((d) => {
                        const badge = STATUS_BADGE[d.status];
                        const metrics = computeDeadlineMetrics(d);
                        return (
                          <tr key={d.id}>
                            <th scope="row">
                              <div className="font-orbitron text-xs font-bold text-[#F8FAFC]">
                                {d.broker}
                              </div>
                              <div className="font-mono-tech mt-0.5 text-[10px] font-normal text-[#7B9BB5]">
                                {d.dpoChannel}
                              </div>
                              <div className="font-mono-tech mt-0.5 text-[10px] font-normal text-[#00D4FF]">
                                {d.id}
                              </div>
                            </th>

                            <td>
                              <div className="text-xs font-semibold text-[#F8FAFC]">
                                {d.statute}
                              </div>
                              <div className="font-mono-tech mt-0.5 text-[10px] text-[#7B9BB5]">
                                Sent {d.dispatchedAt.slice(0, 10)} · {d.statutoryDays}d statutory cap
                              </div>
                            </td>

                            <td>
                              <span
                                className="font-orbitron inline-block rounded-full border px-2.5 py-0.5 text-[10px] font-bold tracking-wider"
                                style={{
                                  color: badge.color,
                                  backgroundColor: badge.bg,
                                  borderColor: badge.border,
                                }}
                              >
                                {badge.label}
                              </span>
                              <div className="font-mono-tech mt-1 text-[11px]">
                                {d.status === 'COMPLIANT_RECEIPT_RECORDED' ? (
                                  <span className="text-[#00FF87]">
                                    Closed {d.signedReceipt?.recordedAt.slice(0, 10)}
                                  </span>
                                ) : metrics.daysOverdue > 0 ? (
                                  <span className="font-bold text-[#FF2E9F]">
                                    +{metrics.daysOverdue}d OVERDUE (Due {d.deadlineAt.slice(0, 10)})
                                  </span>
                                ) : (
                                  <span
                                    style={{
                                      color: metrics.daysRemaining <= 7 ? NEON.orange : NEON.blue,
                                    }}
                                  >
                                    {metrics.daysRemaining}d remaining (Due {d.deadlineAt.slice(0, 10)})
                                  </span>
                                )}
                              </div>
                            </td>

                            <td>
                              <div className="font-mono-tech text-[10px] text-[#7B9BB5]">
                                DISPATCH: <span className="text-[#00D4FF]">{shortHash(d.dispatchReceiptHash)}</span>
                              </div>
                              {d.signedReceipt ? (
                                <div className="font-mono-tech mt-0.5 text-[10px] text-[#00FF87]">
                                  SIGNED: {shortHash(d.signedReceipt.receiptDigest)} ({d.signedReceipt.responderRef})
                                </div>
                              ) : (
                                <div className="font-mono-tech mt-0.5 text-[10px] text-[#FF7A18]">
                                  Awaiting broker receipt
                                </div>
                              )}
                            </td>

                            <td>
                              <div className="flex flex-wrap gap-1.5">
                                {d.status !== 'COMPLIANT_RECEIPT_RECORDED' && (
                                  <button
                                    type="button"
                                    onClick={() => openReceiptFormFor(d.id)}
                                    className="font-orbitron rounded-md border border-[#00FF87]/45 bg-[#00FF87]/10 px-2.5 py-1 text-[10px] font-bold text-[#00FF87] hover:bg-[#00FF87]/20"
                                  >
                                    RECORD RECEIPT
                                  </button>
                                )}
                                {d.escalationNoticeId ? (
                                  <button
                                    type="button"
                                    onClick={() => viewLogForDispatch(d.escalationNoticeId)}
                                    className="font-orbitron rounded-md border border-[#FF2E9F]/50 bg-[#FF2E9F]/15 px-2.5 py-1 text-[10px] font-bold text-[#FF2E9F] hover:bg-[#FF2E9F]/25"
                                  >
                                    PENAL NOTICE
                                  </button>
                                ) : (
                                  d.status !== 'COMPLIANT_RECEIPT_RECORDED' && (
                                    <button
                                      type="button"
                                      disabled={busy}
                                      onClick={() => void handleManualEscalate(d)}
                                      className="font-orbitron rounded-md border border-[#FF7A18]/50 bg-[#FF7A18]/12 px-2.5 py-1 text-[10px] font-bold text-[#FF7A18] hover:bg-[#FF7A18]/22"
                                    >
                                      ESCALATE
                                    </button>
                                  )
                                )}
                              </div>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}

          {/* TAB 2: RECORD SIGNED RESPONSE RECEIPTS */}
          {activeTab === 'RECEIPTS' && (
            <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
              <form
                onSubmit={(e) => void handleRecordSignedReceipt(e)}
                className="space-y-4 rounded-xl border border-[#00FF87]/35 bg-[#081228] p-4 sm:p-5"
              >
                <div className="flex items-center gap-2">
                  <FileCheck2 className="h-4 w-4 text-[#00FF87]" />
                  <h2 className="font-orbitron text-xs font-bold tracking-wider text-[#00FF87]">
                    RECORD SIGNED BROKER RESPONSE RECEIPT
                  </h2>
                </div>

                {trackerState.dispatches.length === 0 ? (
                  <p className="text-xs text-[#7B9BB5]">
                    Log a broker DSAR dispatch first in the Compliance Monitor tab before recording a signed response receipt.
                  </p>
                ) : (
                  <>
                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        TARGET DISPATCH
                      </span>
                      <select
                        value={receiptDispatchId}
                        onChange={(e) => setReceiptDispatchId(e.target.value)}
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      >
                        {trackerState.dispatches.map((d) => (
                          <option key={d.id} value={d.id} className="bg-[#060D1F] text-[#F8FAFC]">
                            {d.broker} · {d.statute} ({d.status})
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        BROKER TICKET / DPO CONFIRMATION REF
                      </span>
                      <input
                        type="text"
                        value={responderRef}
                        onChange={(e) => setResponderRef(e.target.value)}
                        placeholder="e.g. DPO-2026-88412 or Portal Ticket #9921"
                        required
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      />
                    </label>

                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        RESPONSE OUTCOME
                      </span>
                      <select
                        value={responseOutcome}
                        onChange={(e) => setResponseOutcome(e.target.value as ResponseOutcome)}
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-sm text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      >
                        {OUTCOME_OPTIONS.map((opt) => (
                          <option key={opt.value} value={opt.value} className="bg-[#060D1F] text-[#F8FAFC]">
                            {opt.label}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#00D4FF]">
                        SIGNED RECEIPT PAYLOAD / DKIM / SIGNATURE HEADER (HASHED ON-DEVICE)
                      </span>
                      <textarea
                        rows={3}
                        value={rawReceiptEvidence}
                        onChange={(e) => setRawReceiptEvidence(e.target.value)}
                        placeholder="Paste broker deletion confirmation email header, PGP/DKIM signature, or portal attestation ID. Hashed via SHA-256 on-device; raw text is never saved."
                        required
                        className="w-full rounded-lg border border-[#00D4FF]/30 bg-[#060D1F] px-3 py-2 text-xs text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      />
                    </label>

                    <label className="block">
                      <span className="font-mono-tech mb-1 block text-[11px] text-[#7B9BB5]">
                        NON-PII AUDIT NOTE (OPTIONAL)
                      </span>
                      <input
                        type="text"
                        value={receiptNotes}
                        onChange={(e) => setReceiptNotes(e.target.value)}
                        placeholder="e.g. Broker confirmed suppression across 3 downstream feeds"
                        className="w-full rounded-lg border border-[#00D4FF]/25 bg-[#060D1F] px-3 py-2 text-xs text-[#F8FAFC] outline-none focus:border-[#00D4FF]"
                      />
                    </label>

                    <NeonButton type="submit" color={NEON.green} size="md" className="w-full" disabled={busy}>
                      <ShieldCheck className="h-4 w-4" />
                      SEAL SIGNED RESPONSE RECEIPT (SHA-256)
                    </NeonButton>
                  </>
                )}
              </form>

              <div className="space-y-3 rounded-xl border border-[#00D4FF]/25 bg-[#081228] p-4 sm:p-5">
                <h2 className="font-orbitron text-xs font-bold tracking-wider text-[#00D4FF]">
                  SEALED SIGNED RESPONSE LEDGER
                </h2>
                {trackerState.dispatches.filter((d) => d.signedReceipt).length === 0 ? (
                  <p className="font-mono-tech text-xs text-[#7B9BB5]">
                    No signed response receipts recorded yet. When a broker confirms deletion or claims an exemption, seal their confirmation here.
                  </p>
                ) : (
                  <div className="max-h-96 space-y-2.5 overflow-y-auto pr-1">
                    {trackerState.dispatches
                      .filter((d) => Boolean(d.signedReceipt))
                      .map((d) => {
                        const r = d.signedReceipt!;
                        const isRefusal = r.outcome === 'REFUSED_EXEMPTION_CLAIMED';
                        return (
                          <div
                            key={r.receiptId}
                            className="rounded-lg border p-3 text-xs"
                            style={{
                              borderColor: isRefusal ? 'rgba(255,46,159,0.45)' : 'rgba(0,255,135,0.35)',
                              background: isRefusal ? 'rgba(255,46,159,0.06)' : 'rgba(0,255,135,0.05)',
                            }}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-orbitron font-bold text-[#F8FAFC]">
                                {d.broker} · {r.responderRef}
                              </span>
                              <span
                                className="font-mono-tech rounded-full border px-2 py-0.5 text-[10px]"
                                style={{
                                  color: isRefusal ? NEON.magenta : NEON.green,
                                  borderColor: isRefusal ? NEON.magenta : NEON.green,
                                }}
                              >
                                {r.outcome.replace(/_/g, ' ')}
                              </span>
                            </div>
                            <div className="font-mono-tech mt-1.5 space-y-0.5 text-[10px] text-[#7B9BB5]">
                              <div>RECEIPT ID: {r.receiptId} · SEALED: {r.recordedAt}</div>
                              <div className="break-all text-[#00D4FF]">
                                RECEIPT DIGEST: {r.receiptDigest}
                              </div>
                              <div className="break-all text-[#00FF87]">
                                PAYLOAD SHA-256: {r.payloadDigest}
                              </div>
                              {r.notes && <div className="text-[#E8F4FF]">NOTE: {r.notes}</div>}
                            </div>
                          </div>
                        );
                      })}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 3: PENAL ENFORCEMENT LOGS & ESCALATION NOTICES */}
          {activeTab === 'PENAL_LOGS' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#FF2E9F]/35 bg-[#FF2E9F]/8 p-4">
                <div className="flex items-start gap-3">
                  <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-[#FF2E9F]" />
                  <div>
                    <div className="font-orbitron text-xs font-bold text-[#FF2E9F]">
                      AUTOMATED PENAL ENFORCEMENT LOG · SHA-256 HASH CHAIN
                    </div>
                    <p className="mt-0.5 text-xs text-[#E8F4FF]">
                      Entries trigger automatically when statutory 30-day (GDPR Art. 17) or 45-day (CCPA §1798.105) broker deadlines lapse without a compliant erasure receipt, or when an exemption refusal is challenged.
                    </p>
                  </div>
                </div>
                <span
                  className="font-mono-tech rounded-full border px-3 py-1 text-[11px]"
                  style={{
                    color: chainValid.valid ? NEON.green : NEON.magenta,
                    borderColor: chainValid.valid ? 'rgba(0,255,135,0.45)' : 'rgba(255,46,159,0.6)',
                    background: 'rgba(6,13,31,0.8)',
                  }}
                >
                  {chainValid.valid
                    ? `CHAIN INTEGRITY VERIFIED (${chainValid.checkedCount})`
                    : 'CHAIN INTEGRITY VIOLATION'}
                </span>
              </div>

              {trackerState.penalLogs.length === 0 ? (
                <div className="rounded-xl border border-dashed border-[#00D4FF]/35 bg-[#081228]/60 p-6 text-center">
                  <p className="font-orbitron text-xs font-bold text-[#00D4FF]">
                    NO PENAL ENFORCEMENT ESCALATIONS TRIGGERED
                  </p>
                  <p className="mt-1.5 text-xs text-[#7B9BB5]">
                    All monitored data brokers are currently within statutory compliance windows or have recorded compliant signed receipts.
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {trackerState.penalLogs.map((log: PenalEnforcementLogEntry) => {
                    const expanded = expandedLogId === log.logId;
                    return (
                      <div
                        key={log.logId}
                        className="rounded-xl border border-[#FF2E9F]/40 bg-[#081228] p-4"
                      >
                        <div className="flex flex-wrap items-start justify-between gap-3">
                          <div>
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-orbitron text-xs font-black text-[#FF2E9F]">
                                {log.broker}
                              </span>
                              <span className="font-mono-tech rounded-full border border-[#FF2E9F]/50 bg-[#FF2E9F]/15 px-2.5 py-0.5 text-[10px] text-[#FF2E9F]">
                                {log.triggerMode.replace(/_/g, ' ')}
                              </span>
                              <span className="font-mono-tech rounded-full border border-[#FF7A18]/50 bg-[#FF7A18]/12 px-2.5 py-0.5 text-[10px] text-[#FF7A18]">
                                {log.daysOverdue > 0 ? `${log.daysOverdue}d OVERDUE` : 'IMMEDIATE ESCALATION'}
                              </span>
                            </div>
                            <div className="font-mono-tech mt-1 text-[11px] text-[#E8F4FF]">
                              {log.legalCitation} · {log.supervisoryAuthority}
                            </div>
                            <div className="font-mono-tech mt-0.5 text-[11px] text-[#FF7A18]">
                              PENALTY CEILING: {log.statutoryPenaltyCeiling}
                            </div>
                          </div>

                          <div className="flex flex-wrap gap-2">
                            <NeonButton
                              size="sm"
                              color={NEON.blue}
                              onClick={() =>
                                setExpandedLogId(expanded ? null : log.logId)
                              }
                            >
                              {expanded ? 'HIDE NOTICE' : 'VIEW NOTICE'}
                            </NeonButton>
                            <NeonButton
                              size="sm"
                              color={NEON.magenta}
                              onClick={() =>
                                downloadTextArtifact(
                                  `escalation-notice-${log.broker.replace(/\W+/g, '-').toLowerCase()}-${log.logId}.txt`,
                                  log.escalationNoticeText,
                                  'text/plain',
                                )
                              }
                            >
                              <Download className="h-3.5 w-3.5" />
                              NOTICE (.TXT)
                            </NeonButton>
                          </div>
                        </div>

                        <div className="font-mono-tech mt-3 grid grid-cols-1 gap-1 rounded-lg border border-[#00D4FF]/15 bg-[#060D1F] p-2.5 text-[10px] text-[#7B9BB5] sm:grid-cols-2">
                          <div>LOG ID: <span className="text-[#F8FAFC]">{log.logId}</span></div>
                          <div>TRIGGERED: <span className="text-[#F8FAFC]">{log.triggeredAt}</span></div>
                          <div className="truncate">NOTICE SHA-256: <span className="text-[#00D4FF]">{log.noticeSha256}</span></div>
                          <div className="truncate">CHAIN HASH: <span className="text-[#00FF87]">{log.chainHash}</span></div>
                        </div>

                        {expanded && (
                          <pre className="font-mono-tech mt-3 max-h-60 overflow-auto whitespace-pre-wrap rounded-lg border border-[#FF2E9F]/30 bg-[#050A18] p-3 text-[11px] leading-relaxed text-[#E8F4FF]">
                            {log.escalationNoticeText}
                          </pre>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}

          {/* Zero-Knowledge Guarantee Strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#00D4FF]/20 bg-[#081228]/70 px-4 py-2.5 text-[11px] text-[#7B9BB5]">
            <span className="flex items-center gap-2">
              <Lock className="h-3.5 w-3.5 text-[#00FF87]" />
              <span>
                <strong className="text-[#F8FAFC]">Zero-Knowledge Enforcement Ledger:</strong> All statutory countdowns, signed receipt hashes, and penal chains are computed and stored exclusively on your device.
              </span>
            </span>
            <span className="font-mono-tech text-[10px] text-[#00D4FF]">
              LAST SWEEP: {trackerState.lastSweepAt.slice(0, 19).replace('T', ' ')}Z
            </span>
          </div>
        </div>
      </GlassCard>
    </SovereignDialog>
  );
};
