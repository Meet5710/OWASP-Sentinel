import React, { useState, useEffect, useCallback, useMemo } from 'react';
import {
  History,
  Search,
  RefreshCw,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  Clock,
  SkipForward,
  Ban,
  ChevronDown,
  ChevronUp,
  Terminal,
  Trash2,
  ExternalLink,
  Copy,
  Check,
  X,
  Activity,
} from 'lucide-react';
import { api } from '../services/api';
import type { AuthorizedAsset } from '../types/api';
import type { ActiveTab } from './Sidebar';
import { formatExactDateTime, formatRelativeTime, formatDuration } from '../utils/formatters';
import {
  type KaliToolHistoryEntry,
  type OwaspV2ScanSummary,
  countNonEmptyOutputLines,
  loadKaliHistoryEntryFullOutput,
  loadKaliToolHistory,
  loadKaliToolHistoryAsync,
  saveKaliToolHistory,
  isV2ScanActive,
} from '../utils/scanHistoryStorage';

interface ScanHistoryTabProps {
  assets: AuthorizedAsset[];
  onSelectTarget: (targetId: string) => void;
  onNavigateToTab: (tab: ActiveTab) => void;
  onRefreshData?: () => Promise<void>;
}

interface V2ToolRow {
  id: string;
  tool_name: string;
  category: string;
  phase_number: number;
  phase_name: string;
  status: string;
  command_display: string | null;
  tool_version: string | null;
  target_used: string | null;
  duration_seconds: number;
  exit_code: number | null;
  timeout_seconds: number | null;
  timeout_hit: boolean;
  partial_results_preserved: boolean;
  skip_reason: string | null;
  error_message: string | null;
  findings_extracted: number;
  stdout_length: number;
  stderr_length: number;
}

interface InspectedToolOutput {
  title: string;
  target: string;
  status: string;
  command: string;
  durationSeconds: number;
  exitCode: number | null;
  toolVersion?: string | null;
  stdout: string;
  stderr: string;
}

type StatusFilter = 'ALL' | 'COMPLETED' | 'RUNNING' | 'CANCELLED' | 'FAILED';
type ToolStatusFilter = 'ALL' | 'COMPLETED' | 'FAILED' | 'TIMEOUT' | 'SKIPPED' | 'RUNNING';

function getScanStatusBadgeClass(status: string): string {
  switch (status) {
    case 'COMPLETED':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    case 'RUNNING':
    case 'PENDING':
    case 'CANCELLING':
      return 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30 animate-pulse';
    case 'CANCELLED':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    case 'FAILED':
    default:
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
  }
}

function getToolStatusBadgeClass(status: string): string {
  switch (status) {
    case 'COMPLETED':
      return 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-300 border-emerald-500/30';
    case 'RUNNING':
      return 'bg-indigo-500/15 text-indigo-600 dark:text-indigo-300 border-indigo-500/30';
    case 'SKIPPED':
      return 'bg-slate-500/15 text-slate-500 dark:text-slate-400 border-slate-500/25';
    case 'TIMEOUT':
      return 'bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/30';
    case 'CANCELLED':
      return 'bg-amber-500/15 text-amber-600 dark:text-amber-300 border-amber-500/30';
    case 'FAILED':
      return 'bg-rose-500/15 text-rose-600 dark:text-rose-300 border-rose-500/30';
    default:
      return 'bg-slate-500/10 text-slate-500 dark:text-slate-400 border-slate-500/20';
  }
}

export const ScanHistoryTab: React.FC<ScanHistoryTabProps> = ({
  assets,
  onSelectTarget,
  onNavigateToTab,
  onRefreshData,
}) => {
  const [scans, setScans] = useState<OwaspV2ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('ALL');

  const [expandedScanId, setExpandedScanId] = useState<string | null>(null);
  const [scanToolsCache, setScanToolsCache] = useState<Record<string, V2ToolRow[]>>({});
  const [loadingToolsFor, setLoadingToolsFor] = useState<string | null>(null);
  const [toolFilter, setToolFilter] = useState<ToolStatusFilter>('ALL');
  const [cancellingId, setCancellingId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const [kaliHistory, setKaliHistory] = useState<KaliToolHistoryEntry[]>(() => loadKaliToolHistory());
  const [inspectedOutput, setInspectedOutput] = useState<InspectedToolOutput | null>(null);
  const [loadingToolOutput, setLoadingToolOutput] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);
  const [modalSearchQuery, setModalSearchQuery] = useState('');
  const [modalLineLimit, setModalLineLimit] = useState(25000);

  useEffect(() => {
    setModalSearchQuery('');
    setModalLineLimit(25000);
  }, [inspectedOutput]);

  const modalComputed = useMemo(() => {
    if (!inspectedOutput) {
      return {
        totalLines: 0,
        filteredLinesCount: 0,
        matchedCount: 0,
        displayedStdout: '',
        displayedStderr: '',
        isWindowed: false,
      };
    }
    const rawOut = inspectedOutput.stdout || '';
    const rawErr = inspectedOutput.stderr || '';
    const totalLines = countNonEmptyOutputLines(rawOut);
    const q = modalSearchQuery.trim().toLowerCase();

    if (q) {
      const outMatches: string[] = [];
      for (const ln of rawOut.split(/\r?\n/)) {
        if (ln.toLowerCase().includes(q)) outMatches.push(ln);
      }
      const errMatches: string[] = [];
      if (rawErr) {
        for (const ln of rawErr.split(/\r?\n/)) {
          if (ln.toLowerCase().includes(q)) errMatches.push(ln);
        }
      }
      const slicedOut = outMatches.length > modalLineLimit ? outMatches.slice(0, modalLineLimit) : outMatches;
      return {
        totalLines,
        filteredLinesCount: outMatches.length,
        matchedCount: outMatches.length + errMatches.length,
        displayedStdout: slicedOut.join('\n'),
        displayedStderr: errMatches.slice(0, modalLineLimit).join('\n'),
        isWindowed: outMatches.length > modalLineLimit,
      };
    }

    if (totalLines <= modalLineLimit) {
      return {
        totalLines,
        filteredLinesCount: totalLines,
        matchedCount: 0,
        displayedStdout: rawOut,
        displayedStderr: rawErr,
        isWindowed: false,
      };
    }
    const splitLines = rawOut.split(/\r?\n/);
    if (splitLines.length <= modalLineLimit) {
      return {
        totalLines,
        filteredLinesCount: splitLines.length,
        matchedCount: 0,
        displayedStdout: rawOut,
        displayedStderr: rawErr,
        isWindowed: false,
      };
    }
    return {
      totalLines,
      filteredLinesCount: splitLines.length,
      matchedCount: 0,
      displayedStdout: splitLines.slice(0, modalLineLimit).join('\n'),
      displayedStderr: rawErr,
      isWindowed: true,
    };
  }, [inspectedOutput, modalSearchQuery, modalLineLimit]);

  const fetchScans = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    setLoadError(null);
    try {
      const data = await api.getOwaspV2Scans(50);
      setScans(Array.isArray(data) ? data : []);
    } catch (e: any) {
      setLoadError(e?.message || 'Failed to load OWASP Pipeline scan history.');
    } finally {
      if (!silent) setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  // Sync single-tool Kali history (including full IndexedDB outputs) & pipeline scan history
  useEffect(() => {
    let active = true;
    const syncKaliHistory = () => {
      loadKaliToolHistoryAsync().then((hydrated) => {
        if (active) setKaliHistory(hydrated);
      });
    };
    const syncPipelineHistory = () => {
      fetchScans(true);
    };
    syncKaliHistory();
    window.addEventListener('storage', syncKaliHistory);
    window.addEventListener('focus', syncKaliHistory);
    window.addEventListener('sentinel-kali-history-updated', syncKaliHistory);
    window.addEventListener('sentinel-scan-history-updated', syncPipelineHistory);
    return () => {
      active = false;
      window.removeEventListener('storage', syncKaliHistory);
      window.removeEventListener('focus', syncKaliHistory);
      window.removeEventListener('sentinel-kali-history-updated', syncKaliHistory);
      window.removeEventListener('sentinel-scan-history-updated', syncPipelineHistory);
    };
  }, [fetchScans]);

  const hasActiveScans = useMemo(() => scans.some((s) => isV2ScanActive(s.status)), [scans]);

  useEffect(() => {
    if (!hasActiveScans) return;
    const timer = setInterval(() => {
      fetchScans(true);
      if (expandedScanId) {
        api
          .getOwaspV2ScanTools(expandedScanId)
          .then((res) => {
            if (Array.isArray(res?.tools)) {
              setScanToolsCache((prev) => ({ ...prev, [expandedScanId]: res.tools }));
            }
          })
          .catch(() => {});
      }
    }, 3500);
    return () => clearInterval(timer);
  }, [hasActiveScans, expandedScanId, fetchScans]);

  const loadToolsForScan = async (scanId: string, force = false) => {
    if (expandedScanId === scanId && !force) {
      setExpandedScanId(null);
      return;
    }
    setExpandedScanId(scanId);
    setToolFilter('ALL');
    if (scanToolsCache[scanId] && !force) return;

    setLoadingToolsFor(scanId);
    try {
      const res = await api.getOwaspV2ScanTools(scanId);
      setScanToolsCache((prev) => ({
        ...prev,
        [scanId]: Array.isArray(res?.tools) ? res.tools : [],
      }));
    } catch (e: any) {
      setLoadError(e?.message || 'Failed to load tool breakdown.');
    } finally {
      setLoadingToolsFor(null);
    }
  };

  const openKaliHistoryEntry = async (h: KaliToolHistoryEntry) => {
    setLoadingToolOutput(true);
    try {
      let fullOut = h.output;
      let fullErr = h.stderr;
      if (h.outputTruncatedPreview || !fullOut) {
        const idbData = await loadKaliHistoryEntryFullOutput(h.id);
        if (idbData && idbData.output.length >= (fullOut?.length || 0)) {
          fullOut = idbData.output;
          fullErr = idbData.stderr;
        }
      }
      setInspectedOutput({
        title: h.tool,
        target: h.target,
        status: h.returncode === 0 ? 'COMPLETED' : 'NON_ZERO_EXIT',
        command: h.command,
        durationSeconds: h.elapsed,
        exitCode: h.returncode,
        stdout: fullOut || '(no output)',
        stderr: fullErr || '',
      });
    } finally {
      setLoadingToolOutput(false);
    }
  };

  const handleInspectToolOutput = async (scanId: string, toolName: string) => {
    setLoadingToolOutput(true);
    try {
      const detail = await api.getOwaspV2ToolOutput(scanId, toolName);
      setInspectedOutput({
        title: `${detail.tool_name} (Phase ${detail.phase_number})`,
        target: detail.target_used || '',
        status: detail.status || 'UNKNOWN',
        command: detail.command_display || detail.skip_reason || detail.tool_name,
        durationSeconds: Number(detail.duration_seconds || 0),
        exitCode: detail.exit_code ?? null,
        toolVersion: detail.tool_version || null,
        stdout:
          detail.stdout ||
          (detail.skip_reason ? `SKIPPED: ${detail.skip_reason}` : '(no stdout captured)'),
        stderr: detail.stderr || detail.error_message || '',
      });
    } catch (e: any) {
      setLoadError(e?.message || `Failed to load output for ${toolName}.`);
    } finally {
      setLoadingToolOutput(false);
    }
  };

  const handleCancelScan = async (scanId: string) => {
    setCancellingId(scanId);
    try {
      await api.cancelOwaspV2Scan(scanId);
      await fetchScans(true);
      if (onRefreshData) {
        onRefreshData().catch(() => {});
      }
    } catch (e: any) {
      setLoadError(e?.message || 'Failed to cancel scan.');
    } finally {
      setCancellingId(null);
    }
  };

  const handleDeleteScan = async (scanId: string) => {
    if (deletingId === scanId) return;
    setDeletingId(scanId);
    setLoadError(null);
    try {
      await api.deleteOwaspV2Scan(scanId);
      setScans((prev) => prev.filter((s) => s.scan_id !== scanId));
      if (expandedScanId === scanId) setExpandedScanId(null);
      window.dispatchEvent(new Event('sentinel-scan-history-updated'));
    } catch (e: any) {
      setLoadError(e?.message || 'Failed to delete scan history entry.');
    } finally {
      setDeletingId(null);
    }
  };

  const handleOpenFindingsForScan = (scan: OwaspV2ScanSummary) => {
    let matchedTargetId = scan.target_id || '';
    if (!matchedTargetId) {
      const lower = scan.target.toLowerCase();
      const matchedAsset = assets.find(
        (a) =>
          a.canonical_url.toLowerCase() === lower ||
          (a.hostname && lower.includes(a.hostname.toLowerCase())) ||
          (a.host && lower.includes(a.host.toLowerCase()))
      );
      if (matchedAsset) matchedTargetId = matchedAsset.id;
    }
    if (matchedTargetId) {
      onSelectTarget(matchedTargetId);
    }
    onNavigateToTab('findings');
  };

  const filteredScans = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return scans.filter((s) => {
      if (statusFilter !== 'ALL') {
        if (statusFilter === 'RUNNING') {
          if (!isV2ScanActive(s.status)) return false;
        } else if (s.status !== statusFilter) {
          return false;
        }
      }
      if (!q) return true;
      return (
        s.target.toLowerCase().includes(q) ||
        s.scan_id.toLowerCase().includes(q) ||
        (s.current_phase || '').toLowerCase().includes(q)
      );
    });
  }, [scans, searchQuery, statusFilter]);

  const filteredKaliHistory = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return kaliHistory;
    return kaliHistory.filter(
      (h) =>
        h.target.toLowerCase().includes(q) ||
        h.tool.toLowerCase().includes(q) ||
        h.command.toLowerCase().includes(q)
    );
  }, [kaliHistory, searchQuery]);

  const summaryStats = useMemo(() => {
    const uniqueTargets = new Set(scans.map((s) => s.target)).size;
    const totalFindings = scans.reduce((acc, s) => acc + (s.findings_count || 0), 0);
    const activeCount = scans.filter((s) => isV2ScanActive(s.status)).length;
    return {
      totalScans: scans.length,
      uniqueTargets,
      totalFindings,
      activeCount,
    };
  }, [scans]);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <div className="flex items-center space-x-3">
            <div className="p-2.5 rounded-2xl bg-gradient-to-br from-indigo-600 via-blue-700 to-cyan-600 text-white shadow-lg shadow-indigo-500/30 border border-white/30">
              <History className="w-5 h-5 text-indigo-100 stroke-[2.2]" />
            </div>
            <div>
              <h1 className="text-2xl font-bold text-slate-900 dark:text-white tracking-tight">
                Scan History & Target Archive
              </h1>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Persistent history of OWASP Pipeline target assessments and Kali tool runs across refreshes
              </p>
            </div>
          </div>
        </div>

        <button
          type="button"
          onClick={() => {
            fetchScans();
            setKaliHistory(loadKaliToolHistory());
          }}
          disabled={loading}
          className="inline-flex items-center space-x-2 px-4 py-2 rounded-xl bg-white/80 dark:bg-slate-900/70 hover:bg-white dark:hover:bg-slate-800 border border-slate-200 dark:border-white/10 text-xs font-semibold text-slate-700 dark:text-slate-200 shadow-sm transition cursor-pointer disabled:opacity-60"
        >
          <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh History</span>
        </button>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Total Pipeline Scans
          </p>
          <p className="text-2xl font-bold text-slate-900 dark:text-white mt-1">
            {summaryStats.totalScans}
          </p>
        </div>
        <div className="p-4 rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Scanned Targets
          </p>
          <p className="text-2xl font-bold text-indigo-600 dark:text-indigo-400 mt-1">
            {summaryStats.uniqueTargets}
          </p>
        </div>
        <div className="p-4 rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Active Scans
          </p>
          <p className="text-2xl font-bold text-cyan-600 dark:text-cyan-400 mt-1">
            {summaryStats.activeCount}
          </p>
        </div>
        <div className="p-4 rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md">
          <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
            Findings Across Scans
          </p>
          <p className="text-2xl font-bold text-rose-600 dark:text-rose-400 mt-1">
            {summaryStats.totalFindings}
          </p>
        </div>
      </div>

      {loadError && (
        <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-600 dark:text-rose-300 flex items-center justify-between">
          <span>{loadError}</span>
          <button
            type="button"
            onClick={() => setLoadError(null)}
            className="text-rose-500 hover:text-rose-700 cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      )}

      {/* Search & Filter Bar */}
      <div className="flex flex-col md:flex-row items-stretch md:items-center justify-between gap-3 p-3.5 rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by target URL, host, scan ID, or Kali tool..."
            className="w-full pl-10 pr-4 py-2 rounded-xl bg-slate-100/80 dark:bg-slate-950/60 border border-slate-200/80 dark:border-white/10 text-xs text-slate-800 dark:text-slate-100 placeholder-slate-400 focus:outline-none focus:ring-2 focus:ring-indigo-500/40"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {(['ALL', 'COMPLETED', 'RUNNING', 'CANCELLED', 'FAILED'] as StatusFilter[]).map((st) => (
            <button
              key={st}
              type="button"
              onClick={() => setStatusFilter(st)}
              className={`px-3 py-1.5 rounded-lg text-[11px] font-semibold border transition cursor-pointer ${
                statusFilter === st
                  ? 'bg-indigo-600 text-white border-indigo-500 shadow-sm'
                  : 'bg-slate-100/70 dark:bg-white/[0.04] text-slate-600 dark:text-slate-300 border-slate-200/80 dark:border-white/10 hover:bg-slate-200/70 dark:hover:bg-white/[0.08]'
              }`}
            >
              {st}
            </button>
          ))}
        </div>
      </div>

      {/* OWASP Pipeline Scanned Targets History */}
      <div className="rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md overflow-hidden shadow-sm">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-white/10 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Activity className="w-4 h-4 text-indigo-500" />
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              OWASP Pipeline Target Scans
            </h2>
            <span className="text-[11px] px-2 py-0.5 rounded-full bg-indigo-500/10 text-indigo-600 dark:text-indigo-300 font-semibold">
              {filteredScans.length}
            </span>
          </div>
          <span className="text-[11px] text-slate-400">
            Persisted in database — survives page refreshes &amp; restarts
          </span>
        </div>

        {loading && scans.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-400">Loading saved scan history…</div>
        ) : filteredScans.length === 0 ? (
          <div className="p-8 text-center space-y-2">
            <p className="text-sm font-medium text-slate-600 dark:text-slate-300">
              No OWASP Pipeline target scans recorded yet
            </p>
            <p className="text-xs text-slate-400">
              Run a Full OWASP Pipeline scan from the Kali Pentester tab to archive results here.
            </p>
            <button
              type="button"
              onClick={() => onNavigateToTab('kali_pentester')}
              className="mt-2 inline-flex items-center space-x-1.5 px-3.5 py-1.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-xs font-semibold transition cursor-pointer"
            >
              <Terminal className="w-3.5 h-3.5" />
              <span>Go to Kali Pentester</span>
            </button>
          </div>
        ) : (
          <div className="divide-y divide-slate-200/70 dark:divide-white/[0.06]">
            {filteredScans.map((scan) => {
              const isExpanded = expandedScanId === scan.scan_id;
              const active = isV2ScanActive(scan.status);
              const scanTools = scanToolsCache[scan.scan_id] || [];
              const filteredScanTools =
                toolFilter === 'ALL'
                  ? scanTools
                  : scanTools.filter((t) => t.status === toolFilter);

              return (
                <div key={scan.scan_id} className="transition">
                  <div className="px-5 py-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 hover:bg-slate-50/80 dark:hover:bg-white/[0.02]">
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[10px] font-bold uppercase tracking-wider border ${getScanStatusBadgeClass(
                            scan.status
                          )}`}
                        >
                          {scan.status}
                        </span>
                        <span className="text-sm font-bold text-slate-900 dark:text-white font-mono truncate">
                          {scan.target}
                        </span>
                        <span className="text-[10px] font-mono text-slate-400">
                          #{scan.scan_id.slice(0, 8)}
                        </span>
                      </div>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500 dark:text-slate-400">
                        <span title={formatExactDateTime(scan.created_at)}>
                          Started {formatRelativeTime(scan.created_at)} (
                          {formatExactDateTime(scan.created_at)})
                        </span>
                        <span>Duration: {formatDuration(scan.duration_seconds)}</span>
                        {active && scan.current_phase && (
                          <span className="text-indigo-500 dark:text-indigo-300 font-medium">
                            Phase {scan.current_phase_number || 1}: {scan.current_phase}
                            {scan.current_tool ? ` • ${scan.current_tool}` : ''}
                          </span>
                        )}
                      </div>

                      {/* Tool counts strip */}
                      <div className="flex flex-wrap items-center gap-2 pt-0.5 text-[11px]">
                        <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400 font-medium">
                          <CheckCircle2 className="w-3 h-3" /> {scan.completed_tools} completed
                        </span>
                        <span className="inline-flex items-center gap-1 text-slate-500 dark:text-slate-400">
                          <SkipForward className="w-3 h-3" /> {scan.skipped_tools} skipped
                        </span>
                        <span className="inline-flex items-center gap-1 text-rose-600 dark:text-rose-400">
                          <XCircle className="w-3 h-3" /> {scan.failed_tools} failed
                        </span>
                        <span className="inline-flex items-center gap-1 text-amber-600 dark:text-amber-400">
                          <Clock className="w-3 h-3" /> {scan.timeout_tools} timeout
                        </span>
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-rose-500/10 text-rose-600 dark:text-rose-300 font-semibold">
                          <ShieldAlert className="w-3 h-3" /> {scan.findings_count} findings
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      {active && (
                        <button
                          type="button"
                          onClick={() => handleCancelScan(scan.scan_id)}
                          disabled={cancellingId === scan.scan_id}
                          className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                        >
                          <Ban className="w-3.5 h-3.5" />
                          <span>{cancellingId === scan.scan_id ? 'Cancelling…' : 'Cancel'}</span>
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => handleOpenFindingsForScan(scan)}
                        className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-indigo-500/15 hover:bg-indigo-500/25 text-indigo-700 dark:text-indigo-300 border border-indigo-500/30 text-xs font-semibold transition cursor-pointer"
                      >
                        <ExternalLink className="w-3.5 h-3.5" />
                        <span>View Findings</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => loadToolsForScan(scan.scan_id)}
                        className="inline-flex items-center space-x-1.5 px-3 py-1.5 rounded-xl bg-slate-100 dark:bg-white/[0.06] hover:bg-slate-200 dark:hover:bg-white/[0.12] text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-white/10 text-xs font-semibold transition cursor-pointer"
                      >
                        {isExpanded ? (
                          <ChevronUp className="w-3.5 h-3.5" />
                        ) : (
                          <ChevronDown className="w-3.5 h-3.5" />
                        )}
                        <span>{isExpanded ? 'Hide Tools' : 'Inspect Tools'}</span>
                      </button>

                      <button
                        type="button"
                        onClick={() => handleDeleteScan(scan.scan_id)}
                        disabled={deletingId === scan.scan_id}
                        title={`Delete scan history for ${scan.target}`}
                        aria-label={`Delete scan history for ${scan.target}`}
                        className="inline-flex items-center space-x-1 px-2.5 py-1.5 rounded-xl bg-rose-500/10 hover:bg-rose-500/20 text-rose-600 dark:text-rose-300 border border-rose-500/25 text-xs font-semibold transition cursor-pointer disabled:opacity-50"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>{deletingId === scan.scan_id ? 'Deleting…' : 'Delete'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Expanded Per-Tool Breakdown */}
                  {isExpanded && (
                    <div className="px-5 pb-5 pt-2 bg-slate-50/80 dark:bg-slate-950/40 border-t border-slate-200/70 dark:border-white/[0.06] space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          {(['ALL', 'COMPLETED', 'FAILED', 'TIMEOUT', 'SKIPPED', 'RUNNING'] as ToolStatusFilter[]).map(
                            (tf) => (
                              <button
                                key={tf}
                                type="button"
                                onClick={() => setToolFilter(tf)}
                                className={`px-2.5 py-1 rounded-lg text-[10px] font-semibold border transition cursor-pointer ${
                                  toolFilter === tf
                                    ? 'bg-indigo-600 text-white border-indigo-500'
                                    : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-white/10'
                                }`}
                              >
                                {tf}
                              </button>
                            )
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => loadToolsForScan(scan.scan_id, true)}
                          className="text-[11px] text-indigo-600 dark:text-indigo-400 hover:underline cursor-pointer"
                        >
                          Reload Tool Matrix
                        </button>
                      </div>

                      {loadingToolsFor === scan.scan_id ? (
                        <div className="py-4 text-xs text-slate-400">Loading tool executions…</div>
                      ) : filteredScanTools.length === 0 ? (
                        <div className="py-4 text-xs text-slate-400">
                          No tool executions matching filter.
                        </div>
                      ) : (
                        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2 max-h-96 overflow-y-auto pr-1">
                          {filteredScanTools.map((tool) => (
                            <div
                              key={tool.id}
                              role="button"
                              tabIndex={0}
                              onClick={() => handleInspectToolOutput(scan.scan_id, tool.tool_name)}
                              onKeyDown={(e) => {
                                if (e.key === 'Enter' || e.key === ' ') {
                                  e.preventDefault();
                                  handleInspectToolOutput(scan.scan_id, tool.tool_name);
                                }
                              }}
                              className="p-2.5 rounded-xl bg-white dark:bg-slate-900/80 border border-slate-200/80 dark:border-white/10 hover:border-indigo-500/40 text-left transition cursor-pointer space-y-1"
                            >
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-xs font-mono font-bold text-slate-900 dark:text-white truncate">
                                  {tool.tool_name}
                                </span>
                                <div className="flex items-center gap-1.5 shrink-0">
                                  {tool.status === 'RUNNING' && (
                                    <button
                                      type="button"
                                      onClick={(e) => {
                                        e.stopPropagation();
                                        api.skipOwaspV2Tool(scan.scan_id, tool.tool_name).then(() => {
                                          loadToolsForScan(scan.scan_id, true);
                                          fetchScans(true);
                                        }).catch(() => {});
                                      }}
                                      className="px-1.5 py-0.5 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 text-[9px] font-bold cursor-pointer"
                                      title={`Terminate '${tool.tool_name}' immediately and continue scan`}
                                    >
                                      Skip
                                    </button>
                                  )}
                                  <span
                                    className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border ${getToolStatusBadgeClass(
                                      tool.status
                                    )}`}
                                  >
                                    {tool.status}
                                  </span>
                                </div>
                              </div>
                              <div className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                                P{tool.phase_number}: {tool.phase_name}
                              </div>
                              <div className="flex items-center justify-between text-[10px] text-slate-400 font-mono">
                                <span>{formatDuration(tool.duration_seconds)}</span>
                                <span>
                                  {tool.findings_extracted > 0
                                    ? `${tool.findings_extracted} findings`
                                    : tool.skip_reason
                                    ? 'Skipped'
                                    : `${tool.stdout_length}B out`}
                                </span>
                              </div>
                            </div>
                          ))}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Persisted Individual Kali Tool Executions */}
      <div className="rounded-2xl bg-white/75 dark:bg-slate-900/60 border border-slate-200/80 dark:border-white/10 backdrop-blur-md overflow-hidden shadow-sm">
        <div className="px-5 py-3.5 border-b border-slate-200/70 dark:border-white/10 flex items-center justify-between">
          <div className="flex items-center space-x-2">
            <Terminal className="w-4 h-4 text-green-500" />
            <h2 className="text-sm font-bold text-slate-900 dark:text-white">
              Individual Kali Tool Execution History
            </h2>
            <span className="text-[11px] px-2 py-0.5 rounded-full bg-green-500/10 text-green-600 dark:text-green-300 font-semibold">
              {filteredKaliHistory.length}
            </span>
          </div>
          {kaliHistory.length > 0 && (
            <button
              type="button"
              onClick={() => {
                setKaliHistory([]);
                saveKaliToolHistory([]);
                window.dispatchEvent(new Event('sentinel-kali-history-updated'));
              }}
              className="inline-flex items-center space-x-1 text-[11px] text-slate-400 hover:text-rose-500 transition cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clear Kali History</span>
            </button>
          )}
        </div>

        {filteredKaliHistory.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-400">
            No single-tool Kali executions saved yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-200/60 dark:divide-white/[0.05] max-h-80 overflow-y-auto">
            {filteredKaliHistory.map((h) => (
              <div
                key={h.id}
                role="button"
                tabIndex={0}
                onClick={() => openKaliHistoryEntry(h)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    openKaliHistoryEntry(h);
                  }
                }}
                className="px-5 py-3 flex items-center justify-between gap-4 hover:bg-slate-50 dark:hover:bg-white/[0.03] transition cursor-pointer"
              >
                <div className="flex items-center space-x-3 min-w-0">
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      h.returncode === 0 ? 'bg-emerald-400' : 'bg-amber-400'
                    }`}
                  />
                  <span className="text-xs font-mono font-bold text-green-600 dark:text-green-400 shrink-0">
                    {h.tool}
                  </span>
                  <span className="text-xs text-slate-600 dark:text-slate-300 truncate font-mono">
                    {h.target}
                  </span>
                </div>
                <div className="flex items-center space-x-3 shrink-0 text-[11px] text-slate-400">
                  {(h.outputLineCount ?? 0) > 0 && (
                    <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-emerald-500/10 text-emerald-600 dark:text-emerald-300">
                      {(h.outputLineCount || 0).toLocaleString()} lines
                    </span>
                  )}
                  <span className="font-mono">{formatDuration(h.elapsed)}</span>
                  <span>{formatExactDateTime(h.timestamp)}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Tool Output Modal */}
      {(inspectedOutput || loadingToolOutput) && (
        <div
          className="fixed inset-0 z-50 bg-slate-950/70 backdrop-blur-sm flex items-center justify-center p-4"
          onClick={() => !loadingToolOutput && setInspectedOutput(null)}
        >
          <div
            className="w-full max-w-4xl max-h-[85vh] rounded-2xl bg-slate-900 text-slate-100 border border-white/15 shadow-2xl flex flex-col overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            {loadingToolOutput ? (
              <div className="p-8 text-center text-sm text-slate-300">Loading tool output…</div>
            ) : (
              inspectedOutput && (
                <>
                  <div className="px-5 py-3.5 border-b border-white/10 flex items-center justify-between gap-4">
                    <div className="min-w-0">
                      <div className="flex items-center space-x-2">
                        <span className="text-sm font-bold font-mono text-green-400">
                          {inspectedOutput.title}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold border ${getToolStatusBadgeClass(
                            inspectedOutput.status
                          )}`}
                        >
                          {inspectedOutput.status}
                        </span>
                        {inspectedOutput.toolVersion && (
                          <span className="text-[10px] font-mono text-slate-400">
                            {inspectedOutput.toolVersion}
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-400 font-mono truncate mt-0.5">
                        Target: {inspectedOutput.target} • {inspectedOutput.durationSeconds.toFixed(1)}s •
                        Exit {inspectedOutput.exitCode ?? 'N/A'}
                      </p>
                    </div>
                    <button
                      type="button"
                      onClick={() => setInspectedOutput(null)}
                      className="p-1.5 rounded-lg hover:bg-white/10 text-slate-400 hover:text-white cursor-pointer"
                    >
                      <X className="w-4 h-4" />
                    </button>
                  </div>

                  <div className="px-5 py-2.5 bg-black/40 border-b border-white/10 flex items-center justify-between gap-3">
                    <code className="text-[11px] font-mono text-cyan-300 truncate">
                      $ {inspectedOutput.command}
                    </code>
                    <button
                      type="button"
                      onClick={() => {
                        navigator.clipboard.writeText(inspectedOutput.command);
                        setCopiedCmd(true);
                        setTimeout(() => setCopiedCmd(false), 1800);
                      }}
                      className="inline-flex items-center space-x-1 px-2 py-1 rounded bg-white/10 hover:bg-white/20 text-[10px] text-slate-200 shrink-0 cursor-pointer"
                    >
                      {copiedCmd ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                      <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
                    </button>
                  </div>

                  {/* Modal Output Search Bar */}
                  <div className="px-5 py-2 bg-slate-900/95 border-b border-white/10 flex flex-wrap items-center justify-between gap-2">
                    <div className="relative flex-1 min-w-[220px]">
                      <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                      <input
                        type="text"
                        value={modalSearchQuery}
                        onChange={(e) => setModalSearchQuery(e.target.value)}
                        placeholder="Search historical output (e.g. subdomain, keyword, IP)…"
                        aria-label="Search historical tool output"
                        className="w-full pl-8 pr-8 py-1.5 rounded-lg bg-black/40 border border-white/10 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none transition"
                      />
                      {modalSearchQuery && (
                        <button
                          type="button"
                          onClick={() => setModalSearchQuery('')}
                          title="Clear search"
                          aria-label="Clear history output search"
                          className="absolute right-2 top-1/2 -translate-y-1/2 p-0.5 rounded hover:bg-white/10 text-slate-400 hover:text-white cursor-pointer"
                        >
                          <X className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 shrink-0">
                      {modalSearchQuery.trim() ? (
                        <span className="px-2 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
                          {modalComputed.matchedCount.toLocaleString()}{' '}
                          {modalComputed.matchedCount === 1 ? 'match' : 'matches'} /{' '}
                          {modalComputed.totalLines.toLocaleString()} lines
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
                          {modalComputed.totalLines.toLocaleString()} total lines
                        </span>
                      )}
                    </div>
                  </div>

                  <div className="p-5 overflow-y-auto space-y-4 font-mono text-xs flex-1 bg-slate-950">
                    <div>
                      <div className="text-[10px] uppercase tracking-wider text-slate-400 mb-1.5">
                        Stdout
                      </div>
                      <pre className="whitespace-pre-wrap break-words text-emerald-200 leading-relaxed">
                        {modalComputed.displayedStdout ||
                          (modalSearchQuery.trim()
                            ? `(no lines matching "${modalSearchQuery.trim()}")`
                            : '(no stdout)')}
                      </pre>
                    </div>
                    {modalComputed.isWindowed && (
                      <div className="p-2.5 rounded-lg bg-slate-900 border border-white/10 flex flex-wrap items-center justify-between gap-2 text-[11px]">
                        <span className="text-slate-300">
                          Showing first <strong className="text-cyan-300">{modalLineLimit.toLocaleString()}</strong> of{' '}
                          <strong className="text-emerald-300">
                            {modalComputed.filteredLinesCount.toLocaleString()}
                          </strong>{' '}
                          {modalSearchQuery.trim() ? 'matching ' : ''}lines
                        </span>
                        <div className="flex items-center space-x-2">
                          <button
                            type="button"
                            onClick={() => setModalLineLimit((prev) => prev + 50000)}
                            className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 text-cyan-200 border border-cyan-500/30 transition cursor-pointer"
                          >
                            +50,000 Lines
                          </button>
                          <button
                            type="button"
                            onClick={() => setModalLineLimit(Number.MAX_SAFE_INTEGER)}
                            className="px-2.5 py-1 rounded bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 border border-emerald-500/30 transition cursor-pointer"
                          >
                            Show All ({modalComputed.filteredLinesCount.toLocaleString()})
                          </button>
                        </div>
                      </div>
                    )}
                    {modalComputed.displayedStderr && (
                      <div>
                        <div className="text-[10px] uppercase tracking-wider text-rose-400 mb-1.5">
                          Stderr / Diagnostics
                        </div>
                        <pre className="whitespace-pre-wrap break-words text-rose-300 leading-relaxed">
                          {modalComputed.displayedStderr}
                        </pre>
                      </div>
                    )}
                  </div>
                </>
              )
            )}
          </div>
        </div>
      )}
    </div>
  );
};

