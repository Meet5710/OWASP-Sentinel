import React, { useState, useEffect, useMemo } from 'react';
import { createPortal } from 'react-dom';
import { motion } from 'framer-motion';
import {
  AlertTriangle,
  ExternalLink,
  Clock,
  Layers,
  FileCode,
  Shield,
  ShieldCheck,
  GitBranch,
  Terminal,
  Copy,
  Check,
  Globe,
  ChevronDown,
  ChevronUp,
  Search,
  CheckCircle2,
  XCircle,
  SkipForward,
  Wrench,
} from 'lucide-react';
import type { Finding, AuthorizedAsset } from '../types/api';
import { api } from '../services/api';
import {
  formatExactDateTime,
  formatRelativeTime,
  cleanBugTitle,
  getVulnerableEndpointUrl,
} from '../utils/formatters';

interface FindingDetailModalProps {
  finding: Finding | null;
  asset?: AuthorizedAsset | null;
  onClose: () => void;
  onStatusUpdated: (updatedFinding: Finding) => void;
  onOpenTerminal?: (scanId?: string) => void;
}

interface ForensicToolRecord {
  execution_id?: string;
  tool_name: string;
  category?: string;
  phase_number?: number;
  phase_name?: string;
  command?: string;
  tool_version?: string;
  target_used?: string;
  status?: string;
  exit_code?: number | null;
  started_at?: string | null;
  completed_at?: string | null;
  duration_seconds?: number;
  stdout_length?: number;
  stdout?: string;
  stderr?: string;
  matched_excerpt?: string;
}

interface ScannedToolSummary {
  id?: string;
  tool_name: string;
  category?: string;
  phase_number: number;
  phase_name: string;
  status: string;
  command_display?: string;
  duration_seconds: number;
  exit_code?: number | null;
  findings_extracted: number;
  skip_reason?: string;
}

interface EvidenceBundle {
  finding_id: string;
  scan_id: string;
  v2_scan_id: string | null;
  source_label: string;
  target: {
    id: string;
    canonical_url: string;
    host: string;
    port: number | null;
    scheme: string;
    resolved_ips: string[];
  };
  scan_summary: {
    status: string;
    started_at: string | null;
    completed_at: string | null;
    duration_seconds: number;
    total_tools_scanned: number;
  };
  affected_urls: string[];
  primary_tool: string;
  contributing_tools: string[];
  tool_evidence_records: ForensicToolRecord[];
  tools_scanned: ScannedToolSummary[];
  cves: string[];
  cwes: string[];
  matched_excerpt: string;
  detection_mode: string;
  raw_evidence: Record<string, any>;
}

function CopyButton({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  className = '',
}: {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={() => {
        if (!text) return;
        navigator.clipboard.writeText(text);
        setCopied(true);
        setTimeout(() => setCopied(false), 1800);
      }}
      className={`inline-flex items-center space-x-1.5 px-2.5 py-1 rounded-lg text-[11px] font-mono font-medium transition cursor-pointer ${className}`}
    >
      {copied ? (
        <Check className="w-3.5 h-3.5 text-emerald-400" />
      ) : (
        <Copy className="w-3.5 h-3.5 opacity-80" />
      )}
      <span>{copied ? copiedLabel : label}</span>
    </button>
  );
}

function getSeverityBadge(sev: string): string {
  switch (sev) {
    case 'CRITICAL':
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/40';
    case 'HIGH':
      return 'bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/40';
    case 'MEDIUM':
      return 'bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40';
    case 'LOW':
      return 'bg-cyan-500/15 text-cyan-800 dark:text-cyan-300 border-cyan-500/40';
    default:
      return 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-300 border-slate-300 dark:border-slate-700';
  }
}

function getToolStatusPill(status?: string): string {
  switch (status) {
    case 'COMPLETED':
      return 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30';
    case 'TIMEOUT':
      return 'bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30';
    case 'SKIPPED':
      return 'bg-slate-500/15 text-slate-600 dark:text-slate-300 border-slate-500/25';
    case 'RUNNING':
      return 'bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30 animate-pulse';
    default:
      return 'bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30';
  }
}

export const FindingDetailModal: React.FC<FindingDetailModalProps> = ({
  finding,
  asset,
  onClose,
  onStatusUpdated,
  onOpenTerminal,
}) => {
  const [newStatus, setNewStatus] = useState<string>(finding?.validation_status || 'CONFIRMED');
  const [statusNote, setStatusNote] = useState('');
  const [isUpdating, setIsUpdating] = useState(false);

  const [bundle, setBundle] = useState<EvidenceBundle | null>(null);
  const [loadingEvidence, setLoadingEvidence] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);
  const [selectedToolIdx, setSelectedToolIdx] = useState(0);
  const [outputSearch, setOutputSearch] = useState('');
  const [showAllToolsScanned, setShowAllToolsScanned] = useState(false);
  const [scanToolsFilter, setScanToolsFilter] = useState<'ALL' | 'COMPLETED' | 'HITS' | 'SKIPPED' | 'FAILED'>('ALL');
  const [showRawJson, setShowRawJson] = useState(false);

  useEffect(() => {
    if (!finding) return;
    setNewStatus(finding.validation_status);
    setStatusNote('');
    setSelectedToolIdx(0);
    setOutputSearch('');
    setEvidenceError(null);

    let active = true;
    setLoadingEvidence(true);
    api
      .getFindingEvidence(finding.id)
      .then((res) => {
        if (active) setBundle(res);
      })
      .catch((err: any) => {
        if (active) setEvidenceError(err?.message || null);
      })
      .finally(() => {
        if (active) setLoadingEvidence(false);
      });

    return () => {
      active = false;
    };
  }, [finding]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  const ev = finding?.evidence || {};

  const affectedUrls: string[] = useMemo(() => {
    if (bundle?.affected_urls?.length) return bundle.affected_urls;
    const rawList: string[] = [];
    if (Array.isArray(ev.affected_urls)) rawList.push(...ev.affected_urls);
    const primaryUrl = finding ? getVulnerableEndpointUrl(finding, asset) : '';
    if (primaryUrl && !rawList.includes(primaryUrl)) rawList.push(primaryUrl);
    return Array.from(new Set(rawList.filter(Boolean)));
  }, [bundle, ev.affected_urls, finding, asset]);

  const contributingTools: string[] = useMemo(() => {
    if (bundle?.contributing_tools?.length) return bundle.contributing_tools;
    if (Array.isArray(ev.contributing_tools) && ev.contributing_tools.length > 0) {
      return ev.contributing_tools;
    }
    if (Array.isArray(ev.contributing_scripts) && ev.contributing_scripts.length > 0) {
      return ev.contributing_scripts;
    }
    if (ev.primary_tool) return [ev.primary_tool];
    return [];
  }, [bundle, ev]);

  const toolRecords: ForensicToolRecord[] = useMemo(() => {
    if (bundle?.tool_evidence_records?.length) return bundle.tool_evidence_records;
    if (Array.isArray(ev.tool_evidence_records) && ev.tool_evidence_records.length > 0) {
      return ev.tool_evidence_records;
    }
    // Synthesize non-fabricated fallback view solely from whatever real fields exist on finding.evidence
    if (contributingTools.length > 0) {
      return contributingTools.map((t) => ({
        tool_name: t,
        command: ev.command_display || t,
        target_used: asset?.canonical_url || ev.target_url || '',
        status: 'COMPLETED',
        stdout: ev.matched_excerpt || '',
        stderr: '',
        matched_excerpt: ev.matched_excerpt || '',
      }));
    }
    return [];
  }, [bundle, ev, contributingTools, asset]);

  const toolsScanned: ScannedToolSummary[] = useMemo(() => {
    if (bundle?.tools_scanned?.length) return bundle.tools_scanned;
    if (Array.isArray(ev.tools_scanned)) return ev.tools_scanned;
    return [];
  }, [bundle, ev.tools_scanned]);

  const filteredToolsScanned = useMemo(() => {
    return toolsScanned.filter((t) => {
      if (scanToolsFilter === 'COMPLETED') return t.status === 'COMPLETED';
      if (scanToolsFilter === 'HITS') return (t.findings_extracted || 0) > 0;
      if (scanToolsFilter === 'SKIPPED') return t.status === 'SKIPPED';
      if (scanToolsFilter === 'FAILED') return t.status === 'FAILED' || t.status === 'TIMEOUT';
      return true;
    });
  }, [toolsScanned, scanToolsFilter]);

  if (!finding) return null;

  const displayTitle = cleanBugTitle(finding.title);
  const activeRecord = toolRecords[selectedToolIdx] || toolRecords[0] || null;
  const cves: string[] = bundle?.cves || ev.cves || [];
  const cwes: string[] = bundle?.cwes || ev.cwes || [];
  const resolvedIp =
    bundle?.target?.resolved_ips?.[0] ||
    asset?.resolved_ips?.[0] ||
    ev.resolved_ip ||
    'Not resolved';
  const canonicalUrl =
    bundle?.target?.canonical_url ||
    asset?.canonical_url ||
    ev.target_url ||
    affectedUrls[0] ||
    '';

  const structuredFacts: Array<{ label: string; value: string }> = [];
  if (ev.template_id) structuredFacts.push({ label: 'Template / Rule', value: String(ev.template_id) });
  if (ev.nse_script) structuredFacts.push({ label: 'NSE Script', value: String(ev.nse_script) });
  if (ev.observed_value) structuredFacts.push({ label: 'Observed Value', value: String(ev.observed_value) });
  if (ev.matched_pattern) structuredFacts.push({ label: 'Matched Pattern', value: String(ev.matched_pattern) });
  if (ev.details) structuredFacts.push({ label: 'Details', value: String(ev.details) });
  if (Array.isArray(ev.missing_headers) && ev.missing_headers.length > 0) {
    structuredFacts.push({ label: 'Missing Security Headers', value: ev.missing_headers.join(', ') });
  }
  if (Array.isArray(ev.open_ports) && ev.open_ports.length > 0) {
    structuredFacts.push({
      label: 'Open TCP Ports Detected',
      value: ev.open_ports
        .map((p: any) => `${p.port}/${p.service}${p.version ? ` (${p.version})` : ''}`)
        .join(', '),
    });
  }
  if (Array.isArray(ev.findings) && ev.findings.length > 0) {
    structuredFacts.push({
      label: 'Enumerated Endpoints / Paths',
      value: ev.findings
        .slice(0, 15)
        .map((x: any) => (typeof x === 'string' ? x : x.url || x.path || JSON.stringify(x)))
        .join('\n'),
    });
  }

  const activeStdout = activeRecord?.stdout || '';
  const displayedStdout = (() => {
    if (!outputSearch.trim()) return activeStdout;
    const q = outputSearch.trim().toLowerCase();
    const matchedLines = activeStdout.split('\n').filter((line) => line.toLowerCase().includes(q));
    return matchedLines.length > 0
      ? matchedLines.join('\n')
      : `(No output lines match "${outputSearch}")`;
  })();

  const handleUpdateStatus = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!statusNote.trim()) return;
    setIsUpdating(true);
    try {
      const updated = await api.updateFindingStatus(
        finding.id,
        newStatus,
        statusNote.trim(),
        'Security Analyst'
      );
      onStatusUpdated(updated);
      setStatusNote('');
    } catch (err: any) {
      alert(`Failed to update status: ${err.message}`);
    } finally {
      setIsUpdating(false);
    }
  };

  const modalContent = (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.16 }}
      onClick={onClose}
      className="fixed inset-0 z-[9999] overflow-y-auto bg-slate-900/35 dark:bg-slate-950/75 backdrop-blur-sm"
    >
      <div className="min-h-full flex items-start justify-center p-2 sm:p-4 md:p-6">
        <motion.div
          initial={{ opacity: 0, scale: 0.98, y: 10 }}
          animate={{ opacity: 1, scale: 1, y: 0 }}
          exit={{ opacity: 0, scale: 0.98, y: 10 }}
          transition={{ type: 'spring', stiffness: 450, damping: 32 }}
          onClick={(e) => e.stopPropagation()}
          className="relative w-full max-w-6xl rounded-2xl sm:rounded-3xl p-5 sm:p-8 space-y-6 my-2 sm:my-4 bg-white dark:bg-[#0c101d] text-slate-900 dark:text-slate-100 border border-slate-200/90 dark:border-white/[0.12] shadow-2xl text-left"
        >
          {/* Sticky Header */}
          <div className="sticky -top-3 sm:-top-6 md:-top-8 z-30 bg-white/95 dark:bg-[#0c101d]/95 backdrop-blur-md -mx-6 sm:-mx-8 -mt-6 sm:-mt-8 p-6 sm:p-8 rounded-t-3xl border-b border-slate-200 dark:border-white/[0.08] shadow-sm">
            <div className="flex items-start justify-between gap-4">
              <div className="space-y-1.5 flex-1 min-w-0">
                <div className="flex items-center flex-wrap gap-1.5">
                  <span
                    className={`px-3 py-0.5 rounded-full text-xs font-bold border ${getSeverityBadge(
                      finding.severity
                    )}`}
                  >
                    {finding.severity}
                  </span>
                  <span className="font-mono text-xs text-cyan-800 dark:text-cyan-300 bg-cyan-100 dark:bg-cyan-950/40 px-2.5 py-0.5 rounded-lg border border-cyan-300 dark:border-cyan-500/30 font-semibold">
                    {finding.rule_id}
                  </span>
                  <span className="text-[11px] font-mono px-2.5 py-0.5 rounded-lg bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30 font-semibold">
                    {bundle?.source_label || ev.source_label || 'Kali Pentester Evidence'}
                  </span>
                  {(finding.category_mappings || []).slice(0, 3).map((m) => (
                    <span
                      key={m.id}
                      className="text-xs font-mono font-bold text-indigo-800 dark:text-indigo-300 bg-indigo-100 dark:bg-indigo-500/20 px-2.5 py-0.5 rounded-lg border border-indigo-300 dark:border-indigo-400/40"
                      title={m.justification}
                    >
                      {m.category_identifier}
                    </span>
                  ))}
                </div>

                <h2 className="text-xl sm:text-2xl font-bold text-slate-900 dark:text-white tracking-tight">
                  {displayTitle}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2">
                  <span>Issue Key:</span>
                  <code className="text-cyan-800 dark:text-cyan-300 font-mono bg-cyan-50 dark:bg-white/[0.04] px-2 py-0.5 rounded border border-cyan-200 dark:border-white/[0.06]">
                    {finding.technical_issue_type}
                  </code>
                  <span>&bull; Verified by {contributingTools.length || 1} tool(s)</span>
                </p>
              </div>

              <div className="flex items-center space-x-2 shrink-0">
                {onOpenTerminal && (
                  <button
                    type="button"
                    onClick={() => onOpenTerminal(finding.scan_id || finding.last_scan_id)}
                    className="px-3 py-1.5 text-xs text-cyan-800 dark:text-cyan-300 rounded-xl bg-cyan-50 dark:bg-cyan-950/30 border border-cyan-200 dark:border-cyan-500/30 flex items-center space-x-1.5 font-mono cursor-pointer"
                  >
                    <Terminal className="w-3.5 h-3.5" />
                    <span>Terminal</span>
                  </button>
                )}
                <button
                  type="button"
                  onClick={onClose}
                  className="text-slate-400 hover:text-slate-700 dark:hover:text-white p-2 rounded-xl hover:bg-slate-100 dark:hover:bg-white/[0.08] transition text-xl font-bold cursor-pointer"
                  title="Close modal (Esc)"
                >
                  &times;
                </button>
              </div>
            </div>

            {/* Jump Bar */}
            <div className="flex items-center gap-1.5 overflow-x-auto pt-3 text-[11px] font-mono">
              {[
                ['sec-summary', 'Verification Proof'],
                ['sec-urls', `Affected URLs (${affectedUrls.length})`],
                ['sec-tools', `Tool Outputs (${toolRecords.length})`],
                ['sec-scan-tools', `Tools Scanned (${toolsScanned.length})`],
                ['sec-owasp', 'OWASP Mapping'],
                ['sec-remediation', 'Remediation'],
                ['sec-lifecycle', 'Status'],
              ].map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => document.getElementById(id)?.scrollIntoView({ behavior: 'smooth' })}
                  className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-white/[0.06] hover:bg-indigo-500/15 text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-white/10 shrink-0 transition cursor-pointer font-semibold"
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          {loadingEvidence && (
            <div className="px-4 py-2.5 rounded-xl bg-indigo-500/10 border border-indigo-500/30 text-xs text-indigo-700 dark:text-indigo-300 font-mono">
              Loading full scanner execution records and raw outputs from backend…
            </div>
          )}
          {evidenceError && (
            <div className="px-4 py-2.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-700 dark:text-amber-300 font-mono">
              Using embedded finding snapshot ({evidenceError})
            </div>
          )}

          {/* 1. Verification Summary Strip */}
          <div
            id="sec-summary"
            className="grid grid-cols-2 md:grid-cols-5 gap-3 bg-slate-50 dark:bg-slate-900/50 p-4 rounded-2xl border border-slate-200 dark:border-white/[0.08] text-xs"
          >
            <div>
              <span className="text-slate-500 dark:text-slate-400 block text-[11px]">Validation Status</span>
              <span className="font-bold text-rose-600 dark:text-rose-400 inline-flex items-center gap-1 mt-1">
                <ShieldCheck className="w-3.5 h-3.5" />
                {finding.validation_status}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block text-[11px]">Confidence &amp; Mode</span>
              <span className="font-mono font-semibold text-slate-900 dark:text-white mt-1 block">
                {finding.confidence} {bundle?.detection_mode ? `(${bundle.detection_mode})` : ''}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block text-[11px]">Target Host / IP</span>
              <span className="font-mono font-semibold text-cyan-700 dark:text-cyan-300 mt-1 block break-all">
                {bundle?.target?.host || asset?.host || ev.target_host || 'N/A'}
              </span>
              <span className="text-[10px] font-mono text-slate-500 dark:text-slate-400 block">
                IP: {resolvedIp}
              </span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block text-[11px]">First Detected</span>
              <span className="font-mono font-semibold text-slate-900 dark:text-white mt-1 block">
                {formatExactDateTime(finding.first_seen_at)}
              </span>
              <span className="text-[10px] text-slate-400">{formatRelativeTime(finding.first_seen_at)}</span>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block text-[11px]">Last Verified</span>
              <span className="font-mono font-semibold text-slate-900 dark:text-white mt-1 block">
                {formatExactDateTime(finding.last_seen_at)}
              </span>
              <span className="text-[10px] text-emerald-500">{formatRelativeTime(finding.last_seen_at)}</span>
            </div>
          </div>

          {/* Vulnerability Overview & Technical Description */}
          {finding.description && (
            <div className="p-4 rounded-2xl bg-slate-50/90 dark:bg-slate-900/45 border border-slate-200 dark:border-white/[0.08] space-y-1.5">
              <div className="text-xs font-bold uppercase tracking-wider text-slate-700 dark:text-slate-300 flex items-center gap-2">
                <Shield className="w-3.5 h-3.5 text-indigo-500" />
                <span>Technical Description &amp; Security Impact</span>
              </div>
              <p className="text-xs sm:text-[13px] text-slate-700 dark:text-slate-300 leading-relaxed">
                {finding.description}
              </p>
            </div>
          )}

          {/* CVEs / CWEs if present */}
          {(cves.length > 0 || cwes.length > 0) && (
            <div className="p-4 rounded-2xl bg-rose-50/70 dark:bg-rose-950/20 border border-rose-300 dark:border-rose-500/30 space-y-2">
              <div className="text-xs font-bold uppercase tracking-wider text-rose-800 dark:text-rose-300">
                Identified CVE &amp; CWE Advisories
              </div>
              <div className="flex flex-wrap gap-1.5">
                {cves.map((cve) => (
                  <a
                    key={cve}
                    href={`https://nvd.nist.gov/vuln/detail/${cve}`}
                    target="_blank"
                    rel="noreferrer"
                    className="px-2 py-0.5 rounded-md bg-rose-500/15 text-rose-700 dark:text-rose-200 border border-rose-500/30 text-[11px] font-mono font-bold hover:underline"
                  >
                    {cve}
                  </a>
                ))}
                {cwes.map((cwe) => (
                  <span
                    key={cwe}
                    className="px-2 py-0.5 rounded-md bg-amber-500/15 text-amber-800 dark:text-amber-200 border border-amber-500/30 text-[11px] font-mono font-semibold"
                  >
                    {cwe}
                  </span>
                ))}
              </div>
            </div>
          )}

          {/* 2. Affected URLs & Endpoints */}
          <div
            id="sec-urls"
            className="border border-cyan-300 dark:border-cyan-500/40 bg-cyan-50/60 dark:bg-cyan-950/15 p-4 rounded-2xl space-y-3"
          >
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="flex items-center space-x-2 text-xs font-bold text-cyan-800 dark:text-cyan-300 uppercase tracking-wider">
                <Globe className="w-4 h-4" />
                <span>Affected URLs, Endpoints &amp; Reachable Services ({affectedUrls.length})</span>
              </div>
              {canonicalUrl && (
                <CopyButton
                  text={affectedUrls.join('\n')}
                  label="Copy All URLs"
                  copiedLabel="Copied URLs"
                  className="bg-cyan-100 dark:bg-cyan-950/50 text-cyan-800 dark:text-cyan-300 border border-cyan-300 dark:border-cyan-500/30"
                />
              )}
            </div>

            {affectedUrls.length === 0 ? (
              <p className="text-xs text-slate-500 font-mono">Target: {canonicalUrl || 'Registered target'}</p>
            ) : (
              <div className="space-y-1.5 max-h-48 overflow-y-auto">
                {affectedUrls.map((url) => (
                  <div
                    key={url}
                    className="rounded-xl px-3 py-2 bg-white dark:bg-slate-900/90 border border-cyan-200 dark:border-cyan-500/30 flex items-center justify-between gap-2 text-xs font-mono shadow-xs"
                  >
                    <code className="text-cyan-800 dark:text-emerald-400 font-semibold break-all select-all">{url}</code>
                    <div className="flex items-center gap-1.5 shrink-0">
                      <CopyButton
                        text={url}
                        label="Copy"
                        className="bg-cyan-50 hover:bg-cyan-100 text-cyan-800 border border-cyan-200 dark:bg-white/5 dark:hover:bg-white/15 dark:text-cyan-300 dark:border-white/10"
                      />
                      {url.startsWith('http') && (
                        <a
                          href={url}
                          target="_blank"
                          rel="noreferrer"
                          className="p-1.5 rounded-lg bg-slate-100 hover:bg-slate-200 text-slate-700 dark:bg-white/5 dark:hover:bg-white/15 dark:text-slate-300"
                          title="Open URL in new tab"
                        >
                          <ExternalLink className="w-3.5 h-3.5" />
                        </a>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* 3. Authentic Kali Tool Detections, Corroborating Tools & Full Real Outputs */}
          <div
            id="sec-tools"
            className="border border-emerald-200 dark:border-emerald-500/35 bg-emerald-50/40 dark:bg-slate-900 text-slate-900 dark:text-slate-100 rounded-2xl p-5 space-y-4 shadow-sm"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-emerald-200/80 dark:border-white/10 pb-3">
              <div>
                <div className="flex items-center space-x-2">
                  <Wrench className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                  <h3 className="text-sm font-bold text-slate-900 dark:text-white uppercase tracking-wider">
                    Verified Tool Detections &amp; Full Real Scanner Output
                  </h3>
                  {contributingTools.length > 1 && (
                    <span className="px-2 py-0.5 rounded-md bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-500/30 text-[10px] font-mono font-bold">
                      {contributingTools.length} TOOLS CORROBORATED
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-slate-600 dark:text-slate-400 mt-0.5 font-mono">
                  Discovering Tools: <span className="text-emerald-700 dark:text-emerald-300 font-bold">{contributingTools.join(', ') || 'N/A'}</span>
                  {bundle?.v2_scan_id ? ` • OWASP Scan ${bundle.v2_scan_id}` : ` • Scan ${finding.scan_id}`}
                </p>
              </div>
            </div>

            {/* Tool Switcher Tabs (when 1 or multiple tools confirmed this vulnerability) */}
            {toolRecords.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {toolRecords.map((rec, idx) => {
                  const selected = idx === selectedToolIdx;
                  return (
                    <button
                      key={`${rec.execution_id || rec.tool_name}-${idx}`}
                      type="button"
                      onClick={() => setSelectedToolIdx(idx)}
                      className={`px-3 py-1.5 rounded-xl text-xs font-mono border transition cursor-pointer flex items-center space-x-2 ${
                        selected
                          ? 'bg-emerald-600 text-white border-emerald-500 font-bold shadow-sm'
                          : 'bg-white dark:bg-white/[0.04] border-slate-200 dark:border-white/10 text-slate-700 dark:text-slate-300 hover:bg-emerald-50 dark:hover:bg-white/[0.1]'
                      }`}
                    >
                      <span>{rec.tool_name}</span>
                      {rec.phase_number ? (
                        <span className="text-[10px] opacity-80">P{rec.phase_number}</span>
                      ) : null}
                      <span className={`text-[10px] ${selected ? 'text-emerald-100' : 'text-cyan-700 dark:text-cyan-300'}`}>
                        {Number(rec.duration_seconds || 0).toFixed(1)}s
                      </span>
                    </button>
                  );
                })}
              </div>
            )}

            {/* Structured Proof Highlights Extracted From Tool Output */}
            {structuredFacts.length > 0 && (
              <div className="bg-white dark:bg-black/40 border border-amber-300/80 dark:border-amber-500/30 rounded-xl p-3.5 space-y-2.5">
                <div className="text-[11px] font-bold uppercase tracking-wider text-amber-800 dark:text-amber-300">
                  Extracted Technical Proof Summary
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 text-xs font-mono">
                  {structuredFacts.map((fact) => (
                    <div key={fact.label} className="bg-amber-50/50 dark:bg-slate-950/90 border border-amber-200/80 dark:border-white/10 rounded-lg p-2.5">
                      <span className="text-[10px] uppercase font-bold text-slate-600 dark:text-slate-400 block mb-1">{fact.label}</span>
                      <pre className="text-slate-800 dark:text-amber-200 whitespace-pre-wrap break-words text-[11px] max-h-36 overflow-y-auto">
                        {fact.value}
                      </pre>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Selected Tool's Exact Command, Version, Metadata, Matched Excerpt & Whole Raw Output */}
            {activeRecord ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px] font-mono bg-white dark:bg-black/40 p-3.5 rounded-xl border border-slate-200 dark:border-white/10">
                  <div>
                    <span className="text-slate-500 dark:text-slate-400 block text-[10px]">Tool Binary &amp; Version</span>
                    <span className="text-slate-900 dark:text-white font-bold">{activeRecord.tool_name}</span>
                    {activeRecord.tool_version && (
                      <span className="text-slate-500 dark:text-slate-400 block truncate" title={activeRecord.tool_version}>
                        {activeRecord.tool_version}
                      </span>
                    )}
                  </div>
                  <div>
                    <span className="text-slate-500 dark:text-slate-400 block text-[10px]">Phase / Category</span>
                    <span className="text-cyan-700 dark:text-cyan-300 font-semibold">
                      {activeRecord.phase_number
                        ? `Phase ${activeRecord.phase_number}: ${activeRecord.phase_name}`
                        : activeRecord.category || 'Kali Pentester'}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 dark:text-slate-400 block text-[10px]">Status &amp; Exit Code</span>
                    <span className="text-emerald-700 dark:text-emerald-300 font-bold">
                      {activeRecord.status || 'COMPLETED'} (exit {activeRecord.exit_code ?? 0})
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500 dark:text-slate-400 block text-[10px]">Duration &amp; Output Size</span>
                    <span className="text-slate-900 dark:text-white font-semibold">
                      {Number(activeRecord.duration_seconds || 0).toFixed(1)}s &bull;{' '}
                      {(activeRecord.stdout_length ?? activeStdout.length).toLocaleString()} bytes
                    </span>
                  </div>
                </div>

                {/* Exact Real Command Ran Inside sentinel_kali */}
                <div className="kali-terminal-container bg-[#0d1117] rounded-xl p-3 border border-slate-700/60 flex items-center justify-between gap-3">
                  <div className="min-w-0 font-mono text-xs">
                    <span className="text-[10px] uppercase tracking-wider text-cyan-400 block mb-0.5">
                      Exact Command Executed in sentinel_kali
                    </span>
                    <code className="text-emerald-300 break-all select-all">
                      $ {activeRecord.command || activeRecord.tool_name}
                    </code>
                  </div>
                  <CopyButton
                    text={activeRecord.command || activeRecord.tool_name}
                    label="Copy Cmd"
                    className="bg-white/10 hover:bg-white/20 text-cyan-300 shrink-0"
                  />
                </div>

                {/* Focused Matched Proof Lines */}
                {activeRecord.matched_excerpt && (
                  <div className="bg-rose-50 dark:bg-rose-950/25 border border-rose-300 dark:border-rose-500/30 rounded-xl p-3 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="text-[11px] font-bold uppercase tracking-wider text-rose-800 dark:text-rose-300">
                        Matched Vulnerability Proof From {activeRecord.tool_name}
                      </span>
                      <CopyButton
                        text={activeRecord.matched_excerpt}
                        label="Copy Match"
                        className="bg-white dark:bg-white/10 hover:bg-rose-100 dark:hover:bg-white/20 text-rose-700 dark:text-rose-200 border border-rose-200 dark:border-white/10"
                      />
                    </div>
                    <pre className="text-[11.5px] font-mono text-rose-950 dark:text-rose-100 whitespace-pre-wrap break-words max-h-48 overflow-y-auto">
                      {activeRecord.matched_excerpt}
                    </pre>
                  </div>
                )}

                {/* Complete Whole Real Tool Output (STDOUT & STDERR) */}
                <div className="kali-terminal-container bg-[#0d1117] border border-slate-700/70 rounded-xl overflow-hidden">
                  <div className="px-3.5 py-2.5 bg-slate-950 border-b border-white/10 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                    <span className="text-xs font-mono font-bold text-emerald-300 flex items-center space-x-2">
                      <Terminal className="w-3.5 h-3.5" />
                      <span>
                        Complete Whole Raw Output — {activeRecord.tool_name} (
                        {activeStdout.split('\n').length} lines)
                      </span>
                    </span>
                    <div className="flex items-center space-x-2">
                      <div className="relative">
                        <Search className="w-3 h-3 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
                        <input
                          type="text"
                          value={outputSearch}
                          onChange={(e) => setOutputSearch(e.target.value)}
                          placeholder="Filter output lines…"
                          className="pl-7 pr-2.5 py-1 rounded-lg bg-white/5 border border-white/10 text-[11px] font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
                        />
                      </div>
                      <CopyButton
                        text={activeStdout}
                        label="Copy Full Output"
                        copiedLabel="Copied"
                        className="bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 border border-emerald-500/30"
                      />
                    </div>
                  </div>
                  <pre className="p-4 font-mono text-[11.5px] text-slate-200 leading-relaxed whitespace-pre-wrap break-words max-h-96 overflow-y-auto select-text">
                    {displayedStdout || '(no stdout captured from tool execution)'}
                  </pre>
                  {activeRecord.stderr && (
                    <div className="border-t border-rose-500/20 bg-rose-950/20 p-3">
                      <span className="text-[10px] font-mono uppercase text-rose-300 block mb-1">
                        Tool Stderr / Diagnostics
                      </span>
                      <pre className="font-mono text-[11px] text-rose-200 whitespace-pre-wrap break-words max-h-40 overflow-y-auto">
                        {activeRecord.stderr}
                      </pre>
                    </div>
                  )}
                </div>
              </div>
            ) : (
              <div className="text-xs font-mono text-slate-400 py-4">
                No tool execution record attached to this finding yet.
              </div>
            )}
          </div>

          {/* 4. Complete Tools Scanned Audit Context */}
          {toolsScanned.length > 0 && (
            <div
              id="sec-scan-tools"
              className="border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-slate-900/40 rounded-2xl p-4 space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h3 className="text-xs font-bold uppercase tracking-wider text-slate-800 dark:text-slate-200 flex items-center space-x-2">
                    <Layers className="w-4 h-4 text-indigo-500" />
                    <span>All Tools Scanned in Assessment ({toolsScanned.length})</span>
                  </h3>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                    {toolsScanned.filter((t) => t.status === 'COMPLETED').length} completed &bull;{' '}
                    {toolsScanned.filter((t) => (t.findings_extracted || 0) > 0).length} reported hits &bull;{' '}
                    {toolsScanned.filter((t) => t.status === 'SKIPPED').length} skipped &bull;{' '}
                    {toolsScanned.filter((t) => t.status === 'FAILED' || t.status === 'TIMEOUT').length} failed/timeout
                  </p>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAllToolsScanned((p) => !p)}
                  className="px-3 py-1.5 rounded-xl bg-white dark:bg-slate-800 border border-slate-200 dark:border-white/10 text-xs font-semibold text-slate-700 dark:text-slate-200 flex items-center space-x-1.5 cursor-pointer"
                >
                  <span>{showAllToolsScanned ? 'Collapse Scan Matrix' : 'Expand All Scanned Tools'}</span>
                  {showAllToolsScanned ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                </button>
              </div>

              {showAllToolsScanned && (
                <div className="space-y-2.5">
                  <div className="flex flex-wrap gap-1.5">
                    {(['ALL', 'HITS', 'COMPLETED', 'SKIPPED', 'FAILED'] as const).map((fKey) => (
                      <button
                        key={fKey}
                        type="button"
                        onClick={() => setScanToolsFilter(fKey)}
                        className={`px-2.5 py-1 rounded-lg text-[10px] font-mono font-bold border cursor-pointer ${
                          scanToolsFilter === fKey
                            ? 'bg-indigo-600 text-white border-indigo-500'
                            : 'bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-white/10'
                        }`}
                      >
                        {fKey}
                      </button>
                    ))}
                  </div>
                  <div className="max-h-64 overflow-y-auto rounded-xl border border-slate-200 dark:border-white/10 divide-y divide-slate-200 dark:divide-white/[0.06] bg-white dark:bg-slate-950/60 text-xs font-mono">
                    {filteredToolsScanned.map((t, i) => (
                      <div key={`${t.tool_name}-${i}`} className="px-3 py-2 flex items-center justify-between gap-2">
                        <div className="flex items-center space-x-2 min-w-0">
                          {t.status === 'COMPLETED' ? (
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500 shrink-0" />
                          ) : t.status === 'SKIPPED' ? (
                            <SkipForward className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                          ) : (
                            <XCircle className="w-3.5 h-3.5 text-rose-500 shrink-0" />
                          )}
                          <span className="font-bold text-slate-900 dark:text-white">{t.tool_name}</span>
                          <span className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            P{t.phase_number}: {t.phase_name}
                            {t.skip_reason ? ` — ${t.skip_reason}` : ''}
                          </span>
                        </div>
                        <div className="flex items-center space-x-2 shrink-0">
                          {t.findings_extracted > 0 && (
                            <span className="px-1.5 py-0.5 rounded bg-rose-500/15 text-rose-600 dark:text-rose-300 text-[10px] font-bold">
                              {t.findings_extracted} hits
                            </span>
                          )}
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-bold border ${getToolStatusPill(
                              t.status
                            )}`}
                          >
                            {t.status}
                          </span>
                          <span className="text-[11px] text-slate-400">
                            {Number(t.duration_seconds || 0).toFixed(1)}s
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* 5. OWASP Top 10 Classification & Lineage Evolution */}
          <div id="sec-owasp" className="space-y-3">
            <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-300 uppercase tracking-wider flex items-center space-x-1.5">
              <Layers className="w-4 h-4 text-indigo-500 dark:text-indigo-400" />
              <span>OWASP Top 10 (2003–2025) Classifications &amp; Justifications</span>
            </h3>
            <div className="space-y-2">
              {(finding.category_mappings || []).map((m) => (
                <div
                  key={m.id}
                  className="bg-slate-50 dark:bg-slate-900/40 border border-slate-200 dark:border-white/[0.08] rounded-xl p-3 flex flex-col md:flex-row md:items-center justify-between gap-2"
                >
                  <div className="flex items-center space-x-2">
                    <span className="px-2.5 py-1 rounded-md bg-indigo-100 dark:bg-indigo-500/20 text-indigo-800 dark:text-indigo-300 font-mono font-bold text-xs border border-indigo-300 dark:border-indigo-500/30">
                      {m.category_identifier}
                    </span>
                    <span className="text-xs text-slate-500 dark:text-slate-400">
                      OWASP Top 10 ({m.edition_identifier})
                    </span>
                  </div>
                  <p className="text-xs text-slate-700 dark:text-slate-300 flex-1 md:text-right">
                    {m.justification}
                  </p>
                </div>
              ))}
            </div>

            {ev.lineage_analysis && (
              <div className="border border-cyan-300 dark:border-cyan-500/30 rounded-2xl p-4 bg-cyan-50/70 dark:bg-cyan-950/20 space-y-2.5">
                <div className="flex items-center justify-between flex-wrap gap-2">
                  <div className="flex items-center space-x-2 text-cyan-800 dark:text-cyan-300">
                    <GitBranch className="w-4 h-4" />
                    <span className="font-bold text-xs uppercase tracking-wider">
                      2003–2025 OWASP Lineage Evolution — {ev.lineage_analysis.primary_risk_theme}
                    </span>
                  </div>
                </div>
                <p className="text-xs text-slate-700 dark:text-slate-200">
                  {ev.lineage_analysis.lineage_rationale}
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-8 gap-2 pt-2 border-t border-cyan-300/60 dark:border-cyan-500/20">
                  {(ev.lineage_analysis.historical_evolution || []).map((step: any) => {
                    const is2025 = step.year === '2025';
                    const isInactive =
                      step.designation?.includes('Not') || step.designation?.includes('Dropped');
                    return (
                      <div
                        key={step.year}
                        className={`p-2 rounded-xl text-[10px] font-mono border ${
                          isInactive
                            ? 'bg-slate-100 dark:bg-white/[0.02] border-slate-200 dark:border-white/[0.05] text-slate-400'
                            : is2025
                            ? 'bg-cyan-100 dark:bg-cyan-500/20 border-cyan-300 dark:border-cyan-500/40 text-cyan-900 dark:text-cyan-200 font-semibold'
                            : 'bg-indigo-50 dark:bg-indigo-500/10 border-indigo-200 dark:border-indigo-500/20 text-indigo-800 dark:text-indigo-300'
                        }`}
                      >
                        <span className="text-[9px] text-slate-500 dark:text-slate-400 block font-bold">
                          {step.year}
                        </span>
                        <span className="truncate block mt-0.5" title={step.designation}>
                          {step.designation}
                        </span>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>

          {/* 6. Remediation Guidance */}
          {finding.remediation_recommendations && (
            <div
              id="sec-remediation"
              className="bg-indigo-50/70 dark:bg-indigo-950/25 border border-indigo-300 dark:border-indigo-500/35 rounded-2xl p-4 space-y-2"
            >
              <div className="flex items-center justify-between">
                <div className="flex items-center space-x-2 text-indigo-800 dark:text-indigo-300 text-xs font-bold uppercase">
                  <Shield className="w-4 h-4" />
                  <span>Remediation Guidance</span>
                </div>
                <CopyButton
                  text={finding.remediation_recommendations}
                  label="Copy Remediation"
                  className="bg-indigo-500/15 text-indigo-700 dark:text-indigo-300"
                />
              </div>
              <p className="text-xs text-slate-700 dark:text-slate-200 leading-relaxed whitespace-pre-wrap">
                {finding.remediation_recommendations}
              </p>
            </div>
          )}

          {/* 7. Status Transition Audit & Form */}
          <div id="sec-lifecycle" className="space-y-4">
            {Array.isArray(finding.status_history) && finding.status_history.length > 0 && (
              <div>
                <h3 className="text-xs font-semibold text-slate-800 dark:text-slate-300 uppercase tracking-wider mb-2 flex items-center space-x-1.5">
                  <Clock className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
                  <span>Verification &amp; Lifecycle Audit Log</span>
                </h3>
                <div className="border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-slate-900/40 rounded-2xl divide-y divide-slate-200 dark:divide-white/[0.06] text-xs">
                  {finding.status_history.map((entry: any, idx: number) => (
                    <div key={idx} className="p-3 flex items-start justify-between gap-3">
                      <div>
                        <div className="flex items-center space-x-2">
                          <span className="font-semibold text-slate-900 dark:text-white">
                            {entry.from_status
                              ? `${entry.from_status} → ${entry.to_status}`
                              : entry.status || entry.to_status || finding.validation_status}
                          </span>
                          <span className="text-slate-500 dark:text-slate-400 text-[11px]">
                            by {entry.actor}
                          </span>
                        </div>
                        <p className="text-slate-700 dark:text-slate-300 mt-1">{entry.note}</p>
                      </div>
                      <span className="text-slate-500 dark:text-slate-400 font-mono text-[11px] shrink-0">
                        {formatExactDateTime(entry.timestamp)}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <form
              onSubmit={handleUpdateStatus}
              className="border border-slate-200 dark:border-white/[0.08] bg-slate-50 dark:bg-slate-900/40 rounded-2xl p-4 space-y-3"
            >
              <h3 className="text-xs font-semibold text-slate-900 dark:text-white uppercase tracking-wider">
                Update Finding Validation Status
              </h3>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <div>
                  <label className="block text-[11px] text-slate-700 dark:text-slate-400 mb-1 font-medium">
                    New Status
                  </label>
                  <select
                    value={newStatus}
                    onChange={(e) => setNewStatus(e.target.value)}
                    className="w-full liquid-glass-input rounded-xl p-2.5 text-xs text-slate-900 dark:text-white bg-white dark:bg-slate-900 border border-slate-300 dark:border-white/10"
                  >
                    <option value="CONFIRMED">CONFIRMED (Verified Vulnerability)</option>
                    <option value="POTENTIAL">POTENTIAL (Requires Review)</option>
                    <option value="MITIGATED">MITIGATED (Remediation Verified)</option>
                    <option value="FALSE_POSITIVE">FALSE_POSITIVE (Not Applicable)</option>
                  </select>
                </div>
                <div className="md:col-span-2">
                  <label className="block text-[11px] text-slate-700 dark:text-slate-400 mb-1 font-medium">
                    Analyst Audit Note
                  </label>
                  <input
                    type="text"
                    value={statusNote}
                    onChange={(e) => setStatusNote(e.target.value)}
                    placeholder="Verification or remediation audit note…"
                    className="w-full liquid-glass-input rounded-xl p-2.5 text-xs text-slate-900 dark:text-white bg-white dark:bg-slate-900 border border-slate-300 dark:border-white/10"
                    required
                  />
                </div>
              </div>
              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={isUpdating || !statusNote.trim()}
                  className="px-4 py-2 liquid-glass-btn-primary disabled:opacity-50 text-white rounded-xl text-xs font-semibold cursor-pointer"
                >
                  {isUpdating ? 'Saving…' : 'Save Status'}
                </button>
              </div>
            </form>
          </div>

          {/* Collapsible Raw Evidence JSON */}
          <div className="pt-2 border-t border-slate-200 dark:border-white/[0.08]">
            <button
              type="button"
              onClick={() => setShowRawJson((p) => !p)}
              className="flex items-center space-x-1.5 text-xs font-mono text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white cursor-pointer"
            >
              <FileCode className="w-3.5 h-3.5 text-cyan-600 dark:text-cyan-400" />
              <span>{showRawJson ? 'Hide Raw Forensic Evidence JSON' : 'View Raw Forensic Evidence JSON'}</span>
              {showRawJson ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
            </button>
            {showRawJson && (
              <div className="mt-3 rounded-2xl p-4 font-mono text-xs text-cyan-200 bg-[#06080f] border border-white/15 overflow-x-auto max-h-72">
                <pre>{JSON.stringify(bundle?.raw_evidence || finding.evidence, null, 2)}</pre>
              </div>
            )}
          </div>

          {/* Official References */}
          {finding.references && finding.references.length > 0 && (
            <div className="pt-2 border-t border-slate-200 dark:border-white/[0.08] flex items-center space-x-2 text-xs text-slate-500 dark:text-slate-400 flex-wrap">
              <span className="font-semibold text-slate-700 dark:text-slate-300">References:</span>
              {finding.references.slice(0, 5).map((ref, idx) => (
                <a
                  key={idx}
                  href={ref}
                  target="_blank"
                  rel="noreferrer"
                  className="text-cyan-700 dark:text-cyan-400 hover:underline flex items-center space-x-0.5 truncate max-w-xs"
                >
                  <span>{ref}</span>
                  <ExternalLink className="w-3 h-3 shrink-0 ml-0.5" />
                </a>
              ))}
            </div>
          )}

          {/* Modal Footer */}
          <div className="pt-4 border-t border-slate-200 dark:border-white/[0.08] flex items-center justify-between flex-wrap gap-3">
            <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
              Press <kbd className="px-1.5 py-0.5 rounded bg-slate-100 dark:bg-white/10 border border-slate-300 dark:border-white/20 text-[10px]">ESC</kbd> to close
            </span>
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-1.5 text-xs font-semibold rounded-xl bg-indigo-600 hover:bg-indigo-700 text-white shadow-md cursor-pointer transition"
            >
              Close Evidence
            </button>
          </div>
        </motion.div>
      </div>
    </motion.div>
  );

  return typeof document !== 'undefined' ? createPortal(modalContent, document.body) : modalContent;
};
