export const KALI_HISTORY_STORAGE_KEY = 'sentinel_kali_tool_history_v1';
export const MAX_KALI_HISTORY_ENTRIES = 50;

export interface KaliOutputFile {
  path: string;
  name: string;
  size: number;
  ext: string;
  modified: number;
}

export interface KaliToolHistoryEntry {
  id: string;
  tool: string;
  target: string;
  command: string;
  timestamp: string;
  returncode: number;
  elapsed: number;
  output: string;
  stderr: string;
  tool_available: boolean;
  output_files?: KaliOutputFile[];
}

export interface OwaspV2ScanSummary {
  scan_id: string;
  scan_job_id?: string | null;
  target_id?: string | null;
  target: string;
  status: string;
  cancel_requested?: boolean;
  current_phase_number?: number;
  current_phase?: string | null;
  current_tool?: string | null;
  total_tools?: number;
  completed_tools: number;
  waiting_tools?: number;
  failed_tools: number;
  timeout_tools: number;
  skipped_tools: number;
  findings_count: number;
  duration_seconds: number;
  started_at?: string | null;
  created_at?: string | null;
  completed_at?: string | null;
  error_message?: string | null;
  execution_summary?: string | null;
}

export function loadKaliToolHistory(): KaliToolHistoryEntry[] {
  try {
    const raw = localStorage.getItem(KALI_HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, MAX_KALI_HISTORY_ENTRIES) : [];
  } catch {
    return [];
  }
}

export function saveKaliToolHistory(entries: KaliToolHistoryEntry[]): void {
  try {
    localStorage.setItem(
      KALI_HISTORY_STORAGE_KEY,
      JSON.stringify(entries.slice(0, MAX_KALI_HISTORY_ENTRIES))
    );
  } catch {
    // Ignore storage quota / private mode failures
  }
}

export function isV2ScanActive(status?: string | null): boolean {
  return status === 'PENDING' || status === 'RUNNING' || status === 'CANCELLING';
}

