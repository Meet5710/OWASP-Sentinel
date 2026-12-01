export const KALI_HISTORY_STORAGE_KEY = 'sentinel_kali_tool_history_v1';
export const MAX_KALI_HISTORY_ENTRIES = 50;
const KALI_HISTORY_IDB_NAME = 'sentinel_kali_history_db_v1';
const KALI_HISTORY_IDB_STORE = 'entryOutputs';
const MAX_LOCALSTORAGE_PREVIEW_CHARS = 150_000;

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
  outputLineCount?: number;
  outputTruncatedPreview?: boolean;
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

export function countNonEmptyOutputLines(text: string | undefined | null): number {
  if (!text) return 0;
  let count = 0;
  let start = 0;
  const len = text.length;
  while (start < len) {
    let end = text.indexOf('\n', start);
    if (end === -1) end = len;
    if (text.slice(start, end).trim().length > 0) count++;
    start = end + 1;
  }
  return count;
}

function openHistoryDb(): Promise<IDBDatabase | null> {
  if (typeof window === 'undefined' || !('indexedDB' in window)) {
    return Promise.resolve(null);
  }
  return new Promise((resolve) => {
    try {
      const req = window.indexedDB.open(KALI_HISTORY_IDB_NAME, 1);
      req.onupgradeneeded = () => {
        const db = req.result;
        if (!db.objectStoreNames.contains(KALI_HISTORY_IDB_STORE)) {
          db.createObjectStore(KALI_HISTORY_IDB_STORE, { keyPath: 'id' });
        }
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function persistFullOutputsToIdb(entries: KaliToolHistoryEntry[]): Promise<void> {
  const db = await openHistoryDb();
  if (!db) return;
  const keepIds = new Set(entries.map((e) => e.id));
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(KALI_HISTORY_IDB_STORE, 'readwrite');
      const store = tx.objectStore(KALI_HISTORY_IDB_STORE);
      for (const entry of entries) {
        // Never overwrite full IndexedDB output with a truncated localStorage placeholder
        if (!entry.outputTruncatedPreview) {
          store.put({
            id: entry.id,
            output: entry.output || '',
            stderr: entry.stderr || '',
          });
        }
      }
      const keysReq = store.getAllKeys();
      keysReq.onsuccess = () => {
        const keys = (keysReq.result || []) as string[];
        for (const k of keys) {
          if (!keepIds.has(k)) {
            store.delete(k);
          }
        }
      };
      tx.oncomplete = () => {
        db.close();
        resolve();
      };
      tx.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });
}

export async function loadKaliHistoryEntryFullOutput(
  id: string,
): Promise<{ output: string; stderr: string } | null> {
  const db = await openHistoryDb();
  if (!db) return null;
  return new Promise((resolve) => {
    try {
      const tx = db.transaction(KALI_HISTORY_IDB_STORE, 'readonly');
      const req = tx.objectStore(KALI_HISTORY_IDB_STORE).get(id);
      req.onsuccess = () => {
        const val = req.result as { id: string; output?: string; stderr?: string } | undefined;
        db.close();
        if (val && typeof val.output === 'string') {
          resolve({ output: val.output, stderr: val.stderr || '' });
        } else {
          resolve(null);
        }
      };
      req.onerror = () => {
        db.close();
        resolve(null);
      };
    } catch {
      db.close();
      resolve(null);
    }
  });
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

export async function loadKaliToolHistoryAsync(): Promise<KaliToolHistoryEntry[]> {
  const base = loadKaliToolHistory();
  if (base.length === 0) return base;
  const db = await openHistoryDb();
  if (!db) return base;

  const map = new Map<string, { output: string; stderr: string }>();
  await new Promise<void>((resolve) => {
    try {
      const tx = db.transaction(KALI_HISTORY_IDB_STORE, 'readonly');
      const req = tx.objectStore(KALI_HISTORY_IDB_STORE).getAll();
      req.onsuccess = () => {
        const rows = (req.result || []) as Array<{ id: string; output?: string; stderr?: string }>;
        for (const r of rows) {
          if (r && r.id && typeof r.output === 'string') {
            map.set(r.id, { output: r.output, stderr: r.stderr || '' });
          }
        }
        db.close();
        resolve();
      };
      req.onerror = () => {
        db.close();
        resolve();
      };
    } catch {
      db.close();
      resolve();
    }
  });

  return base.map((entry) => {
    const full = map.get(entry.id);
    if (!full) return entry;
    const lineCount = entry.outputLineCount ?? countNonEmptyOutputLines(full.output);
    return {
      ...entry,
      output: full.output,
      stderr: full.stderr,
      outputLineCount: lineCount,
      outputTruncatedPreview: false,
    };
  });
}

export function saveKaliToolHistory(entries: KaliToolHistoryEntry[]): void {
  const bounded = entries.slice(0, MAX_KALI_HISTORY_ENTRIES);
  void persistFullOutputsToIdb(bounded);
  try {
    const trimmed = bounded.map((entry) => {
      const lineCount = entry.outputLineCount ?? countNonEmptyOutputLines(entry.output);
      const needsPreview = Boolean(entry.output && entry.output.length > MAX_LOCALSTORAGE_PREVIEW_CHARS);
      return {
        ...entry,
        outputLineCount: lineCount,
        outputTruncatedPreview: entry.outputTruncatedPreview || needsPreview,
        output: needsPreview
          ? entry.output.slice(0, MAX_LOCALSTORAGE_PREVIEW_CHARS)
          : entry.output,
        stderr:
          entry.stderr && entry.stderr.length > 30_000
            ? entry.stderr.slice(-30_000)
            : entry.stderr,
      };
    });
    localStorage.setItem(KALI_HISTORY_STORAGE_KEY, JSON.stringify(trimmed));
  } catch {
    // Ignore storage quota / private mode failures
  }
}

export function isV2ScanActive(status?: string | null): boolean {
  return status === 'PENDING' || status === 'RUNNING' || status === 'CANCELLING';
}
