/**
 * OWASP Sentinel - Central API Client Service
 */

import type {
  AuthorizedAsset,
  ScopeGrant,
  ScanJob,
  Finding,
  OWASPEdition,
  IngestionRun,
  LineageThemeItem,
  CoverageMatrixItem,
  DetectionRule,
  ScheduledScan,
  FindingHistoryRecord,
  PatchVerification,
  AuditEvent,
  SubdomainDiscoveryRequest,
  SubdomainDiscoveryResponse,
  ScanTerminalResponse,
  NgrokStatus,
  DorkGenerateResponse,
  DorkPreset,
  DorkSaveRequest,
  DorkSaveResponse,
  HarvestUrlsRequest,
  HarvestUrlsResponse,
  FeedToScannerRequest,
  FeedToScannerResponse,
  ProxyValidateRequest,
  ProxyValidateResponse,
  ProxySaveRequest,
  ProxySaveResponse,
  ProxyPoolConfig,
  ProxyPreset,
  DorkFileInfo,
  Layer3ScanRequest,
  Layer3ScanResponse,
  Layer3Summary,
  DatabaseChannelInfo,
  Layer4ExploitRequest,
  Layer4ExploitResponse,
  Layer5EnumRequest,
  Layer5EnumResponse,
  Layer6DumpRequest,
  Layer6DumpResponse,
  Layer6ExportRequest,
  Layer6ExportResponse,
  PathFinderScan,
  PathFinderScanCreate,
  PathFinderScanUpdateStatus,
  DiscoveredPath,
} from '../types/api';

const API_BASE = '/api/v1';

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const url = `${API_BASE}${endpoint}`;
  const headers = {
    'Content-Type': 'application/json',
    'ngrok-skip-browser-warning': 'true',
    ...(options.headers || {}),
  };

  const response = await fetch(url, { ...options, headers });

  if (!response.ok) {
    let errorDetail = `HTTP ${response.status} ${response.statusText}`;
    try {
      const errJson = await response.json();
      if (typeof errJson.detail === 'string') {
        errorDetail = errJson.detail;
      } else if (errJson.detail && typeof errJson.detail.message === 'string') {
        errorDetail = errJson.detail.message;
      } else if (typeof errJson.message === 'string') {
        errorDetail = errJson.message;
      } else if (typeof errJson.error === 'string') {
        errorDetail = errJson.error;
      } else {
        errorDetail = JSON.stringify(errJson);
      }
    } catch {
      // fallback to status text
    }
    throw new Error(errorDetail);
  }

  return response.json();
}

export const api = {
  // System Health
  async getHealth(): Promise<{ status: string; version: string; service: string }> {
    return request('/health');
  },

  // Target Input Validation
  async validateTarget(target: string, is_authorized: boolean): Promise<any> {
    return request('/targets/validate', {
      method: 'POST',
      body: JSON.stringify({ target, is_authorized }),
    });
  },

  // Subdomain Discovery & Asset Reconnaissance
  async findSubdomains(payload: SubdomainDiscoveryRequest): Promise<SubdomainDiscoveryResponse> {
    return request('/targets/find-subdomains', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  },

  async findSubdomainsStream(
    payload: SubdomainDiscoveryRequest,
    onEvent: (event: any) => void,
    signal?: AbortSignal
  ): Promise<void> {
    const url = `${API_BASE}/targets/find-subdomains/stream`;
    const response = await fetch(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'ngrok-skip-browser-warning': 'true',
      },
      body: JSON.stringify(payload),
      signal,
    });

    if (!response.ok) {
      let errMsg = `HTTP ${response.status} ${response.statusText}`;
      try {
        const errJson = await response.json();
        errMsg = errJson.message || errJson.detail || errMsg;
      } catch {
        // fallback
      }
      throw new Error(errMsg);
    }

    const reader = response.body?.getReader();
    if (!reader) return;
    const decoder = new TextDecoder();
    let buffer = '';

    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split('\n');
      buffer = lines.pop() || '';
      for (const line of lines) {
        if (!line.trim()) continue;
        try {
          const ev = JSON.parse(line);
          onEvent(ev);
        } catch {
          // ignore malformed
        }
      }
    }
    if (buffer.trim()) {
      try {
        onEvent(JSON.parse(buffer));
      } catch {
        // ignore
      }
    }
  },

  // Scopes
  async getScopes(): Promise<ScopeGrant[]> {
    return request('/scopes');
  },

  async createScope(data: Partial<ScopeGrant> & { organization_name: string }): Promise<ScopeGrant> {
    return request('/scopes', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // Authorized Assets
  async getAssets(): Promise<AuthorizedAsset[]> {
    return request('/assets');
  },

  async registerAsset(data: {
    target: string;
    scope_code: string;
    is_authorized: boolean;
    skip_dns_resolution?: boolean;
    approval_notes?: string;
  }): Promise<AuthorizedAsset> {
    return request('/assets', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async approveAsset(assetId: string, status: 'APPROVED' | 'REJECTED', notes?: string): Promise<AuthorizedAsset> {
    return request(`/assets/${assetId}/approve`, {
      method: 'POST',
      body: JSON.stringify({ status, notes }),
    });
  },

  async deleteAsset(assetId: string): Promise<{ status: string; message: string }> {
    return request(`/assets/${assetId}`, {
      method: 'DELETE',
    });
  },

  async deleteAssetsByDomain(domain: string): Promise<{ status: string; deleted_count: number; message: string }> {
    return request(`/assets/bulk/by-domain?domain=${encodeURIComponent(domain)}`, {
      method: 'DELETE',
    });
  },

  // Scans
  async getScans(assetId?: string): Promise<ScanJob[]> {
    const q = assetId ? `?asset_id=${encodeURIComponent(assetId)}` : '';
    return request(`/scans${q}`);
  },

  async triggerScan(assetId: string, ruleIds?: string[]): Promise<ScanJob> {
    return request('/scans/execute', {
      method: 'POST',
      body: JSON.stringify({ asset_id: assetId, rule_ids: ruleIds }),
    });
  },

  async getScanDetails(scanId: string): Promise<ScanJob> {
    return request(`/scans/${scanId}`);
  },

  async getScanTerminalLogs(scanId: string): Promise<ScanTerminalResponse> {
    return request(`/scans/${scanId}/terminal`);
  },

  async getScanObservations(scanId: string): Promise<any[]> {
    return request(`/scans/${scanId}/observations`);
  },

  // Rules & Coverage
  async getRules(): Promise<DetectionRule[]> {
    const raw = await request<any[]>('/rules');
    return (raw || []).map((r: any) => ({
      rule_id: r.rule_id,
      name: r.name,
      description: r.description,
      severity: r.severity || 'INFO',
      confidence: r.confidence || 'CERTAIN',
      category_mappings: r.owasp_category_mappings || r.category_mappings || {},
      what_it_tests: r.what_it_tests || r.description || '',
      why_it_matters: r.why_it_matters || '',
      evidence_collected: Array.isArray(r.evidence_collected)
        ? r.evidence_collected
        : typeof r.evidence_description === 'string'
        ? [r.evidence_description]
        : [],
      required_permissions: Array.isArray(r.required_permissions)
        ? r.required_permissions
        : typeof r.required_permissions === 'string'
        ? [r.required_permissions]
        : [],
      known_limitations: Array.isArray(r.known_limitations)
        ? r.known_limitations
        : typeof r.known_limitations === 'string'
        ? [r.known_limitations]
        : [],
      potential_false_positives: Array.isArray(r.potential_false_positives)
        ? r.potential_false_positives
        : typeof r.potential_false_positives === 'string'
        ? [r.potential_false_positives]
        : [],
      remediation_guidance: r.remediation_guidance || '',
    }));
  },

  async getCoverageMatrix(edition: string = '2025'): Promise<{
    edition: string;
    total_categories: number;
    automated_count: number;
    partial_count: number;
    manual_review_count: number;
    no_detection_count: number;
    matrix: CoverageMatrixItem[];
  }> {
    const res = await request<any>(`/rules/coverage/matrix?edition=${encodeURIComponent(edition)}`);
    const rawMatrix = res.coverage_matrix || res.matrix || [];
    return {
      edition: res.edition || edition,
      total_categories: res.total_categories || rawMatrix.length,
      automated_count: res.categories_with_automated_rules || res.automated_count || 0,
      partial_count: res.partial_count || 0,
      manual_review_count: res.categories_requiring_manual_review || res.manual_review_count || 0,
      no_detection_count: res.uncovered_categories || res.no_detection_count || 0,
      matrix: rawMatrix.map((item: any) => ({
        category_identifier: item.category_code || item.category_identifier || '',
        title: item.category_title || item.title || '',
        status: (item.coverage_status === 'AUTOMATED_CHECKS'
          ? 'FULL_AUTOMATED'
          : item.coverage_status === 'MANUAL_REVIEW_REQUIRED'
          ? 'MANUAL_REVIEW_REQUIRED'
          : item.coverage_status === 'NO_IMPLEMENTED_DETECTION'
          ? 'NO_DETECTION'
          : item.status || 'NO_DETECTION'),
        automated_rules: item.rule_ids || item.automated_rules || [],
        capabilities: item.capabilities?.length ? item.capabilities : item.rule_names || [],
        limitations: item.limitations?.length ? item.limitations : ['Non-destructive passive and active HTTP inspection boundary.'],
        manual_review_guidance: item.manual_review_guidance || (item.coverage_status === 'MANUAL_REVIEW_REQUIRED' ? 'Requires manual security assessment and architecture review.' : undefined),
      })),
    };
  },

  // Findings
  async getFindings(params: {
    target_id?: string;
    scan_id?: string;
    severity?: string;
    validation_status?: string;
    edition?: string;
    category?: string;
    active_only?: boolean;
  } = {}): Promise<Finding[]> {
    const q = new URLSearchParams();
    if (params.target_id) q.set('target_id', params.target_id);
    if (params.scan_id) q.set('scan_id', params.scan_id);
    if (params.severity) q.set('severity', params.severity);
    if (params.validation_status) q.set('validation_status', params.validation_status);
    if (params.edition) q.set('edition', params.edition);
    if (params.category) q.set('category', params.category);
    if (params.active_only) q.set('active_only', 'true');
    const qs = q.toString() ? `?${q.toString()}` : '';
    return request(`/findings${qs}`);
  },

  async getFinding(findingId: string): Promise<Finding> {
    return request(`/findings/${findingId}`);
  },

  async getFindingEvidence(findingId: string): Promise<{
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
    tool_evidence_records: Array<{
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
    }>;
    tools_scanned: Array<{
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
    }>;
    cves: string[];
    cwes: string[];
    matched_excerpt: string;
    detection_mode: string;
    raw_evidence: Record<string, any>;
  }> {
    return request(`/findings/${findingId}/evidence`);
  },

  async updateFindingStatus(findingId: string, new_status: string, note: string, actor: string = 'Security Engineer'): Promise<Finding> {
    return request(`/findings/${findingId}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ validation_status: new_status, new_status, note, actor }),
    });
  },

  // Taxonomy & Ingestion
  async getLineageTimeline(): Promise<LineageThemeItem[]> {
    return request<LineageThemeItem[]>('/taxonomy/lineage');
  },

  async getTaxonomyEditions(): Promise<OWASPEdition[]> {
    const raw = await request<any[]>('/taxonomy/editions');
    return (raw || []).map((e: any) => ({
      id: e.id,
      identifier: e.edition_identifier || e.identifier || '',
      title: e.title || '',
      publication_year: e.publication_year || 0,
      source_url: e.source_url || '',
      is_active: e.is_latest ?? true,
      categories: (e.categories || []).map((c: any) => ({
        id: c.id,
        edition_identifier: e.edition_identifier || e.identifier || '',
        category_identifier: c.category_code || c.category_identifier || '',
        title: c.category_title || c.title || '',
        order_index: c.display_order ?? c.order_index ?? 0,
        description: c.category_description || c.description || '',
        source_reference_url: c.source_url || c.source_reference_url || '',
        retrieval_timestamp: c.retrieval_timestamp || e.retrieval_timestamp || new Date().toISOString(),
        content_hash: c.content_hash || '',
        cwe_examples: Array.isArray(c.cwe_examples) ? c.cwe_examples : [],
      })),
    }));
  },

  async getEdition(identifier: string): Promise<OWASPEdition> {
    const e = await request<any>(`/taxonomy/editions/${identifier}`);
    return {
      id: e.id,
      identifier: e.edition_identifier || e.identifier || '',
      title: e.title || '',
      publication_year: e.publication_year || 0,
      source_url: e.source_url || '',
      is_active: e.is_latest ?? true,
      categories: (e.categories || []).map((c: any) => ({
        id: c.id,
        edition_identifier: e.edition_identifier || e.identifier || '',
        category_identifier: c.category_code || c.category_identifier || '',
        title: c.category_title || c.title || '',
        order_index: c.display_order ?? c.order_index ?? 0,
        description: c.category_description || c.description || '',
        source_reference_url: c.source_url || c.source_reference_url || '',
        retrieval_timestamp: c.retrieval_timestamp || e.retrieval_timestamp || new Date().toISOString(),
        content_hash: c.content_hash || '',
        cwe_examples: Array.isArray(c.cwe_examples) ? c.cwe_examples : [],
      })),
    };
  },

  async triggerIngestion(): Promise<IngestionRun> {
    const r = await request<any>('/taxonomy/ingest', { method: 'POST' });
    return {
      id: r.id,
      status: r.status,
      editions_processed: r.editions_processed ?? 8,
      categories_processed: r.categories_processed ?? ((r.editions_processed || 8) * 10),
      changes_detected: r.changes_detected ?? (r.status === 'CHANGES_DETECTED' || (r.categories_created > 0 || r.categories_updated > 0)),
      admin_review_required: r.admin_review_required ?? r.requires_admin_review ?? false,
      error_message: r.error_message,
      started_at: r.started_at,
      completed_at: r.completed_at,
    };
  },

  async getIngestionHistory(): Promise<IngestionRun[]> {
    const raw = await request<any[]>('/taxonomy/ingest/history');
    return (raw || []).map((r: any) => ({
      id: r.id,
      status: r.status,
      editions_processed: r.editions_processed ?? 8,
      categories_processed: r.categories_processed ?? ((r.editions_processed || 8) * 10),
      changes_detected: r.changes_detected ?? (r.status === 'CHANGES_DETECTED' || (r.categories_created > 0 || r.categories_updated > 0)),
      admin_review_required: r.admin_review_required ?? r.requires_admin_review ?? false,
      error_message: r.error_message,
      started_at: r.started_at,
      completed_at: r.completed_at,
    }));
  },

  // Schedules
  async getSchedules(): Promise<ScheduledScan[]> {
    return request('/schedules');
  },

  async createSchedule(data: {
    target_id: string;
    frequency: string;
    cron_expression?: string;
    rule_ids?: string[];
  }): Promise<ScheduledScan> {
    return request('/schedules', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async updateSchedule(scheduleId: string, is_active: boolean): Promise<ScheduledScan> {
    return request(`/schedules/${scheduleId}`, {
      method: 'PATCH',
      body: JSON.stringify({ is_active }),
    });
  },

  async runDueSchedules(): Promise<{ executed_jobs: ScanJob[]; count: number }> {
    return request('/schedules/run-due', { method: 'POST' });
  },

  // History & Timeline
  async getPostureTimeline(targetId: string): Promise<{
    target_id: string;
    canonical_url: string;
    history_records: FindingHistoryRecord[];
    recent_verifications: PatchVerification[];
  }> {
    return request(`/history/timeline/${targetId}`);
  },

  // Audit
  async getAuditEvents(limit: number = 100): Promise<AuditEvent[]> {
    return request(`/audit?limit=${limit}`);
  },

  // Terminal Execution
  async executeTerminalCommand(data: {
    command: string;
    target_host?: string;
    target_port?: string;
    target_url?: string;
    target_scheme?: string;
    target_id?: string;
    custom_script_name?: string;
    custom_script_content?: string;
    current_dir?: string;
  }): Promise<{
    command: string;
    stdout: string;
    stderr: string;
    returncode: number;
    duration_ms: number;
    execution_type: string;
    is_upgraded?: boolean;
    fs_entries?: Array<{ name: string; type: 'directory' | 'file'; size: number; modified: number }>;
    current_dir?: string;
  }> {
    return request('/terminal/execute', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // Streaming Terminal Execution with Live Output
  async executeTerminalStream(
    data: {
      command: string;
      target_host?: string;
      target_port?: string;
      target_url?: string;
      target_scheme?: string;
      target_id?: string;
      custom_script_name?: string;
      custom_script_content?: string;
      current_dir?: string;
    },
    onLine: (line: string) => void,
    onDone: (result: { returncode: number; bugs_count?: number; current_dir?: string; fs_entries?: any[] }) => void,
    onError: (err: any) => void
  ): Promise<() => void> {
    const controller = new AbortController();
    const url = `${API_BASE}/terminal/execute-stream`;

    (async () => {
      try {
        const response = await fetch(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'ngrok-skip-browser-warning': 'true',
          },
          body: JSON.stringify(data),
          signal: controller.signal,
        });

        if (!response.ok) {
          throw new Error(`HTTP ${response.status} ${response.statusText}`);
        }

        const reader = response.body?.getReader();
        if (!reader) {
          throw new Error('ReadableStream not supported on this browser');
        }

        const decoder = new TextDecoder();
        let buffer = '';
        let isDoneCalled = false;

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const parts = buffer.split('\n');
          buffer = parts.pop() || '';

          for (const rawPart of parts) {
            const line = rawPart.trim();
            if (!line) continue;
            try {
              const parsed = JSON.parse(line);
              if (parsed.event === 'line') {
                onLine(parsed.data);
              } else if (parsed.event === 'error') {
                onLine(`[-] ${parsed.data}`);
              } else if (parsed.event === 'complete') {
                isDoneCalled = true;
                onDone(parsed);
              }
            } catch {
              onLine(line);
            }
          }
        }

        if (buffer.trim()) {
          try {
            const parsed = JSON.parse(buffer.trim());
            if (parsed.event === 'line') onLine(parsed.data);
            else if (parsed.event === 'complete') {
              isDoneCalled = true;
              onDone(parsed);
            }
          } catch {
            onLine(buffer.trim());
          }
        }

        if (!isDoneCalled) {
          isDoneCalled = true;
          onDone({ returncode: 0 });
        }
      } catch (err: any) {
        if (err.name !== 'AbortError') {
          onError(err);
        }
      }
    })();

    return () => {
      controller.abort();
    };
  },

  async getTerminalFilesystem(path?: string): Promise<{
    current_dir: string;
    entries: Array<{ name: string; type: 'directory' | 'file'; size: number; modified: number }>;
  }> {
    const q = path ? `?path=${encodeURIComponent(path)}` : '';
    return request(`/terminal/fs${q}`);
  },

  async getTerminalAptStatus(): Promise<{
    is_upgraded: boolean;
    last_updated: number | null;
    origin_date: string | null;
    kernel_version: string;
  }> {
    return request('/terminal/apt-status');
  },

  async getPracticeScriptSource(scriptName: string): Promise<{ script_name: string; content: string }> {
    return request(`/terminal/script-source?script_name=${encodeURIComponent(scriptName)}`);
  },

  // Ngrok Public Tunnel Management
  async getNgrokStatus(): Promise<NgrokStatus> {
    return request('/tunnel/status');
  },

  async startNgrokTunnel(authtoken?: string): Promise<NgrokStatus> {
    return request('/tunnel/start', {
      method: 'POST',
      body: JSON.stringify({ authtoken: authtoken || '' }),
    });
  },

  async stopNgrokTunnel(): Promise<NgrokStatus> {
    return request('/tunnel/stop', {
      method: 'POST',
    });
  },

  async setNgrokAuthtoken(authtoken: string): Promise<{ success: boolean; message: string }> {
    return request('/tunnel/authtoken', {
      method: 'POST',
      body: JSON.stringify({ authtoken }),
    });
  },

  // SQL Module: Target Discovery with Dork Engine
  async getDorkPresets(): Promise<DorkPreset[]> {
    return request('/sql/dorks/presets');
  },

  async generateDorks(data: {
    keywords: string[];
    formats: string[];
    page_types: string[];
    target_domain?: string;
    keyword_operator?: string;
    format_operator?: string;
    max_dorks?: number;
  }): Promise<DorkGenerateResponse> {
    return request('/sql/dorks/generate', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async saveDorksToFile(data: DorkSaveRequest): Promise<DorkSaveResponse> {
    return request('/sql/dorks/save', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async harvestCandidateUrls(data: HarvestUrlsRequest): Promise<HarvestUrlsResponse> {
    return request('/sql/urls/harvest', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async feedUrlsToScanner(data: FeedToScannerRequest): Promise<FeedToScannerResponse> {
    return request('/sql/scanner/feed', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // Layer 2: Proxy Layer (Anonymity/Evasion)
  async getProxyPresets(): Promise<ProxyPreset[]> {
    return request('/sql/proxies/presets');
  },

  async validateProxies(data: ProxyValidateRequest): Promise<ProxyValidateResponse> {
    return request('/sql/proxies/validate', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async saveProxiesToFile(data: ProxySaveRequest): Promise<ProxySaveResponse> {
    return request('/sql/proxies/save', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async getSavedProxies(filename = 'proxies.txt'): Promise<{ filename: string; exists: boolean; raw_text: string; proxies: string[]; count: number }> {
    return request(`/sql/proxies/saved?filename=${encodeURIComponent(filename)}`);
  },

  async getActiveProxyPool(): Promise<ProxyPoolConfig> {
    return request('/sql/proxies/active');
  },

  async setActiveProxyPool(data: ProxyPoolConfig): Promise<ProxyPoolConfig> {
    return request('/sql/proxies/active', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // Layer 3: Scanning and Classification
  async getDorkFiles(): Promise<DorkFileInfo[]> {
    return request('/sql/dork-files');
  },

  async runLayer3Scan(data: Layer3ScanRequest): Promise<Layer3ScanResponse> {
    return request('/sql/layer3/scan', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async getLayer3Results(targetDomain?: string): Promise<Layer3Summary> {
    const q = targetDomain ? `?target_domain=${encodeURIComponent(targetDomain)}` : '';
    return request(`/sql/layer3/results${q}`);
  },

  async clearLayer3Trash(): Promise<{ status: string; purged_count: number; remaining_count: number; message: string }> {
    return request('/sql/layer3/clear-trash', {
      method: 'POST',
    });
  },

  // Layer 4: Exploitation Engine
  async executeLayer4Exploit(data: Layer4ExploitRequest): Promise<Layer4ExploitResponse> {
    return request('/sql/layer4/exploit', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async getLayer4ChannelStatus(): Promise<DatabaseChannelInfo> {
    return request('/sql/layer4/channel');
  },

  // Layer 5: Hierarchical Database Enumeration & Data Dump Engine
  async enumerateLayer5(data: Layer5EnumRequest): Promise<Layer5EnumResponse> {
    return request('/sql/layer5/enumerate', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // Layer 6: Data Extraction and Export Engine
  async dumpLayer6(data: Layer6DumpRequest): Promise<Layer6DumpResponse> {
    return request('/sql/layer6/dump', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async exportLayer6(data: Layer6ExportRequest): Promise<Layer6ExportResponse> {
    return request('/sql/layer6/export', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // Path Finder (Authorized Endpoint Discovery) Endpoints
  async getPathFinderScans(params?: { target_id?: string; status?: string; limit?: number; offset?: number }): Promise<PathFinderScan[]> {
    const q = new URLSearchParams();
    if (params?.target_id) q.set('target_id', params.target_id);
    if (params?.status) q.set('status', params.status);
    if (params?.limit) q.set('limit', String(params.limit));
    if (params?.offset) q.set('offset', String(params.offset));
    const qs = q.toString() ? `?${q.toString()}` : '';
    return request(`/path-finder/scans${qs}`);
  },

  async createPathFinderScan(data: PathFinderScanCreate): Promise<PathFinderScan> {
    return request('/path-finder/scans', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  async getPathFinderScan(scanId: string): Promise<PathFinderScan> {
    return request(`/path-finder/scans/${scanId}`);
  },

  async updatePathFinderScanStatus(scanId: string, data: PathFinderScanUpdateStatus): Promise<PathFinderScan> {
    return request(`/path-finder/scans/${scanId}/status`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    });
  },

  async getDiscoveredPaths(scanId: string, params?: { status_code?: number; search?: string; limit?: number; offset?: number }): Promise<DiscoveredPath[]> {
    const q = new URLSearchParams();
    if (params?.status_code !== undefined) q.set('status_code', String(params.status_code));
    if (params?.search) q.set('search', params.search);
    if (params?.limit) q.set('limit', String(params.limit));
    if (params?.offset) q.set('offset', String(params.offset));
    const qs = q.toString() ? `?${q.toString()}` : '';
    return request(`/path-finder/scans/${scanId}/paths${qs}`);
  },

  async recordDiscoveredPaths(scanId: string, paths: Partial<DiscoveredPath>[]): Promise<DiscoveredPath[]> {
    return request(`/path-finder/scans/${scanId}/paths`, {
      method: 'POST',
      body: JSON.stringify(paths),
    });
  },

  async deletePathFinderScan(scanId: string): Promise<void> {
    return request(`/path-finder/scans/${scanId}`, {
      method: 'DELETE',
    });
  },

  async controlPathFinderScan(scanId: string, action: 'pause' | 'resume' | 'cancel'): Promise<PathFinderScan> {
    return request(`/path-finder/scans/${scanId}/control`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    });
  },

  async exportPathFinderScan(scanId: string, format: 'json' | 'csv' = 'json'): Promise<Blob | any> {
    const res = await fetch(`${API_BASE}/path-finder/scans/${scanId}/export?format=${format}`);
    if (!res.ok) {
      throw new Error(`Export failed: ${res.statusText}`);
    }
    if (format === 'csv') {
      return res.blob();
    }
    return res.json();
  },

  createPathFinderEventSource(scanId: string): EventSource {
    return new EventSource(`${API_BASE}/path-finder/scans/${scanId}/stream`);
  },

  // XSSSpect Assessment Engine
  async launchXSSpectScan(data: {
    url: string;
    target_id?: string;
    parameters?: string[];
    payload_file?: string;
    delay?: number;
    use_playwright?: boolean;
    detection_mode?: string;
  }): Promise<{
    url: string;
    target_id?: string;
    parameters_tested: string[];
    findings: Array<{
      parameter: string;
      payload: string;
      executed: boolean;
      reflected: boolean;
      dialog_message?: string | null;
      error?: string | null;
    }>;
    vulnerable: boolean;
    error?: string | null;
  }> {
    return request('/xssspect/scan', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  },

  // ---------------------------------------------------------------------------
  // Kali Pentester
  // ---------------------------------------------------------------------------

  async getKaliTools(backendBaseUrl?: string): Promise<Record<string, Array<{
    name: string;
    description: string;
    example_args: string;
  }>>> {
    return kaliRequest('/kali/tools', {}, backendBaseUrl);
  },

  async getKaliStatus(backendBaseUrl?: string): Promise<{
    connected: boolean;
    kali_api_url: string;
    tools_status: Record<string, boolean>;
  }> {
    return kaliRequest('/kali/status', {}, backendBaseUrl);
  },

  async getKaliLogs(backendBaseUrl?: string, lines = 40): Promise<{
    connected: boolean;
    mcp_running: boolean;
    active_processes: Array<{
      pid: string;
      cpu: string;
      elapsed: string;
      command: string;
    }>;
    logs: string[];
    error: string | null;
  }> {
    return kaliRequest(`/kali/logs?lines=${lines}`, {}, backendBaseUrl);
  },

  async executeKaliTool(
    data: {
      target: string;
      tool: string;
      extra_args?: string;
      profile?: 'default' | 'deep' | 'custom';
      auth_header?: string;
      cookie?: string;
      ssrf_param?: string;
      kube_context?: string;
      cloud_profile?: string;
    },
    backendBaseUrl?: string,
  ): Promise<{
    target: string;
    tool_executed: string;
    command_ran: string;
    output: string;
    stderr: string;
    returncode: number;
    elapsed_seconds: number;
    timestamp: string;
    tool_available: boolean;
    findings_saved?: number;
    tool_id?: number;
    tool_version?: string;
    profile?: string;
    start_time?: string;
    end_time?: string;
    execution_status?: string;
    findings_preview?: Array<{
      title: string;
      severity: string;
      status: string;
      issue_category: string;
      owasp_2025: string;
    }>;
    output_files?: Array<{
      path: string;
      name: string;
      size: number;
      ext: string;
      modified: number;
    }>;
  }> {
    return kaliRequest(
      '/kali/execute',
      {
        method: 'POST',
        body: JSON.stringify(data),
      },
      backendBaseUrl,
    );
  },

  async startKaliToolAsync(
    data: {
      target: string;
      tool: string;
      extra_args?: string;
      profile?: 'default' | 'deep' | 'custom';
      auth_header?: string;
      cookie?: string;
      ssrf_param?: string;
      kube_context?: string;
      cloud_profile?: string;
    },
    backendBaseUrl?: string,
  ): Promise<{
    job_id: string;
    tool: string;
    tool_id?: number;
    tool_version?: string;
    profile?: string;
    command_ran: string;
    start_time: string;
    status: string;
  }> {
    return kaliRequest(
      '/kali/execute-async',
      {
        method: 'POST',
        body: JSON.stringify(data),
      },
      backendBaseUrl,
    );
  },

  async getKaliJobStatus(jobId: string, backendBaseUrl?: string): Promise<any> {
    return kaliRequest(`/kali/jobs/${encodeURIComponent(jobId)}`, {}, backendBaseUrl);
  },

  async cancelKaliJob(
    jobId: string,
    backendBaseUrl?: string,
  ): Promise<{ job_id: string; cancelled: boolean; status: string }> {
    return kaliRequest(
      `/kali/jobs/${encodeURIComponent(jobId)}/cancel`,
      { method: 'POST' },
      backendBaseUrl,
    );
  },

  async verifyAllKaliTools(
    flag = '-h',
    backendBaseUrl?: string,
  ): Promise<{
    target: string;
    tool_executed: string;
    command_ran: string;
    output: string;
    stderr: string;
    returncode: number;
    elapsed_seconds: number;
    timestamp: string;
    tool_available: boolean;
    findings_saved?: number;
    output_files?: Array<{
      path: string;
      name: string;
      size: number;
      ext: string;
      modified: number;
    }>;
  }> {
    return kaliRequest(
      '/kali/verify-all',
      {
        method: 'POST',
        body: JSON.stringify({ flag }),
      },
      backendBaseUrl,
    );
  },

  // ---------------------------------------------------------------------------
  // OWASP Pipeline V2 (Sequential 15-Phase Execution)
  // ---------------------------------------------------------------------------

  async startOwaspV2Scan(
    target: string,
    allowIntrusive: boolean = true,
    backendBaseUrl?: string,
  ): Promise<{
    message: string;
    scan_id: string;
    scan_job_id: string;
    status: string;
  }> {
    return kaliRequest(
      '/owasp-v2/scan',
      {
        method: 'POST',
        body: JSON.stringify({ target, allow_intrusive: allowIntrusive }),
      },
      backendBaseUrl,
    );
  },

  async getOwaspV2ScanStatus(
    scanId: string,
    backendBaseUrl?: string,
  ): Promise<{
    scan_id: string;
    scan_job_id: string | null;
    target_id?: string | null;
    target: string;
    status: string;
    cancel_requested: boolean;
    current_phase_number: number;
    current_phase: string;
    current_phase_title: string;
    total_phases: number;
    current_tool: string | null;
    total_tools: number;
    completed_tools: number;
    waiting_tools: number;
    failed_tools: number;
    timeout_tools: number;
    skipped_tools: number;
    findings_count: number;
    duration_seconds: number;
    started_at: string | null;
    completed_at: string | null;
    error_message: string | null;
    execution_summary: Record<string, any>;
  }> {
    return kaliRequest(`/owasp-v2/scan/${encodeURIComponent(scanId)}`, {}, backendBaseUrl);
  },

  async cancelOwaspV2Scan(
    scanId: string,
    backendBaseUrl?: string,
  ): Promise<{
    scan_id: string;
    status: string;
    cancel_requested: boolean;
    message: string;
  }> {
    return kaliRequest(
      `/owasp-v2/scan/${encodeURIComponent(scanId)}/cancel`,
      { method: 'POST' },
      backendBaseUrl,
    );
  },

  async skipOwaspV2Tool(
    scanId: string,
    toolName: string,
    backendBaseUrl?: string,
  ): Promise<{
    scan_id: string;
    tool_name: string;
    skip_requested: boolean;
    message: string;
  }> {
    return kaliRequest(
      `/owasp-v2/scan/${encodeURIComponent(scanId)}/tool/${encodeURIComponent(toolName)}/skip`,
      { method: 'POST' },
      backendBaseUrl,
    );
  },

  async getOwaspV2ScanTools(
    scanId: string,
    backendBaseUrl?: string,
  ): Promise<{
    scan_id: string;
    count: number;
    tools: Array<{
      id: string;
      tool_name: string;
      category: string;
      phase_number: number;
      phase_name: string;
      status: string;
      command_display: string;
      tool_version: string;
      target_used: string;
      duration_seconds: number;
      exit_code: number | null;
      timeout_seconds: number;
      timeout_hit: boolean;
      partial_results_preserved: boolean;
      skip_reason: string;
      error_message: string;
      findings_extracted: number;
      stdout_length: number;
      stderr_length: number;
    }>;
  }> {
    return kaliRequest(`/owasp-v2/scan/${encodeURIComponent(scanId)}/tools`, {}, backendBaseUrl);
  },

  async getOwaspV2ToolOutput(
    scanId: string,
    toolName: string,
    backendBaseUrl?: string,
  ): Promise<{
    id: string;
    scan_id: string;
    tool_name: string;
    phase_number: number;
    phase_name: string;
    status: string;
    command_display: string;
    tool_version: string;
    target_used: string;
    duration_seconds: number;
    exit_code: number | null;
    stdout: string;
    stderr: string;
    skip_reason: string;
    error_message: string;
  }> {
    return kaliRequest(
      `/owasp-v2/scan/${encodeURIComponent(scanId)}/tool/${encodeURIComponent(toolName)}`,
      {},
      backendBaseUrl,
    );
  },

  async getOwaspV2Coverage(
    edition: string = '2025',
    scanId?: string,
    backendBaseUrl?: string,
  ): Promise<{
    edition: string;
    scan_id: string | null;
    scan_status: string;
    target?: string;
    tool_execution_coverage: {
      total_catalog_tools: number;
      executed_tools_count: number;
      failed_tools_count: number;
      timeout_tools_count: number;
      skipped_tools_count: number;
      cancelled_tools_count: number;
      applicable_attempted_count: number;
      execution_completion_rate: number;
    };
    owasp_assessment_coverage: {
      total_categories: number;
      status_counts: Record<string, number>;
      categories: Array<{
        category_code: string;
        category_title: string;
        edition: string;
        coverage_status:
          | 'NOT_TESTED'
          | 'TESTED_NO_FINDINGS'
          | 'FINDINGS_DETECTED'
          | 'PARTIALLY_TESTED'
          | 'MANUAL_REVIEW_REQUIRED'
          | 'TOOL_FAILED';
        findings_count: number;
        tools_completed: string[];
        tools_failed: string[];
        tools_timed_out: string[];
        tools_skipped: string[];
        manual_review_note: string;
      }>;
    };
  }> {
    const q = new URLSearchParams({ edition });
    if (scanId) q.set('scan_id', scanId);
    return kaliRequest(`/owasp-v2/coverage?${q.toString()}`, {}, backendBaseUrl);
  },

  async getOwaspV2Scans(limit: number = 50, backendBaseUrl?: string): Promise<any[]> {
    return kaliRequest(`/owasp-v2/scans?limit=${limit}`, {}, backendBaseUrl);
  },

  async getOwaspV2Tools(
    backendBaseUrl?: string,
  ): Promise<{ total_tools: number; enabled_tools: number; registry_disabled_tools: number; tools: any[] }> {
    return kaliRequest('/owasp-v2/tools', {}, backendBaseUrl);
  },

  async deleteOwaspV2Scan(
    scanId: string,
    backendBaseUrl?: string,
  ): Promise<{ deleted: boolean; scan_id: string; target: string; message: string }> {
    return kaliRequest(
      `/owasp-v2/scan/${encodeURIComponent(scanId)}`,
      { method: 'DELETE' },
      backendBaseUrl,
    );
  },

  async listKaliOutputFiles(
    paths?: string[],
    backendBaseUrl?: string,
  ): Promise<{
    files: Array<{ path: string; name: string; size: number; ext: string; modified: number }>;
    count: number;
  }> {
    const qs = paths && paths.length > 0 ? `?paths=${encodeURIComponent(paths.join(','))}` : '';
    return kaliRequest(`/kali/files${qs}`, {}, backendBaseUrl);
  },

  async getKaliOutputFileContent(
    filePath: string,
    backendBaseUrl?: string,
  ): Promise<{
    path: string;
    name: string;
    size: number;
    truncated?: boolean;
    mime_type: string;
    is_html: boolean;
    is_json: boolean;
    content: string;
  }> {
    return kaliRequest(
      `/kali/files/content?path=${encodeURIComponent(filePath)}`,
      {},
      backendBaseUrl,
    );
  },

  async downloadKaliOutputFile(
    filePath: string,
    fileName?: string,
    backendBaseUrl?: string,
  ): Promise<void> {
    const url = resolveKaliUrl(
      `/kali/files/content?path=${encodeURIComponent(filePath)}&download=true`,
      backendBaseUrl,
    );
    const resp = await fetch(url, {
      headers: { 'ngrok-skip-browser-warning': 'true' },
    });
    if (!resp.ok) {
      let detail = `Download failed (${resp.status})`;
      try {
        const errJson = await resp.json();
        if (typeof errJson?.detail === 'string') detail = errJson.detail;
      } catch {
        // ignore non-JSON body
      }
      throw new Error(detail);
    }
    const blob = await resp.blob();
    const blobUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = blobUrl;
    a.download = fileName || filePath.split('/').pop() || 'kali_output.txt';
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    // Defer revoking blob URL so browser completes asynchronous disk write cleanly
    setTimeout(() => URL.revokeObjectURL(blobUrl), 10000);
  },
};

export const REMOTE_BACKEND_STORAGE_KEY = 'sentinel_remote_backend_url';

function resolveKaliUrl(endpoint: string, backendBaseUrl?: string): string {
  const isLocalHost =
    typeof window !== 'undefined' &&
    (window.location.hostname === 'localhost' || window.location.hostname === '127.0.0.1');
  const storedUrl =
    !isLocalHost && typeof window !== 'undefined'
      ? window.localStorage.getItem(REMOTE_BACKEND_STORAGE_KEY) || ''
      : '';
  const cleaned = (backendBaseUrl || storedUrl).trim().replace(/\/+$/, '');
  if (!cleaned) {
    return `${API_BASE}${endpoint}`;
  }
  const base = cleaned.endsWith('/api/v1') ? cleaned : `${cleaned}/api/v1`;
  return `${base}${endpoint}`;
}

async function kaliRequest<T>(
  endpoint: string,
  options: RequestInit = {},
  backendBaseUrl?: string,
): Promise<T> {
  const url = resolveKaliUrl(endpoint, backendBaseUrl);
  const headers = {
    'Content-Type': 'application/json',
    'ngrok-skip-browser-warning': 'true',
    ...(options.headers || {}),
  };

  const response = await fetch(url, { ...options, headers });

  if (!response.ok) {
    let errorDetail = `HTTP ${response.status} ${response.statusText}`;
    try {
      const errJson = await response.json();
      if (typeof errJson.detail === 'string') {
        errorDetail = errJson.detail;
      } else if (errJson.detail && typeof errJson.detail.message === 'string') {
        errorDetail = errJson.detail.message;
      } else if (typeof errJson.message === 'string') {
        errorDetail = errJson.message;
      }
    } catch {
      // ignore non-JSON body
    }
    throw new Error(errorDetail);
  }

  return (await response.json()) as T;
}

