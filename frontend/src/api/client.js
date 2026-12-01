const RAW_API_ORIGIN = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');
const API_BASE = RAW_API_ORIGIN ? `${RAW_API_ORIGIN}/api` : '/api';

const DEFAULT_TIMEOUT_MS = 25000;
const HEAVY_TIMEOUT_MS = 45000;

async function fetchWithTimeout(url, options = {}, timeoutMs = DEFAULT_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } catch (err) {
    if (err && err.name === 'AbortError') {
      throw new Error(`Request timed out after ${Math.round(timeoutMs / 1000)}s — backend may still be starting up. Please retry.`);
    }
    throw err;
  } finally {
    clearTimeout(timer);
  }
}

async function parseErrorDetail(res, fallbackMessage) {
  try {
    const text = await res.text();
    if (!text) return `${fallbackMessage} (HTTP ${res.status})`;
    try {
      const data = JSON.parse(text);
      return data.detail || data.message || `${fallbackMessage} (HTTP ${res.status})`;
    } catch {
      return `${fallbackMessage} (HTTP ${res.status})`;
    }
  } catch {
    return `${fallbackMessage} (HTTP ${res.status})`;
  }
}

export const apiClient = {
  async getHealth() {
    const res = await fetchWithTimeout(`${API_BASE}/health`);
    if (!res.ok) throw new Error('Backend health check failed');
    return res.json();
  },

  async getReady() {
    const res = await fetchWithTimeout(`${API_BASE}/ready`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.database || 'Backend readiness check failed');
    return data;
  },

  async getStats() {
    const res = await fetchWithTimeout(`${API_BASE}/stats`);
    if (!res.ok) throw new Error('Failed to fetch SOC stats');
    return res.json();
  },

  async getEvents({ category, severityMin, search, limit = 500 } = {}) {
    const params = new URLSearchParams();
    if (category && category !== 'ALL') params.append('category', category);
    if (severityMin !== undefined && severityMin !== null) params.append('severity_min', severityMin);
    if (search) params.append('search', search);
    params.append('limit', limit);

    const res = await fetchWithTimeout(`${API_BASE}/events?${params.toString()}`);
    if (!res.ok) throw new Error('Failed to fetch events');
    return res.json();
  },

  async getScatterEvents({ category, severityMin, search } = {}) {
    const params = new URLSearchParams();
    if (category && category !== 'ALL') params.append('category', category);
    if (severityMin !== undefined && severityMin !== null) params.append('severity_min', severityMin);
    if (search) params.append('search', search);

    const res = await fetchWithTimeout(`${API_BASE}/events/scatter?${params.toString()}`);
    if (!res.ok) throw new Error('Failed to fetch scatter points');
    return res.json();
  },

  async getEventById(eventId) {
    const res = await fetchWithTimeout(`${API_BASE}/events/${eventId}`);
    if (!res.ok) throw new Error(`Event ${eventId} not found`);
    return res.json();
  },

  async getAlerts() {
    const res = await fetchWithTimeout(`${API_BASE}/alerts`);
    if (!res.ok) throw new Error('Failed to fetch alerts');
    return res.json();
  },

  async getAlertById(alertId) {
    const res = await fetchWithTimeout(`${API_BASE}/alerts/${alertId}`);
    if (!res.ok) throw new Error(`Alert ${alertId} not found`);
    return res.json();
  },

  async uploadFile(file, mode = 'append') {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('mode', mode);
    formData.append('date_format', 'auto');
    formData.append('time_format', 'auto');
    const res = await fetchWithTimeout(`${API_BASE}/upload`, {
      method: 'POST',
      body: formData,
    }, HEAVY_TIMEOUT_MS);
    const data = await res.json();
    if (!res.ok) {
      const errDetail = Array.isArray(data.errors) ? data.errors.join('; ') : (data.message || data.detail || 'Upload failed');
      throw new Error(errDetail);
    }
    return data;
  },

  async resetDemo() {
    const res = await fetchWithTimeout(`${API_BASE}/reset-demo`, { method: 'POST' }, HEAVY_TIMEOUT_MS);
    if (!res.ok) throw new Error(await parseErrorDetail(res, 'Failed to reset demo dataset'));
    return res.json();
  },

  async loadSample(scenario = 'canonical') {
    const res = await fetchWithTimeout(`${API_BASE}/load-sample/${encodeURIComponent(scenario)}`, {
      method: 'POST',
      headers: { Accept: 'application/json' },
    }, HEAVY_TIMEOUT_MS);
    if (!res.ok) throw new Error(await parseErrorDetail(res, `Failed to load ${scenario} scenario`));
    return res.json();
  },

  async loadDemoData() {
    return this.loadSample('canonical');
  },

  async getCases() {
    const res = await fetch(`${API_BASE}/cases`);
    if (!res.ok) throw new Error('Failed to fetch cases');
    return res.json();
  },

  async getCaseById(caseId) {
    const res = await fetch(`${API_BASE}/cases/${caseId}`);
    if (!res.ok) throw new Error(`Case ${caseId} not found`);
    return res.json();
  },

  async createCase(caseData) {
    const res = await fetch(`${API_BASE}/cases`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(caseData),
    });
    if (!res.ok) throw new Error('Failed to create investigation case');
    return res.json();
  },

  async updateCase(caseId, updateData) {
    const res = await fetch(`${API_BASE}/cases/${caseId}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(updateData),
    });
    if (!res.ok) throw new Error('Failed to update case');
    return res.json();
  },

  async addCaseNote(caseId, noteData) {
    const res = await fetch(`${API_BASE}/cases/${caseId}/notes`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(noteData),
    });
    if (!res.ok) throw new Error('Failed to add case note');
    return res.json();
  },

  async simulatePlaybook(data) {
    const res = await fetch(`${API_BASE}/playbooks/simulate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    if (!res.ok) throw new Error('Failed to execute simulated playbook');
    return res.json();
  },

  async getPlaybookHistory() {
    const res = await fetch(`${API_BASE}/playbooks/history`);
    if (!res.ok) throw new Error('Failed to fetch playbook history');
    return res.json();
  },

  async clearData() {
    const res = await fetch(`${API_BASE}/clear`, { method: 'POST' });
    if (!res.ok) throw new Error('Failed to clear telemetry dataset');
    return res.json();
  },

  getPdfUrl(alertId = '', dateFormat = 'YYYY-MM-DD', timeFormat = '24h', timezone = 'UTC') {
    const params = new URLSearchParams({
      date_format: dateFormat,
      time_format: timeFormat,
      timezone_preference: timezone
    });
    const base = alertId ? `${API_BASE}/reports/pdf/${encodeURIComponent(alertId)}` : `${API_BASE}/reports/pdf`;
    return `${base}?${params.toString()}`;
  },

  getCsvUrl(dateFormat = 'YYYY-MM-DD', timeFormat = '24h', timezone = 'UTC') {
    const params = new URLSearchParams({
      date_format: dateFormat,
      time_format: timeFormat,
      timezone_preference: timezone
    });
    return `${API_BASE}/reports/csv?${params.toString()}`;
  },

  getJsonUrl(dateFormat = 'YYYY-MM-DD', timeFormat = '24h', timezone = 'UTC') {
    const params = new URLSearchParams({
      date_format: dateFormat,
      time_format: timeFormat,
      timezone_preference: timezone
    });
    return `${API_BASE}/reports/json?${params.toString()}`;
  },

  async updateAlertWorkflow(alertId, payload) {
    const res = await fetch(`${API_BASE}/alerts/${encodeURIComponent(alertId)}/workflow`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Failed to update alert workflow');
    return data;
  },

  async getAlertEntityGraph(alertId) {
    const res = await fetch(`${API_BASE}/alerts/${encodeURIComponent(alertId)}/entity-graph`);
    if (!res.ok) throw new Error('Failed to fetch entity graph');
    return res.json();
  },

  async getAlertRelated(alertId) {
    const res = await fetch(`${API_BASE}/alerts/${encodeURIComponent(alertId)}/related`);
    if (!res.ok) throw new Error('Failed to fetch related alerts');
    return res.json();
  },

  async getRules() {
    const res = await fetch(`${API_BASE}/rules`);
    if (!res.ok) throw new Error('Failed to fetch detection rules');
    return res.json();
  },

  async validateRule(payload) {
    const res = await fetch(`${API_BASE}/rules/validate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Rule validation failed');
    return data;
  },

  async toggleRule(ruleId, enabled) {
    const res = await fetch(`${API_BASE}/rules/${encodeURIComponent(ruleId)}/toggle`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ enabled }),
    });
    if (!res.ok) throw new Error('Failed to toggle rule');
    return res.json();
  },

  async rerunCorrelation() {
    const res = await fetchWithTimeout(`${API_BASE}/correlate`, { method: 'POST' }, HEAVY_TIMEOUT_MS);
    if (!res.ok) throw new Error('Failed to run correlation engine');
    return res.json();
  },

  async getMitreVersions() {
    const res = await fetchWithTimeout(`${API_BASE}/mitre/versions`);
    if (!res.ok) throw new Error('Failed to fetch MITRE versions');
    return res.json();
  },

  async activateMitreVersion(version) {
    const res = await fetchWithTimeout(`${API_BASE}/mitre/versions/${encodeURIComponent(version)}/activate`, { method: 'POST' });
    if (!res.ok) throw new Error('Failed to activate MITRE version');
    return res.json();
  },

  async compareMitreVersions(versionA, versionB) {
    const params = new URLSearchParams({ version_a: versionA, version_b: versionB });
    const res = await fetchWithTimeout(`${API_BASE}/mitre/versions/compare?${params.toString()}`);
    if (!res.ok) throw new Error('Failed to compare MITRE versions');
    return res.json();
  },

  async importMitreStix(payload) {
    const res = await fetchWithTimeout(`${API_BASE}/mitre/import`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }, HEAVY_TIMEOUT_MS);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || 'Failed to import MITRE STIX bundle');
    return data;
  },

  async getMitreCoverage(filters = {}) {
    const params = new URLSearchParams();
    Object.entries(filters).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '' && v !== 'ALL') {
        params.append(k, String(v));
      }
    });
    const res = await fetchWithTimeout(`${API_BASE}/mitre/coverage?${params.toString()}`, {}, HEAVY_TIMEOUT_MS);
    if (!res.ok) throw new Error('Failed to fetch MITRE coverage');
    return res.json();
  },

  getMitreNavigatorUrl(version = '') {
    const params = new URLSearchParams();
    if (version) params.append('version', version);
    const qs = params.toString();
    return `${API_BASE}/mitre/navigator${qs ? `?${qs}` : ''}`;
  }
};
