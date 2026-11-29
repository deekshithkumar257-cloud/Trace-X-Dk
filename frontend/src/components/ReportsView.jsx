import React, { useState, useMemo } from 'react';
import {
  FileDown, FileText, FileSpreadsheet, Code2, ShieldCheck, CheckCircle2, AlertTriangle
} from 'lucide-react';
import { apiClient } from '../api/client';
import { SocCard, SocButton, StatusBadge } from './ui/SocPrimitives';

export default function ReportsView({ alerts = [], events = [], stats = null, onOpenExportModal }) {
  const [selectedAlertId, setSelectedAlertId] = useState(alerts?.[0]?.id || '');
  const [dateFormat, setDateFormat] = useState('YYYY-MM-DD');
  const [timeFormat, setTimeFormat] = useState('24h');
  const [timezonePref, setTimezonePref] = useState('UTC');
  const [validationResult, setValidationResult] = useState(null);
  const [statusMessage, setStatusMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const totalDbRecords = stats?.total_records ?? stats?.total_events ?? events.length;
  const hasData = events.length > 0 || alerts.length > 0;

  const selectedAlert = useMemo(
    () => alerts.find((a) => a.id === selectedAlertId) || null,
    [alerts, selectedAlertId]
  );

  const triggerDownload = async (url, filename) => {
    setBusy(true);
    setStatusMessage('');
    try {
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Export request failed (${res.status})`);
      const blob = await res.blob();
      const objUrl = window.URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(objUrl);
      document.body.removeChild(a);
      setStatusMessage(`Downloaded ${filename} successfully.`);
    } catch (err) {
      setStatusMessage(`Export error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleValidateReport = async () => {
    setBusy(true);
    setStatusMessage('');
    try {
      const base = (import.meta.env.VITE_API_BASE_URL || '').trim().replace(/\/+$/, '');
      const prefix = base ? `${base}/api` : '/api';
      const qs = selectedAlertId ? `?alert_id=${encodeURIComponent(selectedAlertId)}` : '';
      const res = await fetch(`${prefix}/reports/validate${qs}`);
      const data = await res.json();
      setValidationResult(data);
    } catch (err) {
      setStatusMessage(`Validation error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4 text-[#46515C]">
      <SocCard
        title="Forensic Investigation Reports & Evidence Exports"
        subtitle="Generate integrity-verified PDF dossiers, formula-safe CSV logs, and structured JSON bundles"
        icon={FileDown}
        actions={
          onOpenExportModal && (
            <SocButton variant="secondary" size="sm" onClick={onOpenExportModal}>
              <span>Open Quick Export Dialog</span>
            </SocButton>
          )
        }
      >
        <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
          <div>
            <label className="text-[10px] font-mono uppercase text-[#555E69] font-semibold block mb-1">Report Scope</label>
            <select
              value={selectedAlertId}
              onChange={(e) => setSelectedAlertId(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#2D353F]"
            >
              <option value="">General SOC Summary ({totalDbRecords} events)</option>
              {alerts.map((al) => (
                <option key={al.id} value={al.id}>
                  {al.id} — {al.title}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label className="text-[10px] font-mono uppercase text-[#555E69] font-semibold block mb-1">Date Format</label>
            <select
              value={dateFormat}
              onChange={(e) => setDateFormat(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#2D353F]"
            >
              <option value="YYYY-MM-DD">YYYY-MM-DD (ISO)</option>
              <option value="DD-MM-YYYY">DD-MM-YYYY</option>
              <option value="MM-DD-YYYY">MM-DD-YYYY</option>
              <option value="DD/MM/YYYY">DD/MM/YYYY</option>
            </select>
          </div>
          <div>
            <label className="text-[10px] font-mono uppercase text-[#555E69] font-semibold block mb-1">Time Format</label>
            <select
              value={timeFormat}
              onChange={(e) => setTimeFormat(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#2D353F]"
            >
              <option value="24h">24-hour (HH:MM:SS)</option>
              <option value="12h">12-hour (AM/PM)</option>
            </select>
          </div>
          <div>
            <label className="text-[10px] font-mono uppercase text-[#555E69] font-semibold block mb-1">Timezone</label>
            <select
              value={timezonePref}
              onChange={(e) => setTimezonePref(e.target.value)}
              className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#2D353F]"
            >
              <option value="UTC">UTC (Universal Coordinated)</option>
              <option value="Local">Local</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mt-4">
          <div className="p-4 rounded-lg bg-[#F4F6F8] border border-[#DDE2E7] flex flex-col justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 font-semibold text-[#2D353F] text-sm">
                <FileText className="w-4 h-4 text-[#E51B36]" />
                <span>PDF Investigation Dossier</span>
              </div>
              <p className="text-xs text-[#555E69] mt-1">
                Executive summary, incident timeline, MITRE ATT&amp;CK mapping, evidence tables, and findings via ReportLab.
              </p>
            </div>
            <SocButton
              variant="primary"
              disabled={!hasData || busy}
              onClick={() =>
                triggerDownload(
                  apiClient.getPdfUrl(selectedAlertId, dateFormat, timeFormat, timezonePref),
                  selectedAlertId ? `TraceX_Report_${selectedAlertId}.pdf` : 'TraceX_Cybersecurity_Investigation_Report.pdf'
                )
              }
            >
              <FileDown className="w-3.5 h-3.5" />
              <span>Export PDF Report</span>
            </SocButton>
          </div>

          <div className="p-4 rounded-lg bg-[#F4F6F8] border border-[#DDE2E7] flex flex-col justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 font-semibold text-[#2D353F] text-sm">
                <FileSpreadsheet className="w-4 h-4 text-[#16A34A]" />
                <span>CSV Evidence Export</span>
              </div>
              <p className="text-xs text-[#555E69] mt-1">
                Normalized telemetry fields + verbatim raw logs with CSV formula-injection neutralization.
              </p>
            </div>
            <SocButton
              variant="secondary"
              disabled={!hasData || busy}
              onClick={() =>
                triggerDownload(
                  apiClient.getCsvUrl(dateFormat, timeFormat, timezonePref),
                  'TraceX_Evidence_Export.csv'
                )
              }
            >
              <FileDown className="w-3.5 h-3.5 text-[#16A34A]" />
              <span>Export CSV</span>
            </SocButton>
          </div>

          <div className="p-4 rounded-lg bg-[#F4F6F8] border border-[#DDE2E7] flex flex-col justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 font-semibold text-[#2D353F] text-sm">
                <Code2 className="w-4 h-4 text-[#46515C]" />
                <span>JSON Forensic Bundle</span>
              </div>
              <p className="text-xs text-[#555E69] mt-1">
                Full structured export of statistics, correlated alerts, and normalized events for SIEM handoff.
              </p>
            </div>
            <SocButton
              variant="secondary"
              disabled={!hasData || busy}
              onClick={() =>
                triggerDownload(
                  apiClient.getJsonUrl(dateFormat, timeFormat, timezonePref),
                  'TraceX_Evidence_Export.json'
                )
              }
            >
              <FileDown className="w-3.5 h-3.5" />
              <span>Export JSON</span>
            </SocButton>
          </div>
        </div>

        <div className="mt-4 pt-3 border-t border-[#DDE2E7] flex flex-wrap items-center justify-between gap-2">
          <div className="text-xs text-[#555E69]">
            {selectedAlert
              ? `Selected Incident: ${selectedAlert.id} (${selectedAlert.title})`
              : `Dataset Scope: ${totalDbRecords.toLocaleString()} events, ${alerts.length} correlated alerts`}
          </div>
          <SocButton variant="subtle" size="sm" disabled={!hasData || busy} onClick={handleValidateReport}>
            <ShieldCheck className="w-3.5 h-3.5 text-[#16A34A]" />
            <span>Run Report Integrity Check</span>
          </SocButton>
        </div>

        {statusMessage && (
          <div className={`mt-3 p-2.5 rounded-md border text-xs ${
            statusMessage.startsWith('Export error') || statusMessage.startsWith('Validation error')
              ? 'bg-[#FCE8EC] border-[#E51B36]/40 text-[#B9162D]'
              : 'bg-[#E8F6ED] border-[#16A34A]/35 text-[#16A34A]'
          }`}>
            {statusMessage}
          </div>
        )}

        {validationResult && (
          <div className="mt-3 p-3 rounded-md bg-[#F4F6F8] border border-[#C7CDD3] text-xs space-y-1.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-[#2D353F] flex items-center gap-1.5">
                {validationResult.passed
                  ? <CheckCircle2 className="w-4 h-4 text-[#16A34A]" />
                  : <AlertTriangle className="w-4 h-4 text-[#E51B36]" />}
                Report Integrity Validation
              </span>
              <StatusBadge status={validationResult.passed ? 'Verified' : 'Error'} />
            </div>
            <pre className="font-mono text-[11px] text-[#555E69] overflow-x-auto max-h-40">
              {JSON.stringify(validationResult, null, 2)}
            </pre>
          </div>
        )}
      </SocCard>
    </div>
  );
}
