import React from 'react';
import logoImg from '../assets/logo.png';
import {
  Upload, Zap, FileDown, Trash2, Menu, ShieldCheck, AlertCircle, RefreshCw
} from 'lucide-react';
import { SeverityBadge, StatusBadge } from './ui/SocPrimitives';

const MODULE_TITLES = {
  dashboard: { title: 'SOC Overview', category: 'Command Center' },
  scatter: { title: 'Log Explorer', category: 'Telemetry' },
  metrics: { title: 'Telemetry & Rule Metrics', category: 'Telemetry' },
  alerts_feed: { title: 'Alerts Feed', category: 'Detection' },
  alerts: { title: 'Correlated Alerts', category: 'Investigation' },
  incidents: { title: 'Incident Detail', category: 'Investigation' },
  timeline: { title: 'Investigation Timeline', category: 'Investigation' },
  traceback: { title: 'Traceback Graph', category: 'Investigation' },
  inspector: { title: 'Evidence Inspector', category: 'Forensics' },
  mitre: { title: 'MITRE ATT&CK', category: 'Intelligence' },
  cases: { title: 'Case Management', category: 'Operations' },
  simulator: { title: 'SOC Simulator', category: 'Operations' },
  reports: { title: 'Reports & Exports', category: 'Operations' },
  settings: { title: 'Rules & System Settings', category: 'Administration' },
};

export default function Navbar({
  activeTab = 'dashboard',
  selectedIncident = null,
  relatedAlertCount = 0,
  onToggleMobileMenu,
  onOpenUpload,
  onLoadDemoData,
  onLoadCanonical,
  onClearData,
  onOpenExport,
  loading,
  isLoadingDemo = false,
  loadingDemo = false,
  hasActiveData,
  eventCount = 0,
  apiHealthy = true,
}) {
  const mod = MODULE_TITLES[activeTab] || MODULE_TITLES.dashboard;

  return (
    <header className="bg-[#FFFFFF] text-[#46515C] border-b border-[#C7CDD3] sticky top-0 z-40 px-3 sm:px-4 lg:px-5 h-14 flex items-center justify-between gap-3">
      {/* Left: Mobile Drawer Trigger + Brand + Breadcrumb */}
      <div className="flex items-center gap-3 min-w-0">
        {onToggleMobileMenu && (
          <button
            type="button"
            onClick={onToggleMobileMenu}
            className="lg:hidden p-1.5 rounded-md text-[#555E69] hover:text-[#2D353F] hover:bg-[#F1F3F5] border border-[#C7CDD3]"
            aria-label="Open navigation menu"
          >
            <Menu className="w-4 h-4" />
          </button>
        )}

        <div className="flex items-center gap-2 shrink-0">
          <img
            src={logoImg}
            alt="TraceX Logo"
            className="h-7 w-auto max-h-7 object-contain shrink-0 select-none"
          />
          <div className="flex items-center gap-1.5">
            <span className="text-sm sm:text-base font-bold tracking-tight text-[#2D353F]">
              TraceX
            </span>
            <span className="hidden sm:inline-block text-[10px] font-mono tracking-wider px-1.5 py-0.5 rounded bg-[#F4F6F8] text-[#555E69] border border-[#DDE2E7] uppercase font-semibold">
              Enterprise SOC
            </span>
          </div>
        </div>

        {/* Breadcrumb Navigation */}
        <nav aria-label="Breadcrumb" className="hidden md:flex items-center gap-1.5 pl-3 ml-1 border-l border-[#DDE2E7] text-xs min-w-0">
          <span className="text-[#555E69] font-medium whitespace-nowrap">{mod.category}</span>
          <span className="text-[#C7CDD3]">/</span>
          <span className="text-[#2D353F] font-semibold whitespace-nowrap">{mod.title}</span>
          {activeTab === 'incidents' && selectedIncident && (
            <>
              <span className="text-[#C7CDD3]">/</span>
              <span className="font-mono text-[11px] px-1.5 py-0.5 rounded bg-[#F4F6F8] border border-[#C7CDD3] text-[#46515C] font-semibold truncate max-w-[180px]">
                {selectedIncident.id}
              </span>
            </>
          )}
        </nav>

        {/* Contextual Incident Pills when viewing Incident Detail */}
        {activeTab === 'incidents' && selectedIncident && (
          <div className="hidden xl:flex items-center gap-1.5 pl-2">
            <StatusBadge status={selectedIncident.status || 'New'} />
            <SeverityBadge severity={selectedIncident.severity} />
            <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#F4F6F8] border border-[#DDE2E7] text-[#555E69]">
              Related: {relatedAlertCount}
            </span>
          </div>
        )}
      </div>

      {/* Right: Telemetry Health + Contextual Actions */}
      <div className="flex items-center gap-2 shrink-0">
        {/* Telemetry Health Indicator */}
        <div className="hidden lg:flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] text-[11px] font-mono">
          {!apiHealthy ? (
            <>
              <AlertCircle className="w-3.5 h-3.5 text-[#E51B36]" />
              <span className="text-[#B9162D] font-semibold">API Disconnected</span>
            </>
          ) : hasActiveData ? (
            <>
              <ShieldCheck className="w-3.5 h-3.5 text-[#16A34A]" />
              <span className="text-[#46515C] font-semibold">
                {eventCount.toLocaleString()} events
              </span>
            </>
          ) : (
            <>
              <span className="w-2 h-2 rounded-full bg-[#16A34A]" />
              <span className="text-[#555E69]">Ready</span>
            </>
          )}
        </div>

        <button
          type="button"
          onClick={onOpenUpload}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#E51B36] hover:bg-[#B9162D] text-[#FFFFFF] transition shadow-subtle"
          title="Upload CSV or JSON log file"
        >
          <Upload className="w-3.5 h-3.5" />
          <span>Upload Logs</span>
        </button>

        <button
          type="button"
          onClick={onOpenExport}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-semibold bg-[#FFFFFF] hover:bg-[#F1F3F5] text-[#46515C] border border-[#C7CDD3] transition shadow-subtle"
          title="Export Investigation Report (PDF / CSV / JSON)"
        >
          <FileDown className="w-3.5 h-3.5 text-[#555E69]" />
          <span className="hidden sm:inline">Export</span>
        </button>

        <button
          type="button"
          data-testid="navbar-load-demo-btn"
          onClick={() => (onLoadDemoData ? onLoadDemoData('canonical') : onLoadCanonical?.())}
          disabled={loading || isLoadingDemo || loadingDemo}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md text-xs font-semibold bg-[#FFFFFF] hover:bg-[#F1F3F5] text-[#46515C] border border-[#C7CDD3] transition shadow-subtle disabled:opacity-50 disabled:cursor-not-allowed"
          title="Load canonical attack demonstration scenario"
        >
          {(isLoadingDemo || loadingDemo) ? (
            <RefreshCw className="w-3.5 h-3.5 text-[#E51B36] animate-spin" />
          ) : (
            <Zap className="w-3.5 h-3.5 text-[#E51B36]" />
          )}
          <span className="hidden sm:inline">{(isLoadingDemo || loadingDemo) ? 'Loading Demo...' : 'Load Demo'}</span>
        </button>

        {hasActiveData && (
          <button
            type="button"
            onClick={onClearData}
            disabled={loading}
            className="p-1.5 rounded-md text-[#555E69] hover:text-[#B9162D] bg-[#FFFFFF] hover:bg-[#FCE8EC] border border-[#C7CDD3] hover:border-[#E51B36]/40 transition disabled:opacity-50"
            title="Clear active investigation telemetry"
            aria-label="Clear active investigation data"
          >
            <Trash2 className="w-3.5 h-3.5" />
          </button>
        )}
      </div>
    </header>
  );
}
