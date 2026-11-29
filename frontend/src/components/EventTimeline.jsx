import React, { useState, useMemo, useRef, useCallback, useEffect } from 'react';
import {
  Clock, ShieldAlert, ExternalLink, ChevronLeft, ChevronRight,
  X, Info, User, Monitor, Globe, Activity, Search, Filter,
  ChevronDown, ChevronUp, AlertTriangle, CheckCircle, Eye,
  Layers, Database, ArrowRight, ArrowLeft, GitCommit, Copy, Check
} from 'lucide-react';
import { apiClient } from '../api/client';

// ─── Constants ────────────────────────────────────────────────────────────────
const CLUSTER_THRESHOLD_MS = 45_000; // events within 45 s share a marker
const EDGE_GUARD = 0.04;

// ─── Plain-language event labels ─────────────────────────────────────────────
const FRIENDLY_LABEL = {
  brute_force_attempt: 'Repeated login failures',
  brute_force_success: 'Login after repeated failures',
  credential_stuffing: 'Password-spray attack pattern',
  login_success: 'Successful login',
  login_failure: 'Failed login attempt',
  auth_failure: 'Failed login attempt',
  failed_login: 'Failed login attempt',
  successful_login: 'Successful login',
  login_off_hours: 'Unusual login time',
  privilege_escalation: 'Permission change detected',
  privilege_change: 'Privileged execution / sudo invocation',
  lateral_movement: 'Unexpected system access',
  lateral_connection: 'Internal remote service connection',
  process_execution: 'Interactive process launched',
  suspicious_process: 'Unusual process started',
  data_exfiltration: 'Large data transfer',
  data_transfer: 'High-volume outbound data transfer',
  large_data_transfer: 'Large data transfer',
  port_scan: 'Network scan detected',
  suspicious_outbound: 'Unusual outbound connection',
  firewall_block: 'Connection blocked by firewall',
  service_restart: 'System service restarted',
  config_change: 'System configuration changed',
  account_created: 'New account created',
  account_locked: 'Account locked out',
};

function friendlyLabel(event_type) {
  if (!event_type) return 'Security event';
  const key = event_type.toLowerCase().replace(/\s+/g, '_');
  return FRIENDLY_LABEL[key] || event_type.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

// "Why should I care?" messages per event_type ─────────────────────────────
const IMPACT_NOTE = {
  brute_force_attempt: 'Multiple rapid login failures may indicate someone trying to guess a password. If successful, they could access private data or systems.',
  failed_login: 'Multiple rapid login failures may indicate someone trying to guess a password. If successful, they could access private data or systems.',
  brute_force_success: 'A successful login following many failures is a strong indicator of a compromised password. This account may need immediate attention.',
  successful_login: 'A successful login following multiple failures represents an essential breach milestone, indicating unauthorized access.',
  login_off_hours: 'Logins at unusual times (e.g., 3 AM) can indicate unauthorized access, especially if the user does not normally work those hours.',
  privilege_escalation: 'Gaining elevated permissions allows an attacker to access more systems and data — this is a key step in most serious breaches.',
  privilege_change: 'Executing commands as root or administrator allows full control over the local system and sensitive databases.',
  lateral_movement: 'Accessing other systems from an already-compromised account can allow an attacker to spread further through the network.',
  lateral_connection: 'Connecting to internal file shares or database ports (e.g. SMB/SSH) from a workstation is typical of internal pivot activity.',
  process_execution: 'Spawning interactive shells (such as PowerShell or CMD) can indicate adversary command execution or reconnaissance.',
  data_exfiltration: 'Unusually large data transfers out of the network could mean sensitive files are being copied and sent elsewhere.',
  data_transfer: 'Unusually high data transfer volume to external IP addresses warrants immediate verification against data egress policies.',
  suspicious_process: 'Programs that start unexpectedly may be malware attempting to hide or spread.',
  port_scan: 'Scanning for open ports is often a reconnaissance step before a targeted attack.',
};

function impactNote(event_type) {
  const key = (event_type || '').toLowerCase().replace(/\s+/g, '_');
  return IMPACT_NOTE[key] || 'This activity was flagged as unusual based on detection rules. Investigate to determine whether it was authorized.';
}

// "What to check next?" ────────────────────────────────────────────────────
const NEXT_STEP = {
  brute_force_attempt: 'Review the source IP. Check whether the targeted account is still active and whether any login eventually succeeded.',
  failed_login: 'Review the source IP. Check whether the targeted account is still active and whether any login eventually succeeded.',
  brute_force_success: 'Verify with the account owner whether this login was expected. Consider resetting the password and reviewing recent activity.',
  successful_login: 'Verify with the account owner whether this login was expected. Check for any new files accessed or commands run after this login.',
  login_off_hours: 'Confirm with the user whether they logged in at this time. Check for any new files accessed or commands run after this login.',
  privilege_escalation: 'Confirm whether this permission change was requested and approved. Review what the account did with the elevated access.',
  privilege_change: 'Inspect the command arguments in sudo audit logs and verify whether the user was authorized to run administrative dumps.',
  lateral_movement: 'Identify all systems this account accessed. Determine whether the access was part of normal work.',
  lateral_connection: 'Check the destination server logs to verify whether files or database tables were read or modified.',
  process_execution: 'Inspect parent process and command line parameters to identify who launched the script and what arguments were passed.',
  data_exfiltration: 'Identify what data was transferred and to where. Confirm whether the destination endpoint is a verified corporate asset.',
  data_transfer: 'Perform IP reputation checks on destination address and determine what files were included in the outbound transfer.',
  suspicious_process: 'Identify the process name and who launched it. Check whether it is a known tool or an unexpected executable.',
  port_scan: 'Identify the scanning source and block it if unknown. Determine whether any open ports should be closed.',
};

function nextStep(event_type) {
  const key = (event_type || '').toLowerCase().replace(/\s+/g, '_');
  return NEXT_STEP[key] || 'Cross-reference this event with related logs to determine whether the activity was authorized or part of a larger pattern.';
}

// ─── Helpers ─────────────────────────────────────────────────────────────────
function parseTs(ts) {
  if (!ts) return null;
  const d = new Date(ts);
  return isNaN(d.getTime()) ? null : d;
}

function fmtFull(ts) {
  const d = parseTs(ts);
  if (!d) return ts ?? '—';
  return d.toISOString().replace('T', ' ').replace('Z', ' UTC');
}

function fmtShort(ts) {
  const d = parseTs(ts);
  if (!d) return '??:??:??';
  return d.toISOString().substring(11, 19);
}

function fmtDate(ts) {
  const d = parseTs(ts);
  if (!d) return '';
  return d.toISOString().substring(0, 10);
}

function calcPosition(ts, startMs, endMs) {
  const span = endMs - startMs;
  if (span <= 0) return 0.5;
  return Math.max(EDGE_GUARD, Math.min(1 - EDGE_GUARD, (ts - startMs) / span));
}

// ─── 3-tier severity indicators (Strict 3-Color System) ──────────────────────
function getSevTier(score) {
  const s = score ?? 0;
  if (s >= 7.0) return 'HIGH';
  if (s >= 4.0) return 'MEDIUM';
  return 'LOW';
}

const TIER_STYLE = {
  HIGH: {
    border: 'border-[#E51B36]',
    borderDark: '#B9162D',
    ring: 'ring-[#E51B36]',
    badge: 'bg-[#FCE8EC] text-[#B9162D] border border-[#E51B36]',
    text: 'text-[#B9162D]',
    bg: 'bg-[#FCE8EC]',
    label: 'High / Critical',
    colorHex: '#E51B36',
    stemColor: '#E51B36'
  },
  MEDIUM: {
    border:      'border-[#475569]',
    borderDark:  '#475569',
    ring:        'ring-[#475569]',
    badge:       'bg-[#F1F3F5] text-[#475569] border border-[#C7CDD3]',
    text:        'text-[#475569]',
    bg:          'bg-[#F4F6F8]',
    label:       'Attention',
    colorHex:    '#475569',
    stemColor:   '#475569'
  },
  LOW: {
    border: 'border-[#16A34A]',
    borderDark: '#15803D',
    ring: 'ring-[#16A34A]',
    badge: 'bg-[#E8F6ED] text-[#16A34A] border border-[#16A34A]/35',
    text: 'text-[#16A34A]',
    bg: 'bg-[#E8F6ED]/50',
    label: 'Informational',
    colorHex: '#16A34A',
    stemColor: '#16A34A'
  },
};

function getTierStyle(score) {
  return TIER_STYLE[getSevTier(score)];
}

// ─── Distinct Category Styles (Strict 3-Color System) ────────────────────────
const CATEGORY_STYLE = {
  AUTHENTICATION: {
    label: 'Authentication',
    fillColor: '#E51B36',
    badge: 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]/35',
    glyph: 'AUTH'
  },
  SYSTEM: {
    label: 'System',
    fillColor: '#16A34A',
    badge: 'bg-[#E8F6ED] text-[#16A34A] border-[#16A34A]/35',
    glyph: 'SYS'
  },
  NETWORK: {
    label: 'Network',
    fillColor: '#475569',
    badge: 'bg-[#F1F3F5] text-[#475569] border-[#C7CDD3]',
    glyph: 'NET'
  }
};

function getCategoryStyle(cat) {
  const c = (cat || '').toUpperCase();
  if (c.includes('AUTH')) return CATEGORY_STYLE.AUTHENTICATION;
  if (c.includes('SYS')) return CATEGORY_STYLE.SYSTEM;
  if (c.includes('NET')) return CATEGORY_STYLE.NETWORK;
  return CATEGORY_STYLE.SYSTEM;
}

// ─── Legend Items (Vertical Line & Dot Notation) ─────────────────────────────
function LegendItem({ dotColor, label, isVerticalLine = false }) {
  return (
    <span className="flex items-center gap-1.5 text-xs text-[#555E69]">
      {isVerticalLine ? (
        <span className="inline-flex flex-col items-center justify-end w-3 h-4 shrink-0" aria-hidden="true">
          <span className="w-2 h-2 rounded-full" style={{ backgroundColor: dotColor }} />
          <span className="w-[2px] h-2" style={{ backgroundColor: dotColor }} />
        </span>
      ) : (
        <span
          className="w-2.5 h-2.5 rounded-full shrink-0 border border-white ring-1 ring-[#C7CDD3]"
          style={{ backgroundColor: dotColor }}
          aria-hidden="true"
        />
      )}
      <span>{label}</span>
    </span>
  );
}

function FieldRow({ label, value, mono = true }) {
  const display = value != null && value !== '' ? value : 'Not available';
  const isMissing = display === 'Not available';
  return (
    <div className="flex gap-2 text-xs leading-relaxed">
      <span className="text-[#555E69] w-28 shrink-0 font-medium">{label}</span>
      <span className={`${mono ? 'font-mono' : ''} ${isMissing ? 'text-[#555E69] italic' : 'text-[#17191D]'} break-all`}>
        {display}
      </span>
    </div>
  );
}

// ─── Detail Panel (Phase 3B: Selected Event Investigation Panel) ─────────────
function SelectedEventPanel({
  cluster,
  clusterIndex,
  totalClusters,
  allFilteredEvents,
  onPrev,
  onNext,
  onClose,
  onInspectEvent,
  alerts
}) {
  const [innerIdx, setInnerIdx] = useState(0);
  const [showTech, setShowTech] = useState(false);
  const [copiedRawLog, setCopiedRawLog] = useState(false);

  useEffect(() => {
    setInnerIdx(0);
    setShowTech(false);
  }, [clusterIndex]);

  const event = cluster?.events?.[innerIdx];
  if (!event) return null;

  const tier = getTierStyle(event.severity_score);
  const catStyle = getCategoryStyle(event.category);
  const clusterSize = cluster.events.length;
  const label = friendlyLabel(event.event_type);
  const impact = impactNote(event.event_type);
  const next = nextStep(event.event_type);
  const explanation = event.explanation || event.what_happened || event.description || null;
  const corrRule = event.correlation_rule || event.rule_name || null;

  // Identify matching alert
  const relatedAlert = alerts?.find(a =>
    a.supporting_event_ids?.includes(event.id) ||
    a.primary_user === event.user ||
    a.primary_ip === event.source_ip
  );

  // Find chronological predecessor and successor events across the filtered timeline
  const currentGlobalIndex = allFilteredEvents.findIndex(e => e.id === event.id);
  const prevEvent = currentGlobalIndex > 0 ? allFilteredEvents[currentGlobalIndex - 1] : null;
  const nextEvent = currentGlobalIndex >= 0 && currentGlobalIndex < allFilteredEvents.length - 1
    ? allFilteredEvents[currentGlobalIndex + 1]
    : null;

  const calcDelta = (t1, t2) => {
    if (!t1 || !t2) return null;
    const diff = Math.round((new Date(t2).getTime() - new Date(t1).getTime()) / 1000);
    if (Math.abs(diff) < 60) return `${diff > 0 ? '+' : ''}${diff}s`;
    const mins = Math.round(diff / 60);
    return `${mins > 0 ? '+' : ''}${mins}m`;
  };

  const handleCopyRaw = () => {
    if (!event.raw_log) return;
    navigator.clipboard.writeText(event.raw_log);
    setCopiedRawLog(true);
    setTimeout(() => setCopiedRawLog(false), 2000);
  };

  return (
    <div
      className={`mt-6 rounded-xl border ${tier.border} ${tier.bg} overflow-hidden shadow-card transition-all`}
      role="region"
      aria-label="Selected event investigation panel"
    >
      {/* Panel header bar */}
      <div className="flex items-center justify-between px-4 py-3 border-b border-[#C7CDD3] bg-white">
        <div className="flex items-center gap-2.5 flex-wrap">
          {/* Category Badge */}
          <span className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded border ${catStyle.badge}`}>
            {catStyle.label}
          </span>
          {/* Severity Badge */}
          <span className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded ${tier.badge}`}>
            {tier.label} ({event.severity_score ? event.severity_score.toFixed(1) : '1.0'}/10)
          </span>
          <span className="text-xs font-mono font-bold text-[#555E69] bg-[#F4F6F8] px-2 py-0.5 rounded border border-[#C7CDD3]">
            {event.id}
          </span>
          <span className="text-sm font-semibold text-[#17191D]">{label}</span>
          {clusterSize > 1 && (
            <span className="text-[10px] text-[#555E69] border border-[#C7CDD3] bg-[#F4F6F8] rounded px-1.5 py-0.5 font-mono">
              Event {innerIdx + 1} of {clusterSize} clustered at this second
            </span>
          )}
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {/* Within-cluster navigation */}
          {clusterSize > 1 && (
            <div className="flex items-center gap-1 bg-[#F4F6F8] border border-[#C7CDD3] rounded-lg p-0.5 mr-1">
              <button
                onClick={() => setInnerIdx(i => Math.max(0, i - 1))}
                disabled={innerIdx === 0}
                className="p-1 rounded text-[#555E69] hover:text-[#17191D] disabled:opacity-25 transition"
                aria-label="Previous event in group"
                title="Previous event in cluster"
              >
                <ChevronLeft className="w-3.5 h-3.5" />
              </button>
              <span className="font-mono text-[10px] px-1 text-[#555E69]">
                {innerIdx + 1}/{clusterSize}
              </span>
              <button
                onClick={() => setInnerIdx(i => Math.min(clusterSize - 1, i + 1))}
                disabled={innerIdx === clusterSize - 1}
                className="p-1 rounded text-[#555E69] hover:text-[#17191D] disabled:opacity-25 transition"
                aria-label="Next event in group"
                title="Next event in cluster"
              >
                <ChevronRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}

          {/* Cross-cluster timeline marker navigation */}
          <button
            onClick={onPrev}
            disabled={clusterIndex === 0}
            className="p-1.5 rounded-lg text-[#555E69] hover:text-[#0284C7] hover:bg-[#F4F6F8] disabled:opacity-25 transition border border-[#C7CDD3]"
            aria-label="Previous timeline marker"
            title="Previous event marker (←)"
          >
            <ChevronLeft className="w-4 h-4" />
          </button>
          <span className="font-mono text-[11px] text-[#555E69] px-1 select-none font-semibold">
            {clusterIndex + 1} / {totalClusters}
          </span>
          <button
            onClick={onNext}
            disabled={clusterIndex === totalClusters - 1}
            className="p-1.5 rounded-lg text-[#555E69] hover:text-[#0284C7] hover:bg-[#F4F6F8] disabled:opacity-25 transition border border-[#C7CDD3]"
            aria-label="Next timeline marker"
            title="Next event marker (→)"
          >
            <ChevronRight className="w-4 h-4" />
          </button>

          <div className="w-px h-5 bg-[#C7CDD3] mx-1" />
          <button
            onClick={onClose}
            className="p-1.5 rounded-lg text-[#555E69] hover:text-[#E51B36] hover:bg-[#FCE8EC] transition border border-[#C7CDD3]"
            aria-label="Close investigation panel"
            title="Close panel (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Main Investigation Body */}
      <div className="p-5 space-y-4">
        {/* Top Summary Banner */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="bg-white p-3 rounded-lg border border-[#C7CDD3] space-y-1">
            <span className="text-[10px] text-[#555E69] uppercase font-bold tracking-wider block">Observed Timestamp</span>
            <div className="font-mono text-xs font-bold text-[#17191D] flex items-center gap-1.5">
              <Clock className="w-3.5 h-3.5 text-[#0284C7]" />
              <span>{fmtFull(event.timestamp)}</span>
            </div>
          </div>

          <div className="bg-white p-3 rounded-lg border border-[#C7CDD3] space-y-1">
            <span className="text-[10px] text-[#555E69] uppercase font-bold tracking-wider block">Target Identity / Asset</span>
            <div className="font-mono text-xs text-[#17191D] flex items-center gap-2">
              <User className="w-3.5 h-3.5 text-[#8B5CF6]" />
              <strong className="truncate">{event.user || 'None recorded'}</strong>
              <span className="text-[#555E69]">@</span>
              <span className="truncate">{event.host || event.source_ip || 'Network'}</span>
            </div>
          </div>

          <div className="bg-white p-3 rounded-lg border border-[#C7CDD3] space-y-1">
            <span className="text-[10px] text-[#555E69] uppercase font-bold tracking-wider block">Correlated Case / Alert</span>
            <div className="text-xs font-semibold text-[#17191D] flex items-center gap-1.5 truncate">
              {relatedAlert ? (
                <>
                  <span className="font-mono text-[10px] text-[#16A34A] bg-[#F4F6F8] px-1.5 py-0.5 rounded border border-[#C7CDD3]">
                    {relatedAlert.id}
                  </span>
                  <span className="truncate text-[#17191D]">{relatedAlert.title}</span>
                </>
              ) : (
                <span className="text-[#555E69] italic">Uncorrelated telemetry record</span>
              )}
            </div>
          </div>
        </div>

        {/* Structured Forensic Assessment Questions */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Left Column: What happened & Why flagged */}
          <div className="space-y-3 bg-white p-4 rounded-xl border border-[#C7CDD3]">
            <div>
              <p className={`text-[10px] font-bold uppercase tracking-wider mb-1 ${tier.text}`}>
                🔍 Forensic Analysis: What occurred?
              </p>
              <p className="text-xs text-[#17191D] leading-relaxed">
                {explanation || `The platform recorded an event of type '${label}' for account '${event.user || 'unspecified'}' originating from '${event.source_ip || event.host || 'unknown endpoint'}'. Action status: ${event.action || event.status || 'observed'}.`}
              </p>
            </div>

            <div className="border-t border-[#F4F6F8] pt-2.5">
              <p className={`text-[10px] font-bold uppercase tracking-wider mb-1 ${tier.text}`}>
                ⚠️ Why was this flagged or correlated?
              </p>
              <p className="text-xs text-[#555E69] leading-relaxed">
                {corrRule
                  ? `Triggered SIEM detection rule "${corrRule.replace(/_/g, ' ')}" based on temporal proximity and suspicious parameter threshold.`
                  : `Assigned a severity rating of ${event.severity_score ? event.severity_score.toFixed(1) : '1.0'}/10.0 due to action '${event.action || event.status || 'observed'}' within the ${event.category || 'security'} telemetry layer.`}
              </p>
            </div>
          </div>

          {/* Right Column: Security Impact & Recommended Next Action */}
          <div className="space-y-3 bg-white p-4 rounded-xl border border-[#C7CDD3]">
            <div>
              <p className={`text-[10px] font-bold uppercase tracking-wider mb-1 ${tier.text}`}>
                ❗ Security Impact &amp; Breach Significance
              </p>
              <p className="text-xs text-[#555E69] leading-relaxed">{impact}</p>
            </div>

            <div className="border-t border-[#F4F6F8] pt-2.5">
              <p className={`text-[10px] font-bold uppercase tracking-wider mb-1 ${tier.text}`}>
                ✅ Recommended Analyst Investigation Steps
              </p>
              <p className="text-xs text-[#555E69] leading-relaxed">{next}</p>
            </div>
          </div>
        </div>

        {/* Temporal Sequence Context (Events Before & After in Chronological Order) */}
        <div className="bg-white p-3.5 rounded-xl border border-[#C7CDD3]">
          <span className="text-[10px] font-bold uppercase tracking-wider text-[#555E69] block mb-2">
            Chronological Sequence Context (Preceding &amp; Subsequent Activity)
          </span>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2 text-xs">
            {/* Preceding Event */}
            <div className="p-2.5 rounded-lg bg-[#F4F6F8] border border-[#C7CDD3] space-y-1">
              <span className="text-[10px] text-[#555E69] font-semibold flex items-center gap-1">
                <ArrowLeft className="w-3 h-3 text-[#555E69]" />
                <span>Preceding Event</span>
                {prevEvent && (
                  <span className="font-mono text-[9px] text-[#16A34A] bg-white px-1 rounded border border-[#C7CDD3] ml-auto">
                    {calcDelta(prevEvent.timestamp, event.timestamp)}
                  </span>
                )}
              </span>
              {prevEvent ? (
                <div>
                  <p className="font-semibold text-[#17191D] truncate">{friendlyLabel(prevEvent.event_type)}</p>
                  <p className="font-mono text-[10px] text-[#555E69]">{fmtShort(prevEvent.timestamp)} UTC • {prevEvent.user || prevEvent.source_ip || '-'}</p>
                </div>
              ) : (
                <p className="text-[#555E69] italic text-[11px]">First observed event in selected window</p>
              )}
            </div>

            {/* Current Event (Active) */}
            <div className={`p-2.5 rounded-lg border ring-2 ring-inset ${tier.ring} ${tier.bg} space-y-1`}>
              <span className="text-[10px] font-bold flex items-center gap-1" style={{ color: tier.colorHex }}>
                <Clock className="w-3 h-3" />
                <span>CURRENT SELECTED EVENT</span>
              </span>
              <div>
                <p className="font-bold text-[#17191D] truncate">{label}</p>
                <p className="font-mono text-[10px] text-[#555E69]">{fmtShort(event.timestamp)} UTC • {event.id}</p>
              </div>
            </div>

            {/* Subsequent Event */}
            <div className="p-2.5 rounded-lg bg-[#F4F6F8] border border-[#C7CDD3] space-y-1">
              <span className="text-[10px] text-[#555E69] font-semibold flex items-center gap-1">
                <span>Subsequent Event</span>
                {nextEvent && (
                  <span className="font-mono text-[9px] text-[#0284C7] bg-white px-1 rounded border border-[#C7CDD3] ml-auto">
                    {calcDelta(event.timestamp, nextEvent.timestamp)}
                  </span>
                )}
                <ArrowRight className="w-3 h-3 text-[#555E69]" />
              </span>
              {nextEvent ? (
                <div>
                  <p className="font-semibold text-[#17191D] truncate">{friendlyLabel(nextEvent.event_type)}</p>
                  <p className="font-mono text-[10px] text-[#555E69]">{fmtShort(nextEvent.timestamp)} UTC • {nextEvent.user || nextEvent.source_ip || '-'}</p>
                </div>
              ) : (
                <p className="text-[#555E69] italic text-[11px]">Last observed event in selected window</p>
              )}
            </div>
          </div>
        </div>

        {/* Technical Details Accordion */}
        <div className="border-t border-[#C7CDD3] pt-3">
          <button
            type="button"
            onClick={() => setShowTech(v => !v)}
            className="flex items-center gap-2 text-xs text-[#555E69] hover:text-[#17191D] font-semibold transition"
            aria-expanded={showTech}
          >
            {showTech ? <ChevronUp className="w-4 h-4 text-[#0284C7]" /> : <ChevronDown className="w-4 h-4 text-[#0284C7]" />}
            <span>{showTech ? 'Hide Technical Metadata & Raw Log String' : 'Show Technical Metadata & Raw Log String'}</span>
          </button>

          {showTech && (
            <div className="mt-3 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs bg-white p-4 rounded-xl border border-[#C7CDD3]">
              <div className="space-y-1.5">
                <FieldRow label="Event ID" value={event.id} />
                <FieldRow label="Exact ISO UTC" value={event.timestamp} />
                <FieldRow label="Severity score" value={event.severity_score != null ? `${event.severity_score.toFixed(1)} / 10` : null} />
                <FieldRow label="Category" value={event.category} />
                <FieldRow label="Event type" value={event.event_type} />
                <FieldRow label="Action / Status" value={`${event.action || '-'} / ${event.status || '-'}`} />
                <FieldRow label="User identity" value={event.user} />
                <FieldRow label="Source host" value={event.host} />
                <FieldRow label="Source IP:Port" value={event.source_ip ? `${event.source_ip}${event.port ? `:${event.port}` : ''}` : null} />
                <FieldRow label="Destination" value={event.dest_host || event.dest_ip} />
                <FieldRow label="Protocol" value={event.protocol} />
                {event.bytes_out != null && (
                  <FieldRow label="Bytes transfer" value={`${(event.bytes_out / 1024).toFixed(1)} KB`} />
                )}
                <FieldRow label="Correlation rule" value={corrRule} />
              </div>

              <div className="flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <p className="text-[10px] text-[#555E69] uppercase tracking-wider font-bold">Original Raw Log Entry</p>
                    {event.raw_log && (
                      <button
                        onClick={handleCopyRaw}
                        className="text-[10px] font-mono flex items-center gap-1 text-[#0284C7] hover:underline"
                      >
                        {copiedRawLog ? <Check className="w-3 h-3 text-[#16A34A]" /> : <Copy className="w-3 h-3" />}
                        <span>{copiedRawLog ? 'Copied' : 'Copy log'}</span>
                      </button>
                    )}
                  </div>
                  {event.raw_log ? (
                    <pre className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-lg p-3 text-[10px] font-mono text-[#17191D] overflow-x-auto whitespace-pre-wrap break-all leading-relaxed max-h-36 shadow-inner">
                      {event.raw_log}
                    </pre>
                  ) : (
                    <p className="text-xs text-[#555E69] italic p-3 bg-[#F4F6F8] rounded-lg border border-[#C7CDD3]">
                      No raw log string preserved for this normalized event.
                    </p>
                  )}
                </div>

                <div className="pt-3 flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onInspectEvent(event)}
                    className="flex items-center justify-center gap-1.5 py-2 px-3 rounded-lg text-xs font-semibold bg-[#E51B36] hover:bg-[#B9162D] text-white shadow-subtle transition"
                  >
                    <ExternalLink className="w-3.5 h-3.5" />
                    <span>Open in Forensic Evidence Inspector</span>
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────
export default function EventTimeline({ events, alerts, selectedAlert, onInspectEvent }) {
  const [selectedAlertId, setSelectedAlertId] = useState(selectedAlert?.id || 'ALL');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [selectedClusterIdx, setSelectedClusterIdx] = useState(null);
  const [detailedAlert, setDetailedAlert] = useState(null);

  // Synchronize with external selectedAlert prop
  useEffect(() => {
    if (selectedAlert?.id) {
      setSelectedAlertId(selectedAlert.id);
    }
  }, [selectedAlert]);

  // Fetch full supporting events when filtering by a specific alert
  useEffect(() => {
    let active = true;
    if (!selectedAlertId || selectedAlertId === 'ALL') {
      setDetailedAlert(null);
      return;
    }
    apiClient.getAlertById(selectedAlertId)
      .then((res) => { if (active) setDetailedAlert(res); })
      .catch(() => { if (active) setDetailedAlert(null); });
    return () => { active = false; };
  }, [selectedAlertId]);

  // Active selected alert object
  const activeAlert = useMemo(() => {
    if (!alerts || selectedAlertId === 'ALL') return null;
    if (detailedAlert && detailedAlert.id === selectedAlertId) return detailedAlert;
    return alerts.find(a => a.id === selectedAlertId) || null;
  }, [alerts, selectedAlertId, detailedAlert]);

  // ── 1. Filter events ───────────────────────────────────────────────────────
  const filteredEvents = useMemo(() => {
    if (selectedAlertId !== 'ALL') {
      const fullEvents = (detailedAlert?.id === selectedAlertId && detailedAlert?.supporting_events?.length)
        ? detailedAlert.supporting_events
        : null;
      const baseList = fullEvents || (events || []).filter(e => {
        const active = alerts?.find(a => a.id === selectedAlertId);
        return active?.supporting_event_ids?.includes(e.id);
      });
      var list = [...baseList].sort((a, b) => new Date(a.timestamp || 0) - new Date(b.timestamp || 0));
    } else {
      if (!events) return [];
      var list = [...events].sort((a, b) => new Date(a.timestamp || 0) - new Date(b.timestamp || 0));
    }

    if (categoryFilter !== 'ALL') {
      list = list.filter(e => (e.category || '').toUpperCase().includes(categoryFilter));
    }

    if (severityFilter !== 'ALL') {
      list = list.filter(e => getSevTier(e.severity_score) === severityFilter);
    }

    if (search.trim()) {
      const q = search.trim().toLowerCase();
      list = list.filter(e =>
        (e.user || '').toLowerCase().includes(q) ||
        (e.source_ip || '').toLowerCase().includes(q) ||
        (e.host || '').toLowerCase().includes(q) ||
        (e.event_type || '').toLowerCase().includes(q) ||
        (e.action || '').toLowerCase().includes(q) ||
        (e.id || '').toLowerCase().includes(q)
      );
    }

    return list;
  }, [events, alerts, selectedAlertId, categoryFilter, severityFilter, search]);

  // ── 2. Time Window Bounds ──────────────────────────────────────────────────
  const { startMs, endMs } = useMemo(() => {
    if (filteredEvents.length === 0) {
      const now = Date.now();
      return { startMs: now - 3600_000, endMs: now };
    }
    const times = filteredEvents.map(e => parseTs(e.timestamp)?.getTime()).filter(Boolean);
    if (times.length === 0) {
      const now = Date.now();
      return { startMs: now - 3600_000, endMs: now };
    }
    const min = Math.min(...times);
    const max = Math.max(...times);
    const pad = Math.max(60_000, (max - min) * 0.05);
    return { startMs: min - pad, endMs: max + pad };
  }, [filteredEvents]);

  // ── 3. Cluster events within CLUSTER_THRESHOLD_MS ─────────────────────────
  const clusters = useMemo(() => {
    if (filteredEvents.length === 0) return [];
    const result = [];
    let cur = null;

    for (const ev of filteredEvents) {
      const t = parseTs(ev.timestamp)?.getTime();
      if (!t) continue;

      if (!cur) {
        cur = { representativeMs: t, events: [ev] };
      } else if (t - cur.representativeMs <= CLUSTER_THRESHOLD_MS) {
        cur.events.push(ev);
        // Representative becomes highest severity in cluster
        const best = cur.events.reduce((acc, x) => (x.severity_score ?? 0) > (acc.severity_score ?? 0) ? x : acc);
        cur.representativeMs = parseTs(best.timestamp)?.getTime() || cur.representativeMs;
      } else {
        result.push(cur);
        cur = { representativeMs: t, events: [ev] };
      }
    }
    if (cur) result.push(cur);
    return result;
  }, [filteredEvents]);

  // Active cluster object
  const selectedCluster = selectedClusterIdx !== null ? clusters[selectedClusterIdx] : null;

  // ── 4. Keyboard navigation on the ruler ────────────────────────────────────
  const handleMarkerKeyDown = useCallback((e, idx) => {
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      setSelectedClusterIdx(Math.min(clusters.length - 1, idx + 1));
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      setSelectedClusterIdx(Math.max(0, idx - 1));
    } else if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      setSelectedClusterIdx(selectedClusterIdx === idx ? null : idx);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      setSelectedClusterIdx(null);
    }
  }, [clusters.length, selectedClusterIdx]);

  // Summary counts
  const summaryStats = useMemo(() => {
    const total = filteredEvents.length;
    const high = filteredEvents.filter(e => (e.severity_score ?? 0) >= 7.0).length;
    const medium = filteredEvents.filter(e => (e.severity_score ?? 0) >= 4.0 && (e.severity_score ?? 0) < 7.0).length;
    const low = total - high - medium;
    return { total, high, medium, low };
  }, [filteredEvents]);

  // Tick marks for ruler
  const tickLabels = useMemo(() => {
    const ticks = [];
    const count = 5;
    const span = endMs - startMs;
    for (let i = 0; i <= count; i++) {
      const ms = startMs + (span * (i / count));
      const pct = (i / count) * 100;
      ticks.push({ ms, pct });
    }
    return ticks;
  }, [startMs, endMs]);

  const clusterTier = (c) => {
    const maxScore = Math.max(...c.events.map(e => e.severity_score ?? 0));
    return getTierStyle(maxScore);
  };

  const clusterCategory = (c) => {
    return getCategoryStyle(c.events[0]?.category);
  };

  return (
    <div className="space-y-5">
      {/* ── Filter & Header Bar ────────────────────────────────────────────── */}
      <div className="bg-white border border-[#C7CDD3] rounded-xl p-4 shadow-card space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-[#2D353F] tracking-tight flex items-center gap-2">
              <Clock className="w-4 h-4 text-[#E51B36]" />
              <span>Incident Investigation Chronological Timeline</span>
            </h2>
            <p className="text-xs text-[#555E69] mt-0.5">
              Vertical-line chronological telemetry track. Select any vertical line marker to inspect full event context below.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {/* Alert scope dropdown */}
            {alerts && alerts.length > 0 && (
              <select
                value={selectedAlertId}
                onChange={e => {
                  setSelectedAlertId(e.target.value);
                  setSelectedClusterIdx(null);
                }}
                className="bg-white border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#2D353F] font-mono focus:outline-none focus:border-[#E51B36] shadow-subtle"
                aria-label="Filter by incident scope"
              >
                <option value="ALL">All Ingested Incidents &amp; Telemetry</option>
                {alerts.map(a => (
                  <option key={a.id} value={a.id}>
                    {a.id} ({a.severity}) — {a.title.substring(0, 32)}...
                  </option>
                ))}
              </select>
            )}

            {/* Category filter */}
            <div className="flex items-center rounded-md bg-[#F4F6F8] border border-[#C7CDD3] p-0.5 text-xs shadow-subtle" role="group">
              {[
                { key: 'ALL', label: 'All' },
                { key: 'AUTH', label: 'Auth' },
                { key: 'SYS', label: 'System' },
                { key: 'NET', label: 'Network' },
              ].map(({ key, label }) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setCategoryFilter(key)}
                  className={`px-2 py-1 rounded text-[11px] font-medium transition ${categoryFilter === key ? 'bg-[#E51B36] text-white shadow-sm' : 'text-[#555E69] hover:text-[#2D353F]'
                    }`}
                  aria-pressed={categoryFilter === key}
                >
                  {label}
                </button>
              ))}
            </div>

            {/* Severity tier filter */}
            <div className="flex items-center rounded-md bg-[#F4F6F8] border border-[#C7CDD3] p-0.5 text-xs shadow-subtle" role="group">
              {[
                { key: 'ALL', label: 'All Sev' },
                { key: 'HIGH', label: 'High / Crit', dot: '#E51B36' },
                { key: 'MEDIUM', label: 'Attention', dot: '#475569' },
                { key: 'LOW', label: 'Info', dot: '#16A34A' },
              ].map(({ key, label, dot }) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSeverityFilter(key)}
                  className={`px-2 py-1 rounded text-[11px] font-medium transition inline-flex items-center gap-1.5 ${
                    severityFilter === key ? 'bg-[#475569] text-white shadow-sm' : 'text-[#555E69] hover:text-[#2D353F]'
                  }`}
                  aria-pressed={severityFilter === key}
                >
                  {dot && <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: dot }} />}
                  <span>{label}</span>
                </button>
              ))}
            </div>

            {/* Search */}
            <div className="relative">
              <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-[#555E69] pointer-events-none" />
              <input
                type="text"
                placeholder="Search user, IP, action…"
                value={search}
                onChange={e => setSearch(e.target.value)}
                className="bg-white border border-[#C7CDD3] rounded-md pl-8 pr-2.5 py-1.5 text-xs text-[#2D353F] placeholder-[#555E69] focus:outline-none focus:border-[#E51B36] w-40 shadow-subtle"
              />
            </div>
          </div>
        </div>

        {/* Selected Incident Banner */}
        {activeAlert && (
          <div className="p-3 bg-[#F4F6F8] border border-[#C7CDD3] rounded-lg flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-mono font-bold text-[#B9162D] bg-[#FCE8EC] px-2 py-0.5 rounded border border-[#E51B36]/35">
                {activeAlert.id}
              </span>
              <span className="font-semibold text-[#2D353F] truncate max-w-md">{activeAlert.title}</span>
            </div>
            <div className="flex items-center gap-3 text-[11px] text-[#555E69] font-mono shrink-0">
              <span>Window: {fmtShort(activeAlert.first_seen)} → {fmtShort(activeAlert.last_seen)} UTC</span>
              <span className="font-bold text-[#2D353F]">{activeAlert.supporting_event_ids?.length || filteredEvents.length} events</span>
            </div>
          </div>
        )}

        {/* Summary metric counters */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
          {[
            { label: 'Timeline Events', value: summaryStats.total,  color: 'text-[#2D353F]', border: 'border-t-2 border-t-[#475569]' },
            { label: 'High / Critical (≥ 7.0)', value: summaryStats.high, color: 'text-[#E51B36]', border: 'border-t-2 border-t-[#E51B36]' },
            { label: 'Attention (4.0–6.9)', value: summaryStats.medium, color: 'text-[#475569]', border: 'border-t-2 border-t-[#475569]' },
            { label: 'Informational (< 4.0)', value: summaryStats.low, color: 'text-[#16A34A]', border: 'border-t-2 border-t-[#16A34A]' },
          ].map(({ label, value, color, border }) => (
            <div key={label} className={`bg-[#FFFFFF] border border-[#C7CDD3] ${border} rounded-lg px-3 py-2 shadow-subtle`}>
              <p className="text-[10px] text-[#555E69] uppercase tracking-wide font-semibold">{label}</p>
              <p className={`text-base font-bold font-mono tabular-nums ${color}`}>{value}</p>
            </div>
          ))}
        </div>

        {/* Legend row */}
        <div className="pt-2 border-t border-[#C7CDD3] flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-4">
            <span className="text-[10px] uppercase font-bold text-[#555E69] tracking-wider">Categories:</span>
            <LegendItem dotColor={CATEGORY_STYLE.AUTHENTICATION.fillColor} label="Authentication" />
            <LegendItem dotColor={CATEGORY_STYLE.SYSTEM.fillColor} label="System" />
            <LegendItem dotColor={CATEGORY_STYLE.NETWORK.fillColor} label="Network" />
          </div>

          <div className="flex flex-wrap items-center gap-4">
            <span className="text-[10px] uppercase font-bold text-[#555E69] tracking-wider">Vertical Line Markers:</span>
            <LegendItem dotColor={TIER_STYLE.HIGH.colorHex} label="High / Critical (≥ 7.0)" isVerticalLine />
            <LegendItem dotColor={TIER_STYLE.MEDIUM.colorHex} label="Attention (4.0–6.9)" isVerticalLine />
            <LegendItem dotColor={TIER_STYLE.LOW.colorHex} label="Informational (< 4.0)" isVerticalLine />
          </div>
        </div>
      </div>

      {/* ── Timeline Ruler Card (Single Vertical Line Notation) ── */}
      <div className="bg-white border border-[#C7CDD3] rounded-xl p-6 shadow-card">
        {clusters.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-14 gap-3 text-center">
            <ShieldAlert className="w-10 h-10 text-[#C7CDD3]" />
            <p className="text-sm font-semibold text-[#2D353F]">No chronological events match the current filter.</p>
            <p className="text-xs text-[#555E69] max-w-sm">
              {search || severityFilter !== 'ALL' || categoryFilter !== 'ALL' || selectedAlertId !== 'ALL'
                ? 'Try adjusting or clearing your category, severity, or search filters.'
                : 'Upload a log file or load the sample scenario from the top navigation.'}
            </p>
          </div>
        ) : (
          <>
            <div
              className="relative select-none"
              role="list"
              aria-label="Incident investigation time ruler"
            >
              {/* Date Header */}
              <div className="flex items-center justify-between mb-4">
                <span className="text-[11px] font-mono font-bold text-[#555E69] bg-[#F4F6F8] px-2.5 py-1 rounded border border-[#C7CDD3]">
                  Active Window: {fmtDate(new Date(startMs).toISOString())}
                  {fmtDate(new Date(startMs).toISOString()) !== fmtDate(new Date(endMs).toISOString()) &&
                    ` → ${fmtDate(new Date(endMs).toISOString())}`}
                </span>
                <span className="text-[10px] text-[#555E69]">
                  Use <kbd className="bg-[#F4F6F8] border px-1 rounded font-mono">←</kbd> <kbd className="bg-[#F4F6F8] border px-1 rounded font-mono">→</kbd> arrow keys to navigate events
                </span>
              </div>

              {/* Clean Horizontal Time Track with Single Vertical Line Markers */}
              <div className="relative h-32 my-2 border border-[#C7CDD3] rounded-xl bg-[#FFFFFF] px-6 overflow-visible shadow-inner">
                {/* Soft subtle guide lines */}
                <div className="absolute inset-x-6 top-6 border-t border-dashed border-[#DDE2E7]" />
                {/* Horizontal Baseline Axis */}
                <div className="absolute inset-x-6 bottom-9 h-[2px] bg-[#C7CDD3] rounded-full" />

                {/* Vertical Tick Marks & Timestamp Labels Below Baseline */}
                {tickLabels.map((tick, i) => (
                  <div
                    key={i}
                    className="absolute flex flex-col items-center pointer-events-none bottom-0 h-9"
                    style={{ left: `${tick.pct}%`, transform: 'translateX(-50%)' }}
                  >
                    <div className="w-px h-2.5 bg-[#555E69]" />
                    <span className="mt-1 font-mono tabular-nums text-[10px] text-[#555E69] whitespace-nowrap font-medium">
                      {fmtShort(new Date(tick.ms).toISOString())}
                    </span>
                  </div>
                ))}

                {/* Event Markers: Single Vertical Stem + Top Circular Dot */}
                {clusters.map((cluster, idx) => {
                  const pct = calcPosition(cluster.representativeMs, startMs, endMs) * 100;
                  const isSelected = selectedClusterIdx === idx;
                  const tier = clusterTier(cluster);
                  const hasGroup = cluster.events.length > 1;
                  const timeLabel = fmtShort(new Date(cluster.representativeMs).toISOString());
                  const primaryEvent = cluster.events[0];
                  const friendlyName = friendlyLabel(primaryEvent?.event_type);
                  const stemHeight = isSelected ? 64 : (tier === TIER_STYLE.HIGH ? 46 : tier === TIER_STYLE.MEDIUM ? 36 : 28);

                  return (
                    <div
                      key={idx}
                      className="absolute group bottom-9 z-20 flex flex-col items-center"
                      style={{
                        left: `${pct}%`,
                        transform: 'translateX(-50%)',
                      }}
                      role="listitem"
                    >
                      {/* Selected Crosshair Translucent Band */}
                      {isSelected && (
                        <div
                          className="absolute bottom-0 w-7 bg-[#FCE8EC]/60 border-x border-[#E51B36]/25 pointer-events-none -z-10"
                          style={{ height: '90px' }}
                        />
                      )}

                      {/* Selected Floating Timestamp Pill */}
                      {isSelected && (
                        <span className="mb-1 px-1.5 py-0.5 rounded bg-[#E51B36] text-[#FFFFFF] font-mono tabular-nums text-[9px] font-bold shadow-sm whitespace-nowrap">
                          {timeLabel} UTC
                        </span>
                      )}

                      {/* Interactive Vertical Line Marker Button */}
                      <button
                        type="button"
                        onClick={() => setSelectedClusterIdx(isSelected ? null : idx)}
                        onKeyDown={e => handleMarkerKeyDown(e, idx)}
                        className="relative flex flex-col items-center justify-end px-1.5 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#E51B36] rounded"
                        aria-pressed={isSelected}
                        aria-label={`Event: ${friendlyName} at ${timeLabel} UTC, Severity: ${tier.label}`}
                      >
                        {/* Top Circular Node Dot */}
                        <span
                          className={`rounded-full transition-all duration-150 border-2 border-[#FFFFFF] shadow-sm ${isSelected ? 'w-3 h-3 scale-110' : 'w-2.5 h-2.5 group-hover:scale-125'
                            }`}
                          style={{ backgroundColor: isSelected ? '#E51B36' : tier.stemColor }}
                        />
                        {/* Single Vertical Stem Rising From Baseline */}
                        <span
                          className={`transition-all duration-150 ${isSelected ? 'w-[2.5px]' : 'w-[2px] group-hover:w-[2.5px]'}`}
                          style={{
                            height: `${stemHeight}px`,
                            backgroundColor: isSelected ? '#E51B36' : tier.stemColor,
                          }}
                        />
                      </button>

                      {/* Group cluster badge count */}
                      {hasGroup && (
                        <span
                          className="absolute -top-2.5 -right-2.5 px-1 min-w-[16px] h-4 rounded-full bg-[#FFFFFF] border border-[#C7CDD3] text-[9px] font-mono font-bold text-[#2D353F] flex items-center justify-center shadow-subtle pointer-events-none z-30"
                          title={`${cluster.events.length} events grouped in this time window`}
                        >
                          {cluster.events.length}
                        </span>
                      )}

                      {/* Accessible Floating Hover/Focus Tooltip (Edge-aware alignment) */}
                      {!isSelected && (
                        <div
                          className={`absolute bottom-full mb-2 hidden group-hover:flex group-focus:flex flex-col pointer-events-none z-40 whitespace-nowrap ${pct < 18
                            ? 'left-0 items-start'
                            : pct > 82
                              ? 'right-0 items-end'
                              : 'left-1/2 -translate-x-1/2 items-center'
                            }`}
                        >
                          <div className="bg-[#FFFFFF] text-[#46515C] px-2.5 py-1.5 rounded-lg shadow-dropdown text-[10px] space-y-0.5 border border-[#C7CDD3]">
                            <div className="font-bold text-[#2D353F] flex items-center gap-1.5">
                              <span className="w-2 h-2 rounded-full" style={{ backgroundColor: tier.stemColor }} />
                              <span>{friendlyName}</span>
                            </div>
                            <div className="font-mono text-[#555E69] flex items-center gap-2">
                              <span>{timeLabel} UTC</span>
                              <span>•</span>
                              <span style={{ color: tier.colorHex }}>{tier.label} ({primaryEvent.severity_score ?? 1.0}/10)</span>
                            </div>
                            <div className="text-[9px] text-[#555E69] truncate max-w-xs">
                              {primaryEvent.user ? `User: ${primaryEvent.user}` : ''} {primaryEvent.source_ip ? `IP: ${primaryEvent.source_ip}` : ''}
                            </div>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Start & End Window Labels */}
              <div className="flex justify-between mt-2 pt-1">
                <div>
                  <p className="text-[9px] text-[#555E69] uppercase tracking-wider font-bold">Window Start</p>
                  <p className="font-mono tabular-nums text-[10px] text-[#555E69]">{fmtShort(new Date(startMs).toISOString())} UTC</p>
                </div>
                <div className="text-right">
                  <p className="text-[9px] text-[#555E69] uppercase tracking-wider font-bold">Window End</p>
                  <p className="font-mono tabular-nums text-[10px] text-[#555E69]">{fmtShort(new Date(endMs).toISOString())} UTC</p>
                </div>
              </div>
            </div>

            {/* ── Selected Event Investigation Panel (or Helpful Empty State) ── */}
            {selectedCluster ? (
              <SelectedEventPanel
                cluster={selectedCluster}
                clusterIndex={selectedClusterIdx}
                totalClusters={clusters.length}
                allFilteredEvents={filteredEvents}
                onPrev={() => setSelectedClusterIdx(i => Math.max(0, i - 1))}
                onNext={() => setSelectedClusterIdx(i => Math.min(clusters.length - 1, i + 1))}
                onClose={() => setSelectedClusterIdx(null)}
                onInspectEvent={onInspectEvent}
                alerts={alerts}
              />
            ) : (
              /* Meaningful Empty State Beneath Timeline */
              <div className="mt-6 rounded-xl border border-dashed border-[#C7CDD3] bg-[#F4F6F8] p-8 text-center space-y-3">
                <div className="mx-auto w-10 h-10 rounded-full bg-white border border-[#C7CDD3] flex items-center justify-center text-[#E51B36] shadow-subtle">
                  <Eye className="w-5 h-5 text-[#E51B36]" />
                </div>
                <div className="max-w-md mx-auto space-y-1">
                  <h3 className="text-sm font-bold text-[#2D353F]">No Event Selected for In-Depth Investigation</h3>
                  <p className="text-xs text-[#555E69] leading-relaxed">
                    Click any vertical line marker on the timeline track above, or press <kbd className="bg-white border px-1.5 py-0.5 rounded font-mono text-[10px]">←</kbd> and <kbd className="bg-white border px-1.5 py-0.5 rounded font-mono text-[10px]">→</kbd> to inspect the forensic details, entity associations, and evidence context.
                  </p>
                </div>
                <div className="inline-flex items-center gap-3 bg-white border border-[#C7CDD3] px-3.5 py-1.5 rounded-lg text-xs font-mono text-[#555E69] shadow-subtle">
                  <span>Visible Events: <strong className="text-[#2D353F]">{filteredEvents.length}</strong></span>
                  <span>•</span>
                  <span>Timeline Markers: <strong className="text-[#2D353F]">{clusters.length}</strong></span>
                  <span>•</span>
                  <span className="text-[#E51B36]">High / Crit: <strong>{summaryStats.high}</strong></span>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
