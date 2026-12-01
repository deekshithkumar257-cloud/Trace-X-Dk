import React, { useState, useEffect, useMemo } from 'react';
import {
  ArrowLeft, ShieldAlert, Activity, Clock, Users, Zap,
  CheckCircle2, Edit3, FolderPlus, FileDown, Play, Network,
  HelpCircle, ChevronDown, ChevronUp, Send, History, Link2,
  Eye, FileText, BarChart3, GitCommit, Search, CheckSquare, Square, Shield
} from 'lucide-react';
import {
  ResponsiveContainer, AreaChart, Area, BarChart, Bar, XAxis, YAxis,
  CartesianGrid, Tooltip, Cell
} from 'recharts';
import { apiClient } from '../api/client';
import {
  MetricCard, SocCard, SocTabs, SeverityBadge, PriorityBadge,
  ConfidenceBadge, StatusBadge, SocButton, SocSearchInput,
  LightTerminalPanel, SocEmptyState, SOC_COLORS
} from './ui/SocPrimitives';

const ALERT_LIFECYCLE_STATUSES = ['New', 'Triaged', 'Investigating', 'Resolved', 'Closed'];

function formatTimestamp(ts) {
  if (!ts) return 'Not recorded';
  return ts.replace('T', ' ').replace('Z', ' UTC');
}

function formatDuration(firstSeen, lastSeen) {
  if (!firstSeen || !lastSeen) return 'N/A';
  const t1 = new Date(firstSeen).getTime();
  const t2 = new Date(lastSeen).getTime();
  if (isNaN(t1) || isNaN(t2) || t2 < t1) return 'N/A';
  const sec = Math.round((t2 - t1) / 1000);
  if (sec < 60) return `${sec}s`;
  const mins = Math.floor(sec / 60);
  const remSec = sec % 60;
  if (mins < 60) return `${mins}m ${remSec}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m`;
}

function computeAlertFrequency(eventCount, firstSeen, lastSeen) {
  if (!eventCount) return '0 / min';
  if (!firstSeen || !lastSeen) return `${eventCount} events`;
  const t1 = new Date(firstSeen).getTime();
  const t2 = new Date(lastSeen).getTime();
  if (isNaN(t1) || isNaN(t2) || t2 <= t1) return `${eventCount} (instant)`;
  const mins = (t2 - t1) / 60000;
  if (mins < 0.1) return `${eventCount} (<6s)`;
  return `${(eventCount / mins).toFixed(2)} / min`;
}

export default function IncidentDetailView({
  alerts = [],
  events = [],
  cachedRules = null,
  selectedIncident,
  onSelectIncident,
  onIncidentLoaded,
  onBack,
  onInspectEvent,
  onNavigateTraceback,
  onCreateCase,
  onOpenPlaybooks,
  onDownloadPdf,
  onAlertUpdated,
}) {
  const [detailTab, setDetailTab] = useState('overview');
  const [detailedAlert, setDetailedAlert] = useState(null);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [rules, setRules] = useState([]);
  const [selectedTimelineEventId, setSelectedTimelineEventId] = useState(null);

  // Management & Workflow State
  const [editMode, setEditMode] = useState(false);
  const [workflowStatus, setWorkflowStatus] = useState('New');
  const [assignedTo, setAssignedTo] = useState('Unassigned');
  const [noteText, setNoteText] = useState('');
  const [savingWorkflow, setSavingWorkflow] = useState(false);
  const [workflowMessage, setWorkflowMessage] = useState('');
  const [checklist, setChecklist] = useState({});
  const [showPriorityBreakdown, setShowPriorityBreakdown] = useState(false);

  // Scoped logs filter
  const [logSearch, setLogSearch] = useState('');
  const [logCategory, setLogCategory] = useState('ALL');
  const [expandedLogId, setExpandedLogId] = useState(null);

  const activeBaseAlert = selectedIncident || alerts[0] || null;

  useEffect(() => {
    let mounted = true;
    if (!activeBaseAlert?.id) {
      setDetailedAlert(null);
      return;
    }
    const alreadyHydrated = Array.isArray(activeBaseAlert.supporting_events) && Boolean(activeBaseAlert.entity_graph);
    const hasCachedRules = Array.isArray(cachedRules) && cachedRules.length > 0;
    if (hasCachedRules) setRules(cachedRules);
    if (alreadyHydrated && hasCachedRules) {
      setDetailedAlert(activeBaseAlert);
      setWorkflowStatus(activeBaseAlert.status || 'New');
      setAssignedTo(activeBaseAlert.assigned_to || 'Unassigned');
      const evs = activeBaseAlert.supporting_events || [];
      if (evs.length > 0) setSelectedTimelineEventId(evs[0].id);
      return;
    }

    setLoadingDetail(true);
    setWorkflowMessage('');
    Promise.all([
      alreadyHydrated ? Promise.resolve(activeBaseAlert) : apiClient.getAlertById(activeBaseAlert.id).catch(() => null),
      hasCachedRules ? Promise.resolve({ rules: cachedRules }) : apiClient.getRules().catch(() => ({ rules: [] })),
    ]).then(([alertRes, rulesRes]) => {
      if (!mounted) return;
      const resolved = alertRes || activeBaseAlert;
      setDetailedAlert(resolved);
      if (!alreadyHydrated && onIncidentLoaded) onIncidentLoaded(resolved);
      setWorkflowStatus(resolved.status || 'New');
      setAssignedTo(resolved.assigned_to || 'Unassigned');
      setRules(rulesRes?.rules || []);
      const evs = resolved.supporting_events || [];
      if (evs.length > 0) setSelectedTimelineEventId(evs[0].id);
    }).finally(() => {
      if (mounted) setLoadingDetail(false);
    });
    return () => { mounted = false; };
  }, [activeBaseAlert?.id, cachedRules]);

  const alert = detailedAlert || activeBaseAlert;

  // Derive supporting events cleanly
  const supportingEvents = useMemo(() => {
    if (!alert) return [];
    let evs = alert.supporting_events || [];
    if ((!evs || evs.length === 0) && alert.supporting_event_ids?.length) {
      const idSet = new Set(alert.supporting_event_ids);
      evs = (events || []).filter((e) => idSet.has(e.id));
    }
    return [...evs].sort((a, b) => new Date(a.timestamp || 0).getTime() - new Date(b.timestamp || 0).getTime());
  }, [alert, events]);

  const relatedAlerts = alert?.related_alerts || [];

  // Affected Entities calculation strictly from real fields
  const entityDimensions = useMemo(() => {
    const users = new Set();
    const hosts = new Set();
    const ips = new Set();
    const ports = new Set();
    if (alert?.primary_user) users.add(alert.primary_user);
    if (alert?.primary_host) hosts.add(alert.primary_host);
    if (alert?.primary_ip) ips.add(alert.primary_ip);
    (alert?.targeted_hosts || []).forEach((h) => h && hosts.add(h));
    supportingEvents.forEach((ev) => {
      if (ev.user) users.add(ev.user);
      if (ev.host) hosts.add(ev.host);
      if (ev.dest_host) hosts.add(ev.dest_host);
      if (ev.source_ip) ips.add(ev.source_ip);
      if (ev.dest_ip) ips.add(ev.dest_ip);
      if (ev.port) ports.add(`${ev.protocol || 'TCP'}:${ev.port}`);
    });
    return {
      users: Array.from(users),
      hosts: Array.from(hosts),
      ips: Array.from(ips),
      ports: Array.from(ports),
      totalUnique: users.size + hosts.size + ips.size,
    };
  }, [alert, supportingEvents]);

  const uniqueEventTypesCount = useMemo(() => {
    const s = new Set(supportingEvents.map((e) => e.event_type || e.category));
    return Math.max(1, s.size);
  }, [supportingEvents]);

  // Activity Chart Data
  const activitySeries = useMemo(() => {
    return supportingEvents.map((ev, idx) => ({
      idx: idx + 1,
      time: ev.timestamp ? ev.timestamp.substring(11, 19) : `#${idx + 1}`,
      severity: Number(ev.severity_score ?? 1),
      type: ev.event_type || ev.category,
    }));
  }, [supportingEvents]);

  // Category counts for Metrics tab (Strict 3-Color System: Auth Crimson, Sys Green, Net Graphite Slate)
  const categoryCounts = useMemo(() => {
    const counts = { AUTHENTICATION: 0, SYSTEM: 0, NETWORK: 0 };
    supportingEvents.forEach((e) => {
      const c = (e.category || '').toUpperCase();
      if (counts[c] !== undefined) counts[c] += 1;
    });
    return [
      { name: 'Authentication', count: counts.AUTHENTICATION, fill: SOC_COLORS.crimson },
      { name: 'System', count: counts.SYSTEM, fill: SOC_COLORS.green },
      { name: 'Network', count: counts.NETWORK, fill: SOC_COLORS.graphite },
    ];
  }, [supportingEvents]);

  // Filtered Logs for Logs tab
  const filteredScopedLogs = useMemo(() => {
    return supportingEvents.filter((ev) => {
      if (logCategory !== 'ALL' && (ev.category || '').toUpperCase() !== logCategory) return false;
      if (logSearch.trim()) {
        const q = logSearch.toLowerCase();
        return (
          (ev.id || '').toLowerCase().includes(q) ||
          (ev.user || '').toLowerCase().includes(q) ||
          (ev.host || '').toLowerCase().includes(q) ||
          (ev.source_ip || '').toLowerCase().includes(q) ||
          (ev.event_type || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [supportingEvents, logCategory, logSearch]);

  // Matched rule metadata from backend rules registry
  const matchedRule = useMemo(() => {
    if (!alert?.rule_id || !rules.length) return null;
    return rules.find((r) => r.rule_id === alert.rule_id || r.name === alert.rule_id) || null;
  }, [alert?.rule_id, rules]);

  const handleQuickStatus = async (nextStatus, note) => {
    if (!alert?.id) return;
    setSavingWorkflow(true);
    setWorkflowMessage('');
    try {
      const res = await apiClient.updateAlertWorkflow(alert.id, {
        status: nextStatus,
        assigned_to: assignedTo,
        note,
        author: assignedTo && assignedTo !== 'Unassigned' ? assignedTo : 'SOC Tier 2 Analyst',
      });
      if (res?.alert) {
        setDetailedAlert(res.alert);
        setWorkflowStatus(res.alert.status || nextStatus);
      }
      setWorkflowMessage(`Incident transitioned to "${nextStatus}" and logged in audit trail.`);
      if (onAlertUpdated) onAlertUpdated(res?.alert);
    } catch (err) {
      setWorkflowMessage(`Error: ${err.message}`);
    } finally {
      setSavingWorkflow(false);
    }
  };

  const handleSaveWorkflow = async (e) => {
    e.preventDefault();
    if (!alert?.id) return;
    setSavingWorkflow(true);
    setWorkflowMessage('');
    try {
      const res = await apiClient.updateAlertWorkflow(alert.id, {
        status: workflowStatus,
        assigned_to: assignedTo,
        note: noteText.trim() || undefined,
        author: assignedTo && assignedTo !== 'Unassigned' ? assignedTo : 'SOC Tier 2 Analyst',
      });
      if (res?.alert) setDetailedAlert(res.alert);
      setNoteText('');
      setEditMode(false);
      setWorkflowMessage('Investigation workflow saved & hash-chained.');
      if (onAlertUpdated) onAlertUpdated(res?.alert);
    } catch (err) {
      setWorkflowMessage(`Error: ${err.message}`);
    } finally {
      setSavingWorkflow(false);
    }
  };

  if (!alert) {
    return (
      <SocEmptyState
        icon={ShieldAlert}
        title="No Active Incident Selected"
        description="Load demo telemetry or upload logs to generate correlated incidents, then select an incident to open the Investigation Detail workspace."
        action={
          onBack && (
            <SocButton variant="secondary" onClick={onBack}>
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Return to Dashboard</span>
            </SocButton>
          )
        }
      />
    );
  }

  const breakdown = alert.priority_breakdown || alert.metadata?.risk_assessment?.priority_breakdown || {};
  const mitreList = (alert.mitre_mappings && alert.mitre_mappings.length > 0) ? alert.mitre_mappings : (alert.mitre_tactics || []);
  const entityGraph = alert.entity_graph || { nodes: [], edges: [] };
  const selectedTimelineEvent = supportingEvents.find((e) => e.id === selectedTimelineEventId) || supportingEvents[0] || null;

  const tabs = [
    { id: 'overview', label: 'Overview', icon: Activity },
    { id: 'analysis', label: 'Incident Analysis', icon: Shield },
    { id: 'graph', label: 'Alert Graph', icon: Network, count: entityGraph.nodes?.length || undefined },
    { id: 'triggers', label: 'Alert Triggers', icon: Zap, count: supportingEvents.length },
    { id: 'logs', label: 'Logs', icon: FileText, count: supportingEvents.length },
    { id: 'metrics', label: 'Metrics', icon: BarChart3 },
    { id: 'traces', label: 'Traces', icon: GitCommit },
  ];

  return (
    <div className="space-y-4 text-[#46515C]">
      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* OPENOBSERVE-INSPIRED INCIDENT HEADER                              */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      <div className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-lg p-4 shadow-card space-y-3">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
          {/* Left: Back + Title + Identifiers */}
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              {onBack && (
                <SocButton variant="subtle" size="sm" onClick={onBack}>
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Back</span>
                </SocButton>
              )}
              <span className="font-mono text-xs font-bold px-2 py-0.5 rounded bg-[#F4F6F8] border border-[#C7CDD3] text-[#2D353F]">
                {alert.id}
              </span>
              <StatusBadge status={alert.status || 'New'} />
              <SeverityBadge severity={alert.severity} score={alert.severity_score ?? alert.risk_score} />
              <PriorityBadge priority={alert.priority || 'P2'} score={alert.priority_score ?? alert.risk_score} />
              <ConfidenceBadge confidence={alert.confidence || 'Medium'} score={alert.confidence_score ?? 70} />
              <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#F1F3F5] border border-[#DDE2E7] text-[#555E69]">
                Related Alerts: {relatedAlerts.length}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <h1 className="text-base sm:text-lg font-bold text-[#2D353F] tracking-tight">
                {alert.title}
              </h1>
              {alerts.length > 1 && (
                <select
                  aria-label="Switch active incident"
                  value={alert.id}
                  onChange={(e) => {
                    const found = alerts.find((a) => a.id === e.target.value);
                    if (found && onSelectIncident) onSelectIncident(found);
                  }}
                  className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2 py-1 text-[11px] font-mono text-[#46515C] max-w-[260px]"
                >
                  {alerts.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.id} — {a.severity}
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>

          {/* Right: Acknowledge, Resolve, Edit & Quick SOC Actions */}
          <div className="flex flex-wrap items-center gap-1.5 shrink-0">
            <SocButton
              variant="secondary"
              size="sm"
              disabled={savingWorkflow || alert.status === 'Investigating'}
              onClick={() => handleQuickStatus('Investigating', 'Incident acknowledged by SOC analyst')}
            >
              <CheckCircle2 className="w-3.5 h-3.5 text-[#555E69]" />
              <span>Acknowledge</span>
            </SocButton>
            <SocButton
              variant="success"
              size="sm"
              disabled={savingWorkflow || alert.status === 'Resolved'}
              onClick={() => handleQuickStatus('Resolved', 'Incident marked Resolved after analyst verification')}
            >
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Resolve</span>
            </SocButton>
            <SocButton
              variant={editMode ? 'primary' : 'secondary'}
              size="sm"
              onClick={() => {
                setDetailTab('overview');
                setEditMode((v) => !v);
              }}
            >
              <Edit3 className="w-3.5 h-3.5" />
              <span>Edit</span>
            </SocButton>
            <div className="w-px h-5 bg-[#DDE2E7] mx-0.5 hidden sm:block" />
            {onCreateCase && (
              <SocButton variant="secondary" size="sm" onClick={() => onCreateCase(alert)}>
                <FolderPlus className="w-3.5 h-3.5" />
                <span className="hidden md:inline">Create Case</span>
              </SocButton>
            )}
            {onOpenPlaybooks && (
              <SocButton variant="secondary" size="sm" onClick={() => onOpenPlaybooks(alert)}>
                <Play className="w-3.5 h-3.5 text-[#E51B36]" />
                <span className="hidden md:inline">Simulate</span>
              </SocButton>
            )}
            {onDownloadPdf && (
              <SocButton variant="secondary" size="sm" onClick={() => onDownloadPdf(alert.id)}>
                <FileDown className="w-3.5 h-3.5 text-[#16A34A]" />
                <span className="hidden md:inline">PDF</span>
              </SocButton>
            )}
          </div>
        </div>

        {/* Horizontal OpenObserve-Style Page Tabs */}
        <SocTabs tabs={tabs} activeTab={detailTab} onChange={setDetailTab} />
      </div>

      {workflowMessage && (
        <div className={`px-3.5 py-2 rounded-md border text-xs font-medium ${
          workflowMessage.startsWith('Error')
            ? 'bg-[#FCE8EC] border-[#E51B36]/40 text-[#B9162D]'
            : 'bg-[#E8F6ED] border-[#16A34A]/35 text-[#16A34A]'
        }`}>
          {workflowMessage}
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 1: OVERVIEW                                                   */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'overview' && (
        <div className="space-y-4">
          {/* 5 Metric Cards */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
            <MetricCard
              label="Total Triggers"
              value={supportingEvents.length}
              unit="events"
              subtext={`Rule: ${alert.rule_id}`}
              icon={Zap}
              accent="crimson"
            />
            <MetricCard
              label="Unique Alerts"
              value={uniqueEventTypesCount}
              unit="signatures"
              subtext={`${relatedAlerts.length} related cluster(s)`}
              icon={ShieldAlert}
              accent="neutral"
            />
            <MetricCard
              label="Affected Entities"
              value={entityDimensions.totalUnique}
              unit="entities"
              subtext={`${entityDimensions.users.length} users • ${entityDimensions.hosts.length} hosts`}
              icon={Users}
              accent="neutral"
            />
            <MetricCard
              label="Active Duration"
              value={formatDuration(alert.first_seen, alert.last_seen)}
              subtext={alert.first_seen ? `${alert.first_seen.substring(11, 19)} UTC start` : 'Window'}
              icon={Clock}
              accent="neutral"
            />
            <MetricCard
              label="Alert Frequency"
              value={computeAlertFrequency(supportingEvents.length, alert.first_seen, alert.last_seen)}
              subtext="Observed trigger rate"
              icon={Activity}
              accent="neutral"
            />
          </div>

          {/* MAIN THREE-COLUMN LAYOUT */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
            {/* LEFT COLUMN: Incident Timeline */}
            <SocCard
              className="lg:col-span-4"
              title="Incident Timeline"
              subtitle={`${supportingEvents.length} chronological evidence events`}
              icon={Clock}
              noPadding
            >
              <div className="divide-y divide-[#DDE2E7] max-h-[430px] overflow-y-auto">
                {supportingEvents.length === 0 ? (
                  <div className="p-6 text-center text-xs text-[#555E69]">No supporting timeline events found.</div>
                ) : (
                  supportingEvents.map((ev, idx) => {
                    const isSelected = selectedTimelineEvent?.id === ev.id;
                    const isHigh = (ev.severity_score ?? 0) >= 7.0 || (ev.status || '') === 'failure';
                    return (
                      <div
                        key={ev.id}
                        onClick={() => setSelectedTimelineEventId(ev.id)}
                        className={`p-3 cursor-pointer transition-colors border-l-2 ${
                          isSelected
                            ? 'bg-[#FCE8EC]/45 border-l-[#E51B36]'
                            : 'bg-[#FFFFFF] hover:bg-[#F1F3F5] border-l-transparent'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-[#555E69]">
                            #{idx + 1} • {ev.timestamp ? `${ev.timestamp.substring(11, 19)} UTC` : 'N/A'}
                          </span>
                          <span className={`text-[10px] font-mono px-1.5 py-0.2 rounded font-semibold ${
                            isHigh ? 'bg-[#FCE8EC] text-[#B9162D]' : 'bg-[#F1F3F5] text-[#46515C]'
                          }`}>
                            {ev.severity_score != null ? ev.severity_score.toFixed(1) : '1.0'}
                          </span>
                        </div>
                        <div className="text-xs font-semibold text-[#2D353F] mt-1">
                          {(ev.event_type || ev.category).replace(/_/g, ' ')}
                        </div>
                        <div className="flex items-center justify-between mt-1 text-[10px] font-mono text-[#555E69]">
                          <span className="truncate">{ev.user || 'system'} @ {ev.host || ev.source_ip || '—'}</span>
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectEvent?.(ev);
                            }}
                            className="text-[#E51B36] hover:underline font-semibold shrink-0 ml-2"
                          >
                            Inspect →
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </SocCard>

            {/* CENTRE COLUMN: Incident Details */}
            <SocCard
              className="lg:col-span-4"
              title="Incident Details"
              subtitle="Evidence-grounded narrative & uncertainty"
              icon={ShieldAlert}
            >
              <div className="space-y-3 text-xs">
                <div>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#555E69] font-semibold block mb-1">
                    Observed Summary (What Happened)
                  </span>
                  <p className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] text-[#46515C] leading-relaxed">
                    {alert.what_happened}
                  </p>
                </div>

                <div>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#B9162D] font-semibold block mb-1">
                    Correlated Basis (Why Flagged)
                  </span>
                  <p className="p-2.5 rounded-md bg-[#FCE8EC]/40 border border-[#E51B36]/25 text-[#46515C] leading-relaxed">
                    {alert.why_correlated}
                  </p>
                </div>

                <div>
                  <span className="text-[10px] font-mono uppercase tracking-wider text-[#B45309] font-semibold block mb-1">
                    What Remains Unknown / Uncertain
                  </span>
                  <p className="p-2.5 rounded-md bg-[#FFFBEB] border border-[#FDE68A] text-[#555E69] leading-relaxed">
                    {alert.what_remains_uncertain}
                  </p>
                </div>

                {mitreList.length > 0 && (
                  <div className="pt-2 border-t border-[#DDE2E7]">
                    <span className="text-[10px] font-mono uppercase tracking-wider text-[#555E69] font-semibold block mb-1.5">
                      MITRE ATT&amp;CK Mappings (v{alert.mitre_version || '16.1'})
                    </span>
                    <div className="flex flex-wrap gap-1.5">
                      {mitreList.map((m) => (
                        <span
                          key={m.id}
                          className="text-[10px] font-mono px-2 py-0.5 rounded bg-[#F4F6F8] border border-[#C7CDD3] text-[#2D353F] font-semibold"
                        >
                          {m.id} · {m.name}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </SocCard>

            {/* RIGHT COLUMN: Investigation Management */}
            <SocCard
              className="lg:col-span-4"
              title="Investigation Management"
              subtitle={editMode ? 'Editing workflow & assignment' : 'Lifecycle, assignment, notes & audit'}
              icon={Edit3}
            >
              <form onSubmit={handleSaveWorkflow} className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2">
                  <div>
                    <label className="text-[10px] font-semibold uppercase text-[#555E69] block mb-1">Status</label>
                    <select
                      value={workflowStatus}
                      onChange={(e) => setWorkflowStatus(e.target.value)}
                      className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs font-semibold text-[#2D353F]"
                    >
                      {ALERT_LIFECYCLE_STATUSES.map((st) => (
                        <option key={st} value={st}>{st}</option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <label className="text-[10px] font-semibold uppercase text-[#555E69] block mb-1">Assigned Analyst</label>
                    <input
                      type="text"
                      value={assignedTo}
                      onChange={(e) => setAssignedTo(e.target.value)}
                      className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs text-[#2D353F]"
                    />
                  </div>
                </div>

                <div>
                  <label className="text-[10px] font-semibold uppercase text-[#555E69] block mb-1">Analyst Triage Note</label>
                  <div className="flex gap-1.5">
                    <input
                      type="text"
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Record observation or verification..."
                      className="flex-1 bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#46515C]"
                    />
                    <SocButton type="submit" variant="primary" size="md" disabled={savingWorkflow}>
                      <Send className="w-3 h-3" />
                      <span>Save</span>
                    </SocButton>
                  </div>
                </div>

                {/* Recommended Checklist */}
                {alert.recommended_actions?.length > 0 && (
                  <div className="pt-2 border-t border-[#DDE2E7] space-y-1.5">
                    <span className="text-[10px] font-mono uppercase text-[#555E69] font-semibold block">
                      Triage Checklist
                    </span>
                    <div className="space-y-1 max-h-28 overflow-y-auto">
                      {alert.recommended_actions.map((act, idx) => (
                        <div
                          key={idx}
                          onClick={() => setChecklist((p) => ({ ...p, [idx]: !p[idx] }))}
                          className="flex items-start gap-2 cursor-pointer text-[11px] text-[#46515C] hover:text-[#2D353F]"
                        >
                          {checklist[idx]
                            ? <CheckSquare className="w-3.5 h-3.5 text-[#16A34A] shrink-0 mt-0.5" />
                            : <Square className="w-3.5 h-3.5 text-[#555E69] shrink-0 mt-0.5" />}
                          <span className={checklist[idx] ? 'line-through text-[#555E69]' : ''}>{act}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {/* Notes & Audit History */}
                {(alert.notes?.length > 0 || alert.audit_logs?.length > 0) && (
                  <div className="pt-2 border-t border-[#DDE2E7] space-y-2 max-h-36 overflow-y-auto">
                    {alert.notes?.map((n) => (
                      <div key={n.id} className="p-2 rounded bg-[#F4F6F8] border border-[#DDE2E7] text-[11px]">
                        <strong className="font-mono text-[10px] text-[#2D353F]">{n.author}:</strong> {n.content}
                      </div>
                    ))}
                    {alert.audit_logs?.map((au) => (
                      <div key={au.id} className="p-1.5 rounded bg-[#FFFFFF] border border-[#DDE2E7] font-mono text-[10px] text-[#555E69] flex items-center gap-1.5">
                        <History className="w-3 h-3 shrink-0 text-[#555E69]" />
                        <span><strong className="text-[#2D353F]">{au.action}</strong>: {au.details}</span>
                      </div>
                    ))}
                  </div>
                )}
              </form>
            </SocCard>
          </div>

          {/* LOWER SECTION: Alert Activity Chart + Entity Dimensions + Related Alerts */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Alert Activity Chart */}
            <SocCard
              className="lg:col-span-6"
              title="Alert Activity"
              subtitle="Severity progression across supporting trigger events"
              icon={Activity}
            >
              {activitySeries.length === 0 ? (
                <div className="h-44 flex items-center justify-center text-xs text-[#555E69]">No event activity data.</div>
              ) : (
                <div className="h-44 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={activitySeries} margin={{ top: 8, right: 8, left: -22, bottom: 0 }}>
                      <defs>
                        <linearGradient id="incidentSeverityGrad" x1="0" y1="0" x2="0" y2="1">
                          <stop offset="5%" stopColor="#E51B36" stopOpacity={0.25} />
                          <stop offset="95%" stopColor="#E51B36" stopOpacity={0.02} />
                        </linearGradient>
                      </defs>
                      <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" vertical={false} />
                      <XAxis dataKey="time" stroke="#555E69" fontSize={10} tickLine={false} tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }} />
                      <YAxis domain={[0, 10]} stroke="#555E69" fontSize={10} tickLine={false} tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }} />
                      <Tooltip
                        contentStyle={{ backgroundColor: '#FFFFFF', borderColor: '#C7CDD3', borderRadius: '6px', fontSize: '11px', color: '#46515C' }}
                      />
                      <Area type="monotone" dataKey="severity" name="Event Severity" stroke={SOC_COLORS.crimson} fill="url(#incidentSeverityGrad)" strokeWidth={2} activeDot={{ r: 4, fill: SOC_COLORS.crimson, stroke: '#FFFFFF', strokeWidth: 2 }} isAnimationActive={false} />
                    </AreaChart>
                  </ResponsiveContainer>
                </div>
              )}
            </SocCard>

            {/* Entity Dimensions */}
            <SocCard
              className="lg:col-span-3"
              title="Entity Dimensions"
              subtitle="Observed identities & endpoints"
              icon={Users}
            >
              <div className="space-y-2 text-xs">
                <div>
                  <span className="text-[10px] font-mono uppercase text-[#555E69] font-semibold">Users ({entityDimensions.users.length})</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {entityDimensions.users.length ? entityDimensions.users.map((u) => (
                      <span key={u} className="px-2 py-0.5 rounded bg-[#F4F6F8] border border-[#DDE2E7] font-mono text-[11px] text-[#2D353F]">{u}</span>
                    )) : <span className="text-[#555E69] italic">None recorded</span>}
                  </div>
                </div>
                <div>
                  <span className="text-[10px] font-mono uppercase text-[#555E69] font-semibold">Hosts ({entityDimensions.hosts.length})</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {entityDimensions.hosts.length ? entityDimensions.hosts.map((h) => (
                      <span key={h} className="px-2 py-0.5 rounded bg-[#F4F6F8] border border-[#DDE2E7] font-mono text-[11px] text-[#2D353F]">{h}</span>
                    )) : <span className="text-[#555E69] italic">None recorded</span>}
                  </div>
                </div>
                <div>
                  <span className="text-[10px] font-mono uppercase text-[#555E69] font-semibold">IP Addresses ({entityDimensions.ips.length})</span>
                  <div className="flex flex-wrap gap-1 mt-1">
                    {entityDimensions.ips.length ? entityDimensions.ips.map((ip) => (
                      <span key={ip} className="px-2 py-0.5 rounded bg-[#FCE8EC]/50 border border-[#E51B36]/25 font-mono text-[11px] text-[#B9162D]">{ip}</span>
                    )) : <span className="text-[#555E69] italic">None recorded</span>}
                  </div>
                </div>
              </div>
            </SocCard>

            {/* Related Alerts */}
            <SocCard
              className="lg:col-span-3"
              title="Related Alerts"
              subtitle="Linked correlations sharing entities"
              icon={Link2}
            >
              {relatedAlerts.length === 0 ? (
                <p className="text-xs text-[#555E69]">No related correlated alerts linked to this cluster.</p>
              ) : (
                <div className="space-y-2 max-h-44 overflow-y-auto">
                  {relatedAlerts.map((ral) => (
                    <div
                      key={ral.id}
                      onClick={() => {
                        const target = alerts.find((a) => a.id === ral.id);
                        if (target && onSelectIncident) onSelectIncident(target);
                      }}
                      className="p-2 rounded-md bg-[#F4F6F8] hover:bg-[#F1F3F5] border border-[#DDE2E7] cursor-pointer transition text-xs"
                    >
                      <div className="flex items-center justify-between gap-1">
                        <span className="font-mono text-[10px] font-bold text-[#2D353F]">{ral.id}</span>
                        <SeverityBadge severity={ral.severity} />
                      </div>
                      <div className="font-medium text-[#46515C] truncate mt-1">{ral.title}</div>
                      <div className="text-[10px] text-[#555E69] mt-0.5">{ral.relation_basis}</div>
                    </div>
                  ))}
                </div>
              )}
            </SocCard>
          </div>

          {/* SUPPORTING EVIDENCE TABLE */}
          <SocCard
            title={`Supporting Evidence (${supportingEvents.length} Events)`}
            subtitle="Verified log records underlying this correlated incident"
            icon={FileText}
            noPadding
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                    <th className="py-2 px-4 font-semibold">Event ID</th>
                    <th className="py-2 px-3 font-semibold">Timestamp (UTC)</th>
                    <th className="py-2 px-3 font-semibold">Category</th>
                    <th className="py-2 px-3 font-semibold">Event Type</th>
                    <th className="py-2 px-3 font-semibold">User</th>
                    <th className="py-2 px-3 font-semibold">Source / Host</th>
                    <th className="py-2 px-3 font-semibold">Severity</th>
                    <th className="py-2 px-4 font-semibold text-right">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DDE2E7]">
                  {supportingEvents.map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#F1F3F5]/70 transition-colors">
                      <td className="py-2 px-4 font-mono text-[11px] font-semibold text-[#2D353F]">{ev.id}</td>
                      <td className="py-2 px-3 font-mono text-[11px] text-[#555E69] whitespace-nowrap">{formatTimestamp(ev.timestamp)}</td>
                      <td className="py-2 px-3">
                        <span className="px-1.5 py-0.5 rounded bg-[#F4F6F8] border border-[#DDE2E7] font-mono text-[10px] font-semibold">
                          {ev.category}
                        </span>
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px]">{ev.event_type}</td>
                      <td className="py-2 px-3 font-mono text-[11px]">{ev.user || '—'}</td>
                      <td className="py-2 px-3 font-mono text-[11px]">
                        {ev.source_ip || ev.host || '—'} {ev.dest_host ? `→ ${ev.dest_host}` : ''}
                      </td>
                      <td className="py-2 px-3 font-mono text-[11px] font-semibold">
                        {ev.severity_score != null ? ev.severity_score.toFixed(1) : 'N/A'}
                      </td>
                      <td className="py-2 px-4 text-right">
                        <SocButton variant="secondary" size="sm" onClick={() => onInspectEvent?.(ev)}>
                          <Eye className="w-3 h-3" />
                          <span>Inspect</span>
                        </SocButton>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </SocCard>
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 2: INCIDENT ANALYSIS                                          */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'analysis' && (
        <div className="space-y-4">
          <SocCard
            title="Prioritization & Confidence Model"
            subtitle="Separate evaluation of Severity, Confidence, and Priority (no score is presented as proof)"
            icon={Shield}
          >
            {breakdown?.contributions ? (
              <div className="space-y-3 text-xs">
                <p className="font-mono text-[11px] text-[#555E69] bg-[#F4F6F8] p-2.5 rounded border border-[#DDE2E7]">
                  Formula: {breakdown.formula}
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2.5">
                  {Object.entries(breakdown.contributions).map(([k, val]) => (
                    <div key={k} className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                      <div className="text-[10px] font-mono uppercase text-[#555E69]">{k.replace('_', ' ')}</div>
                      <div className="text-sm font-bold font-mono text-[#2D353F] mt-0.5">+{val} pts</div>
                      <div className="text-[10px] font-mono text-[#555E69]">
                        Input: {breakdown.inputs?.[k]} × {(breakdown.weights?.[k] * 100).toFixed(0)}%
                      </div>
                    </div>
                  ))}
                </div>
                {breakdown.confidence_factors?.length > 0 && (
                  <div className="p-3 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                    <span className="text-[11px] font-semibold text-[#2D353F] block mb-1">Confidence Factors</span>
                    <ul className="list-disc pl-5 text-[11px] text-[#555E69] space-y-0.5">
                      {breakdown.confidence_factors.map((f, i) => <li key={i}>{f}</li>)}
                    </ul>
                  </div>
                )}
                {breakdown.epistemic_note && (
                  <p className="text-[11px] text-[#B45309] bg-[#FFFBEB] border border-[#FDE68A] rounded p-2.5">
                    {breakdown.epistemic_note}
                  </p>
                )}
              </div>
            ) : (
              <p className="text-xs text-[#555E69]">
                Severity: {alert.severity} ({alert.severity_score ?? alert.risk_score}/100) • Confidence: {alert.confidence || 'Medium'} ({alert.confidence_score ?? 70}%) • Priority: {alert.priority || 'P2'}
              </p>
            )}
          </SocCard>

          {mitreList.length > 0 && (
            <SocCard
              title={`MITRE ATT&CK STIX Evidence Grounding (v${alert.mitre_version || '16.1'})`}
              subtitle="Mapped Detection Strategies (DET), Analytics (AN), and Data Components (DC)"
              icon={Shield}
            >
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {mitreList.map((m) => (
                  <div key={m.id} className="p-3 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] space-y-1.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-bold text-[#2D353F]">{m.id} — {m.name}</span>
                      <StatusBadge status={m.validation_status || 'Candidate'} />
                    </div>
                    <div className="text-[11px] font-mono text-[#555E69]">Tactic: {m.tactic}</div>
                    {m.reasoning && <p className="text-[11px] text-[#46515C]">{m.reasoning}</p>}
                    {m.benign_explanations?.length > 0 && (
                      <p className="text-[10px] text-[#555E69] pt-1 border-t border-[#DDE2E7]">
                        <strong>Benign Alternative:</strong> {m.benign_explanations[0]}
                      </p>
                    )}
                  </div>
                ))}
              </div>
            </SocCard>
          )}
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 3: ALERT GRAPH                                                */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'graph' && (
        <SocCard
          title="Incident Entity & Relationship Graph"
          subtitle="Backend-verified entities and relationship edges (Observed vs Correlated vs Inferred)"
          icon={Network}
          actions={
            onNavigateTraceback && (
              <SocButton variant="primary" size="sm" onClick={() => onNavigateTraceback(alert)}>
                <Network className="w-3.5 h-3.5" />
                <span>Open Interactive Traceback Canvas</span>
              </SocButton>
            )
          }
        >
          <div className="space-y-4">
            <div className="flex flex-wrap items-center gap-3 text-[11px] p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
              <span className="font-semibold text-[#2D353F]">Edge Semantics:</span>
              <span className="inline-flex items-center gap-1.5 font-mono text-[#555E69]">
                <span className="w-5 h-0.5 bg-[#555E69] inline-block" /> Observed (Direct Telemetry)
              </span>
              <span className="inline-flex items-center gap-1.5 font-mono text-[#B9162D]">
                <span className="w-5 h-0.5 bg-[#E51B36] inline-block" /> Correlated (Rule Match)
              </span>
              <span className="inline-flex items-center gap-1.5 font-mono text-[#555E69]">
                <span className="w-5 border-t-2 border-dashed border-[#555E69] inline-block" /> Inferred (Hypothesis)
              </span>
            </div>

            {entityGraph.nodes?.length > 0 ? (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <h4 className="text-[11px] font-mono uppercase text-[#555E69] font-semibold mb-2">
                    Graph Entities ({entityGraph.nodes.length})
                  </h4>
                  <div className="space-y-1.5 max-h-72 overflow-y-auto">
                    {entityGraph.nodes.map((node) => (
                      <div key={node.id} className="p-2 rounded bg-[#F4F6F8] border border-[#DDE2E7] flex items-center justify-between text-xs">
                        <span className="font-mono font-semibold text-[#2D353F]">{node.label || node.id}</span>
                        <span className="text-[10px] font-mono uppercase px-1.5 py-0.5 rounded bg-[#FFFFFF] border border-[#C7CDD3] text-[#555E69]">
                          {node.entity_type || node.type}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
                <div>
                  <h4 className="text-[11px] font-mono uppercase text-[#555E69] font-semibold mb-2">
                    Verified Edges ({entityGraph.edges?.length || 0})
                  </h4>
                  <div className="space-y-1.5 max-h-72 overflow-y-auto">
                    {(entityGraph.edges || []).map((edge, idx) => {
                      const cls = (edge.relationship_class || edge.classification || 'observed').toLowerCase();
                      return (
                        <div key={edge.id || idx} className="p-2 rounded bg-[#FFFFFF] border border-[#DDE2E7] text-xs flex items-center justify-between gap-2">
                          <span className="font-mono text-[11px] text-[#46515C] truncate">
                            {edge.source} → {edge.target}
                          </span>
                          <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded uppercase font-semibold shrink-0 ${
                            cls === 'correlated'
                              ? 'bg-[#FCE8EC] text-[#B9162D] border border-[#E51B36]/30'
                              : cls === 'inferred'
                              ? 'bg-[#F1F3F5] text-[#555E69] border border-dashed border-[#C7CDD3]'
                              : 'bg-[#F4F6F8] text-[#46515C] border border-[#C7CDD3]'
                          }`}>
                            {cls}: {edge.label || 'linked'}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            ) : (
              <p className="text-xs text-[#555E69]">Open the Interactive Traceback Canvas to inspect the full React Flow node topology.</p>
            )}
          </div>
        </SocCard>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 4: ALERT TRIGGERS                                             */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'triggers' && (
        <SocCard
          title="Detection Rule & Trigger Evidence"
          subtitle={`Rule ${alert.rule_id} • ${supportingEvents.length} triggering event records`}
          icon={Zap}
        >
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 p-3 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
              <div>
                <span className="text-[10px] font-mono uppercase text-[#555E69] block">Rule Identifier</span>
                <span className="font-mono font-bold text-[#2D353F]">{alert.rule_id}</span>
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase text-[#555E69] block">Rule Type / Window</span>
                <span className="font-mono text-[#46515C]">
                  {matchedRule ? `${matchedRule.rule_type} (${matchedRule.time_window_minutes}m)` : 'Correlation Engine Rule'}
                </span>
              </div>
              <div>
                <span className="text-[10px] font-mono uppercase text-[#555E69] block">Rule Status</span>
                <StatusBadge status={matchedRule?.enabled === false ? 'Disabled' : 'Active'} />
              </div>
            </div>
            {matchedRule?.description && (
              <p className="text-xs text-[#555E69]">{matchedRule.description}</p>
            )}
            <div className="overflow-x-auto border border-[#DDE2E7] rounded-md">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                    <th className="py-2 px-3">Event ID</th>
                    <th className="py-2 px-3">Timestamp</th>
                    <th className="py-2 px-3">Event Type</th>
                    <th className="py-2 px-3">Action / Status</th>
                    <th className="py-2 px-3 text-right">Score</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DDE2E7]">
                  {supportingEvents.map((ev) => (
                    <tr key={ev.id} className="hover:bg-[#F1F3F5]">
                      <td className="py-2 px-3 font-mono font-semibold text-[#2D353F]">{ev.id}</td>
                      <td className="py-2 px-3 font-mono text-[#555E69]">{formatTimestamp(ev.timestamp)}</td>
                      <td className="py-2 px-3 font-mono">{ev.event_type}</td>
                      <td className="py-2 px-3 font-mono">{ev.action || ev.status}</td>
                      <td className="py-2 px-3 font-mono text-right font-semibold">{ev.severity_score}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </SocCard>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 5: LOGS                                                       */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'logs' && (
        <SocCard
          title="Incident Scoped Logs"
          subtitle="Filterable normalized & verbatim raw logs linked to this incident"
          icon={FileText}
          actions={
            <div className="flex flex-wrap items-center gap-2">
              <select
                value={logCategory}
                onChange={(e) => setLogCategory(e.target.value)}
                className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2 py-1 text-xs text-[#46515C]"
              >
                <option value="ALL">All Categories</option>
                <option value="AUTHENTICATION">Authentication</option>
                <option value="SYSTEM">System</option>
                <option value="NETWORK">Network</option>
              </select>
              <SocSearchInput
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder="Filter logs..."
                className="w-44"
              />
            </div>
          }
          noPadding
        >
          <div className="divide-y divide-[#DDE2E7]">
            {filteredScopedLogs.length === 0 ? (
              <div className="p-6 text-center text-xs text-[#555E69]">No incident logs match your filter.</div>
            ) : (
              filteredScopedLogs.map((ev) => {
                const isExp = expandedLogId === ev.id;
                return (
                  <div key={ev.id} className="p-3 hover:bg-[#F4F6F8]/60 transition-colors">
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => setExpandedLogId(isExp ? null : ev.id)}
                          className="p-0.5 rounded hover:bg-[#F1F3F5] text-[#555E69]"
                        >
                          {isExp ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                        </button>
                        <span className="font-mono font-bold text-[#2D353F]">{ev.id}</span>
                        <span className="font-mono text-[11px] text-[#555E69]">{formatTimestamp(ev.timestamp)}</span>
                        <span className="px-1.5 py-0.5 rounded bg-[#F1F3F5] border border-[#DDE2E7] font-mono text-[10px]">
                          {ev.category}
                        </span>
                        <span className="font-mono text-[#46515C]">{ev.event_type}</span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-[11px] text-[#555E69]">
                          {ev.user || '—'} @ {ev.host || ev.source_ip || '—'}
                        </span>
                        <SocButton variant="secondary" size="sm" onClick={() => onInspectEvent?.(ev)}>
                          Open Inspector
                        </SocButton>
                      </div>
                    </div>
                    {isExp && (
                      <div className="mt-2.5">
                        <LightTerminalPanel title={`Raw Log (${ev.id})`}>
                          <pre className="whitespace-pre-wrap break-words text-[11px] text-[#46515C]">
                            {ev.raw_log || JSON.stringify(ev, null, 2)}
                          </pre>
                        </LightTerminalPanel>
                      </div>
                    )}
                  </div>
                );
              })
            )}
          </div>
        </SocCard>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 6: METRICS                                                    */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'metrics' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <SocCard title="Incident Event Severity Progression" subtitle="Normalized severity (1.0 - 10.0) across sequence" icon={BarChart3}>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={activitySeries} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                  <defs>
                    <linearGradient id="incidentMetricsSevGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#E51B36" stopOpacity={0.25} />
                      <stop offset="95%" stopColor="#E51B36" stopOpacity={0.02} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" vertical={false} />
                  <XAxis dataKey="time" stroke="#555E69" fontSize={10} tickLine={false} tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }} />
                  <YAxis domain={[0, 10]} stroke="#555E69" fontSize={10} tickLine={false} tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }} />
                  <Tooltip contentStyle={{ backgroundColor: '#FFFFFF', borderColor: '#C7CDD3', fontSize: '11px' }} />
                  <Area type="monotone" dataKey="severity" stroke={SOC_COLORS.crimson} fill="url(#incidentMetricsSevGrad)" strokeWidth={2} activeDot={{ r: 4, fill: SOC_COLORS.crimson, stroke: '#FFFFFF', strokeWidth: 2 }} isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </SocCard>

          <SocCard title="Incident Telemetry Category Mix" subtitle="Auth (Crimson) • System (Green) • Network (Graphite Slate)" icon={BarChart3}>
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categoryCounts} margin={{ top: 14, right: 10, left: -20, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" vertical={false} />
                  <XAxis dataKey="name" stroke="#555E69" fontSize={10} tickLine={false} tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }} />
                  <YAxis stroke="#555E69" fontSize={10} allowDecimals={false} tickLine={false} tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }} />
                  <Tooltip cursor={{ fill: '#F1F3F5' }} contentStyle={{ backgroundColor: '#FFFFFF', borderColor: '#C7CDD3', fontSize: '11px' }} />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]} maxBarSize={48} isAnimationActive={false}>
                    {categoryCounts.map((c, idx) => <Cell key={idx} fill={c.fill} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </SocCard>
        </div>
      )}

      {/* ══════════════════════════════════════════════════════════════════ */}
      {/* TAB 7: TRACES                                                     */}
      {/* ══════════════════════════════════════════════════════════════════ */}
      {detailTab === 'traces' && (
        <SocCard
          title="Incident Attack Traceback Sequence"
          subtitle="Chronological entity hops & direct link to full React Flow Traceback canvas"
          icon={GitCommit}
          actions={
            onNavigateTraceback && (
              <SocButton variant="primary" size="sm" onClick={() => onNavigateTraceback(alert)}>
                <Network className="w-3.5 h-3.5" />
                <span>Launch Full Traceback Canvas</span>
              </SocButton>
            )
          }
        >
          <div className="space-y-2">
            {supportingEvents.map((ev, idx) => (
              <div key={ev.id} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] text-xs">
                <div className="flex items-center gap-2.5">
                  <span className="w-6 h-6 rounded-full bg-[#FFFFFF] border border-[#C7CDD3] font-mono text-[11px] font-bold flex items-center justify-center text-[#2D353F]">
                    {idx + 1}
                  </span>
                  <div>
                    <div className="font-semibold text-[#2D353F]">{(ev.event_type || ev.category).replace(/_/g, ' ')}</div>
                    <div className="font-mono text-[10px] text-[#555E69]">
                      {formatTimestamp(ev.timestamp)} • {ev.source_ip || ev.host || 'origin'} → {ev.dest_host || ev.dest_ip || ev.host || 'target'}
                    </div>
                  </div>
                </div>
                <SocButton variant="secondary" size="sm" onClick={() => onInspectEvent?.(ev)}>
                  Inspect Evidence
                </SocButton>
              </div>
            ))}
          </div>
        </SocCard>
      )}
    </div>
  );
}
