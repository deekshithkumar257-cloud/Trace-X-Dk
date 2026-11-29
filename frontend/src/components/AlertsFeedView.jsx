import React, { useMemo, useState } from 'react';
import { Bell, ArrowRight, Eye, Network } from 'lucide-react';
import {
  SocCard, SeverityBadge, PriorityBadge, ConfidenceBadge,
  StatusBadge, SocButton, SocSearchInput, SocEmptyState
} from './ui/SocPrimitives';

export default function AlertsFeedView({
  alerts = [],
  onOpenIncident,
  onSelectAlert,
  onNavigateTraceback,
}) {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const filtered = useMemo(() => {
    return alerts.filter((a) => {
      if (severityFilter !== 'ALL' && (a.severity || '').toUpperCase() !== severityFilter) return false;
      if (statusFilter !== 'ALL' && (a.status || 'New').toUpperCase() !== statusFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          (a.id || '').toLowerCase().includes(q) ||
          (a.title || '').toLowerCase().includes(q) ||
          (a.rule_id || '').toLowerCase().includes(q) ||
          (a.primary_user || '').toLowerCase().includes(q) ||
          (a.primary_ip || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [alerts, severityFilter, statusFilter, search]);

  return (
    <div className="space-y-4 text-[#46515C]">
      <SocCard
        title="Security Alerts Queue"
        subtitle="Filterable alerts table with separated Severity, Confidence, and Priority ratings"
        icon={Bell}
        noPadding
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#46515C]"
              aria-label="Filter alerts by severity"
            >
              <option value="ALL">All Severities</option>
              <option value="CRITICAL">Critical</option>
              <option value="HIGH">High</option>
              <option value="MEDIUM">Medium</option>
              <option value="LOW">Low</option>
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#46515C]"
              aria-label="Filter alerts by workflow status"
            >
              <option value="ALL">All Statuses</option>
              <option value="NEW">New</option>
              <option value="TRIAGED">Triaged</option>
              <option value="INVESTIGATING">Investigating</option>
              <option value="RESOLVED">Resolved</option>
              <option value="CLOSED">Closed</option>
            </select>
            <SocSearchInput
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search ID, rule, user, IP..."
              className="w-48"
            />
          </div>
        }
      >
        {filtered.length === 0 ? (
          <div className="p-8">
            <SocEmptyState
              icon={Bell}
              title="No Alerts Match Current Filters"
              description="Adjust severity/status filters or ingest telemetry to trigger detection alerts."
            />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                  <th className="py-2.5 px-4">Alert ID &amp; Title</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Confidence</th>
                  <th className="py-2.5 px-3">Priority</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Primary Entity</th>
                  <th className="py-2.5 px-3">Evidence</th>
                  <th className="py-2.5 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#DDE2E7]">
                {filtered.map((al) => (
                  <tr key={al.id} className="hover:bg-[#F1F3F5]/70 transition-colors">
                    <td className="py-2.5 px-4 max-w-[280px]">
                      <div className="font-semibold text-[#2D353F] truncate">{al.title}</div>
                      <div className="font-mono text-[10px] text-[#555E69]">{al.id} • {al.rule_id}</div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <SeverityBadge severity={al.severity} score={al.severity_score ?? al.risk_score} />
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <ConfidenceBadge confidence={al.confidence} score={al.confidence_score} />
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <PriorityBadge priority={al.priority} score={al.priority_score} />
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <StatusBadge status={al.status || 'New'} />
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                      {al.primary_user || al.primary_host || al.primary_ip || '—'}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-[#555E69] whitespace-nowrap">
                      {al.supporting_event_ids?.length || 0} events
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        <SocButton variant="secondary" size="sm" onClick={() => onSelectAlert?.(al)} title="Quick Modal">
                          <Eye className="w-3 h-3" />
                        </SocButton>
                        <SocButton variant="secondary" size="sm" onClick={() => onNavigateTraceback?.(al)} title="Traceback">
                          <Network className="w-3 h-3" />
                        </SocButton>
                        <SocButton variant="primary" size="sm" onClick={() => onOpenIncident?.(al)}>
                          <span>Incident</span>
                          <ArrowRight className="w-3 h-3" />
                        </SocButton>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </SocCard>
    </div>
  );
}
