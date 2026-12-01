import React, { useEffect, useMemo, useState } from 'react';
import { BarChart3, Activity, Shield, Zap, RefreshCw } from 'lucide-react';
import {
  ResponsiveContainer, BarChart, Bar, AreaChart, Area, XAxis, YAxis,
  CartesianGrid, Tooltip, Cell, LabelList, ReferenceLine
} from 'recharts';
import { apiClient } from '../api/client';
import { MetricCard, SocCard, StatusBadge, SocButton, SOC_COLORS } from './ui/SocPrimitives';

function VelocityTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  const pt = payload[0]?.payload;
  return (
    <div className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-md shadow-dropdown px-3 py-2 text-xs space-y-1">
      <div className="font-mono font-semibold text-[#2D353F] border-b border-[#DDE2E7] pb-1">
        {label} UTC
      </div>
      <div className="flex items-center justify-between gap-4 font-mono text-[11px]">
        <span className="text-[#16A34A] font-semibold">Events/min</span>
        <span className="font-bold tabular-nums text-[#2D353F]">{pt?.total ?? 0}</span>
      </div>
      <div className="flex items-center justify-between gap-4 font-mono text-[11px]">
        <span className={pt?.flagged > 0 ? 'text-[#E51B36] font-semibold' : 'text-[#555E69]'}>Anomalies</span>
        <span className="font-bold tabular-nums text-[#2D353F]">{pt?.flagged ?? 0}</span>
      </div>
    </div>
  );
}

export default function MetricsView({ stats, events = [], alerts = [], cachedRules = null, cachedDiagnostics = null }) {
  const [rules, setRules] = useState(Array.isArray(cachedRules) ? cachedRules : []);
  const [diagnostics, setDiagnostics] = useState(cachedDiagnostics || null);
  const [loading, setLoading] = useState(false);

  const loadRuleMetrics = async () => {
    setLoading(true);
    try {
      const res = await apiClient.getRules();
      setRules(res.rules || []);
      setDiagnostics(res.diagnostics || null);
    } catch (err) {
      console.error('Failed to fetch rule metrics:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (Array.isArray(cachedRules) && cachedRules.length > 0) {
      setRules(cachedRules);
      if (cachedDiagnostics) setDiagnostics(cachedDiagnostics);
      return;
    }
    loadRuleMetrics();
  }, [cachedRules, cachedDiagnostics, events.length, alerts.length]);

  // Stepped Risk-Zone Bar Chart (1.0 - 10.0) with Reference Threshold Lines at 4.0 and 7.0
  const severityRiskZones = useMemo(() => {
    const zones = [];
    for (let i = 1; i <= 10; i += 1) {
      const fill = i < 4 ? SOC_COLORS.green : i < 7 ? SOC_COLORS.graphite : SOC_COLORS.crimson;
      zones.push({ scoreLabel: `${i}.0`, min: i, max: i + 1, count: 0, fill });
    }
    events.forEach((ev) => {
      const s = Math.max(1, Math.min(10, Math.floor(Number(ev.severity_score ?? 1.0))));
      const target = zones[s - 1];
      if (target) target.count += 1;
    });
    return zones;
  }, [events]);

  // Domain Telemetry Share (Proportional strip + bullet gauges)
  const categoryVolume = useMemo(() => {
    const raw = [
      { name: 'Authentication', count: stats?.category_counts?.AUTHENTICATION || 0, fill: SOC_COLORS.crimson },
      { name: 'System', count: stats?.category_counts?.SYSTEM || 0, fill: SOC_COLORS.green },
      { name: 'Network', count: stats?.category_counts?.NETWORK || 0, fill: SOC_COLORS.graphite },
    ];
    const total = raw.reduce((acc, r) => acc + r.count, 0);
    return raw.map((r) => ({
      ...r,
      pct: total > 0 ? Math.round((r.count / total) * 100) : 0,
    }));
  }, [stats]);

  // Single-Metric Step/Smooth Velocity Line with Anomaly Spike Dots
  const timelineVelocity = useMemo(() => {
    const map = new Map();
    [...events]
      .sort((a, b) => (a.timestamp || '').localeCompare(b.timestamp || ''))
      .forEach((ev) => {
        const key = (ev.timestamp || '').length >= 16 ? ev.timestamp.substring(11, 16) : 'Other';
        if (!map.has(key)) map.set(key, { time: key, total: 0, flagged: 0 });
        const row = map.get(key);
        row.total += 1;
        if ((ev.severity_score ?? 0) >= 7.0 || ev.status === 'failure') {
          row.flagged += 1;
        }
      });
    return Array.from(map.values()).slice(-30);
  }, [events]);

  const summaryCallouts = useMemo(() => {
    const peakRate = timelineVelocity.length
      ? Math.max(...timelineVelocity.map((b) => b.total))
      : 0;
    const meanSeverity = events.length
      ? (events.reduce((acc, e) => acc + Number(e.severity_score ?? 1.0), 0) / events.length).toFixed(2)
      : '0.00';
    const triggeredRuleIds = new Set(alerts.map((a) => a.rule_id).filter(Boolean));
    const enabledList = rules.filter((r) => r.enabled !== false);
    const hitRatio = enabledList.length
      ? Math.round((triggeredRuleIds.size / enabledList.length) * 100)
      : 0;
    return { peakRate, meanSeverity, hitRatio, triggeredCount: triggeredRuleIds.size };
  }, [timelineVelocity, events, alerts, rules]);

  const ruleHitCounts = useMemo(() => {
    const counts = new Map();
    alerts.forEach((a) => {
      if (a.rule_id) counts.set(a.rule_id, (counts.get(a.rule_id) || 0) + 1);
    });
    return counts;
  }, [alerts]);

  const enabledRules = rules.filter((r) => r.enabled !== false).length;

  return (
    <div className="space-y-4 text-[#46515C]">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <MetricCard
          label="Events Ingested"
          value={(stats?.total_events ?? events.length).toLocaleString()}
          icon={Activity}
          accent="graphite"
          progress={events.length > 0 ? 100 : 0}
          subtext={`Peak Rate: ${summaryCallouts.peakRate} / min`}
        />
        <MetricCard
          label="Detection Rules"
          value={`${enabledRules} / ${rules.length}`}
          icon={Shield}
          accent="green"
          progress={rules.length > 0 ? Math.round((enabledRules / rules.length) * 100) : 0}
          subtext={`Active Rule Hit Ratio: ${summaryCallouts.hitRatio}%`}
        />
        <MetricCard
          label="Correlated Alerts"
          value={alerts.length}
          icon={Zap}
          accent={alerts.length > 0 ? 'crimson' : 'green'}
          progress={Math.min(100, alerts.length * 15)}
          subtext={`Mean Severity: ${summaryCallouts.meanSeverity} / 10`}
        />
        <MetricCard
          label="Parser Errors"
          value={stats?.validation_errors ?? 0}
          icon={BarChart3}
          accent={(stats?.validation_errors ?? 0) === 0 ? 'green' : 'crimson'}
          progress={(stats?.validation_errors ?? 0) === 0 ? 100 : 25}
          subtext="Normalization validation status"
        />
      </div>

      {/* Summary Stat Callout Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="bg-[#FFFFFF] border border-[#C7CDD3] border-l-4 border-l-[#475569] rounded-lg px-4 py-2.5 flex items-center justify-between shadow-subtle">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#555E69]">Peak Ingestion Rate</span>
          <span className="font-mono font-bold tabular-nums text-sm text-[#2D353F]">{summaryCallouts.peakRate} events/min</span>
        </div>
        <div className="bg-[#FFFFFF] border border-[#C7CDD3] border-l-4 border-l-[#E51B36] rounded-lg px-4 py-2.5 flex items-center justify-between shadow-subtle">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#555E69]">Mean Event Severity</span>
          <span className="font-mono font-bold tabular-nums text-sm text-[#B9162D]">{summaryCallouts.meanSeverity} / 10.0</span>
        </div>
        <div className="bg-[#FFFFFF] border border-[#C7CDD3] border-l-4 border-l-[#16A34A] rounded-lg px-4 py-2.5 flex items-center justify-between shadow-subtle">
          <span className="text-[11px] font-semibold uppercase tracking-wider text-[#555E69]">Active Rule Hit Ratio</span>
          <span className="font-mono font-bold tabular-nums text-sm text-[#16A34A]">
            {summaryCallouts.hitRatio}% ({summaryCallouts.triggeredCount} rules)
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* 1. Stepped Risk-Zone Bar Chart with Reference Threshold Lines */}
        <SocCard title="Severity Risk Zones (1.0–10.0)" subtitle="Thresholds at 4.0 (Elevated) & 7.0 (Critical)" icon={BarChart3}>
          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityRiskZones} margin={{ top: 18, right: 8, left: -22, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" vertical={false} />
                <XAxis
                  dataKey="scoreLabel"
                  stroke="#555E69"
                  fontSize={9.5}
                  tickLine={false}
                  tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }}
                />
                <YAxis
                  stroke="#555E69"
                  fontSize={10}
                  allowDecimals={false}
                  tickLine={false}
                  tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }}
                />
                <Tooltip
                  cursor={{ fill: '#F1F3F5' }}
                  contentStyle={{ backgroundColor: '#FFFFFF', borderColor: '#C7CDD3', fontSize: '11px' }}
                  formatter={(val) => [`${val} events`, 'Count']}
                />
                <ReferenceLine
                  x="4.0"
                  stroke={SOC_COLORS.graphite}
                  strokeDasharray="4 4"
                  label={{ value: '4.0 Elev', position: 'top', fill: SOC_COLORS.graphite, fontSize: 9 }}
                />
                <ReferenceLine
                  x="7.0"
                  stroke={SOC_COLORS.crimson}
                  strokeDasharray="4 4"
                  label={{ value: '7.0 Crit', position: 'top', fill: SOC_COLORS.crimson, fontSize: 9 }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={26} isAnimationActive={false}>
                  {severityRiskZones.map((entry, idx) => <Cell key={idx} fill={entry.fill} />)}
                  <LabelList
                    dataKey="count"
                    position="top"
                    formatter={(v) => (v > 0 ? v : '')}
                    style={{ fontSize: '9.5px', fontFamily: 'JetBrains Mono, monospace', fontWeight: 700, fill: '#475569' }}
                  />
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </SocCard>

        {/* 2. Domain Telemetry Share -> Segmented Proportional Strip + Bullet Gauges */}
        <SocCard title="Domain Telemetry Share" subtitle="Proportional ingestion breakdown & throughput gauges" icon={Activity}>
          <div className="space-y-4 pt-1">
            {/* 100% Stacked Proportional Strip */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[10px] font-mono text-[#555E69]">
                <span>TELEMETRY MIX (100% NORMALIZED)</span>
                <span>{categoryVolume.reduce((a, b) => a + b.count, 0)} events</span>
              </div>
              <div className="h-5 w-full rounded-md overflow-hidden flex border border-[#C7CDD3] bg-[#F1F3F5]">
                {categoryVolume.map((seg) => (
                  seg.pct > 0 && (
                    <div
                      key={seg.name}
                      style={{ width: `${seg.pct}%`, backgroundColor: seg.fill }}
                      className="h-full flex items-center justify-center text-[10px] font-mono font-bold text-[#FFFFFF] transition-all"
                      title={`${seg.name}: ${seg.count} (${seg.pct}%)`}
                    >
                      {seg.pct >= 14 ? `${seg.pct}%` : ''}
                    </div>
                  )
                ))}
              </div>
            </div>

            {/* Domain Bullet Gauges */}
            <div className="space-y-2.5">
              {categoryVolume.map((dom) => (
                <div key={dom.name} className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-semibold text-[#2D353F] flex items-center gap-1.5">
                      <span className="w-2.5 h-2.5 rounded-sm" style={{ backgroundColor: dom.fill }} />
                      <span>{dom.name}</span>
                    </span>
                    <span className="font-mono tabular-nums font-bold text-xs" style={{ color: dom.fill }}>
                      {dom.count} <span className="text-[10px] font-normal text-[#555E69]">({dom.pct}%)</span>
                    </span>
                  </div>
                  <div className="h-2 w-full rounded-full bg-[#FFFFFF] border border-[#DDE2E7] overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{ width: `${Math.max(4, dom.pct)}%`, backgroundColor: dom.fill }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </SocCard>

        {/* 3. Ingestion Velocity -> Single-Metric Smooth Line + Anomaly Spike Dots */}
        <SocCard title="Ingestion Velocity & Spike Markers" subtitle="Cyber Green throughput with Crimson anomaly markers" icon={Activity}>
          {timelineVelocity.length === 0 ? (
            <div className="h-52 flex items-center justify-center text-xs text-[#555E69]">
              No timestamped telemetry available.
            </div>
          ) : (
            <div className="h-52 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={timelineVelocity} margin={{ top: 12, right: 8, left: -22, bottom: 0 }}>
                  <defs>
                    <linearGradient id="velGreenGrad" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="#16A34A" stopOpacity={0.14} />
                      <stop offset="95%" stopColor="#16A34A" stopOpacity={0} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" vertical={false} />
                  <XAxis
                    dataKey="time"
                    stroke="#555E69"
                    fontSize={10}
                    tickLine={false}
                    tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }}
                  />
                  <YAxis
                    stroke="#555E69"
                    fontSize={10}
                    allowDecimals={false}
                    tickLine={false}
                    tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }}
                  />
                  <Tooltip content={<VelocityTooltip />} />
                  <Area
                    type="monotone"
                    dataKey="total"
                    name="Events/min"
                    stroke={SOC_COLORS.green}
                    fill="url(#velGreenGrad)"
                    strokeWidth={2.2}
                    dot={(props) => {
                      const { cx, cy, payload } = props;
                      if (payload.flagged > 0) {
                        return (
                          <circle
                            key={`dot-${payload.time}`}
                            cx={cx}
                            cy={cy}
                            r={4}
                            fill={SOC_COLORS.crimson}
                            stroke="#FFFFFF"
                            strokeWidth={1.5}
                          />
                        );
                      }
                      return (
                        <circle
                          key={`dot-${payload.time}`}
                          cx={cx}
                          cy={cy}
                          r={2.5}
                          fill={SOC_COLORS.green}
                          stroke="#FFFFFF"
                          strokeWidth={1}
                        />
                      );
                    }}
                    activeDot={{ r: 5, fill: SOC_COLORS.crimson, stroke: '#FFFFFF', strokeWidth: 2 }}
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </SocCard>
      </div>

      <SocCard
        title="Correlation Engine & Rule Diagnostics"
        subtitle="Live detection rule evaluation state and alert hit-rate bars"
        icon={Shield}
        noPadding
        actions={
          <SocButton variant="secondary" size="sm" onClick={loadRuleMetrics} disabled={loading}>
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </SocButton>
        }
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                <th className="py-2 px-4">Rule ID</th>
                <th className="py-2 px-3">Name</th>
                <th className="py-2 px-3">Type</th>
                <th className="py-2 px-3">Window</th>
                <th className="py-2 px-3">Severity</th>
                <th className="py-2 px-3">Alert Hit Share</th>
                <th className="py-2 px-4">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DDE2E7]">
              {rules.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-6 text-center text-[#555E69]">No detection rules returned from backend.</td>
                </tr>
              ) : (
                rules.map((r) => {
                  const hits = ruleHitCounts.get(r.rule_id) || 0;
                  const hitPct = alerts.length > 0 ? Math.round((hits / alerts.length) * 100) : 0;
                  const sevUpper = (r.severity || '').toUpperCase();
                  const barColor = (sevUpper === 'CRITICAL' || hits > 0)
                    ? 'bg-[#E51B36]'
                    : r.enabled !== false
                    ? 'bg-[#16A34A]'
                    : 'bg-[#475569]';
                  return (
                    <tr key={r.rule_id} className="hover:bg-[#F1F3F5]/60">
                      <td className="py-2 px-4 font-mono font-semibold text-[#2D353F]">{r.rule_id}</td>
                      <td className="py-2 px-3 font-medium text-[#46515C]">{r.name}</td>
                      <td className="py-2 px-3 font-mono text-[11px] text-[#555E69]">{r.rule_type}</td>
                      <td className="py-2 px-3 font-mono text-[11px] tabular-nums">{r.time_window_minutes}m</td>
                      <td className="py-2 px-3 font-mono text-[11px]">{r.severity}</td>
                      <td className="py-2 px-3 min-w-[150px]">
                        <div className="flex items-center gap-2">
                          <div className="flex-1 h-2 rounded-full bg-[#F1F3F5] overflow-hidden border border-[#DDE2E7]">
                            <div
                              className={`h-full rounded-full ${barColor}`}
                              style={{ width: `${hits > 0 ? Math.max(10, hitPct) : 4}%` }}
                            />
                          </div>
                          <span className="font-mono text-[10px] tabular-nums text-[#555E69] w-14 text-right">
                            {hits} ({hitPct}%)
                          </span>
                        </div>
                      </td>
                      <td className="py-2 px-4">
                        <StatusBadge status={r.enabled !== false ? 'Active' : 'Disabled'} />
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        {diagnostics && Object.keys(diagnostics).length > 0 && (
          <div className="px-4 py-2.5 bg-[#F4F6F8] border-t border-[#DDE2E7] font-mono text-[11px] text-[#555E69]">
            Last correlation diagnostics: {JSON.stringify(diagnostics)}
          </div>
        )}
      </SocCard>
    </div>
  );
}
