import React, { useMemo, useState } from 'react';
import {
  ShieldAlert, AlertTriangle, CheckCircle2, Terminal, Shield,
  Upload, Zap, ArrowRight, Activity, FolderKanban, PieChart as PieChartIcon,
  Clock, Server, Crosshair, RefreshCw
} from 'lucide-react';
import {
  ResponsiveContainer, ComposedChart, BarChart, Bar, Line, XAxis, YAxis,
  Tooltip, Cell, CartesianGrid, PieChart, Pie, Sector, LabelList
} from 'recharts';
import {
  MetricCard, SocCard, SeverityBadge, StatusBadge, SocButton, SOC_COLORS
} from './ui/SocPrimitives';

const renderActiveShape = (props) => {
  const { cx, cy, innerRadius, outerRadius, startAngle, endAngle, fill, cornerRadius } = props;
  return (
    <g>
      <Sector
        cx={cx}
        cy={cy}
        innerRadius={innerRadius - 2}
        outerRadius={outerRadius + 5}
        startAngle={startAngle}
        endAngle={endAngle}
        cornerRadius={cornerRadius || 5}
        fill={fill}
        stroke="#FFFFFF"
        strokeWidth={2}
        style={{ cursor: 'pointer' }}
      />
      <Sector
        cx={cx}
        cy={cy}
        startAngle={startAngle}
        endAngle={endAngle}
        innerRadius={outerRadius + 8}
        outerRadius={outerRadius + 10}
        cornerRadius={2}
        fill={fill}
        opacity={0.75}
      />
    </g>
  );
};

function ActivityComboTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-md shadow-dropdown px-3 py-2 text-xs space-y-1">
      <div className="font-mono font-semibold text-[#2D353F] border-b border-[#DDE2E7] pb-1">
        {label} UTC
      </div>
      {payload.map((entry) => (
        <div key={entry.dataKey} className="flex items-center justify-between gap-4 font-mono text-[11px]">
          <span className="flex items-center gap-1.5 text-[#46515C]">
            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: entry.color }} />
            <span>{entry.name}</span>
          </span>
          <span className="font-bold tabular-nums text-[#2D353F]">
            {entry.dataKey === 'peakSeverity' ? `${entry.value}/10` : entry.value}
          </span>
        </div>
      ))}
    </div>
  );
}

export default function Dashboard({
  stats,
  events = [],
  alerts = [],
  cases = [],
  rulesCount = 0,
  apiHealthy = true,
  isLoadingDemo = false,
  loadingDemo = false,
  onSelectAlert,
  onOpenIncident,
  onInspectEvent,
  onNavigateTab,
  onOpenUpload,
  onLoadDemoData,
  onLoadScenario,
}) {
  const demoBusy = Boolean(isLoadingDemo || loadingDemo);
  const hasData = (events && events.length > 0) || (stats && stats.total_events > 0);
  const [activeSeverityIndex, setActiveSeverityIndex] = useState(null);
  const [hoveredSeverityIndex, setHoveredSeverityIndex] = useState(null);

  // Real metrics derived strictly from backend data
  const totalEventsAnalysed = hasData ? (stats?.total_records ?? stats?.total_events ?? events.length) : 0;
  const suspiciousEvents = useMemo(() => {
    if (!events || events.length === 0) return [];
    return events
      .filter((e) => (e.severity_score && e.severity_score >= 4.0) || e.status === 'failure' || (e.action || '').toLowerCase().includes('fail'))
      .slice(0, 8);
  }, [events]);
  const totalAlertsCount = hasData ? (stats?.detection_alerts ?? suspiciousEvents.length) : 0;
  const correlatedAlertsCount = hasData ? (stats?.correlated_alerts ?? stats?.total_alerts ?? alerts.length) : 0;
  const openInvestigationsCount = useMemo(() => {
    const openCases = (cases || []).filter((c) => !['resolved', 'closed', 'false positive'].includes((c.status || '').toLowerCase())).length;
    const openAlerts = (alerts || []).filter((a) => !['resolved', 'closed'].includes((a.status || 'new').toLowerCase())).length;
    return openCases > 0 ? openCases : openAlerts;
  }, [cases, alerts]);
  const criticalAlertsCount = useMemo(() => {
    if (!hasData) return 0;
    const fromStats = stats?.severity_distribution?.Critical;
    if (typeof fromStats === 'number') return fromStats;
    return (alerts || []).filter((a) => (a.severity || '').toLowerCase() === 'critical').length;
  }, [hasData, stats, alerts]);
  const validationErrors = hasData ? (stats?.validation_errors ?? 0) : 0;

  // 1. Security Activity Timeline (Stacked Bar + Peak Severity Trend Line ComboChart)
  const timelineBuckets = useMemo(() => {
    if (!events || events.length === 0) return [];
    const map = new Map();
    const sorted = [...events].sort((a, b) => (a.timestamp || '').localeCompare(b.timestamp || ''));
    sorted.forEach((ev) => {
      const ts = ev.timestamp || '';
      const bucket = ts.length >= 16 ? `${ts.substring(11, 16)}` : (ts || 'Unknown');
      if (!map.has(bucket)) {
        map.set(bucket, { time: bucket, auth: 0, system: 0, network: 0, peakSeverity: 0 });
      }
      const row = map.get(bucket);
      const cat = (ev.category || '').toUpperCase();
      if (cat.includes('AUTH')) row.auth += 1;
      else if (cat.includes('SYS')) row.system += 1;
      else row.network += 1;
      row.peakSeverity = Math.max(row.peakSeverity, Number(ev.severity_score ?? 1.0));
    });
    return Array.from(map.values()).slice(-24);
  }, [events]);

  // 2. Event-Source Distribution (Horizontal Ranked Bar Chart, 3-color differentiation)
  const categoryData = useMemo(() => {
    const raw = [
      {
        name: 'Authentication',
        count: hasData ? (stats?.category_counts?.AUTHENTICATION || 0) : 0,
        color: SOC_COLORS.crimson,
      },
      {
        name: 'System',
        count: hasData ? (stats?.category_counts?.SYSTEM || 0) : 0,
        color: SOC_COLORS.green,
      },
      {
        name: 'Network',
        count: hasData ? (stats?.category_counts?.NETWORK || 0) : 0,
        color: SOC_COLORS.graphite,
      },
    ];
    const total = raw.reduce((s, r) => s + r.count, 0);
    return raw
      .map((item) => ({
        ...item,
        pct: total > 0 ? Math.round((item.count / total) * 100) : 0,
        labelText: `${item.count} (${total > 0 ? Math.round((item.count / total) * 100) : 0}%)`,
      }))
      .sort((a, b) => b.count - a.count);
  }, [stats, hasData]);

  // 3. Alert Severity & Baseline Breakdown Donut (Guaranteed Cyber Green Slice + Zero Pitch Black)
  const baselineEventsCount = useMemo(() => {
    return (events || []).filter((e) => Number(e.severity_score ?? 1.0) < 4.0 && e.status !== 'failure').length;
  }, [events]);

  const severityData = useMemo(() => {
    const counts = stats?.severity_distribution || { Critical: 0, High: 0, Medium: 0, Low: 0 };
    const lowCount = hasData ? (counts.Low || 0) : 0;
    const greenValue = lowCount > 0 ? lowCount : (hasData ? baselineEventsCount : 0);
    const greenLabel = lowCount > 0 ? 'Low' : 'Baseline';
    return [
      { name: 'Critical', count: hasData ? (counts.Critical || 0) : 0, color: SOC_COLORS.crimson },
      { name: 'High', count: hasData ? (counts.High || 0) : 0, color: SOC_COLORS.coralCrimson },
      { name: 'Medium', count: hasData ? (counts.Medium || 0) : 0, color: SOC_COLORS.graphite },
      { name: greenLabel, count: greenValue, color: SOC_COLORS.green },
    ];
  }, [stats, hasData, baselineEventsCount]);

  const totalDonutCount = useMemo(() => severityData.reduce((acc, c) => acc + (c.count || 0), 0), [severityData]);
  const activeIndexToDisplay = hoveredSeverityIndex !== null ? hoveredSeverityIndex : activeSeverityIndex;
  const activeSeverityItem = activeIndexToDisplay !== null ? severityData[activeIndexToDisplay] : null;
  const activePercentage = activeSeverityItem && totalDonutCount > 0
    ? Math.round((activeSeverityItem.count / totalDonutCount) * 100)
    : 0;

  const flaggedRatio = totalEventsAnalysed > 0 ? Math.round((totalAlertsCount / totalEventsAnalysed) * 100) : 0;
  const openCasesRatio = (cases?.length || 0) > 0 ? Math.round((openInvestigationsCount / cases.length) * 100) : 0;
  const criticalRatio = correlatedAlertsCount > 0 ? Math.round((criticalAlertsCount / correlatedAlertsCount) * 100) : 0;

  return (
    <div className="space-y-4 text-[#46515C]">
      {/* TOP METRIC ROW (5 Executive KPI Infographic Cards) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        <MetricCard
          label="Total Events Analysed"
          value={totalEventsAnalysed.toLocaleString()}
          unit="events"
          subtext="Normalized SQLite telemetry"
          icon={Terminal}
          accent="graphite"
          progress={hasData ? 100 : 0}
          onClick={hasData ? () => onNavigateTab('scatter') : undefined}
        />
        <MetricCard
          label="Total Alerts"
          value={totalAlertsCount.toLocaleString()}
          unit="triggers"
          subtext={`${flaggedRatio}% of ingested stream`}
          icon={AlertTriangle}
          accent={totalAlertsCount > 0 ? 'crimson' : 'green'}
          progress={flaggedRatio}
          onClick={hasData ? () => onNavigateTab('alerts_feed') : undefined}
        />
        <MetricCard
          label="Correlated Alerts"
          value={correlatedAlertsCount.toLocaleString()}
          unit="clusters"
          subtext="Multi-event incident leads"
          icon={ShieldAlert}
          accent={correlatedAlertsCount > 0 ? 'crimson' : 'green'}
          progress={correlatedAlertsCount > 0 ? Math.min(100, correlatedAlertsCount * 15) : 0}
          onClick={hasData ? () => onNavigateTab('alerts') : undefined}
        />
        <MetricCard
          label="Open Investigations"
          value={openInvestigationsCount.toLocaleString()}
          unit="active"
          subtext={`${(cases || []).length} total tracked cases`}
          icon={FolderKanban}
          accent="green"
          progress={openCasesRatio}
          onClick={() => onNavigateTab('cases')}
        />
        <MetricCard
          label="Critical Alerts"
          value={criticalAlertsCount.toLocaleString()}
          unit="priority"
          subtext={validationErrors === 0 ? 'Parser integrity clean' : `${validationErrors} parser warnings`}
          icon={Crosshair}
          accent={criticalAlertsCount > 0 ? 'crimson' : 'green'}
          progress={criticalRatio}
          onClick={hasData && alerts.length > 0 ? () => (onOpenIncident ? onOpenIncident(alerts[0]) : onNavigateTab('incidents')) : undefined}
        />
      </div>

      {/* EMPTY STATE vs ACTIVE TELEMETRY WORKSPACE */}
      {!hasData ? (
        <SocCard className="max-w-3xl mx-auto my-6">
          <div className="py-6 px-4 text-center space-y-5">
            <div className="w-12 h-12 mx-auto rounded-lg bg-[#FCE8EC] border border-[#E51B36]/30 flex items-center justify-center">
              <Upload className="w-6 h-6 text-[#E51B36]" />
            </div>
            <div className="space-y-1.5 max-w-lg mx-auto">
              <h2 className="text-lg font-bold text-[#2D353F]">Start a Security Investigation</h2>
              <p className="text-xs text-[#555E69] leading-relaxed">
                Upload a CSV or JSON telemetry log file to normalize records, execute multi-stage correlation rules, and reconstruct entity traceback graphs.
              </p>
            </div>
            <div className="flex flex-col sm:flex-row items-center justify-center gap-2.5">
              <SocButton variant="primary" size="lg" onClick={onOpenUpload} disabled={demoBusy}>
                <Upload className="w-4 h-4" />
                <span>Upload Log File</span>
              </SocButton>
              <SocButton
                type="button"
                variant="secondary"
                size="lg"
                disabled={demoBusy}
                onClick={() => (onLoadDemoData ? onLoadDemoData('canonical') : onLoadScenario && onLoadScenario('canonical'))}
                data-testid="load-demo-data-btn"
              >
                {demoBusy ? (
                  <RefreshCw className="w-4 h-4 text-[#E51B36] animate-spin" />
                ) : (
                  <Zap className="w-4 h-4 text-[#E51B36]" />
                )}
                <span>{demoBusy ? 'Loading Demo...' : 'Load Demo Data'}</span>
              </SocButton>
            </div>
            <div className="pt-5 border-t border-[#DDE2E7] grid grid-cols-1 sm:grid-cols-3 gap-3 text-left">
              <div className="p-3 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                <span className="text-[10px] font-mono font-bold text-[#475569] block mb-1">01. INGEST &amp; NORMALIZE</span>
                <p className="text-[11px] text-[#555E69]">Multi-source CSV and JSON authentication, system, and network telemetry.</p>
              </div>
              <div className="p-3 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                <span className="text-[10px] font-mono font-bold text-[#B9162D] block mb-1">02. CORRELATE LEADS</span>
                <p className="text-[11px] text-[#555E69]">Sliding-window detection of brute force, credential reuse, and lateral pivots.</p>
              </div>
              <div className="p-3 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                <span className="text-[10px] font-mono font-bold text-[#16A34A] block mb-1">03. TRACE &amp; INSPECT</span>
                <p className="text-[11px] text-[#555E69]">Evidence-backed traceback graphs, timelines, and verbatim raw log inspection.</p>
              </div>
            </div>
          </div>
        </SocCard>
      ) : (
        <>
          {/* DISTINCT CHARTS ROW: Stacked Combo Chart + Horizontal Ranked Bars + Ring Donut */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* 1. Security Activity Timeline -> Stacked Bar + Dashed Severity Trend ComboChart */}
            <SocCard
              className="lg:col-span-5"
              title="Security Activity Timeline"
              subtitle="Stacked domain volume with peak risk trend line"
              icon={Activity}
              actions={
                <SocButton variant="subtle" size="sm" onClick={() => onNavigateTab('timeline')}>
                  <span>Timeline</span>
                  <ArrowRight className="w-3 h-3" />
                </SocButton>
              }
            >
              {timelineBuckets.length === 0 ? (
                <div className="h-48 flex items-center justify-center text-xs text-[#555E69]">
                  No timestamped activity available.
                </div>
              ) : (
                <>
                  <div className="h-44 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <ComposedChart data={timelineBuckets} margin={{ top: 10, right: 6, left: -22, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" vertical={false} />
                        <XAxis
                          dataKey="time"
                          stroke="#555E69"
                          fontSize={10}
                          tickLine={false}
                          tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }}
                        />
                        <YAxis
                          yAxisId="vol"
                          stroke="#555E69"
                          fontSize={10}
                          tickLine={false}
                          allowDecimals={false}
                          tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#555E69' }}
                        />
                        <YAxis
                          yAxisId="sev"
                          orientation="right"
                          domain={[0, 10]}
                          hide
                        />
                        <Tooltip content={<ActivityComboTooltip />} cursor={{ fill: '#F1F3F5' }} />
                        <Bar yAxisId="vol" dataKey="auth" name="Authentication" stackId="a" fill={SOC_COLORS.crimson} barSize={20} isAnimationActive={false} />
                        <Bar yAxisId="vol" dataKey="system" name="System" stackId="a" fill={SOC_COLORS.green} barSize={20} isAnimationActive={false} />
                        <Bar yAxisId="vol" dataKey="network" name="Network" stackId="a" fill={SOC_COLORS.graphite} barSize={20} radius={[4, 4, 0, 0]} isAnimationActive={false} />
                        <Line
                          yAxisId="sev"
                          type="monotone"
                          dataKey="peakSeverity"
                          name="Peak Severity"
                          stroke={SOC_COLORS.deepCrimson}
                          strokeWidth={2}
                          strokeDasharray="4 4"
                          dot={{ r: 2.5, fill: SOC_COLORS.deepCrimson, stroke: '#FFFFFF', strokeWidth: 1.5 }}
                          activeDot={{ r: 4.5, fill: SOC_COLORS.crimson, stroke: '#FFFFFF', strokeWidth: 2 }}
                          isAnimationActive={false}
                        />
                      </ComposedChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="flex flex-wrap items-center gap-3 mt-2 pt-2 border-t border-[#DDE2E7] text-[10.5px] font-mono">
                    <span className="inline-flex items-center gap-1.5 text-[#46515C]">
                      <span className="w-2.5 h-2.5 rounded-sm bg-[#E51B36]" />
                      <span>Auth</span>
                    </span>
                    <span className="inline-flex items-center gap-1.5 text-[#46515C]">
                      <span className="w-2.5 h-2.5 rounded-sm bg-[#16A34A]" />
                      <span>System</span>
                    </span>
                    <span className="inline-flex items-center gap-1.5 text-[#46515C]">
                      <span className="w-2.5 h-2.5 rounded-sm bg-[#475569]" />
                      <span>Network</span>
                    </span>
                    <span className="inline-flex items-center gap-1.5 text-[#B9162D] ml-auto">
                      <span className="w-4 border-t-2 border-dashed border-[#B9162D]" />
                      <span>Risk Trend</span>
                    </span>
                  </div>
                </>
              )}
            </SocCard>

            {/* 2. Event-Source Distribution -> Horizontal Ranked Bar Chart */}
            <SocCard
              className="lg:col-span-3"
              title="Event-Source Distribution"
              subtitle="Ranked telemetry domain share"
              icon={Server}
            >
              <div className="h-44 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={categoryData}
                    layout="vertical"
                    margin={{ top: 6, right: 54, left: 4, bottom: 6 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="#DDE2E7" horizontal={false} />
                    <XAxis type="number" hide domain={[0, (max) => Math.max(max, 1)]} />
                    <YAxis
                      type="category"
                      dataKey="name"
                      width={102}
                      stroke="#555E69"
                      fontSize={10}
                      tickLine={false}
                      axisLine={false}
                      tick={{ fontFamily: 'JetBrains Mono, monospace', fill: '#2D353F', fontWeight: 600 }}
                    />
                    <Tooltip
                      cursor={{ fill: '#F1F3F5', opacity: 0.6 }}
                      contentStyle={{ backgroundColor: '#FFFFFF', borderColor: '#C7CDD3', borderRadius: '6px', fontSize: '11px', color: '#46515C' }}
                      formatter={(val) => [`${val} events`, 'Volume']}
                    />
                    <Bar
                      dataKey="count"
                      barSize={16}
                      radius={[0, 6, 6, 0]}
                      background={{ fill: '#F1F3F5', radius: [0, 6, 6, 0] }}
                      isAnimationActive={false}
                    >
                      {categoryData.map((entry, index) => (
                        <Cell key={`cat-h-${index}`} fill={entry.color} />
                      ))}
                      <LabelList
                        dataKey="labelText"
                        position="right"
                        style={{ fontSize: '10px', fontFamily: 'JetBrains Mono, monospace', fontWeight: 700, fill: '#475569' }}
                      />
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div className="grid grid-cols-3 gap-1.5 mt-2 pt-2 border-t border-[#DDE2E7] text-center">
                {categoryData.map((c) => (
                  <div key={c.name} className="px-0.5 py-1 bg-[#F4F6F8] rounded border border-[#DDE2E7]">
                    <span className="text-[9px] text-[#555E69] block">{c.name}</span>
                    <span className="text-xs font-bold font-mono tabular-nums" style={{ color: c.color }}>{c.count}</span>
                  </div>
                ))}
              </div>
            </SocCard>

            {/* 3. Alert Severity & Baseline Breakdown -> Ring Donut (Guaranteed Red, Green, Slate) */}
            <SocCard
              className="lg:col-span-4"
              title="Alert Severity & Baseline Mix"
              subtitle="Alerts + baseline telemetry (Crimson, Green, Slate)"
              icon={PieChartIcon}
            >
              <div className="grid grid-cols-1 sm:grid-cols-12 gap-2 items-center">
                <div className="sm:col-span-7 relative h-44 w-full flex items-center justify-center">
                  {totalDonutCount > 0 ? (
                    <>
                      <ResponsiveContainer width="100%" height="100%">
                        <PieChart>
                          <Pie
                            data={severityData}
                            dataKey="count"
                            nameKey="name"
                            cx="50%"
                            cy="50%"
                            innerRadius="64%"
                            outerRadius="86%"
                            paddingAngle={4}
                            cornerRadius={5}
                            stroke="#FFFFFF"
                            strokeWidth={2}
                            activeIndex={activeIndexToDisplay !== null ? activeIndexToDisplay : undefined}
                            activeShape={renderActiveShape}
                            isAnimationActive={false}
                            onMouseEnter={(_, index) => setHoveredSeverityIndex(index)}
                            onMouseLeave={() => setHoveredSeverityIndex(null)}
                            onClick={(_, index) => setActiveSeverityIndex((prev) => (prev === index ? null : index))}
                            cursor="pointer"
                          >
                            {severityData.map((entry, index) => (
                              <Cell
                                key={`sev-pie-${index}`}
                                fill={entry.color}
                                opacity={activeIndexToDisplay === null || activeIndexToDisplay === index ? 1 : 0.35}
                              />
                            ))}
                          </Pie>
                        </PieChart>
                      </ResponsiveContainer>
                      <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none text-center select-none">
                        <span
                          className="text-[9.5px] font-mono uppercase font-semibold"
                          style={{ color: activeSeverityItem ? activeSeverityItem.color : '#555E69' }}
                        >
                          {activeSeverityItem ? activeSeverityItem.name : 'Total Alerts'}
                        </span>
                        <span
                          className="text-xl font-bold font-mono tabular-nums"
                          style={{ color: activeSeverityItem ? activeSeverityItem.color : '#2D353F' }}
                        >
                          {activeSeverityItem ? activeSeverityItem.count : correlatedAlertsCount}
                        </span>
                        <span className="text-[9.5px] text-[#555E69] font-mono">
                          {activeSeverityItem ? `${activePercentage}% share` : `${baselineEventsCount} baseline`}
                        </span>
                      </div>
                    </>
                  ) : (
                    <div className="flex flex-col items-center justify-center text-center space-y-1 text-[#555E69]">
                      <CheckCircle2 className="w-7 h-7 text-[#16A34A]" />
                      <span className="text-xs font-semibold text-[#2D353F]">Zero Alerts</span>
                    </div>
                  )}
                </div>

                {/* Structured Side Legend Table */}
                <div className="sm:col-span-5 space-y-1.5">
                  {severityData.map((s, idx) => {
                    const isSelected = activeIndexToDisplay === idx;
                    const pct = totalDonutCount > 0 ? Math.round((s.count / totalDonutCount) * 100) : 0;
                    return (
                      <button
                        key={s.name}
                        type="button"
                        onMouseEnter={() => setHoveredSeverityIndex(idx)}
                        onMouseLeave={() => setHoveredSeverityIndex(null)}
                        onClick={() => setActiveSeverityIndex((prev) => (prev === idx ? null : idx))}
                        className={`w-full px-2 py-1.5 rounded border text-left transition flex items-center justify-between gap-1.5 ${isSelected ? 'bg-[#FFFFFF] ring-1 ring-[#E51B36]' : 'bg-[#F4F6F8] hover:bg-[#FFFFFF]'
                          }`}
                        style={{ borderColor: isSelected ? s.color : '#DDE2E7' }}
                      >
                        <span className="text-[10.5px] text-[#46515C] font-medium flex items-center gap-1.5 truncate">
                          <span className="w-2 h-2 rounded-full shrink-0" style={{ backgroundColor: s.color }} />
                          <span className="truncate">{s.name}</span>
                        </span>
                        <span className="font-mono tabular-nums text-[10.5px] font-bold shrink-0" style={{ color: s.color }}>
                          {s.count} <span className="text-[9px] font-normal text-[#555E69]">({pct}%)</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </div>
            </SocCard>
          </div>

          {/* CORRELATION ACTIVITY, RECENT INVESTIGATIONS & TELEMETRY HEALTH */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Recent Investigations / Correlated Alerts */}
            <SocCard
              className="lg:col-span-7"
              title="Recent Investigations & Correlation Activity"
              subtitle="Correlated multi-event clusters requiring analyst verification"
              icon={ShieldAlert}
              noPadding
              actions={
                <SocButton variant="subtle" size="sm" onClick={() => onNavigateTab('alerts')}>
                  <span>All Correlated Alerts</span>
                  <ArrowRight className="w-3 h-3" />
                </SocButton>
              }
            >
              {alerts.length === 0 ? (
                <div className="p-6 text-center text-xs text-[#555E69]">
                  No correlated alerts generated for the current dataset.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead>
                      <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                        <th className="py-2 px-3.5 font-semibold">Incident</th>
                        <th className="py-2 px-3 font-semibold">Severity</th>
                        <th className="py-2 px-3 font-semibold">Status</th>
                        <th className="py-2 px-3 font-semibold">Entity</th>
                        <th className="py-2 px-3.5 font-semibold text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#DDE2E7]">
                      {alerts.slice(0, 5).map((al) => (
                        <tr key={al.id} className="hover:bg-[#F1F3F5]/70 transition-colors">
                          <td className="py-2 px-3.5 max-w-[260px]">
                            <div className="font-semibold text-[#2D353F] truncate">{al.title}</div>
                            <div className="font-mono text-[10px] text-[#555E69]">{al.id} • {al.supporting_event_ids?.length || 0} events</div>
                          </td>
                          <td className="py-2 px-3 whitespace-nowrap">
                            <SeverityBadge severity={al.severity} score={al.severity_score ?? al.risk_score} />
                          </td>
                          <td className="py-2 px-3 whitespace-nowrap">
                            <StatusBadge status={al.status || 'New'} />
                          </td>
                          <td className="py-2 px-3 font-mono text-[11px] text-[#46515C] whitespace-nowrap">
                            {al.primary_user || al.primary_host || al.primary_ip || '—'}
                          </td>
                          <td className="py-2 px-3.5 text-right whitespace-nowrap">
                            <SocButton
                              variant="secondary"
                              size="sm"
                              onClick={() => (onOpenIncident ? onOpenIncident(al) : onSelectAlert?.(al))}
                            >
                              <span>Investigate</span>
                              <ArrowRight className="w-3 h-3 text-[#E51B36]" />
                            </SocButton>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </SocCard>

            {/* System & Telemetry Health + Recent Cases */}
            <div className="lg:col-span-5 space-y-4">
              <SocCard
                title="System & Telemetry Health"
                subtitle="Ingestion integrity & correlation engine status"
                icon={Shield}
                actions={
                  <SocButton variant="subtle" size="sm" onClick={() => onNavigateTab('settings')}>
                    <span>Rules &amp; Health</span>
                  </SocButton>
                }
              >
                <div className="grid grid-cols-2 gap-2.5 text-xs">
                  <div className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                    <span className="text-[10px] uppercase font-mono text-[#555E69] block">API Status</span>
                    <span className={`font-mono font-bold flex items-center gap-1.5 mt-0.5 ${apiHealthy ? 'text-[#16A34A]' : 'text-[#B9162D]'}`}>
                      <span className={`w-2 h-2 rounded-full ${apiHealthy ? 'bg-[#16A34A]' : 'bg-[#E51B36]'}`} />
                      {apiHealthy ? 'Operational' : 'Unreachable'}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                    <span className="text-[10px] uppercase font-mono text-[#555E69] block">Parser Integrity</span>
                    <span className={`font-mono font-bold mt-0.5 block ${validationErrors === 0 ? 'text-[#16A34A]' : 'text-[#B9162D]'}`}>
                      {validationErrors === 0 ? '0 Errors (Clean)' : `${validationErrors} Errors`}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                    <span className="text-[10px] uppercase font-mono text-[#555E69] block">Active Rules</span>
                    <span className="font-mono font-bold text-[#2D353F] mt-0.5 block">
                      {rulesCount > 0 ? `${rulesCount} Loaded` : 'Engine Ready'}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-md bg-[#F4F6F8] border border-[#DDE2E7]">
                    <span className="text-[10px] uppercase font-mono text-[#555E69] block">Tracked Cases</span>
                    <span className="font-mono font-bold text-[#2D353F] mt-0.5 block">
                      {(cases || []).length} Cases ({openInvestigationsCount} Open)
                    </span>
                  </div>
                </div>
              </SocCard>

              <SocCard
                title="Recent Cases"
                subtitle="Latest analyst investigation records"
                icon={FolderKanban}
                actions={
                  <SocButton variant="subtle" size="sm" onClick={() => onNavigateTab('cases')}>
                    <span>Cases</span>
                    <ArrowRight className="w-3 h-3" />
                  </SocButton>
                }
              >
                {(!cases || cases.length === 0) ? (
                  <p className="text-xs text-[#555E69]">No investigation cases recorded yet.</p>
                ) : (
                  <div className="space-y-2">
                    {cases.slice(0, 3).map((c) => (
                      <div
                        key={c.id}
                        onClick={() => onNavigateTab('cases')}
                        className="p-2.5 rounded-md bg-[#F4F6F8] hover:bg-[#F1F3F5] border border-[#DDE2E7] cursor-pointer flex items-center justify-between gap-2 transition"
                      >
                        <div className="min-w-0">
                          <div className="text-xs font-semibold text-[#2D353F] truncate">{c.title}</div>
                          <div className="text-[10px] font-mono text-[#555E69]">{c.id} • {c.assigned_to}</div>
                        </div>
                        <StatusBadge status={c.status} />
                      </div>
                    ))}
                  </div>
                )}
              </SocCard>
            </div>
          </div>

          {/* RECENT SECURITY EVENTS TABLE */}
          <SocCard
            title="Recent Security Events"
            subtitle="High-priority and anomalous raw telemetry events"
            icon={Clock}
            noPadding
            actions={
              <SocButton variant="subtle" size="sm" onClick={() => onNavigateTab('scatter')}>
                <span>Open Log Explorer</span>
                <ArrowRight className="w-3 h-3" />
              </SocButton>
            }
          >
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead>
                  <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                    <th className="py-2.5 px-4 font-semibold">Timestamp (UTC)</th>
                    <th className="py-2.5 px-4 font-semibold">User / Host</th>
                    <th className="py-2.5 px-4 font-semibold">Source IP</th>
                    <th className="py-2.5 px-4 font-semibold">Event Type</th>
                    <th className="py-2.5 px-4 font-semibold">Severity</th>
                    <th className="py-2.5 px-4 font-semibold">Status</th>
                    <th className="py-2.5 px-4 font-semibold text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DDE2E7] text-[#46515C]">
                  {suspiciousEvents.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-6 text-center text-[#555E69] text-xs">
                        No anomalous security events flagged in current log stream.
                      </td>
                    </tr>
                  ) : (
                    suspiciousEvents.map((ev) => (
                      <tr
                        key={ev.id}
                        className="hover:bg-[#F1F3F5]/70 transition-colors cursor-pointer"
                        onClick={() => onInspectEvent && onInspectEvent(ev)}
                      >
                        <td className="py-2.5 px-4 font-mono text-[#2D353F] whitespace-nowrap">
                          {ev.timestamp ? `${ev.timestamp.substring(0, 19).replace('T', ' ')} UTC` : '—'}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span className="font-semibold text-[#2D353F]">{ev.user || 'system'}</span>
                          <span className="text-[#555E69] text-[11px] block font-mono">{ev.host || '—'}</span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-[#46515C] whitespace-nowrap">
                          {ev.source_ip || '—'}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] text-[#46515C]">
                          {ev.event_type}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold border ${ev.severity_score >= 7.0
                            ? 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]/40'
                            : 'bg-[#F4F6F8] text-[#46515C] border-[#C7CDD3]'
                            }`}>
                            {ev.severity_score != null ? `${ev.severity_score.toFixed(1)} / 10` : 'N/A'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[11px] capitalize">
                          <span className={ev.status === 'failure' ? 'text-[#B9162D] font-semibold' : 'text-[#555E69]'}>
                            {ev.status || ev.action || 'observed'}
                          </span>
                        </td>
                        <td className="py-2.5 px-4 text-right">
                          <SocButton
                            variant="secondary"
                            size="sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              onInspectEvent && onInspectEvent(ev);
                            }}
                          >
                            Inspect
                          </SocButton>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </SocCard>
        </>
      )}
    </div>
  );
}
