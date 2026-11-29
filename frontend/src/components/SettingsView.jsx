import React, { useEffect, useState } from 'react';
import { Settings, Shield, Server, Play, RefreshCw, CheckCircle2, AlertCircle } from 'lucide-react';
import { apiClient } from '../api/client';
import { SocCard, SocButton, StatusBadge } from './ui/SocPrimitives';

export default function SettingsView({ onCorrelationComplete }) {
  const [health, setHealth] = useState(null);
  const [ready, setReady] = useState(null);
  const [rules, setRules] = useState([]);
  const [loading, setLoading] = useState(false);
  const [statusMsg, setStatusMsg] = useState('');

  const loadSettingsData = async () => {
    setLoading(true);
    try {
      const [h, rdy, rl] = await Promise.all([
        apiClient.getHealth().catch((e) => ({ status: 'unreachable', error: e.message })),
        apiClient.getReady().catch((e) => ({ ready: false, database: e.message })),
        apiClient.getRules().catch(() => ({ rules: [] })),
      ]);
      setHealth(h);
      setReady(rdy);
      setRules(rl.rules || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettingsData();
  }, []);

  const handleToggleRule = async (rule) => {
    setStatusMsg('');
    try {
      const nextEnabled = rule.enabled === false;
      await apiClient.toggleRule(rule.rule_id, nextEnabled);
      setRules((prev) => prev.map((r) => (r.rule_id === rule.rule_id ? { ...r, enabled: nextEnabled } : r)));
      setStatusMsg(`Rule ${rule.rule_id} ${nextEnabled ? 'enabled' : 'disabled'}.`);
    } catch (err) {
      setStatusMsg(`Error toggling rule: ${err.message}`);
    }
  };

  const handleRerunCorrelation = async () => {
    setLoading(true);
    setStatusMsg('');
    try {
      const res = await apiClient.rerunCorrelation();
      setStatusMsg(`Correlation re-evaluated ${res.evaluated_events} events and produced ${res.alerts_count} alert cluster(s).`);
      if (onCorrelationComplete) await onCorrelationComplete();
    } catch (err) {
      setStatusMsg(`Correlation error: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-4 text-[#46515C]">
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <SocCard title="Backend Service Health" subtitle="Live /api/health & /api/ready probes" icon={Server}>
          <div className="space-y-2.5 text-xs">
            <div className="flex items-center justify-between p-2.5 rounded bg-[#F4F6F8] border border-[#DDE2E7]">
              <span className="font-medium">Correlation API</span>
              <span className={`font-mono font-semibold flex items-center gap-1.5 ${
                health?.status === 'healthy' ? 'text-[#16A34A]' : 'text-[#B9162D]'
              }`}>
                {health?.status === 'healthy' ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertCircle className="w-3.5 h-3.5" />}
                {health?.status || 'Unknown'}
              </span>
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#F4F6F8] border border-[#DDE2E7]">
              <span className="font-medium">SQLite Schema Readiness</span>
              <StatusBadge status={ready?.ready ? 'Verified' : 'Error'} />
            </div>
            <div className="flex items-center justify-between p-2.5 rounded bg-[#F4F6F8] border border-[#DDE2E7]">
              <span className="font-medium">Operating Mode</span>
              <span className="font-mono text-[11px] text-[#555E69]">{health?.mode || 'Defensive SOC Sandbox'}</span>
            </div>
          </div>
        </SocCard>

        <SocCard title="Correlation Engine Controls" subtitle="Re-run active YAML rules on persisted SQLite telemetry" icon={Settings}>
          <div className="space-y-3 text-xs">
            <p className="text-[#555E69] leading-relaxed">
              Toggle detection rules below or trigger a fresh correlation pass over all normalized events in the SQLite store.
            </p>
            <div className="flex flex-wrap gap-2">
              <SocButton variant="primary" onClick={handleRerunCorrelation} disabled={loading}>
                <Play className="w-3.5 h-3.5" />
                <span>Re-run Correlation Engine</span>
              </SocButton>
              <SocButton variant="secondary" onClick={loadSettingsData} disabled={loading}>
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                <span>Refresh Status</span>
              </SocButton>
            </div>
            {statusMsg && (
              <div className={`p-2 rounded border text-[11px] ${
                statusMsg.startsWith('Error') || statusMsg.startsWith('Correlation error')
                  ? 'bg-[#FCE8EC] border-[#E51B36]/40 text-[#B9162D]'
                  : 'bg-[#E8F6ED] border-[#16A34A]/35 text-[#16A34A]'
              }`}>
                {statusMsg}
              </div>
            )}
          </div>
        </SocCard>
      </div>

      <SocCard title="Declarative Detection Rules Registry" subtitle="Toggle enabled state of YAML detection & Sigma-subset rules" icon={Shield} noPadding>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="bg-[#F4F6F8] border-b border-[#DDE2E7] text-[#555E69] font-mono text-[11px]">
                <th className="py-2.5 px-4">Rule ID</th>
                <th className="py-2.5 px-3">Name &amp; Description</th>
                <th className="py-2.5 px-3">Category</th>
                <th className="py-2.5 px-3">Severity</th>
                <th className="py-2.5 px-3">State</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#DDE2E7]">
              {rules.map((rule) => {
                const enabled = rule.enabled !== false;
                return (
                  <tr key={rule.rule_id} className="hover:bg-[#F1F3F5]/60">
                    <td className="py-2.5 px-4 font-mono font-semibold text-[#2D353F] whitespace-nowrap">{rule.rule_id}</td>
                    <td className="py-2.5 px-3">
                      <div className="font-semibold text-[#2D353F]">{rule.name}</div>
                      {rule.description && <div className="text-[11px] text-[#555E69]">{rule.description}</div>}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px]">{rule.category || 'MULTI'}</td>
                    <td className="py-2.5 px-3 font-mono text-[11px]">{rule.severity}</td>
                    <td className="py-2.5 px-3">
                      <StatusBadge status={enabled ? 'Active' : 'Disabled'} />
                    </td>
                    <td className="py-2.5 px-4 text-right">
                      <SocButton variant={enabled ? 'secondary' : 'success'} size="sm" onClick={() => handleToggleRule(rule)}>
                        {enabled ? 'Disable' : 'Enable'}
                      </SocButton>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </SocCard>
    </div>
  );
}
