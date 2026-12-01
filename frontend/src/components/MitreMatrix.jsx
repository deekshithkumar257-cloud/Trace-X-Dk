import React, { useState, useEffect, useMemo } from 'react';
import {
  Shield, AlertTriangle, CheckCircle2, Info,
  HelpCircle, Terminal, Filter, Download, Upload,
  Layers, Database, Activity, RefreshCw, X
} from 'lucide-react';
import { apiClient } from '../api/client';

const COVERAGE_BADGE_STYLES = {
  'Detection validated': 'bg-emerald-50 text-[#16A34A] border-emerald-200',
  'Detection implemented, not validated': 'bg-[#F4F6F8] text-[#17191D] border-[#C7CDD3]',
  'Telemetry available, no detection implemented': 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]',
  'Telemetry unavailable': 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]',
  'Not assessed': 'bg-[#F4F6F8] text-[#555E69] border-[#C7CDD3]',
};

const VALIDATION_BADGE_STYLES = {
  'Validated': 'bg-emerald-50 text-[#16A34A] border-emerald-200',
  'Candidate': 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]',
  'Implemented (Untriggered)': 'bg-[#F4F6F8] text-[#17191D] border-[#C7CDD3]',
  'Insufficient Evidence': 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]',
  'Uncovered Gap': 'bg-[#FFF7ED] text-[#C2410C] border-[#FDBA74]',
  'No Required Telemetry': 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]',
  'Not Assessed': 'bg-[#F4F6F8] text-[#555E69] border-[#C7CDD3]',
};

export default function MitreMatrix({ alerts = [], mitreCache = null, onCacheMitre = null }) {
  const [coverage, setCoverage] = useState(mitreCache?.coverage || null);
  const [versionsInfo, setVersionsInfo] = useState(mitreCache?.versionsInfo || { active_version: '20.1', versions: [] });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  // Filters
  const [selectedVersion, setSelectedVersion] = useState(mitreCache?.versionsInfo?.active_version || '');
  const [tacticFilter, setTacticFilter] = useState('ALL');
  const [platformFilter, setPlatformFilter] = useState('ALL');
  const [techniqueSearch, setTechniqueSearch] = useState('');
  const [dcFilter, setDcFilter] = useState('ALL');
  const [detFilter, setDetFilter] = useState('ALL');
  const [coverageStateFilter, setCoverageStateFilter] = useState('ALL');
  const [validationFilter, setValidationFilter] = useState('ALL');
  const [includeDeprecated, setIncludeDeprecated] = useState(false);
  const [page, setPage] = useState(1);
  const PAGE_SIZE = 48;

  const [selectedTechId, setSelectedTechId] = useState('T1110');
  const [showImportModal, setShowImportModal] = useState(false);
  const [importJsonText, setImportJsonText] = useState('');
  const [importStatus, setImportStatus] = useState('');

  const alertsKey = useMemo(
    () => alerts.map((a) => `${a.id}:${a.mitre_version || ''}`).join(','),
    [alerts]
  );

  const loadMitreData = async (verOverride = selectedVersion, forceRefresh = false) => {
    const checkVer = verOverride || mitreCache?.versionsInfo?.active_version || 'active';
    const cacheKey = `${checkVer}:${includeDeprecated}:${alertsKey}`;
    if (!forceRefresh && mitreCache?.key === cacheKey && mitreCache.coverage) {
      setVersionsInfo(mitreCache.versionsInfo || { active_version: '20.1', versions: [] });
      setCoverage(mitreCache.coverage);
      if (!selectedVersion && mitreCache.versionsInfo?.active_version) {
        setSelectedVersion(mitreCache.versionsInfo.active_version);
      }
      return;
    }

    setLoading(true);
    setError('');
    try {
      const [verData, covData] = await Promise.all([
        apiClient.getMitreVersions(),
        apiClient.getMitreCoverage({
          version: verOverride || undefined,
          include_deprecated: includeDeprecated,
        }),
      ]);
      setVersionsInfo(verData);
      setCoverage(covData);
      const resolvedVer = verOverride || verData?.active_version || 'active';
      if (!selectedVersion && verData?.active_version) {
        setSelectedVersion(verData.active_version);
      }
      if (onCacheMitre) {
        onCacheMitre({
          key: `${resolvedVer}:${includeDeprecated}:${alertsKey}`,
          versionsInfo: verData,
          coverage: covData,
        });
      }
    } catch (err) {
      setError(err.message || 'Failed to load STIX MITRE ATT&CK coverage');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadMitreData(selectedVersion, false);
  }, [alertsKey, includeDeprecated]);

  const handleVersionSwitch = async (ver) => {
    setSelectedVersion(ver);
    try {
      await apiClient.activateMitreVersion(ver);
      await loadMitreData(ver, true);
    } catch (err) {
      setError(err.message);
    }
  };

  const handleImportStix = async (e) => {
    e.preventDefault();
    setImportStatus('');
    try {
      const bundle = JSON.parse(importJsonText);
      const res = await apiClient.importMitreStix({ bundle, activate: true });
      setImportStatus(
        `Imported ATT&CK v${res.version}: ${res.added_objects} added, ${res.updated_objects} updated, ${res.revoked_objects} revoked, ${res.deprecated_objects} deprecated.`
      );
      setSelectedVersion(res.version);
      await loadMitreData(res.version, true);
    } catch (err) {
      setImportStatus(`Error: ${err.message}`);
    }
  };

  const allTechniques = coverage?.techniques || [];

  const tacticOptions = useMemo(() => {
    const s = new Set();
    allTechniques.forEach(t => {
      (t.tactic || '').split(',').forEach(part => {
        const clean = part.trim();
        if (clean) s.add(clean);
      });
    });
    return ['ALL', ...Array.from(s).sort()];
  }, [allTechniques]);

  const platformOptions = useMemo(() => {
    const s = new Set();
    allTechniques.forEach(t => {
      (t.platforms || []).forEach(p => {
        if (p) s.add(p);
      });
    });
    return ['ALL', ...Array.from(s).sort()];
  }, [allTechniques]);

  const dcOptions = useMemo(() => {
    return (coverage?.data_components || []).map(d => ({ id: d.id, label: `${d.id} - ${d.name}` }));
  }, [coverage]);

  const detOptions = useMemo(() => {
    return (coverage?.detection_strategies || []).map(d => ({ id: d.id, label: `${d.id} - ${d.name}` }));
  }, [coverage]);

  const filteredTechniques = useMemo(() => {
    return allTechniques.filter(t => {
      if (tacticFilter !== 'ALL' && !(t.tactic || '').toLowerCase().includes(tacticFilter.toLowerCase())) {
        return false;
      }
      if (platformFilter !== 'ALL' && !(t.platforms || []).some(p => p.toLowerCase() === platformFilter.toLowerCase())) {
        return false;
      }
      if (techniqueSearch.trim()) {
        const q = techniqueSearch.trim().toLowerCase();
        if (!t.id.toLowerCase().includes(q) && !(t.name || '').toLowerCase().includes(q)) {
          return false;
        }
      }
      if (dcFilter !== 'ALL') {
        const hasDc = (t.required_data_components || []).some(d => d.id === dcFilter);
        if (!hasDc) return false;
      }
      if (detFilter !== 'ALL') {
        const hasDet = (t.detection_strategies || []).some(d => d.id === detFilter);
        if (!hasDet) return false;
      }
      if (coverageStateFilter !== 'ALL' && t.coverage_state !== coverageStateFilter) {
        return false;
      }
      if (validationFilter !== 'ALL' && t.validation_status !== validationFilter) {
        return false;
      }
      return true;
    });
  }, [allTechniques, tacticFilter, platformFilter, techniqueSearch, dcFilter, detFilter, coverageStateFilter, validationFilter]);

  useEffect(() => {
    setPage(1);
  }, [tacticFilter, platformFilter, techniqueSearch, dcFilter, detFilter, coverageStateFilter, validationFilter, includeDeprecated, selectedVersion]);

  const totalPages = Math.max(1, Math.ceil(filteredTechniques.length / PAGE_SIZE));
  const paginatedTechniques = useMemo(() => {
    const start = (page - 1) * PAGE_SIZE;
    return filteredTechniques.slice(start, start + PAGE_SIZE);
  }, [filteredTechniques, page]);

  const selectedTech = useMemo(() => {
    return (
      filteredTechniques.find(t => t.id === selectedTechId) ||
      allTechniques.find(t => t.id === selectedTechId) ||
      filteredTechniques[0] ||
      allTechniques[0] ||
      null
    );
  }, [filteredTechniques, allTechniques, selectedTechId]);

  const stateCounts = coverage?.summary?.state_counts || {};

  return (
    <div className="space-y-4">
      {/* Header & STIX Version Control */}
      <div className="bg-white border border-[#C7CDD3] rounded-xl p-5 shadow-card space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <Shield className="w-4 h-4 text-[#17191D]" />
              <h2 className="text-base font-bold text-[#17191D]">
                MITRE ATT&amp;CK STIX Coverage &amp; Evidence Matrix
              </h2>
            </div>
            <p className="text-xs text-[#555E69] max-w-3xl leading-relaxed">
              Backed by authoritative versioned STIX 2.1 objects implementing{' '}
              <strong>Technique → Detection Strategy (DET) → Analytics (AN) → Data Components (DC)</strong>.
              Techniques are marked <em>Detection validated</em> only when required telemetry Data Components and rule evidence concur.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <select
              aria-label="Active MITRE ATT&CK Version"
              value={selectedVersion || coverage?.mitre_version || '20.1'}
              onChange={(e) => handleVersionSwitch(e.target.value)}
              className="text-xs font-mono px-2.5 py-1.5 rounded bg-[#F4F6F8] text-[#17191D] border border-[#C7CDD3] font-semibold"
            >
              {(versionsInfo.versions || []).map(v => (
                <option key={v.version} value={v.version}>
                  ATT&amp;CK STIX v{v.version} ({v.object_count} objs)
                </option>
              ))}
              {(!versionsInfo.versions || versionsInfo.versions.length === 0) && (
                <option value="20.1">ATT&amp;CK STIX v20.1</option>
              )}
            </select>

            <button
              type="button"
              onClick={() => setShowImportModal(true)}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#F4F6F8] hover:bg-[#C7CDD3] text-[#17191D] border border-[#C7CDD3] transition"
            >
              <Upload className="w-3.5 h-3.5 text-[#17191D]" />
              <span>Import STIX</span>
            </button>

            <a
              href={apiClient.getMitreNavigatorUrl(selectedVersion || coverage?.mitre_version || '')}
              className="flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-semibold bg-[#E51B36] hover:bg-[#B9162D] text-white shadow-sm transition"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Navigator JSON</span>
            </a>

            <button
              type="button"
              onClick={() => loadMitreData(selectedVersion, true)}
              className="p-1.5 rounded-md bg-[#F4F6F8] hover:bg-[#C7CDD3] border border-[#C7CDD3] text-[#555E69]"
              title="Refresh MITRE coverage"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {/* Separated Catalogue vs Detection Coverage Summary */}
        {coverage?.catalogue_stats && coverage?.detection_stats && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-[#F4F6F8] border border-[#C7CDD3]">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#555E69] mb-1">
                ATT&amp;CK Catalogue Completeness (v{coverage.catalogue_stats.version} • {coverage.catalogue_stats.source_namespace})
              </div>
              <div className="font-mono text-xs text-[#17191D]">
                {coverage.catalogue_stats.total_techniques} Techniques ({coverage.catalogue_stats.active_techniques} active, {coverage.catalogue_stats.subtechniques} sub-techniques) •{' '}
                {coverage.catalogue_stats.detection_strategies} DET • {coverage.catalogue_stats.analytics} AN • {coverage.catalogue_stats.data_components} DC
                {coverage.catalogue_stats.legacy_data_sources > 0 ? ` • ${coverage.catalogue_stats.legacy_data_sources} Legacy DS` : ''}
              </div>
            </div>
            <div className="p-3 rounded-lg bg-[#F4F6F8] border border-[#C7CDD3]">
              <div className="text-[10px] font-bold uppercase tracking-wider text-[#17191D] mb-1">
                TraceX Actual Detection Coverage (Telemetry &amp; Rules)
              </div>
              <div className="font-mono text-xs text-[#17191D]">
                {coverage.detection_stats.detection_validated} Validated •{' '}
                {coverage.detection_stats.detection_implemented_not_validated} Implemented •{' '}
                {coverage.detection_stats.telemetry_available_no_detection} Telemetry Gap •{' '}
                {coverage.detection_stats.unassessed_techniques} Not Assessed
              </div>
            </div>
          </div>
        )}

        {/* 5 Coverage State Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-2.5">
          {(coverage?.coverage_states || Object.keys(COVERAGE_BADGE_STYLES)).map((st) => {
            const count = stateCounts[st] ?? 0;
            const active = coverageStateFilter === st;
            return (
              <button
                key={st}
                type="button"
                onClick={() => setCoverageStateFilter(active ? 'ALL' : st)}
                className={`text-left p-2.5 rounded-lg border transition ${active
                  ? 'ring-2 ring-[#E51B36] border-[#17191D] bg-[#F4F6F8]'
                  : 'bg-[#F4F6F8] border-[#C7CDD3] hover:border-[#17191D]/50'
                  }`}
              >
                <div className="text-lg font-mono font-bold text-[#17191D]">{count}</div>
                <div className="text-[11px] font-medium text-[#555E69] leading-snug mt-0.5">{st}</div>
              </button>
            );
          })}
        </div>

        {/* Filters Toolbar */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 pt-2.5 border-t border-[#C7CDD3] text-xs">
          <input
            type="text"
            value={techniqueSearch}
            onChange={(e) => setTechniqueSearch(e.target.value)}
            placeholder="Filter Technique ID / Name..."
            className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2.5 py-1.5 text-xs text-[#17191D]"
          />

          <select
            value={tacticFilter}
            onChange={(e) => setTacticFilter(e.target.value)}
            className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs text-[#17191D]"
          >
            {tacticOptions.map(tac => (
              <option key={tac} value={tac}>{tac === 'ALL' ? 'All Tactics' : tac}</option>
            ))}
          </select>

          <select
            aria-label="Filter by Platform"
            value={platformFilter}
            onChange={(e) => setPlatformFilter(e.target.value)}
            className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs text-[#17191D]"
          >
            {platformOptions.map(plat => (
              <option key={plat} value={plat}>{plat === 'ALL' ? 'All Platforms' : plat}</option>
            ))}
          </select>

          <select
            value={dcFilter}
            onChange={(e) => setDcFilter(e.target.value)}
            className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs text-[#17191D]"
          >
            <option value="ALL">All Data Components (DC)</option>
            {dcOptions.map(d => (
              <option key={d.id} value={d.id}>{d.label}</option>
            ))}
          </select>

          <select
            value={detFilter}
            onChange={(e) => setDetFilter(e.target.value)}
            className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs text-[#17191D]"
          >
            <option value="ALL">All Detection Strategies (DET)</option>
            {detOptions.map(d => (
              <option key={d.id} value={d.id}>{d.label}</option>
            ))}
          </select>

          <select
            value={validationFilter}
            onChange={(e) => setValidationFilter(e.target.value)}
            className="bg-[#F4F6F8] border border-[#C7CDD3] rounded-md px-2 py-1.5 text-xs text-[#17191D]"
          >
            <option value="ALL">All Validation States</option>
            <option value="Validated">Validated</option>
            <option value="Candidate">Candidate</option>
            <option value="Implemented (Untriggered)">Implemented (Untriggered)</option>
            <option value="Insufficient Evidence">Insufficient Evidence</option>
            <option value="Uncovered Gap">Uncovered Gap</option>
            <option value="No Required Telemetry">No Required Telemetry</option>
          </select>

          <label className="flex items-center gap-2 px-2 py-1.5 rounded-md bg-[#F4F6F8] border border-[#C7CDD3] text-[#555E69] cursor-pointer">
            <input
              type="checkbox"
              checked={includeDeprecated}
              onChange={(e) => setIncludeDeprecated(e.target.checked)}
            />
            <span className="text-[11px]">Show Revoked/Deprecated</span>
          </label>
        </div>

        {/* Catalogue Scope & Separation Disclosure */}
        {coverage?.coverage_scope && (
          <div
            className={`p-3 rounded-lg border text-[11px] space-y-1.5 ${coverage.coverage_scope.is_partial_subgraph
              ? 'bg-[#FFFBEB] border-[#FDE68A] text-[#78350F]'
              : 'bg-[#F4F6F8] border-[#BBF7D0] text-[#14532D]'
              }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <strong className={coverage.coverage_scope.is_partial_subgraph ? 'text-[#B45309]' : 'text-[#16A34A]'}>
                ATT&amp;CK Dataset Scope: v{coverage.coverage_scope.active_dataset_version}{' '}
                {coverage.coverage_scope.is_partial_subgraph
                  ? '(Partial Enterprise Subgraph — Not Full Matrix)'
                  : '(Complete Official Enterprise ATT&CK Catalogue)'}
              </strong>
              <span className="font-mono text-[10px]">
                Techniques: {coverage.coverage_scope.imported?.techniques}/{coverage.coverage_scope.official_reference?.techniques} |{' '}
                DET: {coverage.coverage_scope.imported?.detection_strategies}/{coverage.coverage_scope.official_reference?.detection_strategies} |{' '}
                AN: {coverage.coverage_scope.imported?.analytics}/{coverage.coverage_scope.official_reference?.analytics} |{' '}
                DC: {coverage.coverage_scope.imported?.data_components}/{coverage.coverage_scope.official_reference?.data_components}
              </span>
            </div>
            {(coverage.coverage_scope.unsupported_or_missing_notes || []).map((note, idx) => (
              <p key={idx} className="leading-relaxed">{note}</p>
            ))}
          </div>
        )}

        {/* Ethical Notice */}
        <div className="p-3 rounded-lg bg-[#F4F6F8] border border-[#C7CDD3] text-[11px] text-[#555E69] flex items-start gap-2.5">
          <Info className="w-4 h-4 text-[#17191D] shrink-0 mt-0.5" />
          <p className="leading-relaxed">
            <strong className="text-[#17191D]">Epistemic Modesty Principle:</strong> {coverage?.ethical_disclaimer || 'Correlation rules map observed telemetry to ATT&CK candidates for human verification.'}
          </p>
        </div>

        {error && (
          <div className="p-2.5 rounded-lg bg-[#FCE8EC] border border-[#E51B36] text-[#B9162D] text-xs">
            {error}
          </div>
        )}
      </div>

      {/* Pagination Bar */}
      {filteredTechniques.length > 0 && (
        <div className="flex items-center justify-between text-xs text-[#555E69] bg-white border border-[#C7CDD3] rounded-lg px-4 py-2">
          <span className="font-mono">
            Showing {(page - 1) * PAGE_SIZE + 1}–{Math.min(page * PAGE_SIZE, filteredTechniques.length)} of {filteredTechniques.length} techniques
          </span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage(p => Math.max(1, p - 1))}
              className="px-2.5 py-1 rounded border border-[#C7CDD3] bg-[#F4F6F8] disabled:opacity-40"
            >
              Prev
            </button>
            <span className="font-mono">Page {page} / {totalPages}</span>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage(p => Math.min(totalPages, p + 1))}
              className="px-2.5 py-1 rounded border border-[#C7CDD3] bg-[#F4F6F8] disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      )}

      {/* Technique Coverage Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
        {paginatedTechniques.map((tech) => {
          const isSelected = selectedTech?.id === tech.id;
          const covStyle = COVERAGE_BADGE_STYLES[tech.coverage_state] || COVERAGE_BADGE_STYLES['Not assessed'];
          const valStyle = VALIDATION_BADGE_STYLES[tech.validation_status] || VALIDATION_BADGE_STYLES['Not Assessed'];
          return (
            <div
              key={tech.id}
              onClick={() => setSelectedTechId(tech.id)}
              className={`p-3.5 rounded-xl border cursor-pointer transition-all bg-white shadow-card ${isSelected ? 'ring-2 ring-[#E51B36] border-[#17191D]' : 'border-[#C7CDD3] hover:border-[#17191D]/60'
                }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-bold text-[#17191D]">{tech.id}</span>
                  {tech.revoked && (
                    <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-red-100 text-red-700 font-bold">
                      REVOKED → {tech.revoked_by || 'N/A'}
                    </span>
                  )}
                  {tech.deprecated && (
                    <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-amber-100 text-amber-800 font-bold">
                      DEPRECATED
                    </span>
                  )}
                </div>
                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded border font-semibold ${valStyle}`}>
                  {tech.validation_status}
                </span>
              </div>

              <div className="font-bold text-xs text-[#17191D]">{tech.name}</div>
              <div className="text-[11px] text-[#555E69] mt-0.5 truncate">{tech.tactic}</div>

              <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                <span className={`text-[10px] font-medium px-2 py-0.5 rounded border ${covStyle}`}>
                  {tech.coverage_state}
                </span>
                {tech.alert_count > 0 && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[#F4F6F8] text-[#17191D] border border-[#C7CDD3]">
                    {tech.alert_count} Alert(s)
                  </span>
                )}
              </div>

              <div className="mt-2 pt-2 border-t border-[#F4F6F8] flex items-center justify-between text-[10px] font-mono text-[#555E69]">
                <span>DET: {tech.detection_strategies?.map(d => d.id).join(', ') || 'None'}</span>
                <span>
                  DC: {tech.available_telemetry?.length || 0}/{tech.required_data_components?.length || 0} present
                </span>
              </div>
            </div>
          );
        })}
      </div>

      {/* Selected Technique Logical STIX Chain & Evidence Details */}
      {selectedTech && (
        <div className="bg-white border border-[#C7CDD3] rounded-xl p-5 space-y-4 shadow-card">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-[#C7CDD3]">
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs font-bold text-[#17191D]">{selectedTech.id}</span>
                <h3 className="text-base font-bold text-[#17191D]">{selectedTech.name}</h3>
                <span className={`text-[10px] font-mono px-2 py-0.5 rounded border font-semibold ${COVERAGE_BADGE_STYLES[selectedTech.coverage_state] || ''}`}>
                  {selectedTech.coverage_state}
                </span>
              </div>
              <p className="text-xs text-[#555E69] mt-1">{selectedTech.description}</p>
            </div>
            <div className="text-[11px] font-mono text-[#555E69] shrink-0">
              STIX ID: <span className="text-[#17191D]">{selectedTech.stix_id}</span>
            </div>
          </div>

          {/* Technique -> DET -> AN -> DC Logical Chain */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
            <div className="p-3.5 rounded-xl bg-[#F4F6F8] border border-[#C7CDD3]">
              <h4 className="font-bold text-[#17191D] uppercase text-[11px] mb-2 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5" />
                <span>Detection Strategies (DET) &amp; Analytics (AN)</span>
              </h4>
              {(selectedTech.detection_strategies || []).length === 0 ? (
                <p className="text-[#555E69] italic">No STIX Detection Strategy linked.</p>
              ) : (
                <div className="space-y-2">
                  {selectedTech.detection_strategies.map(det => (
                    <div key={det.id} className="p-2 rounded bg-white border border-[#C7CDD3]">
                      <div className="font-mono font-bold text-[#17191D]">{det.id}</div>
                      <div className="text-[#17191D] font-medium">{det.name}</div>
                    </div>
                  ))}
                  {(selectedTech.analytics || []).map(an => (
                    <div key={an.id} className="p-2 rounded bg-[#F4F6F8]/50 border border-[#C7CDD3]">
                      <div className="font-mono font-bold text-[#17191D]">{an.id}: {an.name}</div>
                      <div className="text-[11px] text-[#555E69] mt-0.5">{an.description}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="p-3.5 rounded-xl bg-[#F4F6F8] border border-[#C7CDD3]">
              <h4 className="font-bold text-[#6B46C1] uppercase text-[11px] mb-2 flex items-center gap-1.5">
                <Database className="w-3.5 h-3.5" />
                <span>Data Components: Available vs Missing</span>
              </h4>
              <div className="space-y-2">
                <div>
                  <span className="text-[10px] font-semibold uppercase text-[#16A34A] block mb-1">
                    Observed Telemetry ({selectedTech.available_telemetry?.length || 0})
                  </span>
                  {(selectedTech.available_telemetry || []).length === 0 ? (
                    <span className="text-[#555E69] italic">None observed in current dataset</span>
                  ) : (
                    <div className="space-y-1">
                      {selectedTech.available_telemetry.map(dc => (
                        <div key={dc.id} className="px-2 py-1 rounded bg-emerald-50 border border-emerald-200 font-mono text-[11px] text-[#16A34A]">
                          {dc.id} ({dc.name}) • {dc.event_count} events
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div>
                  <span className="text-[10px] font-semibold uppercase text-[#B9162D] block mb-1">
                    Missing Telemetry ({selectedTech.missing_telemetry?.length || 0})
                  </span>
                  {(selectedTech.missing_telemetry || []).length === 0 ? (
                    <span className="text-[#16A34A] text-[11px]">All required Data Components observed.</span>
                  ) : (
                    <div className="space-y-1">
                      {selectedTech.missing_telemetry.map(dc => (
                        <div key={dc.id} className="px-2 py-1 rounded bg-[#FCE8EC] border border-[#E51B36] font-mono text-[11px] text-[#B9162D]">
                          {dc.id} ({dc.name})
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>

            <div className="p-3.5 rounded-xl bg-[#F4F6F8] border border-[#C7CDD3]">
              <h4 className="font-bold text-[#17191D] uppercase text-[11px] mb-2 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-[#17191D]" />
                <span>Implementing Rules &amp; Validated Alerts</span>
              </h4>
              <div className="space-y-2">
                <div>
                  <span className="text-[10px] font-semibold uppercase text-[#555E69] block mb-1">Enabled Rules</span>
                  {(selectedTech.implementing_rules || []).length === 0 ? (
                    <span className="text-[#555E69] italic">No rule mapped</span>
                  ) : (
                    selectedTech.implementing_rules.map(r => (
                      <div key={r.rule_id} className="px-2 py-1 rounded bg-white border border-[#C7CDD3] text-[11px] mb-1">
                        <span className="font-mono font-bold text-[#17191D]">{r.rule_id}</span>
                        <div className="text-[#555E69]">{r.name}</div>
                      </div>
                    ))
                  )}
                </div>

                <div>
                  <span className="text-[10px] font-semibold uppercase text-[#555E69] block mb-1">Matched Alert Evidence</span>
                  {(selectedTech.matched_alerts || []).length === 0 ? (
                    <span className="text-[#555E69] italic">No active alerts matched</span>
                  ) : (
                    selectedTech.matched_alerts.map(ma => (
                      <div key={ma.alert_id} className="p-2 rounded bg-white border border-[#C7CDD3] text-[11px] mb-1">
                        <div className="flex items-center justify-between font-mono">
                          <span className="font-bold text-[#17191D]">{ma.alert_id}</span>
                          <span className="font-semibold">{ma.validation_status} ({ma.mapping_confidence}%)</span>
                        </div>
                        <div className="text-[#555E69] mt-0.5">{ma.reasoning}</div>
                        <div className="text-[10px] font-mono text-[#555E69] mt-1">
                          Events: {(ma.supporting_event_ids || []).slice(0, 6).join(', ')}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>

          {/* Benign Hypotheses & Checklist */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div className="p-3.5 rounded-xl bg-[#FFFAF0] border border-[#FEEBC8]">
              <h4 className="font-bold text-[#DD6B20] uppercase text-[11px] mb-1.5 flex items-center gap-1.5">
                <HelpCircle className="w-3.5 h-3.5" />
                <span>Plausible Benign Hypotheses</span>
              </h4>
              <ul className="space-y-1 text-[#555E69]">
                {(selectedTech.benign_explanations || []).map((item, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="text-[#DD6B20] font-bold">•</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="p-3.5 rounded-xl bg-[#F4F6F8] border border-[#DCFCE7]">
              <h4 className="font-bold text-[#16A34A] uppercase text-[11px] mb-1.5 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5" />
                <span>SOC Verification Checklist</span>
              </h4>
              <ul className="space-y-1 text-[#555E69]">
                {(selectedTech.investigation_checklist || []).map((item, idx) => (
                  <li key={idx} className="flex items-start gap-1.5">
                    <span className="text-[#16A34A] font-bold">[ ]</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* STIX 2.1 Import Modal */}
      {showImportModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#46515C]/30 backdrop-blur-[2px]">
          <div className="bg-white border border-[#C7CDD3] rounded-2xl w-full max-w-xl p-5 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between border-b border-[#C7CDD3] pb-3">
              <h3 className="text-sm font-bold text-[#2D353F]">Import / Update MITRE ATT&amp;CK STIX 2.1 Bundle</h3>
              <button type="button" onClick={() => setShowImportModal(false)} className="text-[#555E69] hover:text-[#2D353F]">
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleImportStix} className="space-y-3 text-xs">
              <textarea
                rows="8"
                required
                value={importJsonText}
                onChange={(e) => setImportJsonText(e.target.value)}
                placeholder='Paste STIX 2.1 JSON bundle {"type": "bundle", "x_mitre_version": "16.2", "objects": [...]}'
                className="w-full font-mono text-[11px] bg-[#F4F6F8] border border-[#C7CDD3] rounded-lg p-3"
              />
              {importStatus && (
                <div className={`p-2 rounded border text-xs ${importStatus.startsWith('Error') ? 'bg-red-50 border-red-200 text-red-700' : 'bg-emerald-50 border-emerald-200 text-emerald-700'}`}>
                  {importStatus}
                </div>
              )}
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setShowImportModal(false)} className="px-3 py-1.5 rounded bg-[#F4F6F8] text-[#555E69]">Close</button>
                <button type="submit" className="px-4 py-1.5 rounded bg-[#E51B36] hover:bg-[#B9162D] text-white font-semibold">Import STIX Bundle</button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
