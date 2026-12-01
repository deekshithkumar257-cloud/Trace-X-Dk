import React, { useState, useEffect, useCallback, useRef } from 'react';
import Navbar from './components/Navbar';
import Sidebar from './components/Sidebar';
import Dashboard from './components/Dashboard';
import AlertsList from './components/AlertsList';
import AlertsFeedView from './components/AlertsFeedView';
import IncidentDetailView from './components/IncidentDetailView';
import MetricsView from './components/MetricsView';
import TracebackGraph from './components/TracebackGraph';
import EvidenceInspector from './components/EvidenceInspector';
import MitreMatrix from './components/MitreMatrix';
import CaseManagement from './components/CaseManagement';
import AlertDetailModal from './components/AlertDetailModal';
import LogUploadModal from './components/LogUploadModal';
import PlaybooksModal from './components/PlaybooksModal';
import ExportModal from './components/ExportModal';
import IncidentGraphModal from './components/IncidentGraphModal';
import IncidentScatterPlot from './components/IncidentScatterPlot';
import EventTimeline from './components/EventTimeline';
import SocSimulator from './components/SocSimulator';
import ReportsView from './components/ReportsView';
import SettingsView from './components/SettingsView';
import { SocErrorBanner, SocSuccessBanner } from './components/ui/SocPrimitives';
import { apiClient } from './api/client';

const PATH_TO_TAB = {
  '/': 'dashboard',
  '/dashboard': 'dashboard',
  '/logs': 'scatter',
  '/metrics': 'metrics',
  '/alerts': 'alerts_feed',
  '/correlated-alerts': 'alerts',
  '/incidents': 'incidents',
  '/timeline': 'timeline',
  '/traceback': 'traceback',
  '/inspector': 'inspector',
  '/mitre': 'mitre',
  '/cases': 'cases',
  '/simulator': 'simulator',
  '/reports': 'reports',
  '/settings': 'settings',
};

const TAB_TO_PATH = {
  dashboard: '/',
  scatter: '/logs',
  metrics: '/metrics',
  alerts_feed: '/alerts',
  alerts: '/correlated-alerts',
  incidents: '/incidents',
  timeline: '/timeline',
  traceback: '/traceback',
  inspector: '/inspector',
  mitre: '/mitre',
  cases: '/cases',
  simulator: '/simulator',
  reports: '/reports',
  settings: '/settings',
};

function getInitialTabFromUrl() {
  if (typeof window === 'undefined') return 'dashboard';
  const clean = window.location.pathname.replace(/\/+$/, '') || '/';
  return PATH_TO_TAB[clean] || 'dashboard';
}

export default function App() {
  const [activeTab, setActiveTabState] = useState(getInitialTabFromUrl);
  const [loading, setLoading] = useState(false);
  const [isLoadingDemo, setIsLoadingDemo] = useState(false);
  const [error, setError] = useState(null);
  const [statusToast, setStatusToast] = useState(null);
  const [apiHealthy, setApiHealthy] = useState(true);

  // Core Data State
  const [stats, setStats] = useState(null);
  const [events, setEvents] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [cases, setCases] = useState([]);
  const [rules, setRules] = useState([]);
  const [rulesDiagnostics, setRulesDiagnostics] = useState(null);
  const [rulesCount, setRulesCount] = useState(0);
  const [mitreCache, setMitreCache] = useState({ key: null, versionsInfo: null, coverage: null });

  // Active Modals & Selections
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [activeIncident, setActiveIncident] = useState(null);
  const demoInFlightRef = useRef(false);
  const selectedAlertRef = useRef(null);
  const activeIncidentRef = useRef(null);
  selectedAlertRef.current = selectedAlert;
  activeIncidentRef.current = activeIncident;
  const [investigatingAlert, setInvestigatingAlert] = useState(null);
  const [returnAlertContext, setReturnAlertContext] = useState(null);
  const [inspectingEvent, setInspectingEvent] = useState(null);
  const [isUploadOpen, setIsUploadOpen] = useState(false);
  const [isPlaybooksOpen, setIsPlaybooksOpen] = useState(false);
  const [playbookTarget, setPlaybookTarget] = useState('');
  const [isExportOpen, setIsExportOpen] = useState(false);
  const [incidentGraphAlert, setIncidentGraphAlert] = useState(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const setActiveTab = useCallback((tab) => {
    setActiveTabState(tab);
    if (typeof window !== 'undefined' && TAB_TO_PATH[tab]) {
      const targetPath = TAB_TO_PATH[tab];
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ tab }, '', targetPath);
      }
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setActiveTabState(getInitialTabFromUrl());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Fetch all core SOC telemetry in parallel (safe against stale closures)
  const refreshAllData = useCallback(async ({ resetSelection = false } = {}) => {
    setLoading(true);
    setError(null);
    try {
      const [statsRes, eventsRes, alertsRes, casesRes, rulesRes] = await Promise.all([
        apiClient.getStats(),
        apiClient.getEvents({ limit: 1000 }),
        apiClient.getAlerts(),
        apiClient.getCases(),
        apiClient.getRules().catch(() => ({ rules: [] })),
      ]);
      setApiHealthy(true);
      setStats(statsRes);
      setEvents(eventsRes.events || []);
      const fetchedAlerts = alertsRes.alerts || [];
      setAlerts(fetchedAlerts);
      setCases(casesRes.cases || []);
      const fetchedRules = rulesRes?.rules || [];
      setRules(fetchedRules);
      setRulesDiagnostics(rulesRes?.diagnostics || null);
      setRulesCount(fetchedRules.length);

      const curActive = activeIncidentRef.current;
      const curSelected = selectedAlertRef.current;

      if (fetchedAlerts.length === 0) {
        setActiveIncident(null);
        setSelectedAlert(null);
      } else {
        const matchedIncident = !resetSelection && curActive
          ? fetchedAlerts.find((a) => a.id === curActive.id)
          : null;
        const targetIncident = matchedIncident || fetchedAlerts[0];

        const matchedSelected = !resetSelection && curSelected
          ? fetchedAlerts.find((a) => a.id === curSelected.id)
          : null;

        // Hydrate active incident & selected alert in parallel when needed
        const [hydratedIncident, hydratedSelected] = await Promise.all([
          apiClient.getAlertById(targetIncident.id).catch(() => targetIncident),
          matchedSelected
            ? (matchedSelected.id === targetIncident.id
                ? Promise.resolve(null)
                : apiClient.getAlertById(matchedSelected.id).catch(() => matchedSelected))
            : Promise.resolve(null),
        ]);

        setActiveIncident(hydratedIncident);
        if (resetSelection || !matchedSelected) {
          setSelectedAlert(null);
        } else if (matchedSelected.id === targetIncident.id) {
          setSelectedAlert(hydratedIncident);
        } else {
          setSelectedAlert(hydratedSelected);
        }
      }
    } catch (err) {
      console.error('Data fetch error:', err);
      setApiHealthy(false);
      setError(err.message || 'Failed to communicate with SOC backend API');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshAllData();
  }, []);

  // Handlers
  const handleInspectEvent = (ev, context = null) => {
    setInspectingEvent(ev);
    if (context?.returnToAlert) {
      setReturnAlertContext(context.returnToAlert);
    } else {
      setReturnAlertContext(null);
    }
    setActiveTab('inspector');
    setSelectedAlert(null);
  };

  const handleOpenIncident = async (alert) => {
    if (!alert) return;
    try {
      const detail = await apiClient.getAlertById(alert.id);
      setActiveIncident(detail);
    } catch {
      setActiveIncident(alert);
    }
    setActiveTab('incidents');
  };

  const handleSelectAlert = async (alert) => {
    try {
      const detail = await apiClient.getAlertById(alert.id);
      setSelectedAlert(detail);
    } catch {
      setSelectedAlert(alert);
    }
  };

  const invalidateMitreCache = useCallback(() => {
    setMitreCache({ key: null, versionsInfo: null, coverage: null });
  }, []);

  const handleLoadDemoData = useCallback(async (scenario = 'canonical') => {
    if (demoInFlightRef.current) return;
    demoInFlightRef.current = true;
    setIsLoadingDemo(true);
    setLoading(true);
    setError(null);
    setStatusToast(null);
    try {
      const targetScenario = typeof scenario === 'string' && scenario ? scenario : 'canonical';
      const res = await apiClient.loadSample(targetScenario);
      invalidateMitreCache();
      await refreshAllData({ resetSelection: true });
      setActiveTab('dashboard');
      const evCount = res?.events_count ?? 16;
      const alCount = res?.alerts_count ?? 5;
      setStatusToast(`Demo dataset loaded: ${evCount} telemetry events and ${alCount} correlated alerts ready.`);
    } catch (err) {
      setApiHealthy(false);
      setError(err.message || 'Failed to load demo scenario. Check FastAPI backend connection.');
    } finally {
      demoInFlightRef.current = false;
      setLoading(false);
      setIsLoadingDemo(false);
    }
  }, [invalidateMitreCache, refreshAllData, setActiveTab]);

  const handleResetDemo = () => handleLoadDemoData('canonical');

  const handleClearData = async () => {
    setLoading(true);
    setError(null);
    setStatusToast(null);
    try {
      await apiClient.clearData();
      setActiveIncident(null);
      setSelectedAlert(null);
      invalidateMitreCache();
      await refreshAllData({ resetSelection: true });
      setActiveTab('dashboard');
      setStatusToast('Active telemetry cleared. Ready for log ingestion or demo scenario.');
    } catch (err) {
      setError(err.message || 'Failed to clear telemetry dataset');
    } finally {
      setLoading(false);
    }
  };

  const handleLoadCanonical = () => handleLoadDemoData('canonical');

  const handleCreateCaseFromAlert = async (alert) => {
    try {
      await apiClient.createCase({
        title: `Investigation: ${alert.title}`,
        severity: alert.severity,
        summary: alert.what_happened,
        assigned_to: 'SOC Tier 2 Analyst',
        alert_ids: [alert.id],
      });
      await refreshAllData();
      setActiveTab('cases');
    } catch (err) {
      alert('Failed to create case: ' + err.message);
    }
  };

  const handleDownloadPdf = (alertId) => {
    window.location.href = apiClient.getPdfUrl(alertId);
  };

  const currentHeaderIncident = activeTab === 'incidents' ? (activeIncident || alerts?.[0] || null) : null;

  return (
    <div className="min-h-screen bg-[#F4F6F8] text-[#46515C] flex flex-col font-sans selection:bg-[#FCE8EC] selection:text-[#B9162D]">
      {/* White Top SOC Header */}
      <Navbar
        activeTab={activeTab}
        selectedIncident={currentHeaderIncident}
        relatedAlertCount={currentHeaderIncident?.related_alerts?.length || 0}
        onToggleMobileMenu={() => setMobileMenuOpen((v) => !v)}
        onOpenUpload={() => setIsUploadOpen(true)}
        onLoadDemoData={handleLoadDemoData}
        onLoadCanonical={handleLoadDemoData}
        onResetDemo={handleResetDemo}
        onClearData={handleClearData}
        onOpenExport={() => setIsExportOpen(true)}
        loading={loading}
        isLoadingDemo={isLoadingDemo}
        hasActiveData={(events?.length || 0) > 0}
        eventCount={events?.length || 0}
        apiHealthy={apiHealthy}
      />

      {/* Main Body with White Navigation Sidebar & Platinum Workspace */}
      <div className="flex-1 flex overflow-hidden">
        <Sidebar
          activeTab={activeTab}
          onTabChange={(tab) => setActiveTab(tab)}
          alertCount={alerts?.length || 0}
          caseCount={cases?.length || 0}
          eventCount={events?.length || 0}
          collapsed={sidebarCollapsed}
          onToggleCollapse={() => setSidebarCollapsed((v) => !v)}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
        />

        {/* Content Viewport */}
        <main className="flex-1 p-4 lg:p-5 overflow-y-auto max-h-[calc(100vh-56px)] bg-[#F4F6F8] space-y-4">
          <SocErrorBanner error={error} onRetry={refreshAllData} />
          <SocSuccessBanner message={statusToast} onDismiss={() => setStatusToast(null)} />

          {activeTab === 'dashboard' && (
            <Dashboard
              stats={stats}
              events={events}
              alerts={alerts}
              cases={cases}
              rulesCount={rulesCount}
              apiHealthy={apiHealthy}
              isLoadingDemo={isLoadingDemo}
              onSelectAlert={handleSelectAlert}
              onOpenIncident={handleOpenIncident}
              onInspectEvent={handleInspectEvent}
              onNavigateTab={setActiveTab}
              onOpenUpload={() => setIsUploadOpen(true)}
              onLoadDemoData={handleLoadDemoData}
              onLoadScenario={handleLoadDemoData}
            />
          )}

          {activeTab === 'scatter' && (
            <IncidentScatterPlot
              events={events}
              onInspectEvent={handleInspectEvent}
            />
          )}

          {activeTab === 'metrics' && (
            <MetricsView
              stats={stats}
              events={events}
              alerts={alerts}
              cachedRules={rules}
              cachedDiagnostics={rulesDiagnostics}
            />
          )}

          {activeTab === 'alerts_feed' && (
            <AlertsFeedView
              alerts={alerts}
              onOpenIncident={handleOpenIncident}
              onSelectAlert={handleSelectAlert}
              onNavigateTraceback={(alert) => {
                setSelectedAlert(alert);
                setActiveTab('traceback');
              }}
            />
          )}

          {activeTab === 'alerts' && (
            <AlertsList
              alerts={alerts}
              events={events}
              investigatingAlert={investigatingAlert}
              onInvestigateAlert={(al) => {
                setInvestigatingAlert(al);
                if (al) setActiveIncident(al);
              }}
              onOpenIncident={handleOpenIncident}
              onSelectAlert={handleSelectAlert}
              onInspectEvidence={(ev, alert) => {
                handleInspectEvent(ev, { returnToAlert: alert });
              }}
              onNavigateTraceback={(alert) => {
                setSelectedAlert(alert);
                setActiveTab('traceback');
              }}
              onNavigateGraph={(alert) => {
                setIncidentGraphAlert(alert);
              }}
              onCreateCase={handleCreateCaseFromAlert}
              onDownloadPdf={handleDownloadPdf}
            />
          )}

          {activeTab === 'incidents' && (
            <IncidentDetailView
              alerts={alerts}
              events={events}
              cachedRules={rules}
              selectedIncident={activeIncident}
              onSelectIncident={setActiveIncident}
              onIncidentLoaded={(resolved) => setActiveIncident((prev) => (prev?.id === resolved?.id ? resolved : prev))}
              onBack={() => setActiveTab('alerts')}
              onInspectEvent={(ev) => handleInspectEvent(ev, { returnToAlert: activeIncident })}
              onNavigateTraceback={(alert) => {
                setSelectedAlert(alert);
                setActiveTab('traceback');
              }}
              onCreateCase={handleCreateCaseFromAlert}
              onOpenPlaybooks={(al) => {
                setPlaybookTarget(al?.primary_user || al?.primary_host || al?.primary_ip || '');
                setIsPlaybooksOpen(true);
              }}
              onDownloadPdf={handleDownloadPdf}
              onAlertUpdated={() => refreshAllData()}
            />
          )}

          {activeTab === 'timeline' && (
            <EventTimeline
              events={events}
              alerts={alerts}
              selectedAlert={selectedAlert}
              onInspectEvent={handleInspectEvent}
            />
          )}

          {activeTab === 'traceback' && (
            <TracebackGraph
              alerts={alerts}
              events={events}
              selectedAlert={selectedAlert}
              preloadedAlert={activeIncident}
              onSelectAlert={handleSelectAlert}
              onInspectEvent={handleInspectEvent}
              onNavigateTab={setActiveTab}
              onOpenExport={() => setIsExportOpen(true)}
              onOpenUpload={() => setIsUploadOpen(true)}
              onLoadCanonical={handleLoadDemoData}
              isLoadingDemo={isLoadingDemo}
            />
          )}

          {activeTab === 'inspector' && (
            <EvidenceInspector
              events={events}
              initialEvent={inspectingEvent}
              returnAlertContext={returnAlertContext}
              onReturnToAlert={(alert) => {
                setActiveIncident(alert);
                setActiveTab('incidents');
              }}
            />
          )}

          {activeTab === 'mitre' && (
            <MitreMatrix
              alerts={alerts}
              mitreCache={mitreCache}
              onCacheMitre={setMitreCache}
            />
          )}

          {activeTab === 'cases' && (
            <CaseManagement
              cases={cases}
              onRefreshCases={refreshAllData}
              alerts={alerts}
              onSelectAlert={handleSelectAlert}
            />
          )}

          {activeTab === 'simulator' && (
            <SocSimulator defaultTarget={selectedAlert?.primary_user || alerts?.[0]?.primary_user || ''} />
          )}

          {activeTab === 'reports' && (
            <ReportsView
              alerts={alerts}
              events={events}
              stats={stats}
              onOpenExportModal={() => setIsExportOpen(true)}
            />
          )}

          {activeTab === 'settings' && (
            <SettingsView
              onCorrelationComplete={() => {
                invalidateMitreCache();
                return refreshAllData();
              }}
            />
          )}
        </main>
      </div>

      {/* Alert Detail & Explainability Modal */}
      {selectedAlert && (
        <AlertDetailModal
          alert={selectedAlert}
          onClose={() => setSelectedAlert(null)}
          onInspectEvent={(ev) => handleInspectEvent(ev, { returnToAlert: selectedAlert })}
          onNavigateTraceback={(alert) => {
            setSelectedAlert(alert);
            setActiveTab('traceback');
          }}
          onCreateCase={handleCreateCaseFromAlert}
          onOpenPlaybooks={() => {
            setPlaybookTarget(selectedAlert?.primary_user || selectedAlert?.primary_host || selectedAlert?.primary_ip || '');
            setIsPlaybooksOpen(true);
          }}
          onDownloadPdf={handleDownloadPdf}
          onAlertUpdated={() => refreshAllData()}
        />
      )}

      {/* Log Upload & Parser Modal */}
      <LogUploadModal
        isOpen={isUploadOpen}
        onClose={() => setIsUploadOpen(false)}
        onUploadSuccess={() => {
          invalidateMitreCache();
          return refreshAllData({ resetSelection: true });
        }}
        hasActiveData={(events?.length || 0) > 0}
      />

      {/* Response Playbooks Simulation Modal */}
      <PlaybooksModal
        isOpen={isPlaybooksOpen}
        onClose={() => setIsPlaybooksOpen(false)}
        defaultTarget={playbookTarget || selectedAlert?.primary_user || alerts?.[0]?.primary_user || ''}
      />

      {/* Export Report & Evidence Modal */}
      <ExportModal
        isOpen={isExportOpen}
        onClose={() => setIsExportOpen(false)}
        alerts={alerts}
        events={events}
        stats={stats}
      />

      {/* Incident Graph Modal */}
      {incidentGraphAlert && (
        <IncidentGraphModal
          alert={incidentGraphAlert}
          events={events}
          onClose={() => setIncidentGraphAlert(null)}
          onInspectEvent={(ev) => {
            setIncidentGraphAlert(null);
            handleInspectEvent(ev);
          }}
          onDownloadPdf={handleDownloadPdf}
        />
      )}
    </div>
  );
}
