import React from 'react';
import {
  LayoutDashboard, FileText, BarChart3, Bell, ShieldAlert,
  Crosshair, GitCommit, Network, FileSearch, Shield,
  FolderKanban, Terminal, FileDown, Settings, ChevronLeft, ChevronRight, X
} from 'lucide-react';

export default function Sidebar({
  activeTab,
  onTabChange,
  alertCount = 0,
  caseCount = 0,
  eventCount = 0,
  collapsed = false,
  onToggleCollapse,
  mobileOpen = false,
  onCloseMobile,
}) {
  const navGroups = [
    {
      label: 'OVERVIEW',
      items: [
        { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
      ],
    },
    {
      label: 'TELEMETRY',
      items: [
        { id: 'scatter', label: 'Logs', icon: FileText, badge: eventCount > 0 ? eventCount : undefined, badgeType: 'neutral' },
        { id: 'metrics', label: 'Metrics', icon: BarChart3 },
        { id: 'inspector', label: 'Evidence Inspector', icon: FileSearch },
      ],
    },
    {
      label: 'DETECTION & INVESTIGATION',
      items: [
        { id: 'alerts_feed', label: 'Alerts', icon: Bell, badge: alertCount > 0 ? alertCount : undefined, badgeType: 'neutral' },
        { id: 'alerts', label: 'Correlated Alerts', icon: ShieldAlert, badge: alertCount > 0 ? alertCount : undefined, badgeType: 'crimson' },
        { id: 'incidents', label: 'Incidents', icon: Crosshair },
        { id: 'timeline', label: 'Timeline', icon: GitCommit },
        { id: 'traceback', label: 'Traceback', icon: Network },
      ],
    },
    {
      label: 'INTELLIGENCE & OPS',
      items: [
        { id: 'mitre', label: 'MITRE ATT&CK', icon: Shield },
        { id: 'cases', label: 'Cases', icon: FolderKanban, badge: caseCount > 0 ? caseCount : undefined, badgeType: 'neutral' },
        { id: 'simulator', label: 'SOC Simulator', icon: Terminal },
        { id: 'reports', label: 'Reports', icon: FileDown },
        { id: 'settings', label: 'Settings', icon: Settings },
      ],
    },
  ];

  const handleItemClick = (item) => {
    onTabChange(item.id);
    if (onCloseMobile) onCloseMobile();
  };

  const navContent = (
    <div className="flex flex-col h-full bg-[#FFFFFF] text-[#46515C] border-r border-[#C7CDD3] select-none">
      {/* Sidebar Header */}
      <div className="px-3 py-2.5 border-b border-[#DDE2E7] flex items-center justify-between gap-2">
        {!collapsed && (
          <div className="flex items-center gap-2 min-w-0">
            <span className="w-2 h-2 rounded-full bg-[#16A34A] shrink-0" />
            <span className="text-[10px] font-mono tracking-widest text-[#555E69] uppercase font-semibold truncate">
              SOC Navigation
            </span>
          </div>
        )}
        <div className="flex items-center gap-1 ml-auto">
          {onToggleCollapse && (
            <button
              type="button"
              onClick={onToggleCollapse}
              className="hidden lg:inline-flex p-1 rounded text-[#555E69] hover:text-[#2D353F] hover:bg-[#F1F3F5] transition"
              title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            >
              {collapsed ? <ChevronRight className="w-3.5 h-3.5" /> : <ChevronLeft className="w-3.5 h-3.5" />}
            </button>
          )}
          {onCloseMobile && (
            <button
              type="button"
              onClick={onCloseMobile}
              className="lg:hidden p-1 rounded text-[#555E69] hover:text-[#2D353F] hover:bg-[#F1F3F5]"
              aria-label="Close navigation"
            >
              <X className="w-4 h-4" />
            </button>
          )}
        </div>
      </div>

      {/* Grouped Navigation Items */}
      <nav aria-label="Primary SOC Navigation" className="p-2 space-y-3 flex-1 overflow-y-auto">
        {navGroups.map((group, gIdx) => (
          <div key={group.label} className={gIdx > 0 ? 'pt-2 border-t border-[#DDE2E7]' : ''}>
            {!collapsed && (
              <div className="px-2.5 pb-1 text-[9px] font-mono font-semibold tracking-wider text-[#555E69]/80 uppercase">
                {group.label}
              </div>
            )}
            <div className="space-y-0.5">
              {group.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleItemClick(item)}
                    title={collapsed ? item.label : undefined}
                    aria-current={isActive ? 'page' : undefined}
                    className={`w-full flex items-center ${collapsed ? 'justify-center px-2' : 'justify-between px-2.5'} py-1.5 rounded-md text-xs transition-colors group border-l-2 ${isActive
                        ? 'bg-[#FCE8EC]/75 text-[#B9162D] font-semibold border-l-[#E51B36]'
                        : 'text-[#46515C] hover:text-[#2D353F] hover:bg-[#F1F3F5] font-medium border-l-transparent'
                      }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <Icon
                        className={`w-4 h-4 shrink-0 transition-colors ${isActive ? 'text-[#E51B36]' : 'text-[#555E69] group-hover:text-[#2D353F]'
                          }`}
                      />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                    </div>
                    {!collapsed && item.badge !== undefined && (
                      <span
                        className={`text-[10px] font-mono px-1.5 py-0.2 rounded font-semibold shrink-0 ${item.badgeType === 'crimson'
                            ? 'bg-[#FCE8EC] text-[#B9162D] border border-[#E51B36]/30'
                            : 'bg-[#F1F3F5] text-[#555E69] border border-[#DDE2E7]'
                          }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Forensic Integrity Panel */}
      {!collapsed && (
        <div className="p-2.5 m-2 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] text-[11px] text-[#555E69]">
          <div className="flex items-center gap-1.5 text-[#16A34A] font-semibold mb-1 font-mono text-[10px] uppercase tracking-wider">
            <Shield className="w-3.5 h-3.5 text-[#16A34A] shrink-0" />
            <span>Evidence Integrity</span>
          </div>
          <p className="text-[10px] leading-relaxed text-[#555E69]">
            Raw logs preserved verbatim. Correlations are investigative leads requiring analyst review.
          </p>
        </div>
      )}
    </div>
  );

  return (
    <>
      {/* Desktop Persistent White Sidebar */}
      <aside className={`${collapsed ? 'w-14' : 'w-60'} hidden lg:flex flex-col shrink-0 min-h-[calc(100vh-56px)] transition-all duration-150`}>
        {navContent}
      </aside>

      {/* Mobile / Tablet Drawer Overlay */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-[#46515C]/30 backdrop-blur-[2px]" onClick={onCloseMobile} />
          <aside className="relative z-10 w-64 max-w-[82vw] h-full shadow-dropdown">
            {navContent}
          </aside>
        </div>
      )}
    </>
  );
}
