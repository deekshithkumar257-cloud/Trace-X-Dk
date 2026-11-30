import React from 'react';
import { AlertCircle, CheckCircle2, HelpCircle, RefreshCw, Search, Shield } from 'lucide-react';

/**
 * Centralized Light SOC colour tokens for JS consumers (Recharts, React Flow, inline SVG).
 */
export const SOC_COLORS = {
  white: '#FFFFFF',
  platinum: '#F4F6F8',
  mist: '#F1F3F5',
  chrome: '#C7CDD3',
  steel: '#DDE2E7',
  gunmetal: '#555E69',
  slate: '#475569',
  graphite: '#475569',
  heading: '#2D353F',
  crimson: '#E51B36',
  deepCrimson: '#B9162D',
  coralCrimson: '#FB7185',
  softCrimson: '#FCE8EC',
  green: '#16A34A',
  softGreen: '#E8F6ED',
  amber: '#B45309',
  softAmber: '#FFFBEB',
  amberBorder: '#FDE68A',
};

export function SocCard({ children, className = '', title, subtitle, icon: Icon, actions, noPadding = false }) {
  return (
    <section className={`bg-[#FFFFFF] border border-[#C7CDD3] rounded-lg shadow-card overflow-hidden ${className}`}>
      {(title || actions) && (
        <div className="px-4 py-3 border-b border-[#DDE2E7] bg-[#FFFFFF] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            {Icon && (
              <div className="w-7 h-7 rounded-md bg-[#F4F6F8] border border-[#DDE2E7] flex items-center justify-center shrink-0">
                <Icon className="w-3.5 h-3.5 text-[#555E69]" />
              </div>
            )}
            <div className="min-w-0">
              {title && <h3 className="text-[13px] font-semibold text-[#2D353F] truncate">{title}</h3>}
              {subtitle && <p className="text-[11px] text-[#555E69] truncate">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
        </div>
      )}
      <div className={noPadding ? '' : 'p-4'}>{children}</div>
    </section>
  );
}

export function MetricCard({
  label,
  value,
  subtext,
  unit,
  icon: Icon,
  accent = 'neutral', // 'neutral' | 'graphite' | 'crimson' | 'green'
  progress, // optional 0..100 numeric bar for infographic micro-bar
  onClick,
  active = false,
}) {
  const accentStyles = {
    crimson: {
      stripe: 'border-t-2 border-t-[#E51B36]',
      value: 'text-[#B9162D]',
      iconBox: 'bg-[#FCE8EC] border-[#E51B36]/30 text-[#E51B36]',
      bar: 'bg-[#E51B36]',
      hover: 'hover:border-[#E51B36]',
    },
    green: {
      stripe: 'border-t-2 border-t-[#16A34A]',
      value: 'text-[#16A34A]',
      iconBox: 'bg-[#E8F6ED] border-[#16A34A]/30 text-[#16A34A]',
      bar: 'bg-[#16A34A]',
      hover: 'hover:border-[#16A34A]',
    },
    graphite: {
      stripe: 'border-t-2 border-t-[#475569]',
      value: 'text-[#2D353F]',
      iconBox: 'bg-[#F1F3F5] border-[#C7CDD3] text-[#475569]',
      bar: 'bg-[#475569]',
      hover: 'hover:border-[#475569]',
    },
    neutral: {
      stripe: 'border-t-2 border-t-[#475569]',
      value: 'text-[#2D353F]',
      iconBox: 'bg-[#F4F6F8] border-[#DDE2E7] text-[#475569]',
      bar: 'bg-[#475569]',
      hover: 'hover:border-[#475569]',
    },
  }[accent] || {
    stripe: 'border-t-2 border-t-[#475569]',
    value: 'text-[#2D353F]',
    iconBox: 'bg-[#F4F6F8] border-[#DDE2E7] text-[#475569]',
    bar: 'bg-[#475569]',
    hover: 'hover:border-[#475569]',
  };

  const clampedProgress = typeof progress === 'number' && !isNaN(progress)
    ? Math.max(0, Math.min(100, progress))
    : null;

  return (
    <div
      onClick={onClick}
      role={onClick ? 'button' : undefined}
      tabIndex={onClick ? 0 : undefined}
      onKeyDown={onClick ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onClick(); } } : undefined}
      className={`bg-[#FFFFFF] border rounded-lg p-3.5 shadow-subtle transition-all ${accentStyles.stripe} ${
        active ? 'border-[#E51B36] ring-1 ring-[#E51B36]/25' : 'border-[#C7CDD3]'
      } ${onClick ? `cursor-pointer ${accentStyles.hover}` : ''}`}
    >
      <div className="flex items-center justify-between gap-2">
        <span className="text-[10px] font-semibold uppercase tracking-wider text-[#555E69] leading-tight">
          {label}
        </span>
        {Icon && (
          <div className={`w-7 h-7 rounded-md border flex items-center justify-center shrink-0 ${accentStyles.iconBox}`}>
            <Icon className="w-3.5 h-3.5" />
          </div>
        )}
      </div>
      <div className="mt-2 flex items-baseline gap-1.5">
        <span className={`text-xl font-bold font-mono tabular-nums tracking-tight ${accentStyles.value}`}>
          {value}
        </span>
        {unit && <span className="text-[11px] font-mono text-[#555E69]">{unit}</span>}
      </div>
      {clampedProgress !== null && (
        <div className="mt-2 h-1.5 w-full rounded-full bg-[#F1F3F5] overflow-hidden">
          <div
            className={`h-full rounded-full transition-all ${accentStyles.bar}`}
            style={{ width: `${clampedProgress}%` }}
          />
        </div>
      )}
      {subtext && <p className="mt-1.5 text-[11px] text-[#555E69] truncate">{subtext}</p>}
    </div>
  );
}

export function SeverityBadge({ severity, score }) {
  const s = (severity || '').toUpperCase();
  let cls = 'bg-[#F1F3F5] text-[#46515C] border-[#C7CDD3]';
  if (s === 'CRITICAL') {
    cls = 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]/45';
  } else if (s === 'HIGH') {
    cls = 'bg-[#FCE8EC]/70 text-[#B9162D] border-[#E51B36]/30';
  } else if (s === 'MEDIUM') {
    cls = 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]';
  } else if (s === 'LOW') {
    cls = 'bg-[#F1F3F5] text-[#555E69] border-[#C7CDD3]';
  }
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase border ${cls}`}>
      <span>{severity || 'Medium'}</span>
      {score !== undefined && score !== null && <span>({score})</span>}
    </span>
  );
}

export function PriorityBadge({ priority, score }) {
  const p = (priority || 'P3').toUpperCase();
  const isTop = p === 'P1' || p === 'P2';
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase border ${
        isTop
          ? 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]/35'
          : 'bg-[#F4F6F8] text-[#46515C] border-[#C7CDD3]'
      }`}
    >
      <span>Priority: {p}</span>
      {score !== undefined && score !== null && <span>({score})</span>}
    </span>
  );
}

export function ConfidenceBadge({ confidence, score }) {
  return (
    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase border bg-[#F4F6F8] text-[#46515C] border-[#C7CDD3]">
      <span>Conf: {confidence || 'Medium'}</span>
      {score !== undefined && score !== null && <span>({score}%)</span>}
    </span>
  );
}

export function StatusBadge({ status }) {
  const st = (status || 'New').toLowerCase();
  let cls = 'bg-[#F1F3F5] text-[#46515C] border-[#C7CDD3]';
  if (['resolved', 'closed', 'healthy', 'verified', 'validated', 'success'].includes(st)) {
    cls = 'bg-[#E8F6ED] text-[#16A34A] border-[#16A34A]/35';
  } else if (['investigating', 'in progress', 'active', 'triaged'].includes(st)) {
    cls = 'bg-[#FFFBEB] text-[#B45309] border-[#FDE68A]';
  } else if (['new', 'critical', 'contained', 'failed', 'error'].includes(st)) {
    cls = 'bg-[#FCE8EC] text-[#B9162D] border-[#E51B36]/35';
  }
  return (
    <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-semibold uppercase border ${cls}`}>
      {status || 'New'}
    </span>
  );
}

export function SocButton({
  children,
  variant = 'secondary', // 'primary' | 'secondary' | 'subtle' | 'success' | 'danger'
  size = 'md',
  className = '',
  disabled = false,
  ...props
}) {
  const variants = {
    primary: 'bg-[#E51B36] hover:bg-[#B9162D] text-[#FFFFFF] border border-[#B9162D]/30 shadow-subtle',
    secondary: 'bg-[#FFFFFF] hover:bg-[#F1F3F5] text-[#46515C] border border-[#C7CDD3] shadow-subtle',
    subtle: 'bg-[#F4F6F8] hover:bg-[#F1F3F5] text-[#46515C] border border-[#DDE2E7]',
    success: 'bg-[#E8F6ED] hover:bg-[#16A34A] text-[#16A34A] hover:text-[#FFFFFF] border border-[#16A34A]/35',
    danger: 'bg-[#FCE8EC] hover:bg-[#E51B36] text-[#B9162D] hover:text-[#FFFFFF] border border-[#E51B36]/40',
  };
  const sizes = {
    sm: 'px-2.5 py-1 text-[11px]',
    md: 'px-3 py-1.5 text-xs',
    lg: 'px-4 py-2 text-xs',
  };
  return (
    <button
      disabled={disabled}
      className={`inline-flex items-center justify-center gap-1.5 rounded-md font-semibold transition-colors disabled:opacity-50 disabled:cursor-not-allowed ${variants[variant]} ${sizes[size]} ${className}`}
      {...props}
    >
      {children}
    </button>
  );
}

export function SocTabs({ tabs = [], activeTab, onChange, className = '' }) {
  return (
    <div className={`flex items-center gap-1 border-b border-[#C7CDD3] overflow-x-auto overflow-y-hidden ${className}`} role="tablist">
      {tabs.map((tab) => {
        const isActive = activeTab === tab.id;
        const Icon = tab.icon;
        return (
          <button
            key={tab.id}
            type="button"
            role="tab"
            aria-selected={isActive}
            onClick={() => onChange(tab.id)}
            className={`inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold border-b-2 transition-colors whitespace-nowrap -mb-px ${
              isActive
                ? 'border-[#E51B36] text-[#2D353F] bg-[#FFFFFF]'
                : 'border-transparent text-[#555E69] hover:text-[#2D353F] hover:bg-[#F1F3F5]/70'
            }`}
          >
            {Icon && <Icon className={`w-3.5 h-3.5 ${isActive ? 'text-[#E51B36]' : 'text-[#555E69]'}`} />}
            <span>{tab.label}</span>
            {tab.count !== undefined && tab.count !== null && (
              <span
                className={`text-[10px] font-mono px-1.5 py-0.2 rounded ${
                  isActive
                    ? 'bg-[#FCE8EC] text-[#B9162D]'
                    : 'bg-[#F1F3F5] text-[#555E69]'
                }`}
              >
                {tab.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function SocSearchInput({ value, onChange, placeholder = 'Search...', className = '', ariaLabel }) {
  return (
    <div className={`relative ${className}`}>
      <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-[#555E69] pointer-events-none" />
      <input
        type="text"
        value={value}
        onChange={onChange}
        placeholder={placeholder}
        aria-label={ariaLabel || placeholder}
        className="w-full bg-[#FFFFFF] border border-[#C7CDD3] rounded-md pl-8 pr-3 py-1.5 text-xs text-[#46515C] placeholder-[#555E69]/75 focus:outline-none focus:border-[#E51B36] shadow-subtle"
      />
    </div>
  );
}

export function LightTerminalPanel({ title = 'Raw Output', children, actions, className = '' }) {
  return (
    <div className={`bg-[#FFFFFF] border border-[#C7CDD3] rounded-lg overflow-hidden shadow-subtle ${className}`}>
      <div className="px-3.5 py-2 bg-[#F1F3F5] border-b border-[#DDE2E7] flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-[11px] font-mono font-semibold text-[#46515C]">
          <span className="w-2 h-2 rounded-full bg-[#16A34A]" />
          <span>{title}</span>
        </div>
        {actions}
      </div>
      <div className="bg-[#FFFFFF] p-3.5 font-mono text-xs text-[#46515C] leading-relaxed">
        {children}
      </div>
    </div>
  );
}

export function SocEmptyState({ icon: Icon = HelpCircle, title, description, action }) {
  return (
    <div className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-lg p-10 text-center space-y-3 shadow-subtle">
      <div className="w-10 h-10 rounded-lg bg-[#F4F6F8] border border-[#DDE2E7] flex items-center justify-center mx-auto">
        <Icon className="w-5 h-5 text-[#555E69]" />
      </div>
      <div className="space-y-1 max-w-md mx-auto">
        <h3 className="text-sm font-semibold text-[#2D353F]">{title}</h3>
        {description && <p className="text-xs text-[#555E69] leading-relaxed">{description}</p>}
      </div>
      {action && <div className="pt-1">{action}</div>}
    </div>
  );
}

export function SocLoadingState({ message = 'Loading telemetry from backend...' }) {
  return (
    <div className="bg-[#FFFFFF] border border-[#C7CDD3] rounded-lg p-8 text-center flex flex-col items-center gap-2.5 shadow-subtle">
      <RefreshCw className="w-5 h-5 text-[#E51B36] animate-spin" />
      <span className="text-xs font-mono text-[#555E69]">{message}</span>
    </div>
  );
}

export function SocErrorBanner({ error, onRetry }) {
  if (!error) return null;
  return (
    <div className="p-3 rounded-lg bg-[#FCE8EC] border border-[#E51B36]/40 text-[#B9162D] text-xs flex items-center justify-between gap-3 shadow-subtle" role="alert">
      <div className="flex items-center gap-2">
        <AlertCircle className="w-4 h-4 text-[#E51B36] shrink-0" />
        <span>Backend API Warning: {error}. Verify FastAPI backend connectivity and retry.</span>
      </div>
      {onRetry && (
        <SocButton variant="primary" size="sm" onClick={onRetry}>
          Retry Connection
        </SocButton>
      )}
    </div>
  );
}

export function SocSuccessBanner({ message, onDismiss }) {
  if (!message) return null;
  return (
    <div className="p-3 rounded-lg bg-[#E8F6ED] border border-[#16A34A]/40 text-[#16A34A] text-xs flex items-center justify-between gap-3 shadow-subtle" role="status">
      <div className="flex items-center gap-2">
        <CheckCircle2 className="w-4 h-4 text-[#16A34A] shrink-0" />
        <span className="font-medium text-[#2D353F]">{message}</span>
      </div>
      {onDismiss && (
        <SocButton variant="subtle" size="sm" onClick={onDismiss}>
          Dismiss
        </SocButton>
      )}
    </div>
  );
}

export function TelemetryHealthPill({ healthy = true, count = 0 }) {
  return (
    <div className="inline-flex items-center gap-2 px-2.5 py-1 rounded-md bg-[#F4F6F8] border border-[#C7CDD3] text-[11px] font-mono">
      {healthy && count > 0 ? (
        <>
          <CheckCircle2 className="w-3.5 h-3.5 text-[#16A34A]" />
          <span className="text-[#46515C] font-semibold">
            Telemetry Active ({count.toLocaleString()} records)
          </span>
        </>
      ) : (
        <>
          <Shield className="w-3.5 h-3.5 text-[#555E69]" />
          <span className="text-[#555E69]">Ready — Awaiting Log Ingestion</span>
        </>
      )}
    </div>
  );
}
