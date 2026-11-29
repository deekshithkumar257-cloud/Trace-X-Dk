# TRACEX — Light SOC Design System Specification

**Version:** 2.0 (OpenObserve-Inspired Enterprise Light SOC)  
**Source of Truth:** `frontend/tailwind.config.js`, `frontend/src/index.css`, `frontend/src/components/ui/SocPrimitives.jsx`

---

## 1. Strict Light-Based Colour System

Zero black backgrounds, zero dark sidebars, and zero dark-mode terminal panels are permitted anywhere in TraceX.

### Primary Neutrals
| Token | Hex | Usage |
|---|---|---|
| Pure White | `#FFFFFF` | Main cards, sidebar, top header, modals, dropdowns, light terminal/code panels |
| Platinum White | `#F4F6F8` | Application workspace canvas, subtle metric wells, table headers |
| Silver Mist | `#F1F3F5` | Hover rows, inactive neutral pills, terminal title bars, secondary buttons |
| Chrome Silver | `#C7CDD3` | Primary card borders, input borders, table dividers, structural outlines |
| Light Steel | `#DDE2E7` | Subtle internal separators, chart gridlines, nested card borders |
| Gunmetal Grey | `#555E69` | Secondary labels, timestamps, metadata, muted icons |
| Slate Text | `#46515C` | Primary body text, table values, dark-grey typography (never pure black) |
| Deep Slate Heading | `#2D353F` | High-contrast dark-grey titles and KPI figures on white surfaces |

### Security Accents
| Token | Hex | Usage |
|---|---|---|
| Crimson Red | `#E51B36` | Critical alerts, suspicious indicators, primary investigation CTAs, active nav accent, correlated graph paths |
| Deep Crimson | `#B9162D` | Hover state for primary crimson actions, high-contrast critical text |
| Soft Crimson | `#FCE8EC` | Critical badge fills, suspicious callout wells, subtle error banners |
| Cyber Green | `#16A34A` | Healthy telemetry/API status, verified evidence integrity, resolved states, code/terminal syntax accents |
| Soft Green | `#E8F6ED` | Healthy telemetry pills, verified custody badges, successful simulation highlights |

### Semantic Safety Rules
- **Green is never used to imply an active incident is safe.** Workflow states (`New`, `Triaged`, `Investigating`) use neutral or warning/crimson indicators; only `Resolved` / `Healthy Telemetry` / `Verified Evidence` / `Detection Validated` use Cyber Green with explicit labels.
- **Graph edge semantics (`TracebackGraph`):**
  - `Observed` -> Neutral Chrome/Gunmetal Grey (`#555E69`)
  - `Correlated` -> Crimson Red (`#E51B36`)
  - `Inferred` -> Neutral Dashed Steel (`#7C8794`, dashed)

---

## 2. Typography & Spacing Scale

- **UI Sans:** `'Inter', system-ui, -apple-system, sans-serif`
- **Technical Monospace:** `'JetBrains Mono', 'Fira Code', Consolas, monospace` (Event IDs, IPs, timestamps, hashes, rules, raw logs)
- **Density:** OpenObserve-inspired compact enterprise density — `14px` top header (`h-14`), `240px` collapsible white sidebar (`w-60`), `12px–16px` card padding (`p-3.5` / `p-4`), crisp `1px solid #C7CDD3` borders, minimal `0 1px 2px rgba(45,53,63,0.05)` shadows.

---

## 3. Reusable Component Primitives (`SocPrimitives.jsx`)

Centralized in `frontend/src/components/ui/SocPrimitives.jsx`:
- `SOC_COLORS`: Exported JS colour constants for Recharts and React Flow.
- `SocCard`: Standard white card with Chrome Silver border and optional header bar.
- `MetricCard`: Compact KPI tile with label, monospace metric, subtitle, and status icon.
- `SeverityBadge`, `PriorityBadge`, `ConfidenceBadge`, `StatusBadge`: Uniform semantic badges.
- `SocTabs`: OpenObserve-style compact horizontal tab bar with counts.
- `SocButton`: Standardized button variants (`primary` Crimson, `secondary` White/Chrome, `subtle` Silver Mist, `success` Cyber Green, `danger` Soft Crimson).
- `SocSearchInput`, `SocSelect`: Standardized form controls with accessible focus rings.
- `LightTerminalPanel`: Pure White (`#FFFFFF`) monospace log/console viewer with Silver Mist (`#F1F3F5`) header bar, Slate Text (`#46515C`), and Cyber Green (`#16A34A`) status accents.
- `SocEmptyState`, `SocLoadingState`, `SocErrorBanner`: Uniform feedback states.
