# TraceX — Obsidian & Chrome SOC Design System

**Version:** 1.0  
**Scope:** Visual Design Tokens, Typography, Component Standards, Accessibility & Edge Semantics  

---

## 1. Color Palette & Semantic Rules

| Token | Hex | Role & Allowed Usage |
|---|---|---|
| **Obsidian Black** | `#17191D` | Persistent left sidebar, top technical header, dark raw-log/terminal investigation panels, primary headings |
| **Platinum White** | `#F4F6F8` | Primary main workspace canvas, investigation page background, React Flow graph pane background |
| **White** | `#FFFFFF` | Elevated content cards, data tables, modal surfaces, tooltips |
| **Chrome Silver** | `#C7CDD3` | 1px structural borders, dividers, inactive sidebar labels, structural frames |
| **Gunmetal** | `#555E69` | Secondary technical labels, timestamps, metadata, neutral icons |
| **Crimson Red** | `#E51B36` | Critical alerts, suspicious activity markers, active sidebar border indicator, correlated graph edges |
| **Deep Crimson** | `#B9162D` | Hover/active state for Crimson Red controls, high-contrast critical badge text |
| **Soft Crimson** | `#FCE8EC` | Subtle tinted background for critical alerts, warning banners, error states |
| **Cyber Green** | `#16A34A` | Selective technical accent only: terminal/JSON syntax highlights, healthy telemetry status, verified evidence, resolved states |

**Strict Usage Constraints:**
1. Main workspace remains light (`#F4F6F8` / `#FFFFFF`); never turn the entire app dark.
2. Cyber Green (`#16A34A`) is strictly selective — never used as the dominant navigation or CTA color.
3. Severity is never communicated by color alone — badges always pair readable labels (`Critical`, `High`, `Medium`, `Low`, `P1`–`P4`) and/or icons.

---

## 2. Typography & Spacing

- **UI Sans:** `Inter, system-ui, -apple-system, sans-serif`
- **Technical Monospace:** `JetBrains Mono, Fira Code, Consolas, monospace` for Event IDs, Alert IDs, IP addresses, SHA-256 hashes, timestamps, MITRE IDs (`T1110`, `DET*`, `AN*`, `DC*`), and verbatim raw logs.
- **Border Radius & Elevation:** Crisp technical corners (`rounded-md` / `rounded-lg`), `1px solid #C7CDD3` structural borders, restrained `shadow-subtle` / `shadow-card`.

---

## 3. Traceback Edge Visual Semantics

| Relationship Type | Stroke Style | Color | Meaning |
|---|---|---|---|
| **Observed** | Solid (`strokeDasharray: none`) | Neutral Gunmetal / Obsidian (`#555E69`) | Direct observed network flow, process creation, or telemetry field |
| **Correlated** | Dashed (`5 4`) | Crimson Red (`#E51B36`) | Rule-correlated cross-event pivot or behavioral cluster |
| **Inferred** | Dashed (`3 4`) | Muted Chrome/Gunmetal (`#8C95A2`) | Contextual or heuristic link requiring analyst verification |

---

## 4. Accessibility & Responsive Standards

- Visible `:focus-visible` `2px solid #E51B36` outline on all interactive controls.
- Desktop (`>= 1024px`) persistent collapsible Obsidian sidebar (`w-64` / `w-16`); tablet/mobile (`< 1024px`) slide-over navigation drawer via top-bar menu button.
- High-contrast `#17191D` text on `#FFFFFF` / `#F4F6F8` surfaces and `#FFFFFF` / `#C7CDD3` text on `#17191D` panels.
