/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        // TraceX Enterprise Light SOC Design System
        tracex: {
          white: '#FFFFFF',         // Pure White: workspace cards, sidebar, header, modals, terminals
          platinum: '#F4F6F8',      // Platinum White: main canvas & metric wells
          mist: '#F1F3F5',          // Silver Mist: hover states & secondary surfaces
          chrome: '#C7CDD3',        // Chrome Silver: primary borders & dividers
          steel: '#DDE2E7',         // Light Steel: subtle borders & grid lines
          gunmetal: '#555E69',      // Gunmetal Grey: secondary labels & metadata
          slate: '#46515C',         // Slate Text: primary dark-grey typography
          heading: '#2D353F',       // Deep Slate: high-contrast headings (non-black)
          crimson: '#E51B36',       // Crimson Red: critical alerts, primary actions, active focus
          deepCrimson: '#B9162D',   // Deep Crimson: crimson hover & high-contrast critical text
          softCrimson: '#FCE8EC',   // Soft Crimson: critical alert backgrounds
          green: '#16A34A',         // Cyber Green: healthy telemetry, verified evidence, terminal accents
          softGreen: '#E8F6ED',     // Soft Green: healthy status surface
        },
        // Semantic aliases mapped cleanly to Light SOC tokens
        forensic: {
          bg: '#F4F6F8',
          sidebar: '#FFFFFF',
          card: '#FFFFFF',
          cardHover: '#F1F3F5',
          border: '#C7CDD3',
          borderSubtle: '#DDE2E7',
          primary: '#E51B36',
          primaryHover: '#B9162D',
          accent: '#E51B36',
          warning: '#D97706',
          warningBg: '#FFFBEB',
          critical: '#E51B36',
          criticalBg: '#FCE8EC',
          verified: '#16A34A',
          verifiedBg: '#E8F6ED',
          text: '#46515C',
          textHeading: '#2D353F',
          textSecondary: '#555E69',
          textMuted: '#6E7785',
        },
      },
      fontFamily: {
        mono: ['JetBrains Mono', 'Fira Code', 'Consolas', 'monospace'],
        sans: ['Inter', 'system-ui', '-apple-system', 'sans-serif'],
      },
      boxShadow: {
        'subtle': '0 1px 2px 0 rgba(70, 81, 92, 0.05)',
        'card': '0 1px 3px 0 rgba(70, 81, 92, 0.06), 0 1px 2px -1px rgba(70, 81, 92, 0.04)',
        'dropdown': '0 8px 20px -4px rgba(70, 81, 92, 0.12), 0 2px 6px -2px rgba(70, 81, 92, 0.06)',
      }
    },
  },
  plugins: [],
};
