import type { Config } from "tailwindcss";
import tailwindAnimate from "tailwindcss-animate";
import apexPreset from "@onixus/apex-tokens/tailwind-v3";

// Generated CommonJS: its `darkMode` and `zIndex` are looser than Config.
const apex = apexPreset as unknown as Partial<Config>;

/**
 * Tremor paints both its light and `dark:` classes. Point them at the same
 * APEX variables so a card follows the theme instead of staying white.
 */
const tremorPalette = {
  brand: {
    faint: "rgb(var(--apex-accent-subtle-rgb) / <alpha-value>)",
    muted: "rgb(var(--apex-accent-rgb) / 0.35)",
    subtle: "rgb(var(--apex-accent-rgb) / 0.6)",
    DEFAULT: "rgb(var(--apex-accent-rgb) / <alpha-value>)",
    emphasis: "rgb(var(--apex-accent-rgb) / <alpha-value>)",
    inverted: "rgb(var(--apex-on-accent-rgb) / <alpha-value>)",
  },
  background: {
    muted: "rgb(var(--apex-bg-sunken-rgb) / <alpha-value>)",
    subtle: "rgb(var(--apex-surface-2-rgb) / <alpha-value>)",
    DEFAULT: "rgb(var(--apex-surface-1-rgb) / <alpha-value>)",
    emphasis: "rgb(var(--apex-text-secondary-rgb) / <alpha-value>)",
  },
  border: {
    DEFAULT: "rgb(var(--apex-border-subtle-rgb) / <alpha-value>)",
  },
  ring: {
    DEFAULT: "rgb(var(--apex-border-subtle-rgb) / <alpha-value>)",
  },
  content: {
    subtle: "rgb(var(--apex-text-muted-rgb) / <alpha-value>)",
    DEFAULT: "rgb(var(--apex-text-secondary-rgb) / <alpha-value>)",
    emphasis: "rgb(var(--apex-text-primary-rgb) / <alpha-value>)",
    strong: "rgb(var(--apex-text-primary-rgb) / <alpha-value>)",
    inverted: "rgb(var(--apex-bg-canvas-rgb) / <alpha-value>)",
  },
};

const config: Config = {
  presets: [apex],
  darkMode: ["class"],
  content: [
    "./src/pages/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/components/**/*.{js,ts,jsx,tsx,mdx}",
    "./src/app/**/*.{js,ts,jsx,tsx,mdx}",
    "./node_modules/@tremor/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    transparent: "transparent",
    current: "currentColor",
    extend: {
      colors: {
        border: "hsl(var(--border))",
        input: "hsl(var(--input))",
        ring: "hsl(var(--ring))",
        control: "rgb(var(--apex-border-control-rgb) / <alpha-value>)",
        warning: "rgb(var(--apex-warning-rgb) / <alpha-value>)",
        success: "rgb(var(--apex-success-rgb) / <alpha-value>)",
        // Names the console grew before the shared preset. The preset owns the
        // canonical APEX names (bg-canvas, text-primary, sev-critical, …); these
        // point at the same variables so both spellings resolve.
        canvas: "rgb(var(--apex-bg-canvas-rgb) / <alpha-value>)",
        sunken: "rgb(var(--apex-bg-sunken-rgb) / <alpha-value>)",
        surface: {
          1: "rgb(var(--apex-surface-1-rgb) / <alpha-value>)",
          2: "rgb(var(--apex-surface-2-rgb) / <alpha-value>)",
          3: "rgb(var(--apex-surface-3-rgb) / <alpha-value>)",
        },
        "border-subtle": "rgb(var(--apex-border-subtle-rgb) / <alpha-value>)",
        "border-strong": "rgb(var(--apex-border-strong-rgb) / <alpha-value>)",
        text: {
          primary: "rgb(var(--apex-text-primary-rgb) / <alpha-value>)",
          secondary: "rgb(var(--apex-text-secondary-rgb) / <alpha-value>)",
          muted: "rgb(var(--apex-text-muted-rgb) / <alpha-value>)",
          disabled: "rgb(var(--apex-text-disabled-rgb) / <alpha-value>)",
        },
        danger: {
          DEFAULT: "rgb(var(--apex-danger-rgb) / <alpha-value>)",
          subtle: "rgb(var(--apex-danger-subtle-rgb) / <alpha-value>)",
        },
        info: {
          DEFAULT: "rgb(var(--apex-info-rgb) / <alpha-value>)",
          subtle: "rgb(var(--apex-info-subtle-rgb) / <alpha-value>)",
        },
        "success-subtle": "rgb(var(--apex-success-subtle-rgb) / <alpha-value>)",
        "warning-subtle": "rgb(var(--apex-warning-subtle-rgb) / <alpha-value>)",
        "accent-subtle": "rgb(var(--apex-accent-subtle-rgb) / <alpha-value>)",
        sev: {
          critical: "rgb(var(--apex-sev-critical-rgb) / <alpha-value>)",
          high: "rgb(var(--apex-sev-high-rgb) / <alpha-value>)",
          medium: "rgb(var(--apex-sev-medium-rgb) / <alpha-value>)",
          low: "rgb(var(--apex-sev-low-rgb) / <alpha-value>)",
          info: "rgb(var(--apex-sev-info-rgb) / <alpha-value>)",
        },
        background: "hsl(var(--background))",
        foreground: "hsl(var(--foreground))",
        primary: {
          DEFAULT: "hsl(var(--primary))",
          foreground: "hsl(var(--primary-foreground))",
        },
        secondary: {
          DEFAULT: "hsl(var(--secondary))",
          foreground: "hsl(var(--secondary-foreground))",
        },
        destructive: {
          DEFAULT: "hsl(var(--destructive))",
          foreground: "hsl(var(--destructive-foreground))",
        },
        muted: {
          DEFAULT: "hsl(var(--muted))",
          foreground: "hsl(var(--muted-foreground))",
        },
        accent: {
          DEFAULT: "hsl(var(--accent))",
          foreground: "hsl(var(--accent-foreground))",
        },
        popover: {
          DEFAULT: "hsl(var(--popover))",
          foreground: "hsl(var(--popover-foreground))",
        },
        card: {
          DEFAULT: "hsl(var(--card))",
          foreground: "hsl(var(--card-foreground))",
        },
        // Flat names: Tremor appends a shade only for Tailwind base colours.
        viz1: "rgb(var(--apex-viz-1-rgb) / <alpha-value>)",
        viz2: "rgb(var(--apex-viz-2-rgb) / <alpha-value>)",
        viz3: "rgb(var(--apex-viz-3-rgb) / <alpha-value>)",
        viz4: "rgb(var(--apex-viz-4-rgb) / <alpha-value>)",
        viz5: "rgb(var(--apex-viz-5-rgb) / <alpha-value>)",
        viz6: "rgb(var(--apex-viz-6-rgb) / <alpha-value>)",
        viz7: "rgb(var(--apex-viz-7-rgb) / <alpha-value>)",
        viz8: "rgb(var(--apex-viz-8-rgb) / <alpha-value>)",
        sevinfo: "rgb(var(--apex-sev-info-rgb) / <alpha-value>)",
        sevlow: "rgb(var(--apex-sev-low-rgb) / <alpha-value>)",
        sevmedium: "rgb(var(--apex-sev-medium-rgb) / <alpha-value>)",
        sevhigh: "rgb(var(--apex-sev-high-rgb) / <alpha-value>)",
        sevcritical: "rgb(var(--apex-sev-critical-rgb) / <alpha-value>)",
        // Modal and drawer scrim. One token instead of bg-black/<alpha>.
        overlay: "rgb(var(--apex-bg-canvas-rgb) / 0.8)",
        tremor: tremorPalette,
        "dark-tremor": tremorPalette,
      },
      borderRadius: {
        lg: "var(--radius)",
        md: "calc(var(--radius) - 4px)",
        sm: "calc(var(--radius) - 6px)",
        "tremor-small": "0.375rem",
        "tremor-default": "0.5rem",
        "tremor-full": "9999px",
      },
      boxShadow: {
        // Depth is the 1px ring. A tremor drop shadow reads as a second theme.
        "tremor-input": "none",
        "tremor-card": "none",
        "tremor-dropdown": "none",
        "dark-tremor-input": "none",
        "dark-tremor-card": "none",
        "dark-tremor-dropdown": "none",
      },
      fontFamily: {
        sans: ["var(--font-inter)", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["var(--font-jetbrains)", "ui-monospace", "monospace"],
      },
      fontSize: {
        "tremor-label": ["0.75rem", { lineHeight: "1rem" }],
        "tremor-default": ["0.875rem", { lineHeight: "1.25rem" }],
        "tremor-title": ["1.125rem", { lineHeight: "1.75rem" }],
        "tremor-metric": ["1.875rem", { lineHeight: "2.25rem" }],
        // APEX type scale: body-sm for field labels and dense tables.
        "body-sm": ["0.8125rem", { lineHeight: "1.125rem" }],
        h3: ["0.9375rem", { lineHeight: "1.375rem", fontWeight: "600" }],
        caption: ["0.75rem", { lineHeight: "1rem", fontWeight: "500" }],
        overline: ["0.6875rem", { lineHeight: "1rem", fontWeight: "600", letterSpacing: "0.08em" }],
      },
    },
  },
  safelist: [
    {
      pattern:
        /^(?:bg|text|border|stroke|fill|ring)-(?:viz[1-8]|sevinfo|sevlow|sevmedium|sevhigh|sevcritical)$/,
      variants: ["hover", "dark", "data-[selected]"],
    },
  ],
  plugins: [tailwindAnimate],
};

export default config;
