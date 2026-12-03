import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

/**
 * #603: the pairs the console actually paints must clear WCAG AA — 4.5:1 for
 * text, 3:1 for control borders and for icons that carry meaning. Values come
 * from the vendored package, so a token bump that breaks a pair fails here
 * instead of in a screenshot review.
 */

const TOKENS = path.resolve(__dirname, "../../vendor/apex-tokens/tokens.css");

/**
 * The first `{...}` after `selector`. A bare `[^}]*` would stop at the `}` of
 * the `@media print` rule that precedes the light theme in tokens.css, so the
 * light assertions would silently run against the dark palette.
 */
function themeBlock(css: string, selector: string): Record<string, string> {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const start = css.search(new RegExp(`${escaped}\\s*\\{`));
  if (start < 0) throw new Error(`no token block for ${selector}`);
  const open = css.indexOf("{", start);
  let depth = 0;
  let end = open;
  for (; end < css.length; end++) {
    if (css[end] === "{") depth++;
    else if (css[end] === "}" && --depth === 0) break;
  }
  const vars: Record<string, string> = {};
  for (const line of css.slice(open + 1, end).split("\n")) {
    const found = line.match(/--apex-([\w-]+):\s*(#[0-9a-fA-F]{6})/);
    if (found) vars[found[1]] = found[2];
  }
  if (!vars.accent) throw new Error(`no colours parsed for ${selector}`);
  return vars;
}

function channel(value: number): number {
  const scaled = value / 255;
  return scaled <= 0.04045 ? scaled / 12.92 : ((scaled + 0.055) / 1.055) ** 2.4;
}

function luminance(hex: string): number {
  const rgb = [1, 3, 5].map((offset) => parseInt(hex.slice(offset, offset + 2), 16));
  return 0.2126 * channel(rgb[0]) + 0.7152 * channel(rgb[1]) + 0.0722 * channel(rgb[2]);
}

function contrast(foreground: string, background: string): number {
  const [lighter, darker] = [luminance(foreground), luminance(background)].sort((a, b) => b - a);
  return (lighter + 0.05) / (darker + 0.05);
}

const TEXT: [string, string][] = [
  ["text-primary", "bg-canvas"],
  ["text-primary", "bg-sunken"],
  ["text-primary", "surface-1"],
  ["text-primary", "surface-2"],
  ["text-primary", "surface-3"],
  ["text-secondary", "bg-canvas"],
  ["text-secondary", "bg-sunken"],
  ["text-secondary", "surface-1"],
  ["text-secondary", "surface-2"],
  ["text-secondary", "surface-3"],
  ["text-muted", "bg-canvas"],
  ["text-muted", "bg-sunken"],
  ["text-muted", "surface-1"],
  ["text-muted", "surface-2"],
  ["on-accent", "accent"],
  ["accent", "accent-subtle"],
  ["success", "success-subtle"],
  ["warning", "warning-subtle"],
  ["danger", "danger-subtle"],
  ["sev-critical", "sev-critical-subtle"],
  ["sev-high", "sev-high-subtle"],
  ["sev-medium", "sev-medium-subtle"],
  ["sev-low", "sev-low-subtle"],
  ["sev-info", "sev-info-subtle"],
];

const NON_TEXT: [string, string][] = [
  ["border-control", "bg-canvas"],
  ["border-control", "surface-1"],
  ["border-control", "surface-2"],
  ["accent", "surface-1"],
  ["accent", "bg-canvas"],
  ["text-secondary", "surface-1"],
  ["focus-ring", "surface-1"],
];

describe("APEX contrast", () => {
  const css = readFileSync(TOKENS, "utf8");
  const themes = {
    dark: themeBlock(css, ':root, [data-theme="dark"]'),
    light: themeBlock(css, '[data-theme="light"]'),
  };

  it.each(Object.entries(themes))("clears 4.5:1 for text in %s", (_name, vars) => {
    const short = TEXT.flatMap(([fg, bg]) => {
      const ratio = contrast(vars[fg], vars[bg]);
      return ratio < 4.5 ? [`${fg} on ${bg} = ${ratio.toFixed(2)}`] : [];
    });
    expect(short, short.join("\n")).toEqual([]);
  });

  it.each(Object.entries(themes))("clears 3:1 for borders and icons in %s", (_name, vars) => {
    const short = NON_TEXT.flatMap(([fg, bg]) => {
      const ratio = contrast(vars[fg], vars[bg]);
      return ratio < 3 ? [`${fg} on ${bg} = ${ratio.toFixed(2)}`] : [];
    });
    expect(short, short.join("\n")).toEqual([]);
  });
});
