import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

/**
 * #603: a utility that reads a channel variable renders no colour when that
 * variable is never declared. `text-info` and `border-border-strong`
 * shipped that way, because the alias layer defined `--apex-info` but the
 * Tailwind config reads `--apex-info-rgb`.
 */

const ROOT = path.resolve(__dirname, "../..");

function declared(css: string): Set<string> {
  return new Set([...css.matchAll(/--(apex-[\w-]+)\s*:/g)].map((match) => match[1]));
}

describe("APEX token wiring", () => {
  it("defines every variable the Tailwind config reads", () => {
    const config = readFileSync(path.join(ROOT, "tailwind.config.ts"), "utf8");
    const defined = declared(
      readFileSync(path.join(ROOT, "vendor/apex-tokens/tokens.css"), "utf8") +
        readFileSync(path.join(ROOT, "src/app/globals.css"), "utf8"),
    );
    const missing = [...config.matchAll(/var\(--(apex-[\w-]+)\)/g)]
      .map((match) => match[1])
      .filter((name) => !defined.has(name));
    expect([...new Set(missing)].sort()).toEqual([]);
  });
});
