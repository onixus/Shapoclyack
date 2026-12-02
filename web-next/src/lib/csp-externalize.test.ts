/**
 * @vitest-environment node
 */
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  executableInlineScripts,
  externalizeDirectory,
  transformHtml,
} from "../../scripts/externalize-inline-scripts.mjs";

const chunk = '/_next/static/chunks/app/(dashboard)/page-abc.js';
const flightB = '(self.__next_f=self.__next_f||[]).push([0]);self.__next_f.push([2,null])';
const flightA = 'self.__next_f.push([1,"5:I[1,[],\\"\\"]\\n"])';

function sha(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function page(extra = ""): string {
  return (
    '<!DOCTYPE html><html class="dark"><head>' +
    '<script src="/appearance-boot.js" async=""></script>' +
    `<script src="${chunk}" async=""></script>` +
    '<script src="/_next/static/chunks/polyfills.js" noModule=""></script>' +
    "</head><body><div>Loading session…</div>" +
    `<script>${flightB}</script><script>${flightA}</script>${extra}</body></html>`
  );
}

describe("transformHtml", () => {
  it("replaces each classic inline script, in order, with a stable same-origin path", () => {
    const first = transformHtml(page());
    expect(executableInlineScripts(first.html)).toEqual([]);
    const hashB = sha(flightB);
    const hashA = sha(flightA);
    expect(first.html.indexOf(`/_next/static/csp/${hashB}.js`)).toBeLessThan(
      first.html.indexOf(`/_next/static/csp/${hashA}.js`),
    );
    expect(first.files.get(`/_next/static/csp/${hashB}.js`)).toBe(flightB);
    expect(first.files.get(`/_next/static/csp/${hashA}.js`)).toBe(flightA);
    expect(first.html).toContain(`src="${chunk}"`);
    expect(first.html).toContain('src="/_next/static/chunks/polyfills.js"');
    const boot = first.html.match(/<script\b[^>]*appearance-boot\.js[^>]*>/)?.[0] ?? "";
    expect(boot).toBe('<script src="/appearance-boot.js">');
    expect(first.html.indexOf("/appearance-boot.js")).toBeLessThan(first.html.indexOf("<body"));
    const second = transformHtml(first.html);
    expect(second.html).toBe(first.html);
    expect(second.files.size).toBe(0);
  });

  it("leaves a JSON data block inline and refuses a module", () => {
    const html =
      '<html><head><script src="/appearance-boot.js"></script></head><body>' +
      '<script type="application/json">{"a":1}</script></body></html>';
    const out = transformHtml(html);
    expect(out.html).toContain('<script type="application/json">{"a":1}</script>');
    expect(out.files.size).toBe(0);
    expect(() => transformHtml('<script type="module">export const a = 1</script>')).toThrow(
      /module/,
    );
  });

  it("decodes HTML entities into the hashed file", () => {
    const body = "if (a && b) { x }";
    const out = transformHtml("<script>if (a &amp;&amp; b) { x }</script>");
    expect(out.files.get(`/_next/static/csp/${sha(body)}.js`)).toBe(body);
  });
});

describe("externalizeDirectory", () => {
  it("covers the shell, login and a dynamic detail page, then repeats cleanly", () => {
    const dir = mkdtempSync(join(tmpdir(), "csp-export-"));
    try {
      mkdirSync(join(dir, "runs"), { recursive: true });
      writeFileSync(join(dir, "index.html"), page());
      writeFileSync(join(dir, "login.html"), page());
      writeFileSync(
        join(dir, "runs", "view.html"),
        page('<script>self.__next_f.push([1,"view"])</script>'),
      );
      const first = externalizeDirectory(dir);
      expect(first.pages).toBe(3);
      expect(first.files).toBe(3);
      const again = externalizeDirectory(dir);
      expect(again.rewritten).toBe(0);
      expect(again.files).toBe(3);
      const shared = sha(flightB);
      for (const rel of ["index.html", "login.html", "runs/view.html"]) {
        const html = readFileSync(join(dir, rel), "utf8");
        expect(executableInlineScripts(html)).toEqual([]);
        expect(html.indexOf('src="/appearance-boot.js"')).toBeLessThan(html.indexOf("<body"));
        expect(html).toContain(`src="${chunk}"`);
        expect(html).toContain(shared);
        for (const match of Array.from(html.matchAll(/\/_next\/static\/csp\/([a-f0-9]{64})\.js/g))) {
          const bytes = readFileSync(join(dir, "_next", "static", "csp", `${match[1]}.js`));
          expect(createHash("sha256").update(bytes).digest("hex")).toBe(match[1]);
        }
      }
      const view = readFileSync(join(dir, "runs", "view.html"), "utf8");
      expect(view).toContain(sha('self.__next_f.push([1,"view"])'));
      const indexSrcs = Array.from(
        readFileSync(join(dir, "index.html"), "utf8").matchAll(/src="([^"]+)"/g),
      ).map((match) => match[1]);
      expect(indexSrcs.filter((src) => src.includes("/csp/"))).toEqual([
        `/_next/static/csp/${shared}.js`,
        `/_next/static/csp/${sha(flightA)}.js`,
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
