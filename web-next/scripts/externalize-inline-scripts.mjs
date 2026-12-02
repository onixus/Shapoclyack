/**
 * Move executable inline scripts out of a Next.js static export.
 *
 * `output: "export"` writes one HTML file per route. Next.js 14 puts the RSC
 * flight payload in classic inline scripts (`self.__next_f.push(...)`) with no
 * attributes, after the async chunk tags, and this console's theme bootstrap
 * used to be a second inline script in `<head>`. A nonce cannot be applied
 * without rewriting those prebuilt bytes on every response (and fighting
 * FileResponse caching). Hashing every flight script into one CSP is worse:
 * one build of this app emitted 207 distinct bodies, which is about 11KB of
 * `sha256-` tokens, and the header would be stale the moment the export and
 * the API image diverged.
 *
 * This step rewrites the export in place. Each classic inline script becomes
 * one blocking `<script src="/_next/static/csp/<sha256>.js">` in the same
 * place. The file body is the decoded script source, so the same bytes always
 * map to the same path and a second run changes nothing. Blocking (no async,
 * no defer) matters: Next closes the flight stream on DOMContentLoaded
 * (`next/dist/client/app-index.js`). A deferred file can still be pending
 * when an async chunk sees `readyState !== "loading"` and closes an empty
 * stream. A parser-blocking script finishes pushing `__next_f` before the
 * parser completes, which is what the inline tag did.
 *
 * `type="module"`, import maps and speculation rules are refused. Shipping
 * `script-src 'self'` over a kind of inline script this step does not
 * understand would blank the console. JSON data blocks are left inline; they
 * are not scripts.
 *
 * Run from `npm run build` after `next build`. Idempotent.
 */
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const BOOT_SRC = "/appearance-boot.js";

function scriptRe() {
  return /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
}

const CLASSIC_TYPES = new Set([
  "",
  "text/javascript",
  "application/javascript",
  "text/ecmascript",
  "application/ecmascript",
]);

function scriptType(attrs) {
  const match = attrs.match(/\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i);
  return (match ? (match[1] ?? match[2] ?? match[3] ?? "") : "").trim().toLowerCase();
}

/** @returns {"external" | "classic" | "module" | "csp-special" | "data"} */
export function classifyScript(attrs) {
  if (/\bsrc\s*=/i.test(attrs)) return "external";
  const type = scriptType(attrs);
  if (CLASSIC_TYPES.has(type)) return "classic";
  if (type === "module") return "module";
  if (type === "importmap" || type === "speculationrules") return "csp-special";
  return "data";
}

export function decodeHtml(text) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (_entity, body) => {
    const lower = body.toLowerCase();
    if (lower === "amp") return "&";
    if (lower === "lt") return "<";
    if (lower === "gt") return ">";
    if (lower === "quot") return '"';
    if (lower === "apos") return "'";
    const code = lower.startsWith("#x")
      ? Number.parseInt(lower.slice(2), 16)
      : Number.parseInt(lower.slice(1), 10);
    if (!Number.isFinite(code)) return _entity;
    return String.fromCodePoint(code);
  });
}

function listScripts(html) {
  const scripts = [];
  for (const match of html.matchAll(scriptRe())) {
    scripts.push({
      start: match.index,
      end: match.index + match[0].length,
      attrs: match[1],
      body: match[2],
      kind: classifyScript(match[1]),
    });
  }
  return scripts;
}

export function executableInlineScripts(html) {
  return listScripts(html).filter((script) => script.kind === "classic" || script.kind === "module" || script.kind === "csp-special");
}

export function externalScriptSrcs(html) {
  const srcs = [];
  for (const script of listScripts(html)) {
    if (script.kind !== "external") continue;
    const match = script.attrs.match(/\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    if (match) srcs.push(match[1] ?? match[2]);
  }
  return srcs;
}

function inlineGroups(_html, scripts) {
  // One file and one tag per inline script. Merging neighbours would hide a
  // reordered tag behind a single hash and make a dropped script invisible.
  return scripts.filter((script) => script.kind === "classic").map((script) => [script]);
}

function digestOf(content) {
  return createHash("sha256").update(content).digest("hex");
}

/**
 * @param {string} html
 * @returns {{ html: string, files: Map<string, string> }}
 * `files` maps `/_next/static/csp/<sha256>.js` to the JS source.
 */
export function transformHtml(html) {
  const scripts = listScripts(html);
  for (const script of scripts) {
    if (script.kind === "module" || script.kind === "csp-special") {
      throw new Error(
        `refusing inline <script type="${scriptType(script.attrs) || script.kind}">; ` +
          "externalizing it would change when it runs, and script-src 'self' would block it",
      );
    }
  }
  const files = new Map();
  let out = html;
  for (const group of inlineGroups(html, scripts).reverse()) {
    const parts = group.map((script) => decodeHtml(script.body));
    const content = parts.join("\n;\n");
    const start = group[0].start;
    const end = group[group.length - 1].end;
    if (!content.trim()) {
      out = out.slice(0, start) + out.slice(end);
      continue;
    }
    const digest = digestOf(content);
    const src = `/_next/static/csp/${digest}.js`;
    files.set(src, content);
    out = out.slice(0, start) + `<script src="${src}"></script>` + out.slice(end);
  }
  out = stripBootLoadingMode(out);
  return { html: out, files };
}

/** A render-blocking boot script. async/defer would let the body paint first. */
export function stripBootLoadingMode(html) {
  return html.replace(/<script\b([^>]*\bsrc\s*=\s*(?:"\/appearance-boot\.js"|'\/appearance-boot\.js')[^>]*)>/gi, (_full, attrs) => {
    const cleaned = attrs
      .replace(/\sasync(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?/gi, "")
      .replace(/\sdefer(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s"'=<>`]+))?/gi, "");
    return `<script${cleaned}>`;
  });
}

function walkHtml(dir, found = []) {
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    const stat = statSync(path);
    if (stat.isDirectory()) {
      if (name === "node_modules") continue;
      walkHtml(path, found);
    } else if (name.endsWith(".html")) {
      found.push(path);
    }
  }
  return found;
}

function assertBootBeforePaint(html, label) {
  const boot = html.search(/<script\b[^>]*\bsrc\s*=\s*["']\/appearance-boot\.js["'][^>]*>/i);
  const body = html.search(/<body\b/i);
  if (boot < 0) {
    throw new Error(`${label}: missing ${BOOT_SRC}`);
  }
  if (body < 0 || boot > body) {
    throw new Error(`${label}: ${BOOT_SRC} is not before <body>`);
  }
  const tag = html.slice(boot, html.indexOf(">", boot) + 1);
  if (/\s(?:async|defer)\b/i.test(tag)) {
    throw new Error(`${label}: ${BOOT_SRC} is async or defer, so the theme can paint late`);
  }
}

function assertNoInlineHandlers(html, label) {
  if (/\sjavascript\s*:/i.test(html)) {
    throw new Error(`${label}: javascript: URL would need script-src 'unsafe-inline'`);
  }
  const withoutScripts = html.replace(scriptRe(), "");
  if (/\son[a-z]+\s*=/i.test(withoutScripts)) {
    throw new Error(`${label}: inline event handler would need script-src 'unsafe-inline'`);
  }
}

/**
 * @param {string} outDir Next export directory (`web-next/out`)
 * @param {{ requireBoot?: boolean }} [options]
 */
export function externalizeDirectory(outDir, options = {}) {
  const requireBoot = options.requireBoot !== false;
  const htmlFiles = walkHtml(outDir);
  if (htmlFiles.length === 0) {
    throw new Error(`no HTML files under ${outDir}`);
  }
  const files = new Map();
  let groups = 0;
  for (const path of htmlFiles) {
    const before = readFileSync(path, "utf8");
    const srcsBefore = externalScriptSrcs(before).filter((src) => src.startsWith("/_next/static/"));
    const transformed = transformHtml(before);
    for (const src of srcsBefore) {
      const quoted = [`src="${src}"`, `src='${src}'`];
      if (!quoted.some((needle) => transformed.html.includes(needle))) {
        throw new Error(`${relative(outDir, path)}: dropped JS asset ${src}`);
      }
    }
    if (requireBoot) assertBootBeforePaint(transformed.html, relative(outDir, path));
    assertNoInlineHandlers(transformed.html, relative(outDir, path));
    const left = executableInlineScripts(transformed.html);
    if (left.length > 0) {
      throw new Error(
        `${relative(outDir, path)}: ${left.length} executable inline script(s) remain`,
      );
    }
    if (transformed.html !== before) {
      writeFileSync(path, transformed.html);
      groups += 1;
    }
    for (const [src, content] of transformed.files) {
      const previous = files.get(src);
      if (previous !== undefined && previous !== content) {
        throw new Error(`hash collision for ${src}`);
      }
      files.set(src, content);
    }
  }
  const cspDir = join(outDir, "_next", "static", "csp");
  if (files.size > 0) mkdirSync(cspDir, { recursive: true });
  for (const [src, content] of files) {
    writeFileSync(join(outDir, src.slice(1)), content);
  }
  const referenced = new Set();
  for (const path of htmlFiles) {
    const html = readFileSync(path, "utf8");
    const left = executableInlineScripts(html);
    if (left.length > 0) {
      throw new Error(`${relative(outDir, path)}: inline script survived the rewrite`);
    }
    for (const match of html.matchAll(/\/_next\/static\/csp\/([a-f0-9]{64})\.js/g)) {
      referenced.add(match[1]);
    }
  }
  if (existsSync(cspDir)) {
    for (const name of readdirSync(cspDir)) {
      const digest = name.endsWith(".js") ? name.slice(0, -3) : "";
      if (!referenced.has(digest)) unlinkSync(join(cspDir, name));
    }
  }
  for (const digest of referenced) {
    const file = join(cspDir, `${digest}.js`);
    if (!existsSync(file)) throw new Error(`missing externalized script ${digest}.js`);
    const actual = digestOf(readFileSync(file));
    if (actual !== digest) {
      throw new Error(`csp/${digest}.js hashes to ${actual}`);
    }
  }
  return { pages: htmlFiles.length, rewritten: groups, files: referenced.size };
}

function main() {
  const outDir = process.argv[2]
    ? process.argv[2]
    : join(dirname(fileURLToPath(import.meta.url)), "..", "out");
  const result = externalizeDirectory(outDir);
  process.stdout.write(
    `externalized inline scripts in ${result.rewritten}/${result.pages} HTML files ` +
      `into ${result.files} same-origin file(s)\n`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main();
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exit(1);
  }
}
