#!/usr/bin/env node
/**
 * #603: the shared colour gate from @onixus/apex-tokens, pointed at this
 * console. The package checker has no allow-list, and this tree cites issues
 * as `#318`, which its hex pattern reads as a colour. Drop only that shape;
 * every other finding fails the build.
 *
 *   node scripts/check-apex-colors.mjs [source-root ...]
 */
import { checkPaths } from "@onixus/apex-tokens/check-colors";

const roots = process.argv.slice(2);
const found = checkPaths(roots.length ? roots : ["src"]);
const kept = found.filter((hit) => !/^#[0-9]{2,4}$/.test(hit.value));

for (const hit of kept) {
  console.error(`${hit.path}:${hit.line}: ${hit.rule}: ${hit.value}`);
}
if (kept.length) {
  console.error(`apex colour check: ${kept.length} finding(s)`);
  process.exit(1);
}
console.log(`apex colour check passed (${found.length - kept.length} issue reference(s) ignored).`);
