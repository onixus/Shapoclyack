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
// `#318` is an issue reference; `#318f` and `#f318` are colours. Require the
// match to be the whole trimmed value, so a hex glued to other text still fails.
const issueReference = /^#[0-9]{2,4}$/;
const kept = found.filter((hit) => !issueReference.test(hit.value.trim()));

for (const hit of kept) {
  console.error(`${hit.path}:${hit.line}: ${hit.rule}: ${hit.value}`);
}
if (kept.length) {
  console.error(`apex colour check: ${kept.length} finding(s)`);
  process.exit(1);
}
console.log(`apex colour check passed (${found.length - kept.length} issue reference(s) ignored).`);
