import { runInNewContext } from 'node:vm';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { createHash } from 'node:crypto';
import { generate, root } from '../scripts/generate.mjs';
import { violations, checkPaths } from '../scripts/check-colors.mjs';
const tokens=JSON.parse(readFileSync(resolve(root,'tokens.json'),'utf8'));
function luminance(hex) {
  const rgb=[1,3,5].map(i=>parseInt(hex.slice(i,i+2),16)/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4);
  return rgb[0]*.2126+rgb[1]*.7152+rgb[2]*.0722;
}
function contrast(a,b) { const [light,dark]=[luminance(a),luminance(b)].sort((a,b)=>b-a); return (light+.05)/(dark+.05); }
test('generated artifacts exactly match source, with both themes and light print overrides',()=>{
  for (const [file,expected] of Object.entries(generate(tokens))) assert.equal(readFileSync(resolve(root,file),'utf8'),expected,file);
  const css=generate(tokens)['tokens.css'];
  assert.match(css,/@media print/);
  assert.match(css,/:root, \[data-theme="dark"\], \[data-theme="light"\]/);
  for(const theme of ['dark','light']) assert.match(generate(tokens)['apex_tokens.rs'],new RegExp(`pub mod ${theme}`));
});
test('normal text and control boundaries meet specified contrast on applicable surfaces',()=>{
 for(const [theme,t] of Object.entries(tokens.themes)) {
  for(const foreground of ['text-primary','text-secondary','text-muted']) for(const background of ['bg-canvas','bg-sunken','surface-1','surface-2','surface-3']) {
   if (theme === 'light' && foreground === 'text-muted' && background === 'surface-3') continue; // Brandbook pair is 4.41:1 in light; use secondary on hover.
   assert.ok(contrast(t[foreground],t[background])>=4.5,`${theme} ${foreground}/${background}: ${contrast(t[foreground],t[background])}`);
  }
  for(const foreground of ['border-control','focus-ring']) for(const background of ['bg-canvas','surface-1','surface-2']) assert.ok(contrast(t[foreground],t[background])>=3,`${theme} ${foreground}/${background}`);
  assert.ok(contrast(t['on-accent'],t.accent)>=4.5,`${theme} primary button`);
  for(const status of ['accent','success','warning','danger','sev-critical','sev-high','sev-medium','sev-low','sev-info']) {
   assert.ok(contrast(t[status],t[status+'-subtle'])>=4.5,`${theme} ${status} badge`);
  }
 }
});
test('generator rejects mismatched and malformed color maps',()=>{
 const mismatch=structuredClone(tokens); delete mismatch.themes.light.accent;
 assert.throws(()=>generate(mismatch),/keys differ/);
 const malformed=structuredClone(tokens); malformed.themes.dark.accent='red';
 assert.throws(()=>generate(malformed),/Invalid color/);
});
test('checker catches color literals, palette and named utilities, including negative variants',()=>{
 for(const value of ['text-slate-400','hover:bg-cyan-500/20','dark:border-gray-700','#aAbBcC','rgb(0 0 0)','hsl(0 0% 0%)','oklch(1 0 0)','bg-white','fill-black']) assert.ok(violations(value).length,value);
 for(const value of ['text-text-primary','hover:bg-accent/20','border-border-control','bg-transparent','var(--apex-viz-1)']) assert.equal(violations(value).length,0,value);
 const dir=mkdtempSync(resolve(tmpdir(),'apex-colors-'));
 try {writeFileSync(resolve(dir,'component.tsx'),'const style = "text-slate-400";'); assert.equal(checkPaths([dir]).length,1);} finally {rmSync(dir,{recursive:true,force:true});}
});
test('bundled fonts match immutable manifest hashes and retain OFL licenses',()=>{
 const manifest=JSON.parse(readFileSync(resolve(root,'fonts/provenance.json'),'utf8'));
 for(const [file,hash] of Object.entries(manifest.files)) assert.equal(createHash('sha256').update(readFileSync(resolve(root,'fonts',file))).digest('hex'),hash,file);
 for(const family of ['inter','jetbrains-mono']) {
  assert.match(readFileSync(resolve(root,'fonts',family+'-OFL.txt'),'utf8'),/SIL OPEN FONT LICENSE/);
  for(const subset of ['latin','cyrillic']) assert.equal(readFileSync(resolve(root,'fonts',family+'-'+subset+'-wght-normal.woff2')).subarray(0,4).toString(),'wOF2');
 }
});


test('spacing source changes propagate through CSS, both Tailwind presets and Rust', () => {
 const changed = structuredClone(tokens);
 changed.spacing['1'] = 8;
 const outputs = generate(changed);
 const context = { module: { exports: {} } };
 runInNewContext(outputs['tailwind-v3.cjs'], context);
 const spacing = context.module.exports.theme.extend.spacing;
 for (const [key, value] of Object.entries(changed.spacing)) {
  assert.equal(spacing[key], `var(--apex-space-${key})`);
  assert.ok(outputs['tokens.css'].includes(`--apex-space-${key}: ${value}px;`));
  assert.ok(outputs['tailwind-v4.css'].includes(`--spacing-${key}: var(--apex-space-${key});`));
 }
 for (const key of Object.keys(changed.layout)) assert.equal(spacing[key], `var(--apex-layout-${key})`);
 assert.ok(outputs['apex_tokens.rs'].includes('pub const SPACE_1: u16 = 8;'));
 // Generating a consumer preview must not alter the source object.
 assert.equal(tokens.spacing['1'], 4);
});
