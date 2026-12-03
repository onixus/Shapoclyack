import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, symlinkSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkPaths, violations } from '../scripts/check-colors.mjs';
const cli = fileURLToPath(new URL('../scripts/check-colors.mjs',import.meta.url));
function fixture(run) {
  const dir=mkdtempSync(resolve(tmpdir(),'apex-color-cli-'));
  try { run(dir); } finally { rmSync(dir,{recursive:true,force:true}); }
}
function invoke(...paths) { return spawnSync(process.execPath,[cli,...paths],{encoding:'utf8'}); }

test('named literals are detected in CSS, JS style objects, SVG and arbitrary Tailwind classes',()=>{
  for (const source of [
    '.a { background:white; }',
    '.a { color:navy; }',
    '.a { border: 1px solid Red; }',
    '.a { box-shadow: 0 0 2px blue; }',
    'const style = {color: \'red\'};',
    'const style = {"backgroundColor": "white", borderColor: `navy`};',
    '<path fill="rebeccapurple" />',
    '<path stroke={\'gold\'} />',
    '<div className="hover:bg-[red]" />',
    '<div className="text-[color:navy]" />',
    '<div className="shadow-[0_0_2px_blue]" />',
    '.a { color:var(--apex-text-primary, red); }',
    '.a { background:linear-gradient(var(--apex-accent), red); }',
    '.a { color:\n red; }',
  ]) assert.ok(violations(source).some(v=>v.rule==='named color literal'),source);
  assert.deepEqual(violations('.a {\n color: navy;\n}').filter(v=>v.rule==='named color literal'),[{line:2,rule:'named color literal',value:'navy'}]);
});

test('ordinary UI words, token values and inherited colors remain allowed',()=>{
  for (const source of [
    'const label = "red"; const title = "white background";',
    'const label = "color: red";',
    'const config = {color: \"var(--apex-text-primary)\", label: \"red\"};',
    'const x={color: theme.red};',
    'const x={color: `${theme.red}`};',
    '<path fill={`${theme.red}`} />',
    'const s={color:"red" === status ? token("danger") : token("success")};',
    'const styles={color:token("red")};',
    'const x={color:red};',
    'const color="red";',
    '<button style={{color:status === "red" ? "var(--apex-danger)" : "var(--apex-success)"}}>Red Team</button>',
    '<button onClick={() => { const color="red"; }}>Red Team</button>',
    '<path title="color=\'red\'" fill="currentColor" />',
    '<span>Red Team — white background</span>',
    '<p title="color: red">navy</p>',
    'const style = {color: "var(--apex-text-primary)", background: "transparent"};',
    '.a { color:currentColor; background:inherit; border-color:var(--apex-border-control); }',
    '.a { background:url("/images/red/logo.svg"); color:var(--red); }',
    '<path fill="currentColor" stroke={\'none\'} />',
    '<div className="bg-[var(--apex-surface-1)] text-text-primary" />',
    'const style = {color: "var(--apex-red)", backgroundColor: "unset"};',
  ]) assert.equal(violations(source).length,0,source);
});

test('CLI independently rejects named literals in each supported source context',()=>fixture(dir=>{
  for (const [index,source] of [
    'const style = {color: \"red\"};',
    '.a { background: white; }',
    '.a { color: navy; }',
    '<div className=\"bg-[red]\" />',
    '<div className=\"text-[color:navy]\" />',
    '<div className=\"shadow-[0_0_2px_blue]\" />',
    '<path fill=\"rebeccapurple\" />',
    'const style={color: `red`};',
    '<path fill={`red`} />',
    '<path stroke={\"gold\"} />',
    '.a { background-image:linear-gradient(var(--apex-accent), red); }',
  ].entries()) {
    const path=resolve(dir,`invalid-${index}.${source.startsWith('.a') ? 'css' : 'tsx'}`); writeFileSync(path,source);
    const result=invoke(path);
    assert.equal(result.status,1,source);
    assert.match(result.stderr,/named color literal/,source);
    assert.doesNotMatch(result.stdout,/passed/);
  }
}));


test('CLI allows JS token expressions, comparisons and unrelated color variables',()=>fixture(dir=>{
  for (const [index,source] of [
    'const x={color: theme.red};',
    'const x={color: `${theme.red}`};',
    '<path fill={`${theme.red}`} />',
    'const s={color:"red" === status ? token("danger") : token("success")};',
    'const styles={color:token("red")};',
    'const x={color:red};',
    'const color="red";',
    '<button style={{color:status === "red" ? "var(--apex-danger)" : "var(--apex-success)"}}>Red Team</button>',
    '<path title="color=\'red\'" fill="currentColor" />',
  ].entries()) {
    const path=resolve(dir,`tokens-${index}.tsx`); writeFileSync(path,source);
    const result=invoke(path);
    assert.equal(result.status,0,source+'\n'+result.stderr);
    assert.match(result.stdout,/Color token check passed/);
  }
}));

test('CLI fails on actual invalid files and passes token-based source fixtures',()=>fixture(dir=>{
  const good=resolve(dir,'good.tsx');
  const bad=resolve(dir,'bad.css');
  writeFileSync(good,'export const Component = () => <p style={{color: "var(--apex-text-primary)"}}>Red Team</p>;');
  writeFileSync(bad,'.a { background:white; color:navy; }');
  const pass=invoke(good);
  assert.equal(pass.status,0,pass.stderr);
  assert.match(pass.stdout,/Color token check passed/);
  const fail=invoke(bad);
  assert.equal(fail.status,1);
  assert.match(fail.stderr,/bad.css:1: named color literal: white/);
  assert.match(fail.stderr,/named color literal: navy/);
  assert.doesNotMatch(fail.stdout,/passed/);
}));

test('CLI rejects missing, unsupported and empty inputs, including after a valid root',()=>fixture(dir=>{
  const empty=resolve(dir,'empty'); mkdirSync(empty);
  const good=resolve(dir,'good.ts'); writeFileSync(good,'export const label = "red";');
  const unsupported=resolve(dir,'readme.md'); writeFileSync(unsupported,'color: red');
  const ignored=resolve(dir,'ignored'); mkdirSync(ignored); mkdirSync(resolve(ignored,'node_modules'));
  writeFileSync(resolve(ignored,'node_modules','bad.ts'),'const style={color:"red"};');
  for(const paths of [[],[resolve(dir,'missing')],[empty],[unsupported],[ignored],[good,empty]]) {
    const result=invoke(...paths);
    assert.equal(result.status,1,JSON.stringify({paths,...result}));
    assert.match(result.stderr,/Color token check failed/);
    assert.doesNotMatch(result.stdout,/passed/);
  }
  assert.throws(()=>checkPaths([]),/No source paths/);
}));

test('explicit symlink file and directory inputs, nested links and cycles fail closed',()=>fixture(dir=>{
  const real=resolve(dir,'real'); mkdirSync(real);
  const bad=resolve(real,'bad.tsx'); writeFileSync(bad,'const style={color:"red"};');
  const directoryLink=resolve(dir,'src'); symlinkSync(real,directoryLink,'dir');
  const fileLink=resolve(dir,'file.tsx'); symlinkSync(bad,fileLink,'file');
  for(const path of [directoryLink,fileLink]) {
    const result=invoke(path);
    assert.equal(result.status,1,result.stdout);
    assert.match(result.stderr,/Symbolic link source is not supported/);
    assert.doesNotMatch(result.stdout,/passed/);
  }
  const nested=resolve(dir,'nested'); mkdirSync(nested);
  writeFileSync(resolve(nested,'good.ts'),'const label="red";');
  symlinkSync(nested,resolve(nested,'cycle'),'dir');
  const result=invoke(nested);
  assert.equal(result.status,1);
  assert.match(result.stderr,/Symbolic link source is not supported/);
}));
