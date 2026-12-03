import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';

export const root = fileURLToPath(new URL('../', import.meta.url));
export function generate(tokens) {
  const keys = Object.keys(tokens.themes.dark);
  for (const theme of ['dark', 'light']) {
    if (JSON.stringify(Object.keys(tokens.themes[theme])) !== JSON.stringify(keys)) throw new Error('Theme token keys differ');
    for (const [key, value] of Object.entries(tokens.themes[theme])) {
      if (!/^[a-z][a-z0-9-]*$/.test(key) || !/^#[0-9a-f]{6}$/.test(value)) throw new Error(`Invalid color token ${theme}.${key}`);
    }
  }
  const banner = '/* Generated from tokens.json. Run npm run generate; do not edit. */\n';
  const variables = (theme) => Object.entries(tokens.themes[theme]).map(([k,v]) => `  --apex-${k}: ${v};\n  --apex-${k}-rgb: ${[1,3,5].map(i=>parseInt(v.slice(i,i+2),16)).join(' ')};`).join('\n');
  const shared = [];
  for (const [k,v] of Object.entries(tokens.fonts)) shared.push(`  --apex-font-${k}: '${v}', ${k === 'mono' ? 'monospace' : 'sans-serif'};`);
  for (const [group,values] of Object.entries({space:tokens.spacing,radius:tokens.radii,layout:tokens.layout})) {
    for (const [k,v] of Object.entries(values)) shared.push(`  --apex-${group}-${k}: ${v}px;`);
  }
  for (const [k,v] of Object.entries(tokens.zIndex)) shared.push(`  --apex-z-${k}: ${v};`);
  for (const [k,v] of Object.entries(tokens.shadows)) shared.push(`  --apex-shadow-${k}: ${v.x}px ${v.y}px ${v.blur}px ${v.spread}px color-mix(in srgb, var(--apex-${v.color}) ${v.opacity * 100}%, transparent);`);
  let css = banner + '@import "./fonts/fonts.css";\n\n:root {\n' + shared.join('\n') + '\n}\n\n';
  css += ':root, [data-theme="dark"] {\n  color-scheme: dark;\n' + variables('dark') + '\n}\n\n';
  css += '[data-theme="light"] {\n  color-scheme: light;\n' + variables('light') + '\n}\n\n';
  css += '@media print {\n  :root, [data-theme="dark"], [data-theme="light"] {\n    color-scheme: light;\n' + variables('light') + '\n  }\n}\n';
  let v4 = banner + '@theme inline {\n' + keys.map(k=>`  --color-${k}: var(--apex-${k});`).join('\n')+'\n';
  for (const k of Object.keys(tokens.fonts)) v4 += `  --font-${k}: var(--apex-font-${k});\n`;
  for (const [k,v] of Object.entries(tokens.typography)) v4 += `  --text-${k}: ${v.size}px;\n  --text-${k}--line-height: ${v.lineHeight}px;\n  --text-${k}--font-weight: ${v.weight};\n`;
  for (const k of Object.keys(tokens.radii)) v4 += `  --radius-${k}: var(--apex-radius-${k});\n`;
  for (const k of Object.keys(tokens.shadows)) v4 += `  --shadow-${k}: var(--apex-shadow-${k});\n`;
  for (const k of Object.keys(tokens.spacing)) v4 += `  --spacing-${k}: var(--apex-space-${k});\n`;
  for (const k of Object.keys(tokens.layout)) v4 += `  --spacing-${k}: var(--apex-layout-${k});\n`;
  for (const k of Object.keys(tokens.zIndex)) v4 += `  --z-index-${k}: var(--apex-z-${k});\n`;
  v4 += '}\n';
  const colors = Object.fromEntries(keys.map(k=>[k,`rgb(var(--apex-${k}-rgb) / <alpha-value>)`]));
  const fontSize = Object.fromEntries(Object.entries(tokens.typography).map(([k,v])=>[k,[`${v.size}px`,{lineHeight:`${v.lineHeight}px`,fontWeight:String(v.weight)}]]));
  const v3 = banner + 'module.exports = ' + JSON.stringify({darkMode:'class',theme:{extend:{colors,fontSize,fontFamily:{sans:['Inter Variable','sans-serif'],mono:['JetBrains Mono Variable','monospace']},borderRadius:Object.fromEntries(Object.entries(tokens.radii).map(([k,v])=>[k,`${v}px`])),spacing:{...Object.fromEntries(Object.keys(tokens.spacing).map(k=>[k,`var(--apex-space-${k})`])),...Object.fromEntries(Object.keys(tokens.layout).map(k=>[k,`var(--apex-layout-${k})`]))},zIndex:tokens.zIndex,boxShadow:Object.fromEntries(Object.keys(tokens.shadows).map(k=>[k,`var(--apex-shadow-${k})`]))}}},null,2)+';\n';
  let rust = '// Generated from tokens.json. RGB values are 0xRRGGBB; no alpha.\n';
  for (const theme of ['dark','light']) {
    rust += `pub mod ${theme} {\n`;
    for (const [k,v] of Object.entries(tokens.themes[theme])) rust += `    pub const ${k.replaceAll('-','_').toUpperCase()}: u32 = 0x${v.slice(1)};\n`;
    rust += '}\n';
  }
  rust += 'pub mod layout {\n' + Object.entries(tokens.layout).map(([k,v])=>`    pub const ${k.toUpperCase()}: u16 = ${v};`).join('\n')+'\n}\n';
  rust += 'pub mod typography {\n'+Object.entries(tokens.typography).map(([k,v])=>`    pub const ${k.replaceAll('-','_').toUpperCase()}: u16 = ${v.size};`).join('\n')+'\n}\n';
  for (const [group, values] of Object.entries({spacing:tokens.spacing,radius:tokens.radii,z_index:tokens.zIndex})) {
    rust += `pub mod ${group} {\n`+Object.entries(values).map(([k,v])=>`    pub const ${group === 'spacing' ? 'SPACE_' : ''}${k.toUpperCase()}: u16 = ${v};`).join('\n')+'\n}\n';
  }
  rust += 'pub mod fonts {\n' + Object.entries(tokens.fonts).map(([k,v])=>`    pub const ${k.toUpperCase()}: &str = "${v}";`).join('\n')+'\n}\n';
  rust += '#[derive(Clone, Copy, Debug)]\npub struct Shadow { pub x: i16, pub y: i16, pub blur: u16, pub spread: i16, pub color_token: &\'static str, pub opacity: f32 }\n';
  rust += 'pub mod shadows {\n'+Object.entries(tokens.shadows).map(([k,v])=>`    pub const ${k.toUpperCase()}: super::Shadow = super::Shadow { x: ${v.x}, y: ${v.y}, blur: ${v.blur}, spread: ${v.spread}, color_token: "${v.color}", opacity: ${v.opacity} };`).join('\n')+'\n}\n';
  return {'tokens.css':css,'tailwind-v4.css':v4,'tailwind-v3.cjs':v3,'apex_tokens.rs':rust};
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const tokens = JSON.parse(readFileSync(resolve(root,'tokens.json'),'utf8'));
  for (const [file,content] of Object.entries(generate(tokens))) {
    const path = resolve(root,file);
    if (process.argv.includes('--check')) {
      if (readFileSync(path,'utf8') !== content) throw new Error(`Generated file is stale: ${file}`);
    } else writeFileSync(path,content);
  }
}
