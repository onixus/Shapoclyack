#!/usr/bin/env node
// Dependency-free checker reusable in downstream CI; pass only application source roots.
import { readdirSync, readFileSync, lstatSync } from 'node:fs';
import { resolve, extname } from 'node:path';
import { fileURLToPath } from 'node:url';

const patterns = [
  ['color literal', /#[\da-fA-F]{3,8}\b|\b(?:rgb|rgba|hsl|hsla|oklch|oklab|lab|lch|color)\s*\(/g],
  ['raw palette utility', /\b(?:bg|text|border|ring|outline|fill|stroke|from|via|to|divide|shadow|decoration|placeholder|accent|caret)-(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-\d{2,3}\b/g],
  ['raw named color utility', /\b(?:bg|text|border|ring|outline|fill|stroke|from|via|to|divide|shadow|decoration|placeholder|accent|caret)-(?:white|black)\b/g],
];
const namedColors = new Set(`aliceblue antiquewhite aqua aquamarine azure beige bisque black blanchedalmond blue blueviolet brown burlywood cadetblue chartreuse chocolate coral cornflowerblue cornsilk crimson cyan darkblue darkcyan darkgoldenrod darkgray darkgreen darkgrey darkkhaki darkmagenta darkolivegreen darkorange darkorchid darkred darksalmon darkseagreen darkslateblue darkslategray darkslategrey darkturquoise darkviolet deeppink deepskyblue dimgray dimgrey dodgerblue firebrick floralwhite forestgreen fuchsia gainsboro ghostwhite gold goldenrod gray green greenyellow grey honeydew hotpink indianred indigo ivory khaki lavender lavenderblush lawngreen lemonchiffon lightblue lightcoral lightcyan lightgoldenrodyellow lightgray lightgreen lightgrey lightpink lightsalmon lightseagreen lightskyblue lightslategray lightslategrey lightsteelblue lightyellow lime limegreen linen magenta maroon mediumaquamarine mediumblue mediumorchid mediumpurple mediumseagreen mediumslateblue mediumspringgreen mediumturquoise mediumvioletred midnightblue mintcream mistyrose moccasin navajowhite navy oldlace olive olivedrab orange orangered orchid palegoldenrod palegreen paleturquoise palevioletred papayawhip peachpuff peru pink plum powderblue purple rebeccapurple red rosybrown royalblue saddlebrown salmon sandybrown seagreen seashell sienna silver skyblue slateblue slategray slategrey snow springgreen steelblue tan teal thistle tomato turquoise violet wheat white whitesmoke yellow yellowgreen`.split(' '));
// Restrict names to actual color-bearing contexts rather than UI prose or identifiers.
// Both CSS kebab-case and JS style camelCase are accepted; shorthands include border/shadow.
const property = '(?:color|background(?:-?(?:color|image))?|border(?:(?:-?(?:top|right|bottom|left|block|inline)(?:-?(?:start|end))?)?(?:-?color)?)?|outline(?:-?color)?|(?:box|text)-?shadow|text-?(?:decoration|emphasis)(?:-?color)?|(?:accent|caret|column-?rule|stop|flood|lighting)-?color|column-?rule|fill|stroke)';
const declarations = new RegExp(`(?:^|[;{,])\\s*["']?${property}["']?\\s*:\\s*`, 'gim');
const colorProperty = new RegExp(`^${property}$`, 'i');
const arbitraryColors = /\b(?:bg|text|border|ring|outline|fill|stroke|from|via|to|divide|shadow|decoration|placeholder|accent|caret)-\[([^\]\n]+)\]/g;

export function violations(source, extension = '') {
  const isJavaScript = ['.js','.jsx','.ts','.tsx','.mjs','.cjs'].includes(extension)
    || (!extension && /\b(?:const|let|export|function)\b|=>|style\s*=\s*\{/.test(source));
  const results = source.split('\n').flatMap((line,index) => patterns.flatMap(([rule,pattern])=>[...line.matchAll(pattern)].map(match=>({line:index+1,rule,value:match[0]}))));
  function inspect(value, offset) {
    // Names inside token identifiers and asset URLs are not literal color values.
    const masked = value.replace(/_/g, ' ').replace(/url\([^)]*\)|--[\w-]+/gi, match => ' '.repeat(match.length));
    for (const match of masked.matchAll(/\b[a-z]+\b/gi)) {
      if (!namedColors.has(match[0].toLowerCase())) continue;
      const line = source.slice(0,offset + match.index).split('\n').length;
      if (!results.some(item=>item.line === line && item.rule === 'named color literal' && item.value === match[0])) {
        results.push({line,rule:'named color literal',value:match[0]});
      }
    }
  }
  for (const match of source.matchAll(declarations)) {
    const offset = match.index + match[0].length;
    // Read a single declaration/object value, retaining commas within CSS functions.
    let end=offset, depth=0, quote=null;
    const quotedValue = /["'`]/.test(source[offset] ?? '');
    for (; end<source.length; end++) {
      const ch=source[end];
      if (quote) {
        if (ch === '\\') { end++; continue; }
        if (ch === quote) { quote=null; if (quotedValue && depth === 0) { end++; break; } }
      } else if (/["'`]/.test(ch)) quote=ch;
      else if (ch === '(' || ch === '[') depth++;
      else if (ch === ')' || ch === ']') depth=Math.max(0,depth-1);
      else if (!depth && /[;,}\n]/.test(ch)) break;
    }
    const value = source.slice(offset,end);
    // A JS expression can mention color names without assigning a literal color.
    // Only direct string values are checked; member/function/conditional expressions
    // are outside this source gate's bounded analysis (runtime values need UI checks).
    const interpolatedTemplate = value.startsWith('`') && value.includes('${');
    const directJavaScriptLiteral = quotedValue && !interpolatedTemplate
      && /^\s*(?:[,};]|$)/.test(source.slice(end));
    if (!isJavaScript || directJavaScriptLiteral) inspect(value,offset);
  }
  // Walk actual opening tags and their top-level attributes. This avoids treating
  // `const color="red"` or a quoted title as a color-bearing SVG/HTML attribute.
  function skipValue(start, delimiter) {
    let i=start+1, depth=1, quote=null;
    for (;i<source.length;i++) {
      const ch=source[i];
      if (quote) {
        if (ch === '\\') { i++; continue; }
        if (ch === quote) quote=null;
      } else if (delimiter === '{' && /["'`]/.test(ch)) quote=ch;
      else if (delimiter === '{' && ch === '{') depth++;
      else if (ch === (delimiter === '{' ? '}' : delimiter)) { if (--depth === 0) return i+1; }
      else if (delimiter !== '{' && ch === '\\') i++;
    }
    return i;
  }
  for (const tag of source.matchAll(/<[A-Za-z][\w.:-]*/g)) {
    let i=tag.index+tag[0].length;
    while (i<source.length) {
      while (/\s/.test(source[i] ?? '') && i<source.length) i++;
      if (source[i] === '>' || source[i] === '/' || source[i] === '<') break;
      if (source[i] === '{') { i=skipValue(i,'{'); continue; }
      const attribute=/^[\w:-]+/.exec(source.slice(i));
      if (!attribute) break;
      i+=attribute[0].length;
      while (/\s/.test(source[i] ?? '') && i<source.length) i++;
      if (source[i] !== '=') continue;
      i++;
      while (/\s/.test(source[i] ?? '') && i<source.length) i++;
      const start=i, delimiter=source[i];
      if (/["'`{]/.test(delimiter ?? '')) i=skipValue(i,delimiter);
      else { while (i<source.length && !/[\s>]/.test(source[i])) i++; }
      if (!colorProperty.test(attribute[0])) continue;
      let value=source.slice(start,i), offset=start;
      if (delimiter === '{') {
        value=value.slice(1,-1).trim();
        if (!/^(["'`])[^"'`]*\1$/.test(value)) continue;
        if (value.startsWith('`') && value.includes('${')) continue;
        offset=source.indexOf(value,start);
      }
      inspect(value,offset);
    }
  }
  for (const match of source.matchAll(arbitraryColors)) inspect(match[1], match.index + match[0].lastIndexOf(match[1]));
  return results.sort((a,b)=>a.line-b.line);
}

const extensions = new Set(['.tsx','.ts','.jsx','.js','.mjs','.cjs','.css','.scss','.html','.vue','.svelte','.rs']);
const ignoredDirectories = new Set(['node_modules','.git','.next','dist','build']);
export function checkPaths(paths) {
  if (!paths.length) throw new Error('No source paths supplied');
  const results=[];
  for (const input of paths) {
    let files = 0;
    function visit(path) {
      const stat=lstatSync(path); // Missing/unreadable inputs must fail instead of producing an empty PASS.
      if (stat.isSymbolicLink()) throw new Error(`Symbolic link source is not supported: ${path}`);
      if (stat.isDirectory()) {
        for (const entry of readdirSync(path)) if (!ignoredDirectories.has(entry)) visit(resolve(path,entry));
      } else if (stat.isFile() && extensions.has(extname(path))) {
        files++;
        for (const violation of violations(readFileSync(path,'utf8'),extname(path))) results.push({path,...violation});
      }
    }
    visit(resolve(input));
    if (!files) throw new Error(`No supported source files found: ${resolve(input)}`);
  }
  return results;
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (!process.argv[2]) throw new Error('Usage: node check-colors.mjs <source-root> [source-root ...]');
    const results=checkPaths(process.argv.slice(2));
    for (const result of results) console.error(`${result.path}:${result.line}: ${result.rule}: ${result.value}`);
    if (results.length) process.exitCode=1;
    else console.log('Color token check passed.');
  } catch (error) {
    console.error(`Color token check failed: ${error.message}`);
    process.exitCode=1;
  }
}
