#!/usr/bin/env node
'use strict';

/**
 * Zero-dependency, syntax-safe UI asset minifier for `helium-browser/ui/`.
 *
 * Targets: chrome.css, chrome.html, chrome.js, ntp.html, proof.html,
 * security.html, architecture.html, search.css, search.html, search.js
 * (plus any additional .html/.css/.js in ui/).
 *
 * Usage:
 *   node helium-browser/scripts/minify-ui.mjs              # outputs to helium-browser/ui-min/
 *   node helium-browser/scripts/minify-ui.mjs --dry-run    # reports sizes & runs node --check without writing
 *   node helium-browser/scripts/minify-ui.mjs --in-place   # overwrites helium-browser/ui/ after node --check passes
 *   node helium-browser/scripts/minify-ui.mjs --json       # emits JSON report
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const BROWSER_ROOT = path.resolve(__dirname, '..');
const DEFAULT_SRC_DIR = path.join(BROWSER_ROOT, 'ui');
const DEFAULT_OUT_DIR = path.join(BROWSER_ROOT, 'ui-min');

const PRIORITY_FILES = [
  'chrome.css',
  'chrome.html',
  'chrome.js',
  'ntp.html',
  'proof.html',
  'security.html',
  'architecture.html',
  'search.css',
  'search.html',
  'search.js',
];

const REGEX_PRECEDING_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void',
  'delete', 'new', 'yield', 'await', 'else', 'do', 'instanceof',
]);

function isWordChar(ch) {
  if (!ch) return false;
  const c = ch.charCodeAt(0);
  return (
    (c >= 48 && c <= 57) || // 0-9
    (c >= 65 && c <= 90) || // A-Z
    (c >= 97 && c <= 122) || // a-z
    c === 95 || // _
    c === 36 || // $
    c > 127
  );
}

/**
 * Lexer-based JavaScript minifier:
 * - Preserves strings, template literals (including nested `${...}` expressions),
 *   URLs (`https://...`), and regex literals (including `[...]` char classes).
 * - Strips `//` and `/* ... * /` comments cleanly.
 * - Collapses redundant whitespace while preserving ASI-significant newlines
 *   and operator boundaries (`+ +`, `- -`, word boundaries).
 */
export function minifyJs(src) {
  const len = src.length;
  let i = 0;
  const out = [];

  // Track last emitted significant token for regex disambiguation and spacing
  // kind: 'word' | 'number' | 'string' | 'template' | 'regex' | 'punct' | 'none'
  let lastTok = { kind: 'none', text: '' };
  let pendingSpace = false;
  let pendingNewline = false;

  // Stack for nested template literal `${ ... }` brace depths
  const templateBraceStack = [];

  function canPrecedeRegex() {
    if (lastTok.kind === 'none') return true;
    if (lastTok.kind === 'word') return REGEX_PRECEDING_KEYWORDS.has(lastTok.text);
    if (lastTok.kind === 'number' || lastTok.kind === 'string' || lastTok.kind === 'template' || lastTok.kind === 'regex') {
      return false;
    }
    // Punctuation that ends an expression does NOT precede a regex literal
    const t = lastTok.text;
    if (t === ')' || t === ']' || t === '++' || t === '--') return false;
    return true;
  }

  function needsSeparator(prev, nextKind, nextText) {
    if (prev.kind === 'none') return false;
    const prevLast = prev.text[prev.text.length - 1];
    const nextFirst = nextText[0];

    // Two word-like tokens (identifiers, keywords, numbers) must stay separated
    if (isWordChar(prevLast) && isWordChar(nextFirst)) return true;

    // Prevent `+ +` -> `++`, `- -` -> `--`, `/ /` -> `//`, `/ *` -> `/*`
    if (prevLast === '+' && nextFirst === '+') return true;
    if (prevLast === '-' && nextFirst === '-') return true;
    if (prevLast === '/' && (nextFirst === '/' || nextFirst === '*')) return true;

    // Prevent `1 .toString()` merging or `in` / `of` merging
    if (prev.kind === 'number' && nextFirst === '.') return true;

    // Prevent `return/foo/` ambiguity with non-regex or keyword + regex
    if (prev.kind === 'word' && nextKind === 'regex') return true;

    return false;
  }

  function shouldKeepNewline(prev, nextKind, nextText) {
    if (prev.kind === 'none') return false;
    const pt = prev.text;
    const nt = nextText;

    // Never need newline right after opening delimiters or statement terminators/operators
    if (pt === '{' || pt === '(' || pt === '[' || pt === ';' || pt === ',' || pt === ':' || pt === '?') {
      return false;
    }
    // Restricted productions: return/throw/break/continue/yield followed by newline MUST keep newline
    if (prev.kind === 'word' && (pt === 'return' || pt === 'throw' || pt === 'break' || pt === 'continue' || pt === 'yield')) {
      return true;
    }
    // Closing brace or semicolon-less statement end before next token
    if (nt === ';' || nt === ',' || nt === ')' || nt === ']' || nt === '}' || nt === '.') {
      return false;
    }
    // Safe binary operators that continue an expression when preceded by a value
    if (
      pt === '=' || pt === '=>' || pt === '&&' || pt === '||' || pt === '??' ||
      pt === '===' || pt === '!==' || pt === '==' || pt === '!=' ||
      pt === '<=' || pt === '>=' || pt === '+=' || pt === '-=' || pt === '*=' || pt === '/=' ||
      pt === '+' || pt === '-' || pt === '*' || pt === '%' || pt === '/' ||
      pt === '&' || pt === '|' || pt === '^' || pt === '<' || pt === '>'
    ) {
      return false;
    }
    // Otherwise preserve the newline to guarantee 100% ASI safety
    return true;
  }

  function emitToken(kind, text) {
    if (pendingNewline && shouldKeepNewline(lastTok, kind, text)) {
      out.push('\n');
    } else if ((pendingSpace || pendingNewline) && needsSeparator(lastTok, kind, text)) {
      out.push(' ');
    }
    out.push(text);
    lastTok = { kind, text };
    pendingSpace = false;
    pendingNewline = false;
  }

  function readTemplateChunk() {
    let chunk = '';
    while (i < len) {
      const ch = src[i];
      if (ch === '\\') {
        chunk += src.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (ch === '`') {
        chunk += '`';
        i += 1;
        return { text: chunk, closed: true };
      }
      if (ch === '$' && src[i + 1] === '{') {
        chunk += '${';
        i += 2;
        return { text: chunk, closed: false };
      }
      chunk += ch;
      i += 1;
    }
    return { text: chunk, closed: true };
  }

  while (i < len) {
    const ch = src[i];

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\v') {
      if (ch === '\n' || ch === '\r') pendingNewline = true;
      else pendingSpace = true;
      i += 1;
      continue;
    }

    // Comments or Regex or Division
    if (ch === '/') {
      const next = src[i + 1];
      if (next === '/') {
        i += 2;
        while (i < len && src[i] !== '\n' && src[i] !== '\r') i += 1;
        pendingNewline = true;
        continue;
      }
      if (next === '*') {
        let hadNl = false;
        i += 2;
        while (i < len && !(src[i] === '*' && src[i + 1] === '/')) {
          if (src[i] === '\n' || src[i] === '\r') hadNl = true;
          i += 1;
        }
        i = Math.min(len, i + 2);
        if (hadNl) pendingNewline = true;
        else pendingSpace = true;
        continue;
      }
      if (canPrecedeRegex()) {
        const start = i;
        i += 1;
        let inClass = false;
        while (i < len) {
          const rc = src[i];
          if (rc === '\\') {
            i += 2;
            continue;
          }
          if (rc === '[') inClass = true;
          else if (rc === ']') inClass = false;
          else if (rc === '/' && !inClass) {
            i += 1;
            break;
          }
          i += 1;
        }
        while (i < len && /[a-zA-Z]/.test(src[i])) i += 1;
        emitToken('regex', src.slice(start, i));
        continue;
      }
    }

    // Quoted strings ('...' or "...")
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      const start = i;
      i += 1;
      while (i < len) {
        const sc = src[i];
        if (sc === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (sc === quote) break;
      }
      emitToken('string', src.slice(start, i));
      continue;
    }

    // Template literal start (`...`)
    if (ch === '`') {
      i += 1;
      const { text, closed } = readTemplateChunk();
      emitToken(closed ? 'template' : 'punct', '`' + text);
      if (!closed) {
        templateBraceStack.push(0);
      }
      continue;
    }

    // Track braces when inside template `${ ... }`
    if (templateBraceStack.length > 0) {
      if (ch === '{') {
        templateBraceStack[templateBraceStack.length - 1] += 1;
        emitToken('punct', '{');
        i += 1;
        continue;
      }
      if (ch === '}') {
        const depth = templateBraceStack[templateBraceStack.length - 1];
        if (depth === 0) {
          templateBraceStack.pop();
          i += 1;
          const { text, closed } = readTemplateChunk();
          // Emit closing `}` directly attached to the continuing template text
          pendingSpace = false;
          pendingNewline = false;
          out.push('}' + text);
          lastTok = { kind: closed ? 'template' : 'punct', text: '}' + text };
          if (!closed) {
            templateBraceStack.push(0);
          }
          continue;
        }
        templateBraceStack[templateBraceStack.length - 1] = depth - 1;
        emitToken('punct', '}');
        i += 1;
        continue;
      }
    }

    // Numbers (including hex 0x..., scientific 1e9, decimals 0.5, BigInt 1n)
    if ((ch >= '0' && ch <= '9') || (ch === '.' && i + 1 < len && src[i + 1] >= '0' && src[i + 1] <= '9')) {
      const start = i;
      if (ch === '0' && (src[i + 1] === 'x' || src[i + 1] === 'X' || src[i + 1] === 'b' || src[i + 1] === 'B' || src[i + 1] === 'o' || src[i + 1] === 'O')) {
        i += 2;
        while (i < len && /[0-9a-fA-F_n]/.test(src[i])) i += 1;
      } else {
        while (i < len && /[0-9._]/.test(src[i])) i += 1;
        if (i < len && (src[i] === 'e' || src[i] === 'E')) {
          i += 1;
          if (i < len && (src[i] === '+' || src[i] === '-')) i += 1;
          while (i < len && /[0-9_]/.test(src[i])) i += 1;
        }
        if (i < len && src[i] === 'n') i += 1;
      }
      emitToken('number', src.slice(start, i));
      continue;
    }

    // Identifiers / Keywords
    if (isWordChar(ch)) {
      const start = i;
      i += 1;
      while (i < len && isWordChar(src[i])) i += 1;
      emitToken('word', src.slice(start, i));
      continue;
    }

    // Multi-character operators (longest match first)
    const three = src.slice(i, i + 3);
    if (
      three === '===' || three === '!==' || three === '>>>' || three === '...' ||
      three === '&&=' || three === '||=' || three === '??=' || three === '**=' ||
      three === '<<=' || three === '>>='
    ) {
      emitToken('punct', three);
      i += 3;
      continue;
    }
    const two = src.slice(i, i + 2);
    if (
      two === '==' || two === '!=' || two === '<=' || two === '>=' ||
      two === '=>' || two === '&&' || two === '||' || two === '??' ||
      two === '++' || two === '--' || two === '+=' || two === '-=' ||
      two === '*=' || two === '/=' || two === '%=' || two === '?.' ||
      two === '**' || two === '<<' || two === '>>' || two === '&=' ||
      two === '|=' || two === '^='
    ) {
      emitToken('punct', two);
      i += 2;
      continue;
    }

    // Single-character punctuation
    emitToken('punct', ch);
    i += 1;
  }

  return out.join('').trim();
}

/**
 * Lexer-based CSS minifier:
 * - Preserves strings (`'...'`, `"..."`), `url(...)`, and `calc(...)` spacing.
 * - Strips `/* ... * /` comments.
 * - Tracks brace depth so selector descendant combinators (`div :hover`) are never broken.
 */
export function minifyCss(src) {
  const len = src.length;
  let i = 0;
  let out = '';
  let braceDepth = 0;
  let pendingSpace = false;

  while (i < len) {
    const ch = src[i];

    // Strip comments
    if (ch === '/' && src[i + 1] === '*') {
      i += 2;
      while (i < len && !(src[i] === '*' && src[i + 1] === '/')) i += 1;
      i = Math.min(len, i + 2);
      pendingSpace = true;
      continue;
    }

    // Preserve strings verbatim
    if (ch === '\'' || ch === '"') {
      const q = ch;
      if (pendingSpace && out.length > 0) {
        const last = out[out.length - 1];
        if (!'{};,(:'.includes(last)) out += ' ';
      }
      pendingSpace = false;
      const start = i;
      i += 1;
      while (i < len) {
        if (src[i] === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        if (src[i - 1] === q) break;
      }
      out += src.slice(start, i);
      continue;
    }

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f') {
      pendingSpace = true;
      i += 1;
      continue;
    }

    // Punctuation where surrounding whitespace can be removed safely
    if (ch === '{' || ch === '}' || ch === ';' || ch === ',' || ch === '>' || ch === '~') {
      if (ch === '}') {
        // Drop redundant trailing semicolon right before `}`
        if (out.endsWith(';')) out = out.slice(0, -1);
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === '{') {
        braceDepth += 1;
      }
      pendingSpace = false;
      out += ch;
      i += 1;
      continue;
    }

    if (ch === ':') {
      // Inside a declaration block, drop space before `:` (`prop : val` -> `prop:val`),
      // but outside blocks preserve descendant combinator space (`a :hover`).
      if (pendingSpace && braceDepth === 0 && out.length > 0 && !'{};,>~('.includes(out[out.length - 1])) {
        out += ' ';
      }
      pendingSpace = false;
      out += ':';
      i += 1;
      continue;
    }

    if (pendingSpace && out.length > 0) {
      const last = out[out.length - 1];
      // Do not insert space immediately after `{`, `}`, `;`, `,`, `:`, `(`, `>`, `~`
      // unless inside @media / @supports rule headers where `and (` needs space before `(`.
      const isMediaParen = ch === '(' && braceDepth === 0 && /@media|@supports|and$|or$|not$/.test(out.slice(-16));
      if (isMediaParen || (!'{};,:>~('.includes(last) && ch !== ')')) {
        out += ' ';
      }
    }
    pendingSpace = false;
    out += ch;
    i += 1;
  }

  return out.trim();
}

/**
 * Safe HTML minifier:
 * - Minifies inline `<style>` via `minifyCss` and inline `<script>` via `minifyJs`.
 * - Preserves `<pre>`, `<code>`, `<textarea>` contents verbatim.
 * - Strips HTML comments `<!-- ... -->` outside protected blocks.
 * - Collapses inter-tag newlines/indentation without deleting same-line inline spaces.
 */
export function minifyHtml(html) {
  const placeholders = [];
  function hold(content) {
    const id = `__WSP_MIN_HOLD_${placeholders.length}__`;
    placeholders.push(content);
    return id;
  }

  // 1. Protect <pre>, <code>, <textarea> verbatim
  let work = html.replace(/<(pre|code|textarea)\b[^>]*>[\s\S]*?<\/\1>/gi, (m) => hold(m));

  // 2. Minify inline <style> blocks
  work = work.replace(/(<style\b[^>]*>)([\s\S]*?)(<\/style>)/gi, (_m, open, body, close) => {
    return hold(open + minifyCss(body) + close);
  });

  // 3. Minify inline JS <script> blocks (skip external src= or non-JS types)
  work = work.replace(/(<script\b([^>]*)>)([\s\S]*?)(<\/script>)/gi, (_m, open, attrs, body, close) => {
    const hasSrc = /\bsrc\s*=/i.test(attrs);
    const typeMatch = attrs.match(/\btype\s*=\s*["']?([^"'\s>]+)/i);
    const isJs = !typeMatch || /^(text\/javascript|application\/javascript|module)$/i.test(typeMatch[1]);
    if (hasSrc || !isJs || !body.trim()) {
      return hold(open + body + close);
    }
    return hold(open + minifyJs(body) + close);
  });

  // 4. Strip non-conditional HTML comments
  work = work.replace(/<!--(?!\s*\[if)[\s\S]*?-->/g, '');

  // 5. Collapse newline+indentation between tags while preserving same-line spaces
  work = work.replace(/>\s*\r?\n\s*</g, '><');
  // Trim indentation at line starts & collapse internal runs of 2+ spaces/newlines in text nodes
  work = work.replace(/[ \t]*\r?\n[ \t]*/g, ' ');
  work = work.replace(/[ \t]{2,}/g, ' ');
  // Remove stray spaces right before `>` or `/>`
  work = work.replace(/\s+(\/?>)/g, '$1');

  // 6. Restore held blocks in reverse order
  for (let idx = placeholders.length - 1; idx >= 0; idx -= 1) {
    work = work.replace(`__WSP_MIN_HOLD_${idx}__`, () => placeholders[idx]);
  }

  return work.trim() + '\n';
}

/**
 * Extract all inline JS `<script>` blocks from an HTML string for `node --check`.
 */
export function extractInlineScripts(html) {
  const scripts = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let match;
  while ((match = re.exec(html)) !== null) {
    const attrs = match[1] || '';
    const body = match[2] || '';
    const hasSrc = /\bsrc\s*=/i.test(attrs);
    const typeMatch = attrs.match(/\btype\s*=\s*["']?([^"'\s>]+)/i);
    const isJs = !typeMatch || /^(text\/javascript|application\/javascript|module)$/i.test(typeMatch[1]);
    if (!hasSrc && isJs && body.trim()) {
      const isModule = Boolean(typeMatch && typeMatch[1].toLowerCase() === 'module');
      scripts.push({ body, isModule });
    }
  }
  return scripts;
}

/**
 * Run `node --check` on a JS source string using a temp file.
 */
function checkJsSyntax(code, label, isModule = false) {
  const tmpFile = path.join(
    os.tmpdir(),
    `wsp-min-check-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2)}.${isModule ? 'mjs' : 'js'}`
  );
  try {
    fs.writeFileSync(tmpFile, code, 'utf8');
    execFileSync(process.execPath, ['--check', tmpFile], { stdio: 'pipe' });
  } catch (err) {
    const stderr = err.stderr ? err.stderr.toString('utf8').trim() : err.message;
    throw new Error(`node --check FAILED for ${label}:\n${stderr}`);
  } finally {
    try { fs.unlinkSync(tmpFile); } catch {}
  }
}

function parseArgs(argv) {
  const opts = {
    srcDir: DEFAULT_SRC_DIR,
    outDir: DEFAULT_OUT_DIR,
    inPlace: false,
    dryRun: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--in-place') opts.inPlace = true;
    else if (a === '--dry-run') opts.dryRun = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--out' && argv[i + 1]) {
      opts.outDir = path.resolve(argv[i + 1]);
      i += 1;
    } else if (a === '--src' && argv[i + 1]) {
      opts.srcDir = path.resolve(argv[i + 1]);
      i += 1;
    }
  }
  if (opts.inPlace) {
    opts.outDir = opts.srcDir;
  }
  return opts;
}

function formatKb(bytes) {
  return `${(bytes / 1024).toFixed(2)} KB`;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!fs.existsSync(opts.srcDir)) {
    console.error(`Source UI directory not found: ${opts.srcDir}`);
    process.exit(1);
  }

  const entries = fs.readdirSync(opts.srcDir, { withFileTypes: true })
    .filter((d) => d.isFile() && /\.(html|css|js|mjs)$/i.test(d.name))
    .map((d) => d.name);

  entries.sort((a, b) => {
    const ia = PRIORITY_FILES.indexOf(a);
    const ib = PRIORITY_FILES.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });

  const results = [];
  let jsBlocksChecked = 0;

  for (const name of entries) {
    const srcPath = path.join(opts.srcDir, name);
    const raw = fs.readFileSync(srcPath, 'utf8');
    const beforeBytes = Buffer.byteLength(raw, 'utf8');
    const ext = path.extname(name).toLowerCase();

    let minified = raw;
    if (ext === '.css') {
      minified = minifyCss(raw) + '\n';
    } else if (ext === '.js' || ext === '.mjs') {
      minified = minifyJs(raw) + '\n';
      checkJsSyntax(minified, name, ext === '.mjs');
      jsBlocksChecked += 1;
    } else if (ext === '.html') {
      minified = minifyHtml(raw);
      const scripts = extractInlineScripts(minified);
      scripts.forEach((s, idx) => {
        checkJsSyntax(s.body, `${name} <script #${idx + 1}>`, s.isModule);
        jsBlocksChecked += 1;
      });
    }

    const afterBytes = Buffer.byteLength(minified, 'utf8');
    const savedBytes = beforeBytes - afterBytes;
    const savedPct = beforeBytes > 0 ? (savedBytes / beforeBytes) * 100 : 0;

    results.push({
      file: name,
      beforeBytes,
      afterBytes,
      savedBytes,
      savedPct,
      minified,
    });
  }

  // Write outputs ONLY after every single JS syntax check has passed
  if (!opts.dryRun) {
    fs.mkdirSync(opts.outDir, { recursive: true });
    for (const r of results) {
      fs.writeFileSync(path.join(opts.outDir, r.file), r.minified, 'utf8');
    }
  }

  const totalBefore = results.reduce((s, r) => s + r.beforeBytes, 0);
  const totalAfter = results.reduce((s, r) => s + r.afterBytes, 0);
  const totalSaved = totalBefore - totalAfter;
  const totalPct = totalBefore > 0 ? (totalSaved / totalBefore) * 100 : 0;

  if (opts.json) {
    console.log(JSON.stringify({
      mode: opts.dryRun ? 'dry-run' : (opts.inPlace ? 'in-place' : 'out-dir'),
      outDir: opts.dryRun ? null : opts.outDir,
      jsBlocksChecked,
      totalBeforeBytes: totalBefore,
      totalAfterBytes: totalAfter,
      totalSavedBytes: totalSaved,
      totalSavedPct: Number(totalPct.toFixed(2)),
      files: results.map(({ minified: _m, ...rest }) => rest),
    }, null, 2));
    return;
  }

  const modeLabel = opts.dryRun
    ? 'DRY-RUN (no files written)'
    : (opts.inPlace ? `IN-PLACE (${opts.outDir})` : `OUTPUT -> ${opts.outDir}`);

  console.log(`\nWSP UI Asset Minifier · ${modeLabel}`);
  console.log('─'.repeat(72));
  console.log(
    `${'File'.padEnd(22)} ${'Before'.padStart(11)} ${'After'.padStart(11)} ${'Saved'.padStart(11)} ${'Reduction'.padStart(11)}`
  );
  console.log('─'.repeat(72));
  for (const r of results) {
    console.log(
      `${r.file.padEnd(22)} ${formatKb(r.beforeBytes).padStart(11)} ${formatKb(r.afterBytes).padStart(11)} ${formatKb(r.savedBytes).padStart(11)} ${('-' + r.savedPct.toFixed(1) + '%').padStart(11)}`
    );
  }
  console.log('─'.repeat(72));
  console.log(
    `${'TOTAL'.padEnd(22)} ${formatKb(totalBefore).padStart(11)} ${formatKb(totalAfter).padStart(11)} ${formatKb(totalSaved).padStart(11)} ${('-' + totalPct.toFixed(1) + '%').padStart(11)}`
  );
  console.log(`\nSyntax check: ${jsBlocksChecked}/${jsBlocksChecked} minified JS files & inline <script> blocks passed node --check.\n`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  main();
}
