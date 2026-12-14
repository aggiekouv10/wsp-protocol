'use strict';

/**
 * WSP Search Engine — Privacy-First Local BM25 + Live Meta-Search Backend
 *
 * Built specifically for WSP.exe and the wsp/1 protocol:
 *  - Persistent local BM25 inverted index (WSP-native docs + user-crawled pages)
 *  - Zero-telemetry instant answers (safe recursive-descent math, unit/color converters,
 *    HTTP status lookup, Unix timestamp) — 100% local, <1ms, works offline
 *  - Live multi-source web meta-search (All, Images, News, Code, WSP Index)
 *    with strict timeouts, tracking-parameter stripping, zero cookies, and
 *    graceful offline degradation
 */

const fs = require('fs');
const path = require('path');

let BANGS_LIST = [];
try {
  const bangsMod = require('./bangs.js');
  if (Array.isArray(bangsMod.BANGS_LIST)) {
    BANGS_LIST = bangsMod.BANGS_LIST;
  }
} catch {
  BANGS_LIST = [
    { tag: '!g', name: 'Google', category: 'Search' },
    { tag: '!ddg', name: 'DuckDuckGo', category: 'Search' },
    { tag: '!gh', name: 'GitHub', category: 'Dev' },
    { tag: '!mdn', name: 'MDN Web Docs', category: 'Dev' },
    { tag: '!npm', name: 'npm Registry', category: 'Dev' },
    { tag: '!rs', name: 'Rust crates.io', category: 'Dev' },
    { tag: '!so', name: 'Stack Overflow', category: 'Dev' },
    { tag: '!hn', name: 'Hacker News', category: 'Dev' },
    { tag: '!w', name: 'Wikipedia', category: 'Reference' },
    { tag: '!yt', name: 'YouTube', category: 'Media' },
  ];
}

const DEFAULT_TIMEOUT_MS = 3500;
const CRAWL_TIMEOUT_MS = 4000;
const SUGGEST_TIMEOUT_MS = 1200;
const MAX_DOC_TEXT_BYTES = 4096;
const MAX_USER_DOCS = 2500;
const SAVE_DEBOUNCE_MS = 250;

const NEUTRAL_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36';
const API_UA = 'WSP-Search/1.0 (https://wsp.local; zero-telemetry)';

// ---------------------------------------------------------------------------
// Tracking Parameter Stripping
// ---------------------------------------------------------------------------

const TRACKING_PARAM_EXACT = new Set([
  'fbclid',
  'gclid',
  'dclid',
  'gbraid',
  'wbraid',
  'msclkid',
  'mc_eid',
  'mc_cid',
  'ref_src',
  'ref_url',
  'igshid',
  'yclid',
  '_hsenc',
  '_hsmi',
  'hsctatracking',
  'mkt_tok',
  'vero_id',
  'wickedid',
  'oly_anon_id',
  'oly_enc_id',
  's_cid',
  'icid',
  'ncid',
  'ocid',
  'rb_clickid',
  'twclid',
  'ttclid',
  'li_fat_id',
  'pk_campaign',
  'pk_kwd',
  'pk_source',
  'pk_medium',
  'pk_content',
  'mtm_campaign',
  'mtm_source',
  'mtm_medium',
  'mtm_kwd',
  'mtm_content',
  '__twitter_impression',
  '_openstat',
]);

function isTrackingParam(key) {
  const k = String(key || '').toLowerCase();
  return k.startsWith('utm_') || TRACKING_PARAM_EXACT.has(k);
}

function stripTrackingParams(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { url: '', strippedCount: 0 };
  }
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    return { url: trimmed, strippedCount: 0 };
  }
  try {
    const parsed = new URL(trimmed);
    const toDelete = [];
    for (const key of parsed.searchParams.keys()) {
      if (isTrackingParam(key)) {
        toDelete.push(key);
      }
    }
    let strippedCount = 0;
    for (const key of toDelete) {
      strippedCount += parsed.searchParams.getAll(key).length;
      parsed.searchParams.delete(key);
    }
    return { url: parsed.toString(), strippedCount };
  } catch {
    return { url: trimmed, strippedCount: 0 };
  }
}

function normalizeUrlForDedup(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    return trimmed.toLowerCase().replace(/\/+$/, '');
  }
  try {
    const { url } = stripTrackingParams(trimmed);
    const u = new URL(url);
    u.hash = '';
    const host = u.hostname.toLowerCase().replace(/^www\./, '');
    const pathname = u.pathname.replace(/\/+$/, '') || '/';
    const search = u.searchParams.toString();
    return `${host}${pathname}${search ? '?' + search : ''}`;
  } catch {
    return trimmed.toLowerCase();
  }
}

function canonicalizeUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  const trimmed = rawUrl.trim();
  if (!/^https?:\/\//i.test(trimmed)) {
    return trimmed;
  }
  try {
    const { url } = stripTrackingParams(trimmed);
    const u = new URL(url);
    u.hash = '';
    return u.toString();
  } catch {
    return trimmed;
  }
}

// ---------------------------------------------------------------------------
// HTML / XML Entity Decoding & Safe Text Extraction
// ---------------------------------------------------------------------------

const NAMED_ENTITIES = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  ndash: '–',
  mdash: '—',
  hellip: '…',
  lsquo: '‘',
  rsquo: '’',
  ldquo: '“',
  rdquo: '”',
  middot: '·',
  bull: '•',
  copy: '©',
  reg: '®',
  trade: '™',
};

function decodeHtmlEntities(str) {
  if (!str) return '';
  return String(str)
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => {
      const code = parseInt(hex, 16);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : '';
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      const code = parseInt(dec, 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff
        ? String.fromCodePoint(code)
        : '';
    })
    .replace(/&([a-zA-Z]+);/g, (full, name) => {
      const mapped = NAMED_ENTITIES[name.toLowerCase()];
      return mapped !== undefined ? mapped : full;
    });
}

function stripTags(html) {
  if (!html) return '';
  return decodeHtmlEntities(String(html).replace(/<[^>]+>/g, ' '))
    .replace(/\s+/g, ' ')
    .trim();
}

function truncateUtf8(str, maxBytes) {
  if (!str) return '';
  const buf = Buffer.from(String(str), 'utf8');
  if (buf.length <= maxBytes) return String(str);
  let slice = buf.subarray(0, maxBytes).toString('utf8');
  // Avoid trailing replacement char from split multibyte char
  if (slice.endsWith('\uFFFD')) {
    slice = slice.slice(0, -1);
  }
  return slice;
}

// ---------------------------------------------------------------------------
// URL Safety Check for Crawler (blocks non-http/https & cloud metadata / link-local IPs)
// ---------------------------------------------------------------------------

const BLOCKED_METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  '100.100.100.200',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'metadata.packet.net',
  'instance-data',
  '0.0.0.0',
  '[::]',
  '::',
  '[fd00:ec2::254]',
  'fd00:ec2::254',
]);

function isBlockedCrawlHost(hostname) {
  const h = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!h) return true;
  if (BLOCKED_METADATA_HOSTS.has(h) || BLOCKED_METADATA_HOSTS.has(`[${h}]`)) {
    return true;
  }
  if (h.endsWith('.internal') && h.includes('metadata')) return true;
  // IPv4 link-local 169.254.0.0/16 or 0.0.0.0/8
  if (/^169\.254\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  if (/^0\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h)) return true;
  // IPv6 link-local fe80::/10 or IPv4-mapped metadata ::ffff:169.254.x.x
  if (/^fe[89ab][0-9a-f]:/i.test(h)) return true;
  if (h.includes('169.254.')) return true;
  // Hex/decimal single-integer IPv4 obfuscation (e.g. 2852039166 or 0xa9fea9fe)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(h)) return true;
  return false;
}

function validateCrawlUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') {
    return { ok: false, error: 'URL is required.' };
  }
  let candidate = rawUrl.trim();
  if (!candidate) {
    return { ok: false, error: 'URL is required.' };
  }
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidate)) {
    candidate = 'https://' + candidate;
  }
  let parsed;
  try {
    parsed = new URL(candidate);
  } catch {
    return { ok: false, error: 'Invalid URL format.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: `Unsupported protocol "${parsed.protocol}". Only http: and https: are allowed.` };
  }
  if (isBlockedCrawlHost(parsed.hostname)) {
    return { ok: false, error: `Blocked host "${parsed.hostname}" (private metadata or link-local address).` };
  }
  return { ok: true, url: parsed.toString(), parsed };
}

// ---------------------------------------------------------------------------
// Zero-Telemetry Instant Answers Engine (<1ms, 100% offline, NO eval/Function)
// ---------------------------------------------------------------------------

const MATH_CONSTANTS = {
  pi: Math.PI,
  e: Math.E,
};

const MATH_FUNCTIONS = {
  sqrt: (x) => {
    if (x < 0) throw new Error('sqrt domain');
    return Math.sqrt(x);
  },
  abs: (x) => Math.abs(x),
  sin: (x) => Math.sin(x),
  cos: (x) => Math.cos(x),
  tan: (x) => Math.tan(x),
  log: (x) => {
    if (x <= 0) throw new Error('log domain');
    return Math.log10(x);
  },
  ln: (x) => {
    if (x <= 0) throw new Error('ln domain');
    return Math.log(x);
  },
  round: (x) => Math.round(x),
  floor: (x) => Math.floor(x),
  ceil: (x) => Math.ceil(x),
};

function tokenizeMath(input) {
  const tokens = [];
  let i = 0;
  const len = input.length;
  while (i < len) {
    const ch = input[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === ',') {
      // Reject comma-separated lists or ignore? Reject to keep strict single-arg functions
      return null;
    }
    if ((ch >= '0' && ch <= '9') || (ch === '.' && i + 1 < len && input[i + 1] >= '0' && input[i + 1] <= '9')) {
      let numStr = '';
      let dotCount = 0;
      while (i < len && ((input[i] >= '0' && input[i] <= '9') || input[i] === '.')) {
        if (input[i] === '.') dotCount++;
        if (dotCount > 1) return null;
        numStr += input[i++];
      }
      // Scientific notation e.g. 1e5, 2.5e-3
      if (i < len && (input[i] === 'e' || input[i] === 'E')) {
        const next = input[i + 1];
        const next2 = input[i + 2];
        if ((next >= '0' && next <= '9') || ((next === '+' || next === '-') && next2 >= '0' && next2 <= '9')) {
          numStr += input[i++];
          if (input[i] === '+' || input[i] === '-') numStr += input[i++];
          while (i < len && input[i] >= '0' && input[i] <= '9') {
            numStr += input[i++];
          }
        }
      }
      const val = Number(numStr);
      if (!Number.isFinite(val)) return null;
      tokens.push({ type: 'NUM', value: val });
      continue;
    }
    if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) {
      let ident = '';
      while (i < len && ((input[i] >= 'a' && input[i] <= 'z') || (input[i] >= 'A' && input[i] <= 'Z'))) {
        ident += input[i++];
      }
      const lower = ident.toLowerCase();
      if (Object.prototype.hasOwnProperty.call(MATH_FUNCTIONS, lower)) {
        tokens.push({ type: 'FUNC', value: lower });
      } else if (Object.prototype.hasOwnProperty.call(MATH_CONSTANTS, lower)) {
        tokens.push({ type: 'CONST', value: lower });
      } else {
        return null;
      }
      continue;
    }
    if ('+-*/^%()'.includes(ch)) {
      tokens.push({ type: 'OP', value: ch });
      i++;
      continue;
    }
    return null;
  }
  return tokens;
}

function parseAndEvaluateMath(rawQuery) {
  let expr = String(rawQuery || '').trim();
  if (!expr || expr.length > 160) return null;
  // Strip optional leading '=' or trailing '='
  expr = expr.replace(/^=\s*/, '').replace(/\s*=$/, '').trim();
  if (!expr) return null;

  // Replace unicode math symbols × ÷ −
  expr = expr.replace(/×/g, '*').replace(/÷/g, '/').replace(/−/g, '-');

  const tokens = tokenizeMath(expr);
  if (!tokens || tokens.length === 0) return null;

  // Must actually be a calculation (at least one binary operator or function call)
  const hasComputation = tokens.some(
    (t) =>
      t.type === 'FUNC' ||
      (t.type === 'OP' && '+-*/^%'.includes(t.value))
  );
  if (!hasComputation) return null;

  // Avoid triggering on plain negative integers like "-42" or single "-1"
  if (tokens.length === 2 && tokens[0].type === 'OP' && (tokens[0].value === '-' || tokens[0].value === '+') && tokens[1].type === 'NUM') {
    return null;
  }

  let pos = 0;
  let depth = 0;

  function peek() {
    return tokens[pos] || null;
  }

  function consume() {
    return tokens[pos++] || null;
  }

  function parseExpression() {
    return parseAdditive();
  }

  function parseAdditive() {
    let left = parseMultiplicative();
    while (peek() && peek().type === 'OP' && (peek().value === '+' || peek().value === '-')) {
      const op = consume().value;
      const right = parseMultiplicative();
      left = op === '+' ? left + right : left - right;
    }
    return left;
  }

  function parseMultiplicative() {
    let left = parseUnary();
    while (peek() && peek().type === 'OP' && (peek().value === '*' || peek().value === '/' || peek().value === '%')) {
      const op = consume().value;
      const right = parseUnary();
      if (op === '*') left = left * right;
      else if (op === '/') {
        if (right === 0) throw new Error('division by zero');
        left = left / right;
      } else {
        if (right === 0) throw new Error('modulo by zero');
        left = left % right;
      }
    }
    return left;
  }

  function parseUnary() {
    if (peek() && peek().type === 'OP' && (peek().value === '+' || peek().value === '-')) {
      const op = consume().value;
      const val = parseUnary();
      return op === '-' ? -val : val;
    }
    return parsePower();
  }

  function parsePower() {
    let base = parsePrimary();
    if (peek() && peek().type === 'OP' && peek().value === '^') {
      consume();
      const exp = parseUnary(); // right-associative, supports 2^-3 and 2^3^2
      base = Math.pow(base, exp);
    }
    return base;
  }

  function parsePrimary() {
    const tok = peek();
    if (!tok) throw new Error('unexpected end');

    if (tok.type === 'NUM') {
      consume();
      return tok.value;
    }
    if (tok.type === 'CONST') {
      consume();
      return MATH_CONSTANTS[tok.value];
    }
    if (tok.type === 'FUNC') {
      const fnName = consume().value;
      const lparen = consume();
      if (!lparen || lparen.type !== 'OP' || lparen.value !== '(') {
        throw new Error('expected (');
      }
      if (++depth > 48) throw new Error('max depth');
      const arg = parseExpression();
      depth--;
      const rparen = consume();
      if (!rparen || rparen.type !== 'OP' || rparen.value !== ')') {
        throw new Error('expected )');
      }
      return MATH_FUNCTIONS[fnName](arg);
    }
    if (tok.type === 'OP' && tok.value === '(') {
      consume();
      if (++depth > 48) throw new Error('max depth');
      const val = parseExpression();
      depth--;
      const rparen = consume();
      if (!rparen || rparen.type !== 'OP' || rparen.value !== ')') {
        throw new Error('expected )');
      }
      return val;
    }
    throw new Error('unexpected token');
  }

  try {
    const raw = parseExpression();
    if (pos !== tokens.length) return null;
    if (!Number.isFinite(raw)) return null;
    // Eliminate tiny floating-point noise like 0.30000000000000004
    const cleaned = Math.abs(raw) < 1e-14 ? 0 : Number(raw.toPrecision(12));
    const formatted = formatNumber(cleaned);
    return {
      kind: 'math',
      label: 'Calculator',
      expression: expr,
      value: cleaned,
      formatted,
      copyText: String(cleaned),
    };
  } catch {
    return null;
  }
}

function formatNumber(n) {
  if (!Number.isFinite(n)) return String(n);
  if (Math.abs(n) >= 1e15 || (Math.abs(n) > 0 && Math.abs(n) < 1e-7)) {
    return n.toExponential(6).replace(/\.?0+e/, 'e');
  }
  if (Number.isInteger(n)) {
    return n.toLocaleString('en-US');
  }
  const parts = String(Number(n.toPrecision(10))).split('.');
  const intPart = Number(parts[0]).toLocaleString('en-US');
  return parts[1] ? `${intPart}.${parts[1]}` : intPart;
}

// --- Unit Converter ---

const UNIT_GROUPS = {
  length: {
    label: 'Length',
    // base unit: meters
    units: {
      m: { factor: 1, symbol: 'm', aliases: ['m', 'meter', 'meters', 'metre', 'metres'] },
      km: { factor: 1000, symbol: 'km', aliases: ['km', 'kilometer', 'kilometers', 'kilometre', 'kilometres'] },
      cm: { factor: 0.01, symbol: 'cm', aliases: ['cm', 'centimeter', 'centimeters', 'centimetre', 'centimetres'] },
      mm: { factor: 0.001, symbol: 'mm', aliases: ['mm', 'millimeter', 'millimeters'] },
      mi: { factor: 1609.344, symbol: 'mi', aliases: ['mi', 'mile', 'miles'] },
      ft: { factor: 0.3048, symbol: 'ft', aliases: ['ft', 'foot', 'feet'] },
      in: { factor: 0.0254, symbol: 'in', aliases: ['in', 'inch', 'inches'] },
      yd: { factor: 0.9144, symbol: 'yd', aliases: ['yd', 'yard', 'yards'] },
    },
  },
  mass: {
    label: 'Mass',
    // base unit: grams
    units: {
      g: { factor: 1, symbol: 'g', aliases: ['g', 'gram', 'grams'] },
      kg: { factor: 1000, symbol: 'kg', aliases: ['kg', 'kilogram', 'kilograms', 'kilo', 'kilos'] },
      mg: { factor: 0.001, symbol: 'mg', aliases: ['mg', 'milligram', 'milligrams'] },
      lb: { factor: 453.59237, symbol: 'lb', aliases: ['lb', 'lbs', 'pound', 'pounds'] },
      oz: { factor: 28.349523125, symbol: 'oz', aliases: ['oz', 'ounce', 'ounces'] },
    },
  },
  storage: {
    label: 'Digital Storage',
    // base unit: bytes (1024-based IEC binary convention)
    units: {
      b: { factor: 1, symbol: 'B', aliases: ['b', 'byte', 'bytes'] },
      kb: { factor: 1024, symbol: 'KB', aliases: ['kb', 'kib', 'kilobyte', 'kilobytes'] },
      mb: { factor: 1024 ** 2, symbol: 'MB', aliases: ['mb', 'mib', 'megabyte', 'megabytes'] },
      gb: { factor: 1024 ** 3, symbol: 'GB', aliases: ['gb', 'gib', 'gigabyte', 'gigabytes'] },
      tb: { factor: 1024 ** 4, symbol: 'TB', aliases: ['tb', 'tib', 'terabyte', 'terabytes'] },
    },
  },
  time: {
    label: 'Time',
    // base unit: seconds
    units: {
      ms: { factor: 0.001, symbol: 'ms', aliases: ['ms', 'msec', 'millisecond', 'milliseconds'] },
      s: { factor: 1, symbol: 's', aliases: ['s', 'sec', 'secs', 'second', 'seconds'] },
      min: { factor: 60, symbol: 'min', aliases: ['min', 'mins', 'minute', 'minutes'] },
      hr: { factor: 3600, symbol: 'hr', aliases: ['hr', 'hrs', 'h', 'hour', 'hours'] },
      day: { factor: 86400, symbol: 'day', aliases: ['day', 'days', 'd'] },
    },
  },
};

const TEMP_ALIASES = {
  c: 'c',
  '°c': 'c',
  celsius: 'c',
  centigrade: 'c',
  f: 'f',
  '°f': 'f',
  fahrenheit: 'f',
  k: 'k',
  kelvin: 'k',
};

const UNIT_ALIAS_MAP = new Map();
for (const [groupKey, group] of Object.entries(UNIT_GROUPS)) {
  for (const [unitKey, def] of Object.entries(group.units)) {
    for (const alias of def.aliases) {
      UNIT_ALIAS_MAP.set(alias, { groupKey, unitKey, ...def, groupLabel: group.label });
    }
  }
}

function evaluateUnitConversion(rawQuery) {
  const cleaned = String(rawQuery || '')
    .trim()
    .replace(/^convert\s+/i, '');

  const match = cleaned.match(
    /^([+-]?\d+(?:\.\d+)?)\s*([°a-zA-Z]+)\s+(?:to|in|into|as)\s+([°a-zA-Z]+)$/i
  );
  if (!match) return null;

  const num = Number(match[1]);
  if (!Number.isFinite(num)) return null;
  const fromRaw = match[2].toLowerCase();
  const toRaw = match[3].toLowerCase();

  // Temperature check first
  const tFrom = TEMP_ALIASES[fromRaw];
  const tTo = TEMP_ALIASES[toRaw];
  if (tFrom && tTo) {
    let celsius;
    if (tFrom === 'c') celsius = num;
    else if (tFrom === 'f') celsius = ((num - 32) * 5) / 9;
    else celsius = num - 273.15;

    let out;
    if (tTo === 'c') out = celsius;
    else if (tTo === 'f') out = (celsius * 9) / 5 + 32;
    else out = celsius + 273.15;

    const rounded = Number(out.toPrecision(10));
    const sym = { c: '°C', f: '°F', k: 'K' };
    const formatted = `${formatNumber(rounded)} ${sym[tTo]}`;
    return {
      kind: 'unit',
      label: 'Unit Converter · Temperature',
      category: 'Temperature',
      inputFormatted: `${formatNumber(num)} ${sym[tFrom]}`,
      value: rounded,
      unit: sym[tTo],
      formatted,
      expression: `${formatNumber(num)} ${sym[tFrom]} = ${formatted}`,
      copyText: String(rounded),
    };
  }

  const fromUnit = UNIT_ALIAS_MAP.get(fromRaw);
  const toUnit = UNIT_ALIAS_MAP.get(toRaw);
  if (!fromUnit || !toUnit || fromUnit.groupKey !== toUnit.groupKey) {
    return null;
  }

  const baseVal = num * fromUnit.factor;
  const converted = baseVal / toUnit.factor;
  const rounded = Number(converted.toPrecision(10));
  const formatted = `${formatNumber(rounded)} ${toUnit.symbol}`;

  return {
    kind: 'unit',
    label: `Unit Converter · ${fromUnit.groupLabel}`,
    category: fromUnit.groupLabel,
    inputFormatted: `${formatNumber(num)} ${fromUnit.symbol}`,
    value: rounded,
    unit: toUnit.symbol,
    formatted,
    expression: `${formatNumber(num)} ${fromUnit.symbol} = ${formatted}`,
    copyText: String(rounded),
  };
}

// --- Color Converter ---

function rgbToHsl(r, g, b) {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  let h = 0;
  let s = 0;
  const l = (max + min) / 2;

  if (max !== min) {
    const d = max - min;
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    switch (max) {
      case rn:
        h = (gn - bn) / d + (gn < bn ? 6 : 0);
        break;
      case gn:
        h = (bn - rn) / d + 2;
        break;
      default:
        h = (rn - gn) / d + 4;
        break;
    }
    h *= 60;
  }

  return {
    h: Math.round(h),
    s: Math.round(s * 100),
    l: Math.round(l * 100),
  };
}

function evaluateColor(rawQuery) {
  const q = String(rawQuery || '')
    .trim()
    .replace(/^color\s+/i, '');

  let r, g, b;
  const hex6 = q.match(/^#([0-9a-fA-F]{6})$/);
  const hex3 = q.match(/^#([0-9a-fA-F]{3})$/);
  const rgbMatch = q.match(/^rgb\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*\)$/i);

  if (hex6) {
    const h = hex6[1];
    r = parseInt(h.slice(0, 2), 16);
    g = parseInt(h.slice(2, 4), 16);
    b = parseInt(h.slice(4, 6), 16);
  } else if (hex3) {
    const h = hex3[1];
    r = parseInt(h[0] + h[0], 16);
    g = parseInt(h[1] + h[1], 16);
    b = parseInt(h[2] + h[2], 16);
  } else if (rgbMatch) {
    r = Number(rgbMatch[1]);
    g = Number(rgbMatch[2]);
    b = Number(rgbMatch[3]);
    if (r > 255 || g > 255 || b > 255) return null;
  } else {
    return null;
  }

  const toHex = (v) => v.toString(16).padStart(2, '0');
  const hex = `#${toHex(r)}${toHex(g)}${toHex(b)}`;
  const rgb = `rgb(${r}, ${g}, ${b})`;
  const { h, s, l } = rgbToHsl(r, g, b);
  const hsl = `hsl(${h}, ${s}%, ${l}%)`;

  return {
    kind: 'color',
    label: 'Color Converter',
    hex,
    rgb,
    hsl,
    swatch: hex,
    formatted: `${hex} · ${rgb} · ${hsl}`,
    copyText: hex,
  };
}

// --- Developer Quick Answers (HTTP Status & Unix Timestamp) ---

const HTTP_STATUS_CODES = {
  100: ['Continue', 'Informational', 'Initial request headers received; client should proceed with the request body.'],
  101: ['Switching Protocols', 'Informational', 'Server agrees to upgrade the connection to the protocol requested in Upgrade.'],
  103: ['Early Hints', 'Informational', 'Preliminary Link headers sent to let the browser preload resources before the final response.'],
  200: ['OK', 'Success', 'The request succeeded and the response contains the requested representation.'],
  201: ['Created', 'Success', 'The request succeeded and one or more new resources were created as a result.'],
  202: ['Accepted', 'Success', 'The request has been accepted for asynchronous processing, not yet completed.'],
  204: ['No Content', 'Success', 'The server successfully processed the request and is returning no response body.'],
  206: ['Partial Content', 'Success', 'The server is delivering only part of the resource due to a Range header from the client.'],
  301: ['Moved Permanently', 'Redirection', 'The target resource has been permanently moved to the URI in the Location header.'],
  302: ['Found', 'Redirection', 'The target resource temporarily resides at a different URI specified in Location.'],
  303: ['See Other', 'Redirection', 'Directs the client to retrieve the resource at another URI using GET.'],
  304: ['Not Modified', 'Redirection', 'The cached representation is still fresh; no response body is sent.'],
  307: ['Temporary Redirect', 'Redirection', 'Temporary redirect that strictly preserves the original HTTP method and body.'],
  308: ['Permanent Redirect', 'Redirection', 'Permanent redirect that strictly preserves the original HTTP method and body.'],
  400: ['Bad Request', 'Client Error', 'The server could not understand the request due to malformed syntax or invalid parameters.'],
  401: ['Unauthorized', 'Client Error', 'Authentication is required and has either not been provided or failed verification.'],
  402: ['Payment Required', 'Client Error', 'Reserved for digital payment schemes and metered API access.'],
  403: ['Forbidden', 'Client Error', 'The server understood the request but refuses to authorize access to the resource.'],
  404: ['Not Found', 'Client Error', 'The server cannot find the requested resource at the specified URL.'],
  405: ['Method Not Allowed', 'Client Error', 'The HTTP method is known by the server but disabled for the target resource.'],
  408: ['Request Timeout', 'Client Error', 'The server timed out waiting for the client to finish sending the request.'],
  409: ['Conflict', 'Client Error', 'The request conflicts with the current state of the target resource.'],
  410: ['Gone', 'Client Error', 'The requested resource has been permanently removed and will not return.'],
  413: ['Content Too Large', 'Client Error', 'The request payload exceeds the maximum size the server is willing to process.'],
  415: ['Unsupported Media Type', 'Client Error', 'The payload media format is not supported by the server for this method.'],
  418: ["I'm a Teapot", 'Client Error', 'RFC 2324 Hyper Text Coffee Pot Control Protocol easter egg status code.'],
  422: ['Unprocessable Content', 'Client Error', 'The request was well-formed syntactically but failed semantic validation.'],
  425: ['Too Early', 'Client Error', 'The server is unwilling to risk processing a 0-RTT early-data request that might be replayed.'],
  426: ['Upgrade Required', 'Client Error', 'The server refuses to perform the request using the current protocol; upgrade required.'],
  429: ['Too Many Requests', 'Client Error', 'The client has sent too many requests in a given timeframe (rate limited).'],
  451: ['Unavailable For Legal Reasons', 'Client Error', 'Access to the requested resource is denied as a consequence of a legal demand.'],
  500: ['Internal Server Error', 'Server Error', 'The server encountered an unexpected condition that prevented it from fulfilling the request.'],
  501: ['Not Implemented', 'Server Error', 'The server does not support the functionality required to fulfill the request.'],
  502: ['Bad Gateway', 'Server Error', 'The server acting as a gateway received an invalid response from an upstream server.'],
  503: ['Service Unavailable', 'Server Error', 'The server is temporarily unable to handle the request due to overload or maintenance.'],
  504: ['Gateway Timeout', 'Server Error', 'The gateway or proxy did not receive a timely response from an upstream server.'],
  505: ['HTTP Version Not Supported', 'Server Error', 'The HTTP version used in the request is not supported by the server.'],
};

function evaluateDevQuickAnswer(rawQuery) {
  const q = String(rawQuery || '').trim();
  const lower = q.toLowerCase();

  // HTTP status code lookup: "http 404", "http status 429", "status 503", "404 http"
  const httpMatch =
    lower.match(/^http(?:\s+status(?:\s+code)?)?\s+(\d{3})$/) ||
    lower.match(/^status(?:\s+code)?\s+(\d{3})$/) ||
    lower.match(/^(\d{3})\s+http(?:\s+status)?$/);

  if (httpMatch) {
    const code = Number(httpMatch[1]);
    const entry = HTTP_STATUS_CODES[code];
    if (entry) {
      const [name, category, description] = entry;
      return {
        kind: 'http',
        label: `HTTP Status · ${Math.floor(code / 100)}xx ${category}`,
        code,
        name,
        category,
        description,
        formatted: `HTTP ${code} ${name}`,
        copyText: `${code} ${name}`,
      };
    }
  }

  // Unix timestamp / now
  if (
    lower === 'unix timestamp' ||
    lower === 'unix time' ||
    lower === 'epoch' ||
    lower === 'epoch time' ||
    lower === 'now' ||
    lower === 'utc now' ||
    lower === 'current timestamp'
  ) {
    const now = new Date();
    const unixSeconds = Math.floor(now.getTime() / 1000);
    const unixMs = now.getTime();
    const isoUtc = now.toISOString();
    return {
      kind: 'timestamp',
      label: 'Unix Timestamp',
      unixSeconds,
      unixMs,
      isoUtc,
      formatted: String(unixSeconds),
      copyText: String(unixSeconds),
    };
  }

  return null;
}

function evaluateInstantAnswer(query) {
  if (!query || typeof query !== 'string') return null;
  const trimmed = query.trim();
  if (!trimmed) return null;

  return (
    evaluateDevQuickAnswer(trimmed) ||
    evaluateColor(trimmed) ||
    evaluateUnitConversion(trimmed) ||
    parseAndEvaluateMath(trimmed)
  );
}

// ---------------------------------------------------------------------------
// Tokenizer & BM25 Scoring
// ---------------------------------------------------------------------------

function tokenize(text) {
  if (!text) return [];
  const raw = String(text)
    .toLowerCase()
    .replace(/([a-z0-9])([/._:-]+)([a-z0-9])/g, '$1 $3')
    .match(/!?[a-z0-9+#]+/g);
  if (!raw) return [];
  const out = [];
  for (const tok of raw) {
    if (tok.length >= 2 || tok === 'c' || tok === 'r' || /^\d+$/.test(tok)) {
      out.push(tok);
    }
  }
  return out;
}

function countTerms(tokens) {
  const map = new Map();
  for (const t of tokens) {
    map.set(t, (map.get(t) || 0) + 1);
  }
  return map;
}

// ---------------------------------------------------------------------------
// Built-in WSP-Native Seed Documents
// ---------------------------------------------------------------------------

function buildBuiltinSeedDocs() {
  const bangSummary = BANGS_LIST.slice(0, 24)
    .map((b) => `${b.tag} (${b.name})`)
    .join(', ');

  return [
    {
      url: 'benchmarks',
      title: 'WSP/1 Verification & Proof Center — Benchmarks',
      snippet: '34.14 billion verified protocol checks across mega-proof, exponential-proof, and frontier latency benchmarks for WSP/1 binary framing and X25519MLKEM768.',
      headings: ['WSP/1 Verification & Proof Center', 'Mega Proof Benchmarks', 'Frontier Latency & Throughput', 'Live Telemetry'],
      text: 'WSP/1 Verification Proof Center benchmarks 34.14B verified checks mega-proof exponential-proof billion-proof frontier latency throughput zero-RTT handshake multiplexing binary framing post-quantum TLS performance comparison HTTP/2 HTTP/3 QUIC.',
      isWsp: true,
      builtIn: true,
    },
    {
      url: 'security',
      title: 'WSP/1 Security Center — Post-Quantum TLS & Zero-Telemetry Shield',
      snippet: 'Hybrid post-quantum X25519MLKEM768 key exchange, strict certificate pinning, zero-telemetry tracker blocking, and URL tracking parameter stripping.',
      headings: ['Post-Quantum Cryptography', 'X25519MLKEM768 Hybrid TLS', 'Zero-Telemetry Tracker Shield', 'Privacy Architecture'],
      text: 'WSP/1 security post-quantum cryptography X25519MLKEM768 ML-KEM-768 NIST FIPS 203 hybrid key exchange TLS 1.3 tracker shield ad blocker zero telemetry privacy audit certificate verification.',
      isWsp: true,
      builtIn: true,
    },
    {
      url: 'architecture',
      title: 'WSP/1 Protocol Architecture & 14-Platform Standard SDKs',
      snippet: 'Wire format specification, binary delta compression, 0-RTT/1-RTT resumption, and native SDKs for Rust, C, C++20, Python, TypeScript, Go, C#, Java 22, Kotlin, Swift, Dart/Flutter, Zig, Ruby & PHP.',
      headings: ['WSP/1 Frame Specification', 'Stream Multiplexing', '14-Platform Native SDKs', 'Universal C-ABI Core'],
      text: 'WSP/1 protocol architecture binary framing wire format delta compression stream multiplexing 14-platform SDK Rust C C++20 Python TypeScript JavaScript Node.js Go C# dotnet Java Panama FFM Kotlin Android Swift iOS Dart Flutter Zig Ruby PHP.',
      isWsp: true,
      builtIn: true,
    },
    {
      url: 'wsp.local',
      title: 'wsp.local — Local WSP/1 Post-Quantum Server & Live Lab',
      snippet: 'Interactive local WSP/1 server running on post-quantum TLS with live inspection endpoints (/api/state, /api/token) and real-time QUIC/WebTransport diagnostics.',
      headings: ['WSP Local Lab', 'Live PQ TLS Diagnostics', 'API Endpoints', 'Local Server Status'],
      text: 'wsp.local local WSP server lab dashboard live diagnostics post-quantum TLS handshake state api/state localhost 127.0.0.1 WSP.exe browser.',
      isWsp: true,
      builtIn: true,
    },
    {
      url: 'search',
      title: 'WSP Search & Local !Bangs — Private BM25 Index & Meta-Search',
      snippet: `Zero-telemetry search with a persistent local BM25 index, offline instant answers, private URL crawler, and local !bang shortcuts: ${bangSummary}.`,
      headings: ['BM25 Local Index', 'Zero-Telemetry Instant Answers', 'Multi-Source Meta-Search', 'Local !Bangs Shortcuts'],
      text: `WSP Search engine local BM25 inverted index persistent crawl index URL private search engine calculator unit converter color converter HTTP status code lookup !bangs bang shortcuts ${BANGS_LIST.map((b) => `${b.tag} ${b.name} ${b.category || ''}`).join(' ')}.`,
      isWsp: true,
      builtIn: true,
    },
  ];
}

// ---------------------------------------------------------------------------
// Dev Keyword Heuristic (for adding GitHub hits in 'all' category)
// ---------------------------------------------------------------------------

const DEV_KEYWORDS = new Set([
  'rust', 'python', 'javascript', 'typescript', 'js', 'ts', 'golang', 'go',
  'react', 'vue', 'svelte', 'angular', 'nextjs', 'node', 'nodejs', 'deno', 'bun',
  'electron', 'wasm', 'webassembly', 'css', 'html', 'sql', 'postgres', 'sqlite',
  'redis', 'docker', 'kubernetes', 'k8s', 'linux', 'bash', 'powershell', 'git',
  'github', 'npm', 'cargo', 'crate', 'pip', 'pypi', 'sdk', 'api', 'cli', 'http',
  'https', 'tls', 'quic', 'wsp', 'grpc', 'graphql', 'json', 'yaml', 'toml',
  'regex', 'algorithm', 'bm25', 'compiler', 'zig', 'swift', 'kotlin', 'java',
  'csharp', 'dotnet', 'cpp', 'c++', 'c#', 'php', 'ruby', 'elixir', 'flutter',
  'dart', 'library', 'framework', 'package', 'repo', 'repository', 'open source',
  'benchmark', 'crypto', 'mlkem', 'x25519', 'encryption',
]);

function hasDevKeywords(query) {
  const lower = String(query || '').toLowerCase();
  const toks = lower.match(/[a-z0-9+#]+/g) || [];
  return toks.some((t) => DEV_KEYWORDS.has(t));
}

// ---------------------------------------------------------------------------
// WspSearchEngine Class
// ---------------------------------------------------------------------------

class WspSearchEngine {
  constructor({ userDataDir = null, fetchFn = null, getWspStatus = null } = {}) {
    this.userDataDir = userDataDir || null;
    this.indexPath = userDataDir ? path.join(userDataDir, 'wsp-search-index.json') : null;
    this.fetchFn =
      typeof fetchFn === 'function'
        ? fetchFn
        : typeof globalThis.fetch === 'function'
          ? globalThis.fetch.bind(globalThis)
          : null;
    this.getWspStatus = typeof getWspStatus === 'function' ? getWspStatus : null;

    this._docs = new Map(); // canonicalUrl -> doc
    this._saveTimer = null;
    this._indexCache = null; // lazy BM25 inverted index cache

    this._initIndex();
  }

  // ---- Index Lifecycle & Persistence ----

  _initIndex() {
    // 1. Seed built-in WSP-native entries
    const seeds = buildBuiltinSeedDocs();
    const now = Date.now();
    for (let i = 0; i < seeds.length; i++) {
      const s = seeds[i];
      const key = canonicalizeUrl(s.url);
      this._docs.set(key, {
        url: key,
        title: s.title,
        snippet: s.snippet,
        headings: Array.isArray(s.headings) ? s.headings : [],
        text: truncateUtf8(s.text || '', MAX_DOC_TEXT_BYTES),
        isWsp: true,
        builtIn: true,
        indexedAt: now - (seeds.length - i),
      });
    }

    // 2. Load persisted user docs if indexPath exists
    if (this.indexPath) {
      try {
        if (fs.existsSync(this.indexPath)) {
          const raw = fs.readFileSync(this.indexPath, 'utf8');
          const parsed = JSON.parse(raw);
          const list = Array.isArray(parsed && parsed.docs) ? parsed.docs : [];
          for (const d of list) {
            if (!d || typeof d.url !== 'string' || d.builtIn) continue;
            const key = canonicalizeUrl(d.url);
            if (!key || this._docs.has(key)) continue;
            this._docs.set(key, {
              url: key,
              title: String(d.title || key).slice(0, 300),
              snippet: String(d.snippet || '').slice(0, 420),
              headings: Array.isArray(d.headings) ? d.headings.slice(0, 20).map((h) => String(h).slice(0, 160)) : [],
              text: truncateUtf8(String(d.text || ''), MAX_DOC_TEXT_BYTES),
              isWsp: Boolean(d.isWsp),
              builtIn: false,
              indexedAt: typeof d.indexedAt === 'number' ? d.indexedAt : Date.now(),
            });
          }
        }
      } catch {
        // Corrupt or unreadable index file: continue cleanly with built-ins
      }
    }

    this._enforceUserCap();
    this._invalidateIndexCache();
  }

  _enforceUserCap() {
    const userDocs = [];
    for (const [key, doc] of this._docs.entries()) {
      if (!doc.builtIn) {
        userDocs.push({ key, indexedAt: doc.indexedAt || 0 });
      }
    }
    if (userDocs.length <= MAX_USER_DOCS) return;
    userDocs.sort((a, b) => a.indexedAt - b.indexedAt);
    const toRemove = userDocs.length - MAX_USER_DOCS;
    for (let i = 0; i < toRemove; i++) {
      this._docs.delete(userDocs[i].key);
    }
  }

  _invalidateIndexCache() {
    this._indexCache = null;
  }

  _scheduleSave() {
    if (!this.indexPath) return;
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
    }
    this._saveTimer = setTimeout(() => {
      this._saveTimer = null;
      this._writeIndexAtomic();
    }, SAVE_DEBOUNCE_MS);
    if (typeof this._saveTimer.unref === 'function') {
      this._saveTimer.unref();
    }
  }

  _writeIndexAtomic() {
    if (!this.indexPath) return;
    try {
      const dir = path.dirname(this.indexPath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      const userDocs = [];
      for (const doc of this._docs.values()) {
        if (!doc.builtIn) {
          userDocs.push(doc);
        }
      }
      const payload = JSON.stringify(
        {
          version: 1,
          updatedAt: new Date().toISOString(),
          docs: userDocs,
        },
        null,
        2
      );
      const tmpPath = `${this.indexPath}.${process.pid}.${Date.now()}.tmp`;
      fs.writeFileSync(tmpPath, payload, 'utf8');
      try {
        fs.renameSync(tmpPath, this.indexPath);
      } catch {
        // Fallback on Windows if target is briefly locked
        fs.writeFileSync(this.indexPath, payload, 'utf8');
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // ignore
        }
      }
    } catch {
      // Graceful fallback: keep in-memory index operational
    }
  }

  // ---- Local BM25 Inverted Index ----

  _ensureBm25Index() {
    if (this._indexCache) return this._indexCache;

    const docs = Array.from(this._docs.values());
    const N = docs.length;
    const df = new Map(); // term -> document frequency across union of fields
    const compiled = [];

    let totalTitleLen = 0;
    let totalHeadingsLen = 0;
    let totalUrlLen = 0;
    let totalBodyLen = 0;

    for (const doc of docs) {
      const titleTokens = tokenize(doc.title);
      const headingsTokens = tokenize((doc.headings || []).join(' '));
      const urlTokens = tokenize(doc.url);
      const bodyTokens = tokenize(`${doc.snippet || ''} ${doc.text || ''}`);

      totalTitleLen += titleTokens.length;
      totalHeadingsLen += headingsTokens.length;
      totalUrlLen += urlTokens.length;
      totalBodyLen += bodyTokens.length;

      const titleTf = countTerms(titleTokens);
      const headingsTf = countTerms(headingsTokens);
      const urlTf = countTerms(urlTokens);
      const bodyTf = countTerms(bodyTokens);

      const seenInDoc = new Set([
        ...titleTf.keys(),
        ...headingsTf.keys(),
        ...urlTf.keys(),
        ...bodyTf.keys(),
      ]);
      for (const term of seenInDoc) {
        df.set(term, (df.get(term) || 0) + 1);
      }

      compiled.push({
        doc,
        titleTf,
        titleLen: titleTokens.length,
        headingsTf,
        headingsLen: headingsTokens.length,
        urlTf,
        urlLen: urlTokens.length,
        bodyTf,
        bodyLen: bodyTokens.length,
        titleLower: String(doc.title || '').toLowerCase(),
        snippetLower: String(doc.snippet || '').toLowerCase(),
      });
    }

    this._indexCache = {
      N,
      df,
      compiled,
      avgTitleLen: N ? totalTitleLen / N : 1,
      avgHeadingsLen: N ? totalHeadingsLen / N : 1,
      avgUrlLen: N ? totalUrlLen / N : 1,
      avgBodyLen: N ? totalBodyLen / N : 1,
    };
    return this._indexCache;
  }

  _bm25FieldScore(tf, fieldLen, avgLen, idf, k1 = 1.5, b = 0.75) {
    if (!tf || !fieldLen) return 0;
    const denom = tf + k1 * (1 - b + b * (fieldLen / (avgLen || 1)));
    return idf * ((tf * (k1 + 1)) / denom);
  }

  searchLocalIndex(query, { limit = 25, includeAllIfEmpty = false } = {}) {
    const q = String(query || '').trim();
    const index = this._ensureBm25Index();

    if (!q) {
      if (!includeAllIfEmpty) return [];
      // Show user-crawled pages first, then built-in WSP docs (all browsable)
      const all = Array.from(this._docs.values()).sort((a, b) => {
        if (Boolean(a.builtIn) !== Boolean(b.builtIn)) {
          return a.builtIn ? 1 : -1;
        }
        return (b.indexedAt || 0) - (a.indexedAt || 0);
      });
      return all.slice(0, limit).map((doc) => ({
        title: doc.title,
        url: doc.url,
        snippet: doc.snippet || doc.text.slice(0, 220),
        source: doc.isWsp ? 'WSP Index' : 'Private Index',
        isWsp: Boolean(doc.isWsp),
        isLocalIndex: true,
        builtIn: Boolean(doc.builtIn),
        score: doc.builtIn ? 1 : 1.1,
        indexedAt: doc.indexedAt,
      }));
    }

    const queryTokens = Array.from(new Set(tokenize(q)));
    if (queryTokens.length === 0) return [];

    const qLower = q.toLowerCase();
    const { N, df, compiled, avgTitleLen, avgHeadingsLen, avgUrlLen, avgBodyLen } = index;
    const scored = [];

    for (const entry of compiled) {
      let score = 0;
      let matchedTerms = 0;

      for (const term of queryTokens) {
        const termDf = df.get(term) || 0;
        // Standard Lucene BM25 non-negative IDF
        const idf = Math.log(1 + (N - termDf + 0.5) / (termDf + 0.5));

        const tTf = entry.titleTf.get(term) || 0;
        const hTf = entry.headingsTf.get(term) || 0;
        const uTf = entry.urlTf.get(term) || 0;
        const bTf = entry.bodyTf.get(term) || 0;

        let termScore =
          3.0 * this._bm25FieldScore(tTf, entry.titleLen, avgTitleLen, idf) +
          2.0 * this._bm25FieldScore(hTf, entry.headingsLen, avgHeadingsLen, idf) +
          1.5 * this._bm25FieldScore(uTf, entry.urlLen, avgUrlLen, idf) +
          1.0 * this._bm25FieldScore(bTf, entry.bodyLen, avgBodyLen, idf);

        // Prefix match fallback for partial words (length >= 3)
        if (termScore === 0 && term.length >= 3) {
          for (const key of entry.titleTf.keys()) {
            if (key.startsWith(term)) {
              termScore += 1.4;
              break;
            }
          }
          if (termScore === 0) {
            for (const key of entry.bodyTf.keys()) {
              if (key.startsWith(term)) {
                termScore += 0.45;
                break;
              }
            }
          }
        }

        if (termScore > 0) {
          matchedTerms++;
          score += termScore;
        }
      }

      if (score <= 0) continue;

      // Exact phrase bonus
      if (qLower.length >= 3) {
        if (entry.titleLower.includes(qLower)) score += 4.0;
        else if (entry.snippetLower.includes(qLower)) score += 1.5;
      }

      // Coverage multiplier when multi-word query matches all terms
      if (queryTokens.length > 1) {
        score *= 0.65 + 0.35 * (matchedTerms / queryTokens.length);
      }

      const doc = entry.doc;
      scored.push({
        title: doc.title,
        url: doc.url,
        snippet: doc.snippet || doc.text.slice(0, 220),
        source: doc.isWsp ? 'WSP Index' : 'Private Index',
        isWsp: Boolean(doc.isWsp),
        isLocalIndex: true,
        builtIn: Boolean(doc.builtIn),
        score,
        indexedAt: doc.indexedAt,
      });
    }

    scored.sort((a, b) => b.score - a.score);
    return scored.slice(0, limit);
  }

  indexPage({ url, title = '', snippet = '', text = '', headings = [], isWsp = false } = {}) {
    const canonical = canonicalizeUrl(url);
    if (!canonical) {
      return { indexed: false, totalDocs: this._docs.size, error: 'Invalid URL' };
    }

    const existing = this._docs.get(canonical);
    const cleanHeadings = Array.isArray(headings)
      ? headings
          .map((h) => String(h || '').replace(/\s+/g, ' ').trim())
          .filter(Boolean)
          .slice(0, 20)
      : [];

    const cleanText = truncateUtf8(String(text || '').replace(/\s+/g, ' ').trim(), MAX_DOC_TEXT_BYTES);
    const cleanSnippet = String(snippet || cleanText.slice(0, 260) || '')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 360);

    const doc = {
      url: canonical,
      title: String(title || canonical).replace(/\s+/g, ' ').trim().slice(0, 260),
      snippet: cleanSnippet,
      headings: cleanHeadings,
      text: cleanText,
      isWsp: existing ? existing.isWsp || Boolean(isWsp) : Boolean(isWsp),
      builtIn: existing ? Boolean(existing.builtIn) : false,
      indexedAt: Date.now(),
    };

    this._docs.set(canonical, doc);
    this._enforceUserCap();
    this._invalidateIndexCache();
    this._scheduleSave();

    return {
      indexed: true,
      totalDocs: this._docs.size,
      doc,
    };
  }

  async crawlAndIndexUrl(rawUrl) {
    const validated = validateCrawlUrl(rawUrl);
    if (!validated.ok) {
      return {
        ok: false,
        doc: null,
        totalDocs: this._docs.size,
        error: validated.error,
      };
    }

    if (!this.fetchFn) {
      return {
        ok: false,
        doc: null,
        totalDocs: this._docs.size,
        error: 'Fetch API unavailable in this runtime.',
      };
    }

    try {
      const res = await this._timedFetch(validated.url, CRAWL_TIMEOUT_MS, {
        headers: {
          'User-Agent': NEUTRAL_UA,
          Accept: 'text/html,application/xhtml+xml,text/plain;q=0.9,*/*;q=0.5',
          'Accept-Language': 'en-US,en;q=0.9',
        },
      });

      if (!res || !res.ok) {
        return {
          ok: false,
          doc: null,
          totalDocs: this._docs.size,
          error: `HTTP ${res ? res.status : 'network'} error fetching page.`,
        };
      }

      // Guard against redirects to blocked metadata hosts
      const finalUrl = res.url || validated.url;
      const finalCheck = validateCrawlUrl(finalUrl);
      if (!finalCheck.ok) {
        return {
          ok: false,
          doc: null,
          totalDocs: this._docs.size,
          error: finalCheck.error,
        };
      }

      const rawHtml = await res.text();
      const extracted = this._extractHtmlDocument(rawHtml, finalCheck.url);

      const isWsp =
        finalCheck.parsed.hostname === 'wsp.local' ||
        finalCheck.parsed.hostname.endsWith('.wsp.local');

      const indexed = this.indexPage({
        url: finalCheck.url,
        title: extracted.title,
        snippet: extracted.snippet,
        text: extracted.text,
        headings: extracted.headings,
        isWsp,
      });

      return {
        ok: true,
        doc: indexed.doc,
        totalDocs: indexed.totalDocs,
        error: null,
      };
    } catch (err) {
      const msg =
        err && err.name === 'AbortError'
          ? 'Request timed out (4000ms).'
          : (err && err.message) || 'Failed to crawl URL.';
      return {
        ok: false,
        doc: null,
        totalDocs: this._docs.size,
        error: msg,
      };
    }
  }

  _extractHtmlDocument(html, fallbackUrl) {
    const raw = String(html || '').slice(0, 512 * 1024);

    // Strip script, style, noscript, svg, comments
    const cleaned = raw
      .replace(/<!--[\s\S]*?-->/g, ' ')
      .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
      .replace(/<noscript\b[^>]*>[\s\S]*?<\/noscript>/gi, ' ')
      .replace(/<svg\b[^>]*>[\s\S]*?<\/svg>/gi, ' ');

    const titleMatch = cleaned.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
    const title = titleMatch ? stripTags(titleMatch[1]).slice(0, 200) : fallbackUrl;

    let metaDesc = '';
    const metaTags = cleaned.match(/<meta\b[^>]*>/gi) || [];
    for (const tag of metaTags) {
      const nameMatch = tag.match(/\b(?:name|property)\s*=\s*["']([^"']+)["']/i);
      if (!nameMatch) continue;
      const name = nameMatch[1].toLowerCase();
      if (name === 'description' || name === 'og:description') {
        const contentMatch = tag.match(/\bcontent\s*=\s*["']([^"']*)["']/i);
        if (contentMatch && contentMatch[1]) {
          metaDesc = decodeHtmlEntities(contentMatch[1]).replace(/\s+/g, ' ').trim();
          if (name === 'description') break;
        }
      }
    }

    const headings = [];
    const headingRe = /<h[12]\b[^>]*>([\s\S]*?)<\/h[12]>/gi;
    let hm;
    while ((hm = headingRe.exec(cleaned)) !== null && headings.length < 16) {
      const hText = stripTags(hm[1]);
      if (hText && hText.length >= 2) headings.push(hText.slice(0, 140));
    }

    const bodyMatch = cleaned.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
    const bodyHtml = bodyMatch ? bodyMatch[1] : cleaned;
    const bodyText = stripTags(bodyHtml);
    const snippet = metaDesc || bodyText.slice(0, 260) || title;

    return {
      title: title || fallbackUrl,
      snippet: snippet.slice(0, 340),
      headings,
      text: truncateUtf8(bodyText, MAX_DOC_TEXT_BYTES),
    };
  }

  getIndexStats() {
    let wspDocs = 0;
    let userDocs = 0;
    for (const doc of this._docs.values()) {
      if (doc.builtIn) {
        wspDocs++;
      } else {
        userDocs++;
        if (doc.isWsp) wspDocs++;
      }
    }
    return {
      totalDocs: this._docs.size,
      wspDocs,
      userDocs,
      indexPath: this.indexPath,
    };
  }

  clearUserIndex() {
    for (const [key, doc] of Array.from(this._docs.entries())) {
      if (!doc.builtIn) {
        this._docs.delete(key);
      }
    }
    this._invalidateIndexCache();
    if (this._saveTimer) {
      clearTimeout(this._saveTimer);
      this._saveTimer = null;
    }
    this._writeIndexAtomic();
    return this.getIndexStats();
  }

  // ---- Instant Answers ----

  evaluateInstantAnswer(query) {
    return evaluateInstantAnswer(query);
  }

  // ---- Zero-Cookie Timed Fetch ----

  async _timedFetch(url, timeoutMs = DEFAULT_TIMEOUT_MS, opts = {}) {
    if (!this.fetchFn) {
      throw new Error('No fetch implementation');
    }
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    if (typeof timer.unref === 'function') {
      timer.unref();
    }
    try {
      const headers = Object.assign(
        {
          'User-Agent': API_UA,
          Accept: 'application/json, text/html;q=0.9, */*;q=0.5',
        },
        opts.headers || {}
      );
      return await this.fetchFn(url, {
        method: opts.method || 'GET',
        headers,
        redirect: 'follow',
        credentials: 'omit',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- Live External Sources ----

  async _fetchDuckDuckGoHtml(query) {
    try {
      const url = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(query)}`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: {
          'User-Agent': NEUTRAL_UA,
          Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
          'Accept-Language': 'en-US,en;q=0.9',
        },
      });
      if (!res || !res.ok) return [];
      const html = await res.text();
      if (!html) return [];

      // If DDG serves an anti-bot/anomaly challenge, degrade silently (never bypass)
      if (/anomaly\.js|challenge-form|captcha/i.test(html) && !html.includes('result__a')) {
        return [];
      }

      const results = [];
      // Parse each result block or anchor+snippet pairs cleanly
      const anchorRe = /<a\b[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/gi;
      const snippetRe = /<(?:a|div)\b[^>]*class="[^"]*\bresult__snippet\b[^"]*"[^>]*>([\s\S]*?)<\/(?:a|div)>/gi;

      const anchors = [];
      let m;
      while ((m = anchorRe.exec(html)) !== null) {
        anchors.push({ href: decodeHtmlEntities(m[1]), title: stripTags(m[2]), index: m.index });
      }
      const snippets = [];
      while ((m = snippetRe.exec(html)) !== null) {
        snippets.push({ text: stripTags(m[1]), index: m.index });
      }

      for (let i = 0; i < anchors.length && results.length < 15; i++) {
        const a = anchors[i];
        const nextAnchorIdx = i + 1 < anchors.length ? anchors[i + 1].index : Infinity;
        const matchedSnippet = snippets.find((s) => s.index > a.index && s.index < nextAnchorIdx);
        const unwrapped = this._unwrapDdgUrl(a.href);
        if (!unwrapped || !a.title) continue;
        // Skip DDG internal ad redirects
        if (/duckduckgo\.com\/y\.js/i.test(unwrapped)) continue;

        results.push({
          title: a.title,
          url: unwrapped,
          snippet: matchedSnippet ? matchedSnippet.text : '',
          source: 'Web',
          score: 10 - i * 0.45,
        });
      }
      return results;
    } catch {
      return [];
    }
  }

  _unwrapDdgUrl(rawHref) {
    if (!rawHref) return '';
    let href = String(rawHref).trim();
    if (href.startsWith('//')) {
      href = 'https:' + href;
    }
    try {
      const parsed = new URL(href);
      if (
        (parsed.hostname === 'duckduckgo.com' || parsed.hostname.endsWith('.duckduckgo.com')) &&
        parsed.pathname.startsWith('/l/')
      ) {
        const uddg = parsed.searchParams.get('uddg');
        if (uddg && /^https?:\/\//i.test(uddg)) {
          return uddg;
        }
        return '';
      }
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        return parsed.toString();
      }
    } catch {
      return '';
    }
    return '';
  }

  async _fetchWikipedia(query) {
    const cleanQ = String(query || '').trim();
    if (!cleanQ || cleanQ.length > 120) {
      return { knowledgePanel: null, organic: null };
    }

    const fetchSummary = async (titleSlug) => {
      const url = `https://en.wikipedia.org/api/rest_v1/page/summary/${encodeURIComponent(titleSlug)}`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': API_UA, Accept: 'application/json' },
      });
      if (!res || !res.ok) return null;
      const data = await res.json();
      if (!data || !data.title || !data.extract) return null;
      if (data.type === 'disambiguation') return null;
      return data;
    };

    try {
      let data = await fetchSummary(cleanQ.replace(/\s+/g, '_'));
      if (!data) {
        const osUrl = `https://en.wikipedia.org/w/api.php?action=opensearch&search=${encodeURIComponent(cleanQ)}&limit=3&format=json`;
        const osRes = await this._timedFetch(osUrl, DEFAULT_TIMEOUT_MS, {
          headers: { 'User-Agent': API_UA, Accept: 'application/json' },
        });
        if (osRes && osRes.ok) {
          const osData = await osRes.json();
          const titles = Array.isArray(osData && osData[1]) ? osData[1] : [];
          if (titles.length > 0) {
            data = await fetchSummary(titles[0].replace(/\s+/g, '_'));
          }
        }
      }

      if (!data) return { knowledgePanel: null, organic: null };

      const pageUrl =
        (data.content_urls && data.content_urls.desktop && data.content_urls.desktop.page) ||
        `https://en.wikipedia.org/wiki/${encodeURIComponent(data.title.replace(/\s+/g, '_'))}`;

      const knowledgePanel = {
        title: data.title,
        subtitle: data.description || 'Wikipedia',
        extract: data.extract,
        thumbnail: (data.thumbnail && data.thumbnail.source) || null,
        url: pageUrl,
        source: 'Wikipedia',
      };

      const organic = {
        title: `${data.title} — Wikipedia`,
        url: pageUrl,
        snippet: data.extract.slice(0, 260),
        source: 'Wikipedia',
        score: 7.5,
      };

      return { knowledgePanel, organic };
    } catch {
      return { knowledgePanel: null, organic: null };
    }
  }

  async _fetchGitHubRepos(query, perPage = 4) {
    try {
      const url = `https://api.github.com/search/repositories?q=${encodeURIComponent(query)}&per_page=${perPage}`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: {
          'User-Agent': API_UA,
          Accept: 'application/vnd.github+json',
        },
      });
      if (!res || !res.ok) return [];
      const data = await res.json();
      const items = Array.isArray(data && data.items) ? data.items : [];
      return items.map((repo, idx) => {
        const stars = typeof repo.stargazers_count === 'number' ? repo.stargazers_count : 0;
        const lang = repo.language || '';
        const metaParts = [];
        if (stars > 0) metaParts.push(`★ ${stars >= 1000 ? (stars / 1000).toFixed(1) + 'k' : stars}`);
        if (lang) metaParts.push(lang);
        return {
          title: repo.full_name || repo.name,
          url: repo.html_url,
          snippet: repo.description || 'GitHub repository',
          source: 'GitHub',
          meta: metaParts.join(' · '),
          score: 7.2 - idx * 0.35,
        };
      });
    } catch {
      return [];
    }
  }

  async _fetchMdnDocs(query) {
    try {
      const url = `https://developer.mozilla.org/api/v1/search?q=${encodeURIComponent(query)}&locale=en-US`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': API_UA, Accept: 'application/json' },
      });
      if (!res || !res.ok) return [];
      const data = await res.json();
      const docs = Array.isArray(data && data.documents) ? data.documents : [];
      return docs.slice(0, 6).map((d, idx) => ({
        title: d.title,
        url: d.mdn_url ? `https://developer.mozilla.org${d.mdn_url}` : 'https://developer.mozilla.org/',
        snippet: stripTags(d.summary || ''),
        source: 'MDN',
        meta: 'MDN Web Docs',
        score: 8.2 - idx * 0.4,
      }));
    } catch {
      return [];
    }
  }

  async _fetchCratesIo(query) {
    try {
      const url = `https://crates.io/api/v1/crates?q=${encodeURIComponent(query)}&per_page=6`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': API_UA, Accept: 'application/json' },
      });
      if (!res || !res.ok) return [];
      const data = await res.json();
      const crates = Array.isArray(data && data.crates) ? data.crates : [];
      return crates.map((c, idx) => {
        const dl = typeof c.downloads === 'number' ? c.downloads : 0;
        const ver = c.max_stable_version || c.max_version || '';
        const metaParts = ['Rust crate'];
        if (ver) metaParts.push(`v${ver}`);
        if (dl > 0) metaParts.push(`${dl >= 1e6 ? (dl / 1e6).toFixed(1) + 'M' : dl >= 1e3 ? (dl / 1e3).toFixed(1) + 'k' : dl} downloads`);
        return {
          title: `${c.name} — crates.io`,
          url: `https://crates.io/crates/${encodeURIComponent(c.name)}`,
          snippet: c.description || 'Rust crate on crates.io',
          source: 'crates.io',
          meta: metaParts.join(' · '),
          score: 6.8 - idx * 0.35,
        };
      });
    } catch {
      return [];
    }
  }

  async _fetchNpmRegistry(query) {
    try {
      const url = `https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(query)}&size=6`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': API_UA, Accept: 'application/json' },
      });
      if (!res || !res.ok) return [];
      const data = await res.json();
      const objects = Array.isArray(data && data.objects) ? data.objects : [];
      return objects
        .filter((o) => o && o.package && o.package.name)
        .map((o, idx) => {
          const pkg = o.package;
          const metaParts = ['npm'];
          if (pkg.version) metaParts.push(`v${pkg.version}`);
          return {
            title: `${pkg.name} — npm`,
            url: (pkg.links && pkg.links.npm) || `https://www.npmjs.com/package/${encodeURIComponent(pkg.name)}`,
            snippet: pkg.description || 'npm package',
            source: 'npm',
            meta: metaParts.join(' · '),
            score: 6.8 - idx * 0.35,
          };
        });
    } catch {
      return [];
    }
  }

  async _fetchWikimediaImages(query) {
    try {
      const url =
        `https://commons.wikimedia.org/w/api.php?action=query&generator=search&gsrnamespace=6` +
        `&gsrsearch=${encodeURIComponent(query)}&gsrlimit=24&prop=imageinfo&iiprop=url|size|mime&iiurlwidth=480&format=json`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': API_UA, Accept: 'application/json' },
      });
      if (!res || !res.ok) return [];
      const data = await res.json();
      const pages = data && data.query && data.query.pages ? Object.values(data.query.pages) : [];
      const allowedMime = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'image/svg+xml']);
      const images = [];

      for (const page of pages) {
        const info = Array.isArray(page.imageinfo) ? page.imageinfo[0] : null;
        if (!info || !info.url) continue;
        if (info.mime && !allowedMime.has(info.mime.toLowerCase())) continue;

        const cleanTitle = String(page.title || '')
          .replace(/^File:/i, '')
          .replace(/\.[a-z0-9]{2,5}$/i, '')
          .replace(/_/g, ' ')
          .trim();

        images.push({
          title: cleanTitle || 'Wikimedia Image',
          thumbUrl: info.thumburl || info.url,
          fullUrl: info.url,
          pageUrl: info.descriptionurl || info.url,
          width: info.width || 0,
          height: info.height || 0,
          mime: info.mime || '',
          source: 'Wikimedia Commons',
        });
      }
      return images;
    } catch {
      return [];
    }
  }

  async _fetchHackerNews(query) {
    try {
      const url = `https://hn.algolia.com/api/v1/search_by_date?query=${encodeURIComponent(query)}&tags=story&hitsPerPage=15`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': API_UA, Accept: 'application/json' },
      });
      if (!res || !res.ok) return [];
      const data = await res.json();
      const hits = Array.isArray(data && data.hits) ? data.hits : [];
      return hits
        .filter((h) => h && h.title)
        .map((h) => {
          const itemUrl = h.url || `https://news.ycombinator.com/item?id=${h.objectID}`;
          const pts = typeof h.points === 'number' ? h.points : 0;
          const comments = typeof h.num_comments === 'number' ? h.num_comments : 0;
          const author = h.author || 'hn';
          return {
            title: h.title,
            url: itemUrl,
            snippet: `${pts} points · ${comments} comments · submitted by ${author} on Hacker News`,
            source: 'Hacker News',
            publishedAt: h.created_at || null,
            meta: `Hacker News · ${pts} pts`,
            score: 6.5,
          };
        });
    } catch {
      return [];
    }
  }

  async _fetchGoogleNewsRss(query) {
    try {
      const url = `https://news.google.com/rss/search?q=${encodeURIComponent(query)}&hl=en-US&gl=US&ceid=US:en`;
      const res = await this._timedFetch(url, DEFAULT_TIMEOUT_MS, {
        headers: { 'User-Agent': NEUTRAL_UA, Accept: 'application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.5' },
      });
      if (!res || !res.ok) return [];
      const xml = await res.text();
      if (!xml) return [];

      const items = [];
      const itemRe = /<item\b[^>]*>([\s\S]*?)<\/item>/gi;
      let m;
      while ((m = itemRe.exec(xml)) !== null && items.length < 15) {
        const block = m[1];
        const titleMatch = block.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
        const linkMatch = block.match(/<link\b[^>]*>([\s\S]*?)<\/link>/i);
        const pubMatch = block.match(/<pubDate\b[^>]*>([\s\S]*?)<\/pubDate>/i);
        const sourceMatch = block.match(/<source\b[^>]*>([\s\S]*?)<\/source>/i);
        const descMatch = block.match(/<description\b[^>]*>([\s\S]*?)<\/description>/i);

        const title = titleMatch ? stripTags(decodeHtmlEntities(titleMatch[1])) : '';
        const link = linkMatch ? decodeHtmlEntities(linkMatch[1]).trim() : '';
        if (!title || !/^https?:\/\//i.test(link)) continue;

        const pubDateRaw = pubMatch ? decodeHtmlEntities(pubMatch[1]).trim() : '';
        const parsedTime = pubDateRaw ? Date.parse(pubDateRaw) : NaN;
        const publishedAt = Number.isFinite(parsedTime) ? new Date(parsedTime).toISOString() : null;
        const pubSource = sourceMatch ? stripTags(decodeHtmlEntities(sourceMatch[1])) : 'Google News';
        const snippet = descMatch ? stripTags(decodeHtmlEntities(descMatch[1])).slice(0, 240) : '';

        items.push({
          title,
          url: link,
          snippet: snippet && snippet !== title ? snippet : `Published by ${pubSource}`,
          source: pubSource || 'Google News',
          publishedAt,
          meta: pubSource || 'News',
          score: 7.0,
        });
      }
      return items;
    } catch {
      return [];
    }
  }

  // ---- Result Normalization, Tracking Stripping & Deduplication ----

  _cleanAndDedupeResults(rawResults, { sortByDate = false } = {}) {
    const byKey = new Map();
    let trackersStripped = 0;

    for (const item of rawResults) {
      if (!item || !item.url) continue;
      const { url: cleanUrl, strippedCount } = stripTrackingParams(item.url);
      trackersStripped += strippedCount;

      const key = normalizeUrlForDedup(cleanUrl);
      if (!key) continue;

      const normalized = {
        ...item,
        url: cleanUrl,
      };

      const existing = byKey.get(key);
      if (!existing) {
        byKey.set(key, normalized);
      } else {
        // Merge best attributes without losing WSP/local badges
        if ((normalized.score || 0) > (existing.score || 0)) {
          byKey.set(key, {
            ...normalized,
            isWsp: existing.isWsp || normalized.isWsp,
            isLocalIndex: existing.isLocalIndex || normalized.isLocalIndex,
            builtIn: existing.builtIn || normalized.builtIn,
          });
        } else {
          existing.isWsp = existing.isWsp || normalized.isWsp;
          existing.isLocalIndex = existing.isLocalIndex || normalized.isLocalIndex;
          existing.builtIn = existing.builtIn || normalized.builtIn;
          if (!existing.snippet && normalized.snippet) existing.snippet = normalized.snippet;
        }
      }
    }

    const deduped = Array.from(byKey.values());
    if (sortByDate) {
      deduped.sort((a, b) => {
        const ta = a.publishedAt ? Date.parse(a.publishedAt) : 0;
        const tb = b.publishedAt ? Date.parse(b.publishedAt) : 0;
        return tb - ta;
      });
    } else {
      deduped.sort((a, b) => (b.score || 0) - (a.score || 0));
    }

    return { results: deduped, trackersStripped };
  }

  // ---- Main Multi-Source Search Entrypoint ----

  async search(query, opts = {}) {
    const started = Date.now();
    const q = String(query || '').trim();
    const validCategories = new Set(['all', 'images', 'news', 'code', 'wsp']);
    const category = validCategories.has(opts && opts.category) ? opts.category : 'all';

    const instantAnswer = q ? this.evaluateInstantAnswer(q) : null;
    const sourcesSet = new Set();
    let knowledgePanel = null;
    let results = [];
    let images = [];
    let trackersStripped = 0;

    if (category === 'wsp') {
      const localHits = this.searchLocalIndex(q, { limit: 100, includeAllIfEmpty: true });
      const cleaned = this._cleanAndDedupeResults(localHits);
      results = cleaned.results;
      trackersStripped += cleaned.trackersStripped;
      if (results.length > 0) sourcesSet.add('WSP Index');
    } else if (!q) {
      // Empty query outside WSP tab returns empty envelope cleanly
    } else if (category === 'images') {
      const rawImages = await this._fetchWikimediaImages(q);
      for (const img of rawImages) {
        const cleanFull = stripTrackingParams(img.fullUrl);
        const cleanThumb = stripTrackingParams(img.thumbUrl);
        const cleanPage = stripTrackingParams(img.pageUrl);
        trackersStripped += cleanFull.strippedCount + cleanThumb.strippedCount + cleanPage.strippedCount;
        images.push({
          ...img,
          fullUrl: cleanFull.url,
          thumbUrl: cleanThumb.url,
          pageUrl: cleanPage.url,
        });
      }
      if (images.length > 0) sourcesSet.add('Wikimedia Commons');
    } else if (category === 'news') {
      const [hnHits, gnewsHits] = await Promise.all([
        this._fetchHackerNews(q),
        this._fetchGoogleNewsRss(q),
      ]);
      if (hnHits.length > 0) sourcesSet.add('Hacker News');
      if (gnewsHits.length > 0) sourcesSet.add('Google News');
      const cleaned = this._cleanAndDedupeResults([...hnHits, ...gnewsHits], { sortByDate: true });
      results = cleaned.results;
      trackersStripped += cleaned.trackersStripped;
    } else if (category === 'code') {
      const localHits = this.searchLocalIndex(q, { limit: 6 }).map((r) => ({
        ...r,
        score: r.score * 1.15 + (r.isWsp ? 2.5 : 0.8),
      }));
      const [ghHits, mdnHits, cratesHits, npmHits] = await Promise.all([
        this._fetchGitHubRepos(q, 8),
        this._fetchMdnDocs(q),
        this._fetchCratesIo(q),
        this._fetchNpmRegistry(q),
      ]);
      if (localHits.length > 0) sourcesSet.add('WSP Index');
      if (ghHits.length > 0) sourcesSet.add('GitHub');
      if (mdnHits.length > 0) sourcesSet.add('MDN');
      if (cratesHits.length > 0) sourcesSet.add('crates.io');
      if (npmHits.length > 0) sourcesSet.add('npm');

      const cleaned = this._cleanAndDedupeResults([
        ...localHits,
        ...mdnHits,
        ...ghHits,
        ...cratesHits,
        ...npmHits,
      ]);
      results = cleaned.results;
      trackersStripped += cleaned.trackersStripped;
    } else {
      // 'all' category: Local BM25 + DDG HTML + Wikipedia + conditional GitHub
      const localHits = this.searchLocalIndex(q, { limit: 8 }).map((r) => ({
        ...r,
        // Boost strong WSP-native or user-indexed hits cleanly without drowning unrelated web queries
        score: r.score + (r.isWsp && r.score >= 3.2 ? 4.5 : r.isLocalIndex && r.score >= 3.0 ? 2.5 : 0),
      }));

      const wantGitHubUpfront = hasDevKeywords(q);
      const [ddgHits, wikiData, upfrontGhHits] = await Promise.all([
        this._fetchDuckDuckGoHtml(q),
        this._fetchWikipedia(q),
        wantGitHubUpfront ? this._fetchGitHubRepos(q, 3) : Promise.resolve([]),
      ]);

      let ghHits = upfrontGhHits;
      if (!wantGitHubUpfront && ddgHits.length < 3) {
        ghHits = await this._fetchGitHubRepos(q, 3);
      }

      if (localHits.length > 0) sourcesSet.add('WSP Index');
      if (ddgHits.length > 0) sourcesSet.add('Web');
      if (wikiData && wikiData.knowledgePanel) {
        const cleanWikiUrl = stripTrackingParams(wikiData.knowledgePanel.url);
        trackersStripped += cleanWikiUrl.strippedCount;
        knowledgePanel = { ...wikiData.knowledgePanel, url: cleanWikiUrl.url };
        sourcesSet.add('Wikipedia');
      }
      if (ghHits.length > 0) sourcesSet.add('GitHub');

      const combined = [...localHits, ...ddgHits, ...ghHits];
      if (wikiData && wikiData.organic) {
        combined.push(wikiData.organic);
      }

      const cleaned = this._cleanAndDedupeResults(combined);
      results = cleaned.results;
      trackersStripped += cleaned.trackersStripped;
    }

    return {
      query: q,
      category,
      elapsedMs: Date.now() - started,
      totalResults: category === 'images' ? images.length : results.length,
      trackersStripped,
      instantAnswer,
      knowledgePanel,
      results,
      images,
      sources: Array.from(sourcesSet),
      indexStats: this.getIndexStats(),
    };
  }

  // ---- Autocomplete Suggestions ----

  async suggest(query) {
    const q = String(query || '').trim();
    if (!q) return [];

    const out = [];
    const seen = new Set();
    const pushUnique = (item) => {
      if (!item || !item.text) return;
      const key = item.text.trim().toLowerCase();
      if (!key || seen.has(key) || out.length >= 8) return;
      seen.add(key);
      out.push(item);
    };

    // 1. Instant answer preview
    const instant = this.evaluateInstantAnswer(q);
    if (instant && instant.formatted) {
      pushUnique({
        text: q,
        kind: 'instant',
        hint: `= ${instant.formatted}`,
      });
    }

    // 2. Local !bangs matching
    if (q.startsWith('!')) {
      const lower = q.toLowerCase();
      for (const b of BANGS_LIST) {
        if (b.tag.toLowerCase().startsWith(lower) || b.name.toLowerCase().includes(lower.slice(1))) {
          pushUnique({
            text: `${b.tag} `,
            kind: 'bang',
            hint: b.name,
          });
        }
        if (out.length >= 8) break;
      }
      if (out.length >= 6) return out.slice(0, 8);
    }

    // 3. Instant local BM25 title matches
    const localHits = this.searchLocalIndex(q, { limit: 4 });
    for (const hit of localHits) {
      pushUnique({
        text: hit.title,
        kind: hit.isWsp ? 'wsp' : 'index',
        hint: hit.isWsp ? 'WSP Index' : 'Private Index',
      });
    }

    // 4. Live DuckDuckGo autocomplete (1200ms timeout, silent fallback if offline)
    if (out.length < 8 && !q.startsWith('!')) {
      try {
        const url = `https://duckduckgo.com/ac/?q=${encodeURIComponent(q)}&type=list`;
        const res = await this._timedFetch(url, SUGGEST_TIMEOUT_MS, {
          headers: { 'User-Agent': API_UA, Accept: 'application/json' },
        });
        if (res && res.ok) {
          const data = await res.json();
          const suggestions = Array.isArray(data && data[1]) ? data[1] : [];
          for (const s of suggestions) {
            if (typeof s === 'string') {
              pushUnique({ text: s, kind: 'web', hint: 'Web' });
            }
          }
        }
      } catch {
        // Silent offline fallback
      }
    }

    return out.slice(0, 8);
  }
}

WspSearchEngine.evaluateInstantAnswer = evaluateInstantAnswer;
WspSearchEngine.stripTrackingParams = stripTrackingParams;

module.exports = { WspSearchEngine };
