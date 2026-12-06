'use strict';

/**
 * Helium WSP Local !Bangs & Omnibox Resolver
 *
 * Resolves `!bang` shortcuts, built-in Helium WSP routes, bare domains,
 * localhost addresses, and privacy-first search queries 100% locally with
 * zero third-party redirector telemetry.
 */

const SEARCH_ENGINES = {
  'wsp-search': {
    id: 'wsp-search',
    name: 'WSP Search',
    template: '{searchUrl}?q={q}',
    home: '{searchUrl}',
    internalPage: 'search',
  },
  ddg: {
    id: 'ddg',
    name: 'DuckDuckGo',
    template: 'https://duckduckgo.com/?q={q}',
    home: 'https://duckduckgo.com/',
  },
  google: {
    id: 'google',
    name: 'Google',
    template: 'https://www.google.com/search?q={q}',
    home: 'https://www.google.com/',
  },
  brave: {
    id: 'brave',
    name: 'Brave Search',
    template: 'https://search.brave.com/search?q={q}',
    home: 'https://search.brave.com/',
  },
  kagi: {
    id: 'kagi',
    name: 'Kagi',
    template: 'https://kagi.com/search?q={q}',
    home: 'https://kagi.com/',
  },
  wsp: {
    id: 'wsp',
    name: 'Local WSP PQ Search',
    template: '{wspOrigin}/?q={q}',
    home: '{wspOrigin}/',
  },
};

const BANGS = {
  // General & Privacy Search
  g: {
    tag: '!g',
    name: 'Google',
    category: 'Search',
    template: 'https://www.google.com/search?q={q}',
    home: 'https://www.google.com/',
  },
  ddg: {
    tag: '!ddg',
    name: 'DuckDuckGo',
    category: 'Search',
    template: 'https://duckduckgo.com/?q={q}',
    home: 'https://duckduckgo.com/',
  },
  brave: {
    tag: '!brave',
    name: 'Brave Search',
    category: 'Search',
    template: 'https://search.brave.com/search?q={q}',
    home: 'https://search.brave.com/',
  },
  kagi: {
    tag: '!kagi',
    name: 'Kagi',
    category: 'Search',
    template: 'https://kagi.com/search?q={q}',
    home: 'https://kagi.com/',
  },
  ai: {
    tag: '!ai',
    name: 'Perplexity AI',
    category: 'AI',
    template: 'https://www.perplexity.ai/search?q={q}',
    home: 'https://www.perplexity.ai/',
  },

  // Developer & Reference
  gh: {
    tag: '!gh',
    name: 'GitHub',
    category: 'Dev',
    template: 'https://github.com/search?q={q}',
    home: 'https://github.com/',
  },
  npm: {
    tag: '!npm',
    name: 'npm Registry',
    category: 'Dev',
    template: 'https://www.npmjs.com/search?q={q}',
    home: 'https://www.npmjs.com/',
  },
  rs: {
    tag: '!rs',
    name: 'Rust crates.io',
    category: 'Dev',
    template: 'https://crates.io/search?q={q}',
    home: 'https://crates.io/',
  },
  mdn: {
    tag: '!mdn',
    name: 'MDN Web Docs',
    category: 'Dev',
    template: 'https://developer.mozilla.org/en-US/search?q={q}',
    home: 'https://developer.mozilla.org/',
  },
  so: {
    tag: '!so',
    name: 'Stack Overflow',
    category: 'Dev',
    template: 'https://stackoverflow.com/search?q={q}',
    home: 'https://stackoverflow.com/',
  },
  hn: {
    tag: '!hn',
    name: 'Hacker News',
    category: 'Dev',
    template: 'https://hn.algolia.com/?q={q}',
    home: 'https://news.ycombinator.com/',
  },
  arxiv: {
    tag: '!arxiv',
    name: 'arXiv Papers',
    category: 'Research',
    template: 'https://arxiv.org/search/?query={q}&searchtype=all',
    home: 'https://arxiv.org/',
  },

  // Knowledge, Video & Social
  w: {
    tag: '!w',
    name: 'Wikipedia',
    category: 'Reference',
    template: 'https://en.wikipedia.org/w/index.php?search={q}',
    home: 'https://en.wikipedia.org/',
  },
  yt: {
    tag: '!yt',
    name: 'YouTube',
    category: 'Media',
    template: 'https://www.youtube.com/results?search_query={q}',
    home: 'https://www.youtube.com/',
  },
  r: {
    tag: '!r',
    name: 'Reddit',
    category: 'Community',
    template: 'https://www.reddit.com/search/?q={q}',
    home: 'https://www.reddit.com/',
  },
  x: {
    tag: '!x',
    name: 'X',
    category: 'Social',
    template: 'https://x.com/search?q={q}',
    home: 'https://x.com/',
  },

  // Built-in Helium WSP Local Routes
  s: {
    tag: '!s',
    name: 'WSP Search',
    category: 'WSP',
    internalPage: 'search',
  },
  search: {
    tag: '!search',
    name: 'WSP Search',
    category: 'WSP',
    internalPage: 'search',
  },
  bench: {
    tag: '!bench',
    name: 'WSP Benchmarks & Proof',
    category: 'WSP',
    internalPage: 'proof',
  },
  pq: {
    tag: '!pq',
    name: 'Post-Quantum Security Inspector',
    category: 'WSP',
    internalPage: 'security',
  },
  wsp: {
    tag: '!wsp',
    name: 'Local Encrypted PQ WSP Server',
    category: 'WSP',
    isWspOrigin: true,
  },
};

const BANGS_LIST = Object.values(BANGS).map((b) => ({
  tag: b.tag,
  name: b.name,
  category: b.category,
  internal: Boolean(b.internalPage || b.isWspOrigin),
}));

/**
 * Parses a leading or trailing `!bang` token (e.g. `!gh electron` or `electron !gh`).
 */
function parseBang(rawInput) {
  const trimmed = (rawInput || '').trim();
  if (!trimmed || !trimmed.includes('!')) {
    return null;
  }

  // Leading bang: `!tag` or `!tag query...`
  const leading = trimmed.match(/^!([a-z0-9_-]+)(?:\s+([\s\S]*))?$/i);
  if (leading) {
    const key = leading[1].toLowerCase();
    if (BANGS[key]) {
      return { key, bang: BANGS[key], query: (leading[2] || '').trim() };
    }
  }

  // Trailing bang: `query... !tag`
  const trailing = trimmed.match(/^([\s\S]+?)\s+!([a-z0-9_-]+)$/i);
  if (trailing) {
    const key = trailing[2].toLowerCase();
    if (BANGS[key]) {
      return { key, bang: BANGS[key], query: (trailing[1] || '').trim() };
    }
  }

  return null;
}

function isIpv4(host) {
  const parts = host.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => /^\d+$/.test(p) && Number(p) >= 0 && Number(p) <= 255);
}

/**
 * Checks whether an input without spaces looks like a bare domain, localhost, or IP[:port][/path].
 */
function parseBareHost(trimmed, wspOrigin) {
  if (!trimmed || /\s/.test(trimmed)) {
    return null;
  }

  // Localhost / 127.0.0.1 / [::1]
  const localMatch = trimmed.match(/^(localhost|127\.0\.0\.1|\[::1\])(?::(\d+))?(\/.*)?$/i);
  if (localMatch) {
    const host = localMatch[1].toLowerCase();
    const port = localMatch[2] || '';
    const rest = localMatch[3] || '';
    let wspPort = '8446';
    try {
      wspPort = new URL(wspOrigin || 'https://127.0.0.1:8446').port || '8446';
    } catch {
      wspPort = '8446';
    }
    const scheme = port === wspPort || port === '8446' ? 'https' : 'http';
    const full = `${scheme}://${host}${port ? `:${port}` : ''}${rest}`;
    return full;
  }

  // Bare IPv4 with optional port/path
  const ipv4Match = trimmed.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?(\/.*)?$/);
  if (ipv4Match && isIpv4(ipv4Match[1])) {
    const host = ipv4Match[1];
    const port = ipv4Match[2] || '';
    const rest = ipv4Match[3] || '';
    return `http://${host}${port ? `:${port}` : ''}${rest}`;
  }

  // Bare domain like `github.com`, `helium.computer/download`, `x.com`
  const domainMatch = trimmed.match(
    /^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?::(\d+))?([/?#].*)?$/i
  );
  if (domainMatch) {
    const hostname = domainMatch[1];
    const tld = hostname.slice(hostname.lastIndexOf('.') + 1);
    // Require an alphabetic TLD of length >= 2 (avoids treating numbers like `3.14` as domains)
    if (/^[a-z]{2,24}$/i.test(tld)) {
      return `https://${trimmed}`;
    }
  }

  return null;
}

/**
 * Resolves any omnibox input into a concrete navigation target.
 */
function resolveInput(rawInput, opts = {}) {
  const searchEngineId = opts.searchEngine || 'wsp-search';
  const wspOrigin = (opts.wspOrigin || 'https://127.0.0.1:8446').replace(/\/+$/, '');
  const internalUrls = opts.internalUrls || {
    ntp: 'file:///ui/ntp.html',
    proof: 'file:///ui/proof.html',
    security: 'file:///ui/security.html',
    architecture: 'file:///ui/architecture.html',
    search: 'file:///ui/search.html',
  };
  const searchBaseUrl = internalUrls.search || 'file:///ui/search.html';

  const trimmed = (rawInput || '').trim();
  const lower = trimmed.toLowerCase();

  // 1. Clean built-in route shortcuts
  if (!trimmed || lower === 'newtab' || lower === 'helium://newtab' || lower === 'about:newtab') {
    return {
      kind: 'internal',
      internalPage: 'ntp',
      url: internalUrls.ntp,
      displayUrl: '',
    };
  }

  if (
    lower === 'search' ||
    lower === 'wsp://search' ||
    lower === 'helium://search'
  ) {
    return {
      kind: 'internal',
      internalPage: 'search',
      url: searchBaseUrl,
      displayUrl: 'search',
    };
  }

  if (lower.startsWith('wsp://search?') || lower.startsWith('helium://search?')) {
    const queryPart = trimmed.slice(trimmed.indexOf('?'));
    let q = '';
    try {
      q = (new URLSearchParams(queryPart).get('q') || '').trim();
    } catch {
      q = '';
    }
    return {
      kind: q ? 'search' : 'internal',
      internalPage: 'search',
      query: q,
      searchEngine: 'wsp-search',
      url: q ? `${searchBaseUrl}?q=${encodeURIComponent(q)}` : searchBaseUrl,
      displayUrl: q || 'search',
    };
  }

  if (
    lower === 'benchmarks' ||
    lower === 'proof' ||
    lower === 'helium://benchmarks' ||
    lower === 'helium://proof' ||
    lower === 'wsp://benchmarks' ||
    lower === 'wsp://proof'
  ) {
    return {
      kind: 'internal',
      internalPage: 'proof',
      url: internalUrls.proof,
      displayUrl: 'benchmarks',
    };
  }

  if (
    lower === 'security' ||
    lower === 'pq' ||
    lower === 'helium://security' ||
    lower === 'helium://pq' ||
    lower === 'wsp://security' ||
    lower === 'wsp://pq'
  ) {
    return {
      kind: 'internal',
      internalPage: 'security',
      url: internalUrls.security,
      displayUrl: 'security',
    };
  }

  if (
    lower === 'architecture' ||
    lower === 'arch' ||
    lower === 'sdk' ||
    lower === '!arch' ||
    lower === 'wsp://architecture'
  ) {
    return {
      kind: 'internal',
      internalPage: 'architecture',
      url: internalUrls.architecture,
      displayUrl: 'architecture',
    };
  }

  if (
    lower === 'wsp.local' ||
    lower === 'wsp' ||
    lower === 'helium://wsp' ||
    lower === 'wsp://' ||
    lower.startsWith('wsp.local/') ||
    lower.startsWith('wsp.local?')
  ) {
    const suffix = trimmed.toLowerCase().startsWith('wsp.local')
      ? trimmed.slice('wsp.local'.length)
      : '';
    return {
      kind: 'wsp',
      internalPage: null,
      url: `${wspOrigin}${suffix || '/'}`,
      displayUrl: suffix ? `wsp.local${suffix}` : 'wsp.local',
    };
  }

  // Gracefully map any explicit `wsp://...` to the live PQ WSP origin (never forcing wsp://)
  if (lower.startsWith('wsp://')) {
    const rest = trimmed.slice('wsp://'.length);
    return {
      kind: 'wsp',
      internalPage: null,
      url: rest ? `${wspOrigin}/?q=${encodeURIComponent(rest)}` : `${wspOrigin}/`,
      displayUrl: 'wsp.local',
    };
  }

  // 2. Local !bang routing (zero telemetry)
  const parsedBang = parseBang(trimmed);
  if (parsedBang) {
    const { bang, query } = parsedBang;
    if (bang.internalPage) {
      if (bang.internalPage === 'search') {
        return {
          kind: query ? 'search' : 'internal',
          internalPage: 'search',
          bang: bang.tag,
          query,
          searchEngine: 'wsp-search',
          url: query ? `${searchBaseUrl}?q=${encodeURIComponent(query)}` : searchBaseUrl,
          displayUrl: query || 'search',
        };
      }
      const displayMap = {
        proof: 'benchmarks',
        security: 'security',
        architecture: 'architecture',
      };
      return {
        kind: 'internal',
        internalPage: bang.internalPage,
        bang: bang.tag,
        query,
        url: internalUrls[bang.internalPage] || internalUrls.ntp,
        displayUrl: displayMap[bang.internalPage] || bang.internalPage,
      };
    }
    if (bang.isWspOrigin) {
      const targetUrl = query
        ? `${wspOrigin}/?q=${encodeURIComponent(query)}`
        : `${wspOrigin}/`;
      return {
        kind: 'wsp',
        internalPage: null,
        bang: bang.tag,
        query,
        url: targetUrl,
        displayUrl: query ? `wsp.local/?q=${encodeURIComponent(query)}` : 'wsp.local',
      };
    }

    const url = query
      ? bang.template.replace('{q}', encodeURIComponent(query))
      : bang.home;
    return {
      kind: 'bang',
      internalPage: null,
      bang: bang.tag,
      query,
      url,
      displayUrl: url,
    };
  }

  // 3. Explicit http://, https://, file://, about: URLs
  if (/^(https?|file):\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const isWsp = parsed.origin === wspOrigin;
      const isFile = parsed.protocol === 'file:';
      return {
        kind: isWsp ? 'wsp' : 'url',
        internalPage: null,
        url: parsed.toString(),
        displayUrl: (isWsp || isFile) ? toDisplayUrl(parsed.toString(), { wspOrigin, internalUrls }) : parsed.toString(),
      };
    } catch {
      // Fall through to search if malformed
    }
  }

  // 4. Bare domain or localhost / IP address
  const bareUrl = parseBareHost(trimmed, wspOrigin);
  if (bareUrl) {
    let isWsp = false;
    try {
      isWsp = new URL(bareUrl).origin === wspOrigin;
    } catch {
      isWsp = false;
    }
    return {
      kind: isWsp ? 'wsp' : 'url',
      internalPage: null,
      url: bareUrl,
      displayUrl: isWsp ? toDisplayUrl(bareUrl, { wspOrigin, internalUrls }) : bareUrl,
    };
  }

  // 5. Default privacy-first search query
  const engine = SEARCH_ENGINES[searchEngineId] || SEARCH_ENGINES['wsp-search'];
  if (engine.id === 'wsp-search' || engine.internalPage === 'search') {
    return {
      kind: 'search',
      internalPage: 'search',
      query: trimmed,
      searchEngine: 'wsp-search',
      url: `${searchBaseUrl}?q=${encodeURIComponent(trimmed)}`,
      displayUrl: trimmed,
    };
  }
  const url = engine.template
    .replace('{wspOrigin}', wspOrigin)
    .replace('{searchUrl}', searchBaseUrl)
    .replace('{q}', encodeURIComponent(trimmed));
  const isWsp = engine.id === 'wsp';
  return {
    kind: isWsp ? 'wsp' : 'search',
    internalPage: null,
    query: trimmed,
    searchEngine: engine.id,
    url,
    displayUrl: isWsp ? toDisplayUrl(url, { wspOrigin, internalUrls }) : url,
  };
}

/**
 * Converts a loaded URL into a clean omnibox string (hiding ugly file:// URLs).
 */
function toDisplayUrl(rawUrl, opts = {}) {
  if (!rawUrl) return '';
  const wspOrigin = (opts.wspOrigin || 'https://127.0.0.1:8446').replace(/\/+$/, '');
  const internalUrls = opts.internalUrls || {};

  const normalized = rawUrl.split('#')[0].split('?')[0].toLowerCase();
  if (internalUrls.ntp && normalized === internalUrls.ntp.toLowerCase()) {
    return '';
  }
  if (internalUrls.proof && normalized === internalUrls.proof.toLowerCase()) {
    return 'benchmarks';
  }
  if (internalUrls.security && normalized === internalUrls.security.toLowerCase()) {
    return 'security';
  }
  if (internalUrls.architecture && normalized === internalUrls.architecture.toLowerCase()) {
    return 'architecture';
  }
  if (internalUrls.search && normalized === internalUrls.search.toLowerCase()) {
    try {
      const parsed = new URL(rawUrl);
      const q = (parsed.searchParams.get('q') || '').trim();
      return q || 'search';
    } catch {
      return 'search';
    }
  }

  try {
    const parsed = new URL(rawUrl);
    if (parsed.origin === wspOrigin) {
      const pathPart = parsed.pathname === '/' ? '' : parsed.pathname;
      return `wsp.local${pathPart}${parsed.search}`;
    }
  } catch {
    // ignore
  }

  return rawUrl;
}

module.exports = {
  SEARCH_ENGINES,
  BANGS,
  BANGS_LIST,
  parseBang,
  resolveInput,
  toDisplayUrl,
};
