(() => {
  'use strict';

  const api = window.heliumAPI || null;
  const VALID_CATS = new Set(['all', 'images', 'news', 'code', 'wsp']);

  // State
  let currentQuery = '';
  let currentCat = 'all';
  let activeSearchSeq = 0;
  let lastIndexStats = null;

  // DOM References
  const landingView = document.getElementById('landing-view');
  const serpView = document.getElementById('serp-view');

  const landingForm = document.getElementById('landing-form');
  const landingInput = document.getElementById('landing-input');
  const landingClear = document.getElementById('landing-clear');
  const landingSuggest = document.getElementById('landing-suggest');
  const landingIndexCount = document.getElementById('landing-index-count');
  const landingCatBtns = Array.from(document.querySelectorAll('.landing-cat-link[data-cat]'));

  const brandHomeBtn = document.getElementById('brand-home-btn');
  const serpForm = document.getElementById('serp-form');
  const serpInput = document.getElementById('serp-input');
  const serpClear = document.getElementById('serp-clear');
  const serpSuggest = document.getElementById('serp-suggest');
  const serpTabs = Array.from(document.querySelectorAll('.serp-tab[data-cat]'));

  const statusLine = document.getElementById('status-line');
  const serpColumns = document.getElementById('serp-columns');
  const instantAnswerSlot = document.getElementById('instant-answer-slot');
  const resultsList = document.getElementById('results-list');
  const serpRail = document.getElementById('serp-rail');
  const knowledgePanelSlot = document.getElementById('knowledge-panel-slot');
  const indexerPanel = document.getElementById('indexer-panel');

  const imagesSection = document.getElementById('images-section');
  const imagesGrid = document.getElementById('images-grid');

  const crawlForm = document.getElementById('crawl-form');
  const crawlUrlInput = document.getElementById('crawl-url-input');
  const crawlSubmitBtn = document.getElementById('crawl-submit-btn');
  const crawlFeedback = document.getElementById('crawl-feedback');
  const statTotalDocs = document.getElementById('stat-total-docs');
  const statWspDocs = document.getElementById('stat-wsp-docs');
  const statUserDocs = document.getElementById('stat-user-docs');
  const clearIndexBtn = document.getElementById('clear-index-btn');

  // -------------------------------------------------------------------------
  // Theme Sync
  // -------------------------------------------------------------------------

  function applyBrowserState(st) {
    if (!st || typeof st !== 'object') return;
    if (st.theme === 'light' || st.theme === 'dark') {
      document.documentElement.setAttribute('data-theme', st.theme);
    }
  }

  // -------------------------------------------------------------------------
  // Navigation & Link Helpers
  // -------------------------------------------------------------------------

  function isSafeNavTarget(url) {
    if (!url || typeof url !== 'string') return false;
    const trimmed = url.trim();
    if (!trimmed) return false;
    if (/^https?:\/\//i.test(trimmed)) return true;
    // Built-in WSP routes (benchmarks, security, architecture, wsp.local/...)
    if (/^(benchmarks|security|architecture|wsp\.local(\/.*)?)$/i.test(trimmed)) return true;
    return false;
  }

  function openTarget(url, { newTab = false } = {}) {
    if (!isSafeNavTarget(url)) return;
    if (newTab) {
      if (api && typeof api.newTab === 'function') {
        api.newTab({ url, activate: false });
        return;
      }
      if (/^https?:\/\//i.test(url)) {
        window.open(url, '_blank', 'noopener,noreferrer');
      }
      return;
    }
    if (api && typeof api.openInActiveTab === 'function') {
      api.openInActiveTab(url);
    } else if (/^https?:\/\//i.test(url)) {
      window.location.href = url;
    }
  }

  function bindNavigationHandlers(anchorEl, targetUrl) {
    anchorEl.href = /^https?:\/\//i.test(targetUrl) ? targetUrl : '#';
    anchorEl.addEventListener('click', (e) => {
      e.preventDefault();
      const openBg = e.ctrlKey || e.metaKey || e.shiftKey;
      openTarget(targetUrl, { newTab: openBg });
    });
    anchorEl.addEventListener('auxclick', (e) => {
      if (e.button === 1) {
        e.preventDefault();
        openTarget(targetUrl, { newTab: true });
      }
    });
  }

  async function copyText(text, buttonEl, labelDefault = 'Copy') {
    if (!text) return;
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      if (buttonEl) {
        buttonEl.textContent = 'Copied';
        buttonEl.classList.add('is-copied');
        setTimeout(() => {
          buttonEl.textContent = labelDefault;
          buttonEl.classList.remove('is-copied');
        }, 1400);
      }
    } catch {
      // ignore clipboard errors
    }
  }

  // -------------------------------------------------------------------------
  // URL & Document Title Sync
  // -------------------------------------------------------------------------

  function readLocationParams() {
    const params = new URLSearchParams(window.location.search);
    const q = (params.get('q') || '').trim();
    const rawCat = (params.get('cat') || 'all').trim().toLowerCase();
    const cat = VALID_CATS.has(rawCat) ? rawCat : 'all';
    return { q, cat };
  }

  function syncUrlAndTitle(q, cat) {
    try {
      const url = new URL(window.location.href);
      if (q) url.searchParams.set('q', q);
      else url.searchParams.delete('q');

      if (cat && cat !== 'all') url.searchParams.set('cat', cat);
      else url.searchParams.delete('cat');

      window.history.replaceState({ q, cat }, '', url.toString());
    } catch {
      // ignore history errors on restricted schemes
    }

    if (q) {
      document.title = `${q} — WSP Search`;
    } else if (cat === 'wsp') {
      document.title = 'WSP Index — WSP Search';
    } else {
      document.title = 'WSP Search';
    }
  }

  // -------------------------------------------------------------------------
  // View Mode Switching & Active Category Highlighting
  // -------------------------------------------------------------------------

  function syncClearButtons() {
    landingClear.hidden = landingInput.value.length === 0;
    serpClear.hidden = serpInput.value.length === 0;
  }

  function syncCategoryButtons(cat) {
    landingCatBtns.forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.cat === cat);
    });
    serpTabs.forEach((tab) => {
      const active = tab.dataset.cat === cat;
      tab.classList.toggle('is-active', active);
      tab.setAttribute('aria-selected', active ? 'true' : 'false');
    });
  }

  function setViewMode(mode) {
    const isSerp = mode === 'serp';
    document.body.classList.toggle('state-serp', isSerp);
    document.body.classList.toggle('state-landing', !isSerp);
    landingView.hidden = isSerp;
    serpView.hidden = !isSerp;
  }

  function updateIndexStatsUI(stats) {
    if (!stats || typeof stats !== 'object') return;
    lastIndexStats = stats;
    const total = Number(stats.totalDocs) || 0;
    const wsp = Number(stats.wspDocs) || 0;
    const user = Number(stats.userDocs) || 0;

    landingIndexCount.textContent = `${total.toLocaleString()} ${total === 1 ? 'page' : 'pages'} indexed locally`;
    statTotalDocs.textContent = total.toLocaleString();
    statWspDocs.textContent = wsp.toLocaleString();
    statUserDocs.textContent = user.toLocaleString();
  }

  async function refreshIndexStats() {
    if (!api || typeof api.searchIndexStats !== 'function') return;
    try {
      const stats = await api.searchIndexStats();
      updateIndexStatsUI(stats);
    } catch {
      // ignore
    }
  }

  // -------------------------------------------------------------------------
  // Autocomplete Controller (shared by landing & SERP search bars)
  // -------------------------------------------------------------------------

  function attachAutocomplete({ inputEl, listEl, wrapEl, onSelect }) {
    let items = [];
    let selectedIndex = -1;
    let debounceTimer = null;
    let suggestSeq = 0;

    function close() {
      items = [];
      selectedIndex = -1;
      listEl.hidden = true;
      listEl.textContent = '';
      wrapEl.classList.remove('is-open');
      inputEl.setAttribute('aria-expanded', 'false');
    }

    function updateSelection(nextIdx) {
      const children = Array.from(listEl.children);
      if (children.length === 0) {
        selectedIndex = -1;
        return;
      }
      if (nextIdx < -1) nextIdx = children.length - 1;
      if (nextIdx >= children.length) nextIdx = -1;
      selectedIndex = nextIdx;
      children.forEach((li, i) => {
        const sel = i === selectedIndex;
        li.classList.toggle('is-selected', sel);
        li.setAttribute('aria-selected', sel ? 'true' : 'false');
      });
    }

    function render(suggestions) {
      items = Array.isArray(suggestions) ? suggestions : [];
      selectedIndex = -1;
      listEl.textContent = '';

      if (items.length === 0) {
        close();
        return;
      }

      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const li = document.createElement('li');
        li.className = 'suggest-item';
        li.setAttribute('role', 'option');
        li.setAttribute('aria-selected', 'false');
        li.dataset.kind = item.kind || 'web';

        const left = document.createElement('span');
        left.className = 'suggest-left';

        const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
        svg.setAttribute('class', 'suggest-glyph');
        svg.setAttribute('viewBox', '0 0 20 20');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('aria-hidden', 'true');
        const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
        c.setAttribute('cx', '9');
        c.setAttribute('cy', '9');
        c.setAttribute('r', '5.5');
        c.setAttribute('stroke', 'currentColor');
        c.setAttribute('stroke-width', '1.6');
        const p = document.createElementNS('http://www.w3.org/2000/svg', 'path');
        p.setAttribute('d', 'M13.5 13.5L17 17');
        p.setAttribute('stroke', 'currentColor');
        p.setAttribute('stroke-width', '1.6');
        p.setAttribute('stroke-linecap', 'round');
        svg.appendChild(c);
        svg.appendChild(p);

        const textSpan = document.createElement('span');
        textSpan.className = 'suggest-text';
        textSpan.textContent = item.text;

        left.appendChild(svg);
        left.appendChild(textSpan);
        li.appendChild(left);

        if (item.hint) {
          const hintSpan = document.createElement('span');
          hintSpan.className = 'suggest-hint';
          hintSpan.textContent = item.hint;
          li.appendChild(hintSpan);
        }

        li.addEventListener('mousedown', (e) => {
          e.preventDefault();
          close();
          onSelect(item);
        });

        listEl.appendChild(li);
      }

      listEl.hidden = false;
      wrapEl.classList.add('is-open');
      inputEl.setAttribute('aria-expanded', 'true');
    }

    async function fetchSuggestions(val) {
      if (!val.trim() || !api || typeof api.searchSuggest !== 'function') {
        close();
        return;
      }
      const seq = ++suggestSeq;
      try {
        const res = await api.searchSuggest(val);
        if (seq !== suggestSeq || document.activeElement !== inputEl) return;
        render(res);
      } catch {
        if (seq === suggestSeq) close();
      }
    }

    inputEl.addEventListener('input', () => {
      syncClearButtons();
      if (debounceTimer) clearTimeout(debounceTimer);
      const val = inputEl.value;
      if (!val.trim()) {
        close();
        return;
      }
      debounceTimer = setTimeout(() => fetchSuggestions(val), 110);
    });

    inputEl.addEventListener('keydown', (e) => {
      if (listEl.hidden || items.length === 0) {
        if (e.key === 'Escape') close();
        return;
      }
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        updateSelection(selectedIndex + 1);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        updateSelection(selectedIndex - 1);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        close();
      } else if (e.key === 'Enter' && selectedIndex >= 0 && items[selectedIndex]) {
        e.preventDefault();
        const picked = items[selectedIndex];
        close();
        onSelect(picked);
      }
    });

    inputEl.addEventListener('blur', () => {
      setTimeout(close, 120);
    });

    return { close };
  }

  // -------------------------------------------------------------------------
  // Formatting Helpers
  // -------------------------------------------------------------------------

  function formatBreadcrumb(rawUrl) {
    if (!rawUrl) return { domain: '', pathText: '', isHttp: false };
    if (!/^https?:\/\//i.test(rawUrl)) {
      const parts = rawUrl.split('/').filter(Boolean);
      return {
        domain: parts[0] || rawUrl,
        pathText: parts.join(' › '),
        isHttp: false,
      };
    }
    try {
      const u = new URL(rawUrl);
      const host = u.hostname.replace(/^www\./i, '');
      const segments = u.pathname
        .split('/')
        .filter(Boolean)
        .slice(0, 3)
        .map((s) => {
          try {
            return decodeURIComponent(s);
          } catch {
            return s;
          }
        });
      return {
        domain: host,
        pathText: segments.length > 0 ? `${host} › ${segments.join(' › ')}` : host,
        isHttp: true,
      };
    } catch {
      return { domain: rawUrl, pathText: rawUrl, isHttp: false };
    }
  }

  function formatRelativeTime(isoString) {
    if (!isoString) return '';
    const ts = Date.parse(isoString);
    if (!Number.isFinite(ts)) return '';
    const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
    if (diffSec < 60) return 'just now';
    const diffMin = Math.floor(diffSec / 60);
    if (diffMin < 60) return `${diffMin}m ago`;
    const diffHr = Math.floor(diffMin / 60);
    if (diffHr < 24) return `${diffHr}h ago`;
    const diffDay = Math.floor(diffHr / 24);
    if (diffDay < 30) return `${diffDay}d ago`;
    try {
      return new Date(ts).toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
    } catch {
      return '';
    }
  }

  function appendHighlightedSnippet(container, text, query) {
    const cleanText = String(text || '');
    const terms = Array.from(
      new Set(
        String(query || '')
          .toLowerCase()
          .match(/[a-z0-9]{2,}/g) || []
      )
    ).slice(0, 8);

    if (terms.length === 0 || !cleanText) {
      container.textContent = cleanText;
      return;
    }

    const escaped = terms.map((t) => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
    const re = new RegExp(`(${escaped.join('|')})`, 'gi');
    const parts = cleanText.split(re);

    for (const part of parts) {
      if (!part) continue;
      if (terms.includes(part.toLowerCase())) {
        const strong = document.createElement('strong');
        strong.textContent = part;
        container.appendChild(strong);
      } else {
        container.appendChild(document.createTextNode(part));
      }
    }
  }

  // -------------------------------------------------------------------------
  // Rendering: Loading Skeleton
  // -------------------------------------------------------------------------

  function renderLoadingSkeleton() {
    statusLine.textContent = 'Searching...';
    instantAnswerSlot.hidden = true;
    instantAnswerSlot.textContent = '';

    if (currentCat === 'images') {
      serpColumns.hidden = true;
      imagesSection.hidden = false;
      imagesGrid.textContent = '';
      for (let i = 0; i < 12; i++) {
        const card = document.createElement('div');
        card.className = 'image-card';
        const box = document.createElement('div');
        box.className = 'image-thumb-box skel';
        card.appendChild(box);
        imagesGrid.appendChild(card);
      }
      return;
    }

    imagesSection.hidden = true;
    serpColumns.hidden = false;
    resultsList.textContent = '';

    const list = document.createElement('div');
    list.className = 'skeleton-list';
    for (let i = 0; i < 5; i++) {
      const item = document.createElement('div');
      item.className = 'skeleton-item';
      const cite = document.createElement('div');
      cite.className = 'skel skel-cite';
      const title = document.createElement('div');
      title.className = 'skel skel-title';
      const l1 = document.createElement('div');
      l1.className = 'skel skel-line';
      const l2 = document.createElement('div');
      l2.className = 'skel skel-line short';
      item.appendChild(cite);
      item.appendChild(title);
      item.appendChild(l1);
      item.appendChild(l2);
      list.appendChild(item);
    }
    resultsList.appendChild(list);
  }

  // -------------------------------------------------------------------------
  // Rendering: Status Line
  // -------------------------------------------------------------------------

  function renderStatusLine(data) {
    statusLine.textContent = '';
    const count = Number(data.totalResults) || 0;
    const secs = ((Number(data.elapsedMs) || 0) / 1000).toFixed(2);
    const trackers = Number(data.trackersStripped) || 0;
    const sources = Array.isArray(data.sources) ? data.sources : [];

    const countSpan = document.createElement('span');
    countSpan.className = 'num';
    countSpan.textContent = `${count.toLocaleString()} ${count === 1 ? 'result' : 'results'} (${secs}s)`;
    statusLine.appendChild(countSpan);

    const sep1 = document.createElement('span');
    sep1.textContent = '·';
    statusLine.appendChild(sep1);

    const trackerSpan = document.createElement('span');
    trackerSpan.className = trackers > 0 ? 'status-emerald num' : 'num';
    trackerSpan.textContent =
      trackers > 0
        ? `${trackers} ${trackers === 1 ? 'tracker' : 'trackers'} stripped`
        : '0 trackers';
    statusLine.appendChild(trackerSpan);

    if (sources.length > 0) {
      const sep2 = document.createElement('span');
      sep2.textContent = '·';
      statusLine.appendChild(sep2);

      const srcSpan = document.createElement('span');
      srcSpan.textContent = `Sources: ${sources.join(', ')}`;
      statusLine.appendChild(srcSpan);
    }
  }

  // -------------------------------------------------------------------------
  // Rendering: Instant Answer Card
  // -------------------------------------------------------------------------

  function renderInstantAnswer(ans) {
    instantAnswerSlot.textContent = '';
    if (!ans || typeof ans !== 'object') {
      instantAnswerSlot.hidden = true;
      return;
    }

    const card = document.createElement('div');
    card.className = 'instant-card';

    const header = document.createElement('div');
    header.className = 'instant-header';

    const label = document.createElement('span');
    label.className = 'instant-label';
    label.textContent = ans.label || 'Instant Answer';
    header.appendChild(label);

    if (ans.copyText) {
      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'copy-btn';
      copyBtn.textContent = 'Copy';
      copyBtn.addEventListener('click', () => copyText(ans.copyText, copyBtn, 'Copy'));
      header.appendChild(copyBtn);
    }
    card.appendChild(header);

    if (ans.kind === 'math') {
      const expr = document.createElement('div');
      expr.className = 'instant-expr';
      expr.textContent = `${ans.expression} =`;
      const val = document.createElement('div');
      val.className = 'instant-value';
      val.textContent = ans.formatted;
      card.appendChild(expr);
      card.appendChild(val);
    } else if (ans.kind === 'unit') {
      const expr = document.createElement('div');
      expr.className = 'instant-expr';
      expr.textContent = `${ans.inputFormatted} =`;
      const val = document.createElement('div');
      val.className = 'instant-value';
      val.textContent = ans.formatted;
      card.appendChild(expr);
      card.appendChild(val);
    } else if (ans.kind === 'color') {
      const row = document.createElement('div');
      row.className = 'instant-color-row';

      const swatch = document.createElement('div');
      swatch.className = 'color-swatch';
      swatch.style.backgroundColor = ans.swatch;
      row.appendChild(swatch);

      const vals = document.createElement('div');
      vals.className = 'color-values';
      for (const valText of [ans.hex, ans.rgb, ans.hsl]) {
        const chip = document.createElement('button');
        chip.type = 'button';
        chip.className = 'color-chip';
        chip.textContent = valText;
        chip.title = `Copy ${valText}`;
        chip.addEventListener('click', () => copyText(valText, chip, valText));
        vals.appendChild(chip);
      }
      row.appendChild(vals);
      card.appendChild(row);
    } else if (ans.kind === 'http') {
      const row = document.createElement('div');
      row.className = 'http-row';

      const codeClass = `http-${Math.floor(ans.code / 100)}xx`;
      const badge = document.createElement('span');
      badge.className = `http-code-pill ${codeClass}`;
      badge.textContent = String(ans.code);

      const name = document.createElement('span');
      name.className = 'http-name';
      name.textContent = ans.name;

      row.appendChild(badge);
      row.appendChild(name);
      card.appendChild(row);

      if (ans.description) {
        const desc = document.createElement('p');
        desc.className = 'instant-desc';
        desc.textContent = ans.description;
        card.appendChild(desc);
      }
    } else if (ans.kind === 'timestamp') {
      const grid = document.createElement('div');
      grid.className = 'timestamp-grid';
      const cells = [
        ['Unix Seconds', String(ans.unixSeconds)],
        ['Unix Milliseconds', String(ans.unixMs)],
        ['ISO 8601 UTC', ans.isoUtc],
      ];
      for (const [lbl, val] of cells) {
        const cell = document.createElement('div');
        cell.className = 'ts-cell';
        const l = document.createElement('span');
        l.className = 'ts-label';
        l.textContent = lbl;
        const v = document.createElement('span');
        v.className = 'ts-val';
        v.textContent = val;
        cell.appendChild(l);
        cell.appendChild(v);
        grid.appendChild(cell);
      }
      card.appendChild(grid);
    }

    instantAnswerSlot.appendChild(card);
    instantAnswerSlot.hidden = false;
  }

  // -------------------------------------------------------------------------
  // Rendering: Organic Results List
  // -------------------------------------------------------------------------

  function createFaviconNode(rawUrl, domain, isWsp) {
    const fallbackBadge = () => {
      const badge = document.createElement('span');
      badge.className = isWsp ? 'result-badge-icon is-wsp' : 'result-badge-icon';
      badge.textContent = isWsp ? 'W' : (domain[0] || '·').toUpperCase();
      badge.setAttribute('aria-hidden', 'true');
      return badge;
    };

    if (isWsp || !/^https?:\/\//i.test(rawUrl) || !domain || domain === 'wsp.local') {
      return fallbackBadge();
    }

    const img = document.createElement('img');
    img.className = 'result-favicon';
    img.width = 18;
    img.height = 18;
    img.alt = '';
    img.loading = 'lazy';
    img.referrerPolicy = 'no-referrer';
    img.src = `https://www.google.com/s2/favicons?sz=32&domain=${encodeURIComponent(domain)}`;
    img.addEventListener('error', () => {
      if (img.parentNode) {
        img.parentNode.replaceChild(fallbackBadge(), img);
      }
    });
    return img;
  }

  function renderResultsList(results, query) {
    resultsList.textContent = '';

    if (!Array.isArray(results) || results.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      const title = document.createElement('div');
      title.className = 'empty-title';
      title.textContent =
        currentCat === 'wsp'
          ? 'No matching pages in your local WSP Index.'
          : `No results found for "${query}".`;
      const sub = document.createElement('p');
      sub.className = 'empty-sub';
      sub.textContent =
        currentCat === 'wsp'
          ? 'Use the Private WSP Index panel on the right to crawl and index any URL locally.'
          : 'Try different keywords, switch to Code or News, or check your network connection.';
      empty.appendChild(title);
      empty.appendChild(sub);
      resultsList.appendChild(empty);
      return;
    }

    for (const r of results) {
      const article = document.createElement('article');
      article.className = 'result-item';

      const { domain, pathText } = formatBreadcrumb(r.url);

      // Cite row: favicon + breadcrumb + subtle pill ONLY when applicable
      const citeRow = document.createElement('div');
      citeRow.className = 'result-cite-row';
      citeRow.appendChild(createFaviconNode(r.url, domain, Boolean(r.isWsp)));

      const crumb = document.createElement('span');
      crumb.className = 'result-breadcrumb';
      crumb.textContent = pathText;
      citeRow.appendChild(crumb);

      if (r.isWsp) {
        const pill = document.createElement('span');
        pill.className = 'pill pill-wsp';
        pill.textContent = 'WSP Native';
        citeRow.appendChild(pill);
      } else if (r.isLocalIndex) {
        const pill = document.createElement('span');
        pill.className = 'pill pill-private';
        pill.textContent = 'Private Index';
        citeRow.appendChild(pill);
      }
      article.appendChild(citeRow);

      // Clickable title
      const link = document.createElement('a');
      link.className = 'result-title-link';
      link.textContent = r.title || r.url;
      bindNavigationHandlers(link, r.url);
      article.appendChild(link);

      // Snippet (2 lines max)
      if (r.snippet) {
        const snip = document.createElement('p');
        snip.className = 'result-snippet';
        appendHighlightedSnippet(snip, r.snippet, query);
        article.appendChild(snip);
      }

      // Optional compact metadata line (published date / repo stars / crate version)
      const relTime = formatRelativeTime(r.publishedAt);
      const metaPieces = [];
      if (relTime) metaPieces.push(relTime);
      if (r.meta) metaPieces.push(r.meta);
      if (metaPieces.length > 0) {
        const metaEl = document.createElement('div');
        metaEl.className = 'result-meta-line';
        metaEl.textContent = metaPieces.join(' · ');
        article.appendChild(metaEl);
      }

      resultsList.appendChild(article);
    }
  }

  // -------------------------------------------------------------------------
  // Rendering: Right Rail (Knowledge Panel OR Private WSP Indexer)
  // -------------------------------------------------------------------------

  function renderRightRail(data) {
    knowledgePanelSlot.textContent = '';
    knowledgePanelSlot.hidden = true;
    indexerPanel.hidden = true;

    if (currentCat === 'wsp') {
      indexerPanel.hidden = false;
      serpRail.hidden = false;
      serpColumns.classList.remove('no-rail');
      return;
    }

    const kp = data && data.knowledgePanel;
    if (kp && kp.title && kp.extract) {
      const card = document.createElement('div');
      card.className = 'rail-card';

      if (kp.thumbnail) {
        const thumbWrap = document.createElement('div');
        thumbWrap.className = 'kp-thumb-wrap';
        const img = document.createElement('img');
        img.className = 'kp-thumb';
        img.alt = kp.title;
        img.loading = 'lazy';
        img.referrerPolicy = 'no-referrer';
        img.src = kp.thumbnail;
        img.addEventListener('error', () => {
          thumbWrap.remove();
        });
        thumbWrap.appendChild(img);
        card.appendChild(thumbWrap);
      }

      const h2 = document.createElement('h2');
      h2.className = 'kp-title';
      h2.textContent = kp.title;
      card.appendChild(h2);

      if (kp.subtitle) {
        const sub = document.createElement('div');
        sub.className = 'kp-subtitle';
        sub.textContent = kp.subtitle;
        card.appendChild(sub);
      }

      const ext = document.createElement('p');
      ext.className = 'kp-extract';
      ext.textContent = kp.extract;
      card.appendChild(ext);

      if (kp.url) {
        const link = document.createElement('a');
        link.className = 'kp-link';
        link.textContent = `${kp.source || 'Wikipedia'} ↗`;
        bindNavigationHandlers(link, kp.url);
        card.appendChild(link);
      }

      knowledgePanelSlot.appendChild(card);
      knowledgePanelSlot.hidden = false;
      serpRail.hidden = false;
      serpColumns.classList.remove('no-rail');
      return;
    }

    serpRail.hidden = true;
    serpColumns.classList.add('no-rail');
  }

  // -------------------------------------------------------------------------
  // Rendering: Images Gallery
  // -------------------------------------------------------------------------

  function renderImagesGrid(images, query) {
    imagesGrid.textContent = '';
    if (!Array.isArray(images) || images.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      const title = document.createElement('div');
      title.className = 'empty-title';
      title.textContent = `No images found for "${query}".`;
      const sub = document.createElement('p');
      sub.className = 'empty-sub';
      sub.textContent = 'Try broader descriptive keywords or check your network connection.';
      empty.appendChild(title);
      empty.appendChild(sub);
      imagesGrid.appendChild(empty);
      return;
    }

    for (const imgData of images) {
      const targetUrl = imgData.pageUrl || imgData.fullUrl;
      const card = document.createElement('a');
      card.className = 'image-card';
      bindNavigationHandlers(card, targetUrl);

      const thumbBox = document.createElement('div');
      thumbBox.className = 'image-thumb-box';

      const img = document.createElement('img');
      img.className = 'image-thumb';
      img.src = imgData.thumbUrl || imgData.fullUrl;
      img.alt = imgData.title || '';
      img.loading = 'lazy';
      img.referrerPolicy = 'no-referrer';
      img.addEventListener('error', () => {
        card.remove();
      });
      thumbBox.appendChild(img);

      if (imgData.width && imgData.height) {
        const overlay = document.createElement('div');
        overlay.className = 'image-overlay';
        const dims = document.createElement('span');
        dims.className = 'image-dims';
        dims.textContent = `${imgData.width} × ${imgData.height}`;
        overlay.appendChild(dims);
        thumbBox.appendChild(overlay);
      }

      const caption = document.createElement('div');
      caption.className = 'image-caption';

      const title = document.createElement('span');
      title.className = 'image-title';
      title.textContent = imgData.title || 'Image';

      const src = document.createElement('span');
      src.className = 'image-source';
      src.textContent = imgData.source || 'Wikimedia Commons';

      caption.appendChild(title);
      caption.appendChild(src);

      card.appendChild(thumbBox);
      card.appendChild(caption);
      imagesGrid.appendChild(card);
    }
  }

  // -------------------------------------------------------------------------
  // Execute Search
  // -------------------------------------------------------------------------

  async function runSearch(query, cat = currentCat) {
    const trimmed = String(query || '').trim();
    const nextCat = VALID_CATS.has(cat) ? cat : 'all';

    // Route !bang queries directly to browser omnibox resolver
    if (trimmed.startsWith('!') && api && typeof api.openInActiveTab === 'function') {
      api.openInActiveTab(trimmed);
      return;
    }

    currentQuery = trimmed;
    currentCat = nextCat;

    landingInput.value = trimmed;
    serpInput.value = trimmed;
    syncClearButtons();
    syncCategoryButtons(nextCat);
    syncUrlAndTitle(trimmed, nextCat);

    // Stay in clean landing state if query is empty and not browsing WSP Index
    if (!trimmed && nextCat !== 'wsp') {
      setViewMode('landing');
      refreshIndexStats();
      landingInput.focus();
      return;
    }

    setViewMode('serp');
    renderLoadingSkeleton();

    const seq = ++activeSearchSeq;

    if (!api || typeof api.searchQuery !== 'function') {
      statusLine.textContent = 'WSP Search API unavailable outside WSP Browser.';
      resultsList.textContent = '';
      return;
    }

    try {
      const data = await api.searchQuery(trimmed, { category: nextCat });
      if (seq !== activeSearchSeq) return;

      if (data && data.indexStats) {
        updateIndexStatsUI(data.indexStats);
      }

      renderStatusLine(data || {});

      if (nextCat === 'images') {
        serpColumns.hidden = true;
        imagesSection.hidden = false;
        renderImagesGrid((data && data.images) || [], trimmed);
      } else {
        imagesSection.hidden = true;
        serpColumns.hidden = false;
        renderInstantAnswer(data && data.instantAnswer);
        renderResultsList((data && data.results) || [], trimmed);
        renderRightRail(data);
      }
    } catch (err) {
      if (seq !== activeSearchSeq) return;
      statusLine.textContent = 'Search encountered an error.';
      resultsList.textContent = '';
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      const title = document.createElement('div');
      title.className = 'empty-title';
      title.textContent = 'Could not complete search.';
      const sub = document.createElement('p');
      sub.className = 'empty-sub';
      sub.textContent = (err && err.message) || 'Please try again.';
      empty.appendChild(title);
      empty.appendChild(sub);
      resultsList.appendChild(empty);
    }
  }

  // -------------------------------------------------------------------------
  // Private WSP Indexer Actions (Crawl & Clear)
  // -------------------------------------------------------------------------

  function showCrawlFeedback(message, isError = false) {
    crawlFeedback.textContent = message;
    crawlFeedback.className = `crawl-feedback ${isError ? 'is-err' : 'is-ok'}`;
    crawlFeedback.hidden = false;
  }

  crawlForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const rawUrl = crawlUrlInput.value.trim();
    if (!rawUrl) {
      showCrawlFeedback('Enter an http:// or https:// URL to crawl.', true);
      return;
    }
    if (!api || typeof api.searchCrawlUrl !== 'function') {
      showCrawlFeedback('Crawler unavailable.', true);
      return;
    }

    crawlSubmitBtn.disabled = true;
    crawlSubmitBtn.textContent = 'Indexing...';
    crawlFeedback.hidden = true;

    try {
      const res = await api.searchCrawlUrl(rawUrl);
      if (res && res.ok) {
        crawlUrlInput.value = '';
        showCrawlFeedback(`Indexed "${(res.doc && res.doc.title) || rawUrl}".`);
        await refreshIndexStats();
        if (currentCat === 'wsp') {
          runSearch(currentQuery, 'wsp');
        }
      } else {
        showCrawlFeedback((res && res.error) || 'Failed to crawl URL.', true);
      }
    } catch (err) {
      showCrawlFeedback((err && err.message) || 'Failed to crawl URL.', true);
    } finally {
      crawlSubmitBtn.disabled = false;
      crawlSubmitBtn.textContent = 'Crawl & Index';
    }
  });

  clearIndexBtn.addEventListener('click', async () => {
    if (!api || typeof api.searchClearIndex !== 'function') return;
    clearIndexBtn.disabled = true;
    try {
      const stats = await api.searchClearIndex();
      updateIndexStatsUI(stats);
      showCrawlFeedback('Cleared user-indexed pages. Built-in WSP docs remain available.');
      if (currentCat === 'wsp') {
        runSearch(currentQuery, 'wsp');
      }
    } catch (err) {
      showCrawlFeedback((err && err.message) || 'Could not clear user index.', true);
    } finally {
      clearIndexBtn.disabled = false;
    }
  });

  // -------------------------------------------------------------------------
  // Event Wiring
  // -------------------------------------------------------------------------

  const landingAc = attachAutocomplete({
    inputEl: landingInput,
    listEl: landingSuggest,
    wrapEl: document.querySelector('[data-autocomplete-wrap="landing"]'),
    onSelect: (item) => {
      if (item.kind === 'bang') {
        landingInput.value = item.text;
        syncClearButtons();
        landingInput.focus();
      } else {
        runSearch(item.text, currentCat);
      }
    },
  });

  const serpAc = attachAutocomplete({
    inputEl: serpInput,
    listEl: serpSuggest,
    wrapEl: document.querySelector('[data-autocomplete-wrap="serp"]'),
    onSelect: (item) => {
      if (item.kind === 'bang') {
        serpInput.value = item.text;
        syncClearButtons();
        serpInput.focus();
      } else {
        runSearch(item.text, currentCat);
      }
    },
  });

  landingForm.addEventListener('submit', (e) => {
    e.preventDefault();
    landingAc.close();
    const val = landingInput.value.trim();
    if (val || currentCat === 'wsp') {
      runSearch(val, currentCat);
    }
  });

  serpForm.addEventListener('submit', (e) => {
    e.preventDefault();
    serpAc.close();
    runSearch(serpInput.value.trim(), currentCat);
  });

  landingClear.addEventListener('click', () => {
    landingInput.value = '';
    syncClearButtons();
    landingAc.close();
    landingInput.focus();
  });

  serpClear.addEventListener('click', () => {
    serpInput.value = '';
    syncClearButtons();
    serpAc.close();
    serpInput.focus();
  });

  brandHomeBtn.addEventListener('click', () => {
    serpAc.close();
    runSearch('', 'all');
  });

  landingCatBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const cat = btn.dataset.cat || 'all';
      currentCat = cat;
      syncCategoryButtons(cat);
      const val = landingInput.value.trim();
      if (cat === 'wsp' || val) {
        runSearch(val, cat);
      } else {
        landingInput.focus();
      }
    });
  });

  serpTabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const cat = tab.dataset.cat || 'all';
      if (cat === currentCat && (currentQuery || cat === 'wsp')) return;
      runSearch(serpInput.value.trim(), cat);
    });
  });

  window.addEventListener('popstate', () => {
    const { q, cat } = readLocationParams();
    runSearch(q, cat);
  });

  // -------------------------------------------------------------------------
  // Init
  // -------------------------------------------------------------------------

  async function init() {
    if (api) {
      if (typeof api.onStateUpdate === 'function') {
        api.onStateUpdate(applyBrowserState);
      }
      if (typeof api.getState === 'function') {
        try {
          applyBrowserState(await api.getState());
        } catch {
          // ignore
        }
      }
    }

    refreshIndexStats();

    const { q, cat } = readLocationParams();
    currentQuery = q;
    currentCat = cat;
    landingInput.value = q;
    serpInput.value = q;
    syncClearButtons();
    syncCategoryButtons(cat);

    if (q || cat === 'wsp') {
      runSearch(q, cat);
    } else {
      setViewMode('landing');
      syncUrlAndTitle('', 'all');
      landingInput.focus();
    }
  }

  init();
})();
