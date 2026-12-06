(() => {
  'use strict';

  const api = window.heliumAPI;
  const root = document.documentElement;

  const DEFAULT_BANGS = [
    { bang: '!s', name: 'WSP Search' },
    { bang: '!g', name: 'Google' },
    { bang: '!gh', name: 'GitHub' },
    { bang: '!yt', name: 'YouTube' },
    { bang: '!w', name: 'Wikipedia' },
    { bang: '!ddg', name: 'DuckDuckGo' },
    { bang: '!r', name: 'Reddit' },
    { bang: '!bench', name: 'WSP Proof' },
    { bang: '!pq', name: 'PQ Security' },
  ];

  const CONTAINER_LABELS = {
    default: 'Default',
    work: 'Work',
    personal: 'Personal',
    'pq-vault': 'PQ Vault',
  };

  // Quiet 13.5px monochrome lock icon for standard public HTTPS sites only
  const HTTPS_LOCK_SVG =
    '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><rect x="3.5" y="7.25" width="9" height="6" rx="1.6"/><path d="M5.5 7.25V5.4a2.5 2.5 0 0 1 5 0v1.85"/></svg>';

  const CMD_ICONS = {
    tab: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><rect x="2.2" y="3.2" width="11.6" height="9.6" rx="2"/><path d="M2.2 6.4h11.6"/></svg>',
    nav: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="8" r="5.5"/><path d="M9.9 6.1L7.1 7.1l-1 2.8 2.8-1 1-2.8z"/></svg>',
    action: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><path d="M8.8 2.2L4 8.8h4l-.8 5 4.8-6.6H8l.8-5z"/></svg>',
    search: '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.2" cy="7.2" r="4.5"/><path d="M10.6 10.6l3.1 3.1"/></svg>',
  };

  let state = {
    windowId: null,
    windowCount: 1,
    tabs: [],
    activeTabId: null,
    layout: 'minimal',
    theme: 'dark',
    accent: 'antigravity',
    searchEngine: 'wsp-search',
    adblockEnabled: true,
    totalBlocked: 0,
    drawerWidth: 0,
    wspStatus: null,
    isMaximized: false,
    bangsList: DEFAULT_BANGS,
  };

  let drawerOpen = false;
  let activeDrawerTab = 'connection';
  let omniboxFocused = false;
  let lastLivePq = null;
  let activeTabDrag = null;
  let pendingTabRerender = false;
  let suppressNextTabClick = false;

  // Command Palette State
  let cmdPaletteOpen = false;
  let cmdItems = [];
  let cmdSelectedIndex = 0;

  // DOM References
  const elTabStripRow = document.getElementById('tab-strip-row');
  const elVerticalSidebar = document.getElementById('vertical-sidebar');
  const elHorizontalTabs = document.getElementById('horizontal-tabs');
  const elVerticalTabs = document.getElementById('vertical-tabs');
  const elSidebarTabCount = document.getElementById('sidebar-tab-count');
  const elOmniboxForm = document.getElementById('omnibox-form');
  const elOmniboxInput = document.getElementById('omnibox-input');
  const elProtocolPill = document.getElementById('protocol-pill');
  const elProtocolIcon = document.getElementById('protocol-icon');
  const elProtocolLabel = document.getElementById('protocol-label');
  const elActiveContainerBadge = document.getElementById('active-container-badge');
  const elShieldBtn = document.getElementById('shield-btn');
  const elShieldCount = document.getElementById('shield-count');
  const elLoadingBar = document.getElementById('loading-bar');
  const elBtnBack = document.getElementById('btn-back');
  const elBtnForward = document.getElementById('btn-forward');
  const elBtnReload = document.getElementById('btn-reload');
  const elDrawerToggleBtn = document.getElementById('drawer-toggle-btn');
  const elCmdPaletteBtn = document.getElementById('cmd-palette-btn');
  const elSideDrawer = document.getElementById('side-drawer');
  const elAdblockToggle = document.getElementById('adblock-toggle');
  const elBangsGrid = document.getElementById('bangs-grid');
  const elTabDragGhost = document.getElementById('tab-drag-ghost');
  const elTabDragGhostDot = document.getElementById('tab-drag-ghost-dot');
  const elTabDragGhostTitle = document.getElementById('tab-drag-ghost-title');
  const elTabDragGhostCue = document.getElementById('tab-drag-ghost-cue');
  const elCmdBackdrop = document.getElementById('cmd-palette-backdrop');
  const elCmdModal = document.getElementById('cmd-palette-modal');
  const elCmdInput = document.getElementById('cmd-input');
  const elCmdResults = document.getElementById('cmd-results');

  function getActiveTab() {
    if (!state.tabs || state.tabs.length === 0) return null;
    return state.tabs.find((t) => t.id === state.activeTabId) || state.tabs[0];
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function getTabProtocol(tab) {
    if (!tab) return 'newtab';
    if (tab.internalPage === 'ntp') return 'newtab';
    if (tab.internalPage === 'search') return 'wsp-pq';
    const raw = (tab.security && tab.security.protocol) || tab.protocol || '';
    if (raw === 'newtab') return 'newtab';
    if (tab.isWsp || raw === 'wsp-pq') return 'wsp-pq';
    if (raw === 'https' || raw === 'http' || raw === 'local') return raw;
    const urlStr = String(tab.url || '');
    if (!urlStr || urlStr.includes('ntp.html') || urlStr === 'about:newtab' || urlStr === 'about:blank') {
      return 'newtab';
    }
    return 'local';
  }

  function isTabLoading(tab) {
    return Boolean(tab && (tab.loading || tab.isLoading));
  }

  function formatDisplayUrl(tab) {
    if (!tab) return '';
    const candidate = tab.displayHost !== undefined ? tab.displayHost : tab.displayUrl;
    if (candidate !== undefined && candidate !== null) {
      const dh = String(candidate).trim();
      if (dh === 'newtab' || dh === 'ntp' || dh === '' || dh === 'about:newtab' || dh.endsWith('://newtab')) {
        return '';
      }
      return dh;
    }
    const raw = String(tab.url || '');
    if (!raw || raw.includes('ntp.html') || raw === 'about:blank') return '';
    try {
      const u = new URL(raw);
      return u.hostname.replace(/^www\./, '');
    } catch {
      return raw.replace(/^wsp:\/\//i, '');
    }
  }

  function formatEditableUrl(tab) {
    if (!tab) return '';
    const dh = formatDisplayUrl(tab);
    const raw = String(tab.url || '');
    if (!raw || raw.includes('ntp.html') || raw.startsWith('file://')) {
      return dh;
    }
    if (raw.startsWith('http://') || raw.startsWith('https://')) {
      return raw;
    }
    return dh;
  }

  function setDrawerOpen(open, tabName) {
    if (tabName) {
      activeDrawerTab = tabName;
    }
    drawerOpen = Boolean(open);
    root.setAttribute('data-drawer', drawerOpen ? 'open' : 'closed');
    elSideDrawer.setAttribute('aria-hidden', drawerOpen ? 'false' : 'true');
    elDrawerToggleBtn.classList.toggle('active', drawerOpen);

    document.querySelectorAll('.drawer-tab').forEach((btn) => {
      const isAct = btn.dataset.drawerTab === activeDrawerTab;
      btn.classList.toggle('active', isAct);
      btn.setAttribute('aria-selected', isAct ? 'true' : 'false');
    });
    document.getElementById('pane-connection').classList.toggle('active', activeDrawerTab === 'connection');
    document.getElementById('pane-appearance').classList.toggle('active', activeDrawerTab === 'appearance');

    if (api && typeof api.setDrawerWidth === 'function') {
      api.setDrawerWidth(drawerOpen ? 400 : 0);
    }

    if (drawerOpen && activeDrawerTab === 'connection') {
      refreshLivePqDiagnostics();
    }
  }

  function toggleDrawer(tabName) {
    if (drawerOpen && (!tabName || activeDrawerTab === tabName)) {
      setDrawerOpen(false);
    } else {
      setDrawerOpen(true, tabName || activeDrawerTab);
    }
  }

  // =========================================================
  // FLOATING LIQUID GLASS COMMAND PALETTE (Ctrl+K / Cmd+K)
  // =========================================================
  function fuzzyScore(query, haystack) {
    const q = query.trim().toLowerCase();
    if (!q) return 1;
    const h = String(haystack || '').toLowerCase();
    if (!h) return 0;
    if (h === q) return 120;
    if (h.startsWith(q)) return 95;
    const idx = h.indexOf(q);
    if (idx !== -1) return 75 - Math.min(idx, 30);

    // Subsequence match
    let qi = 0;
    let streak = 0;
    let score = 0;
    for (let hi = 0; hi < h.length && qi < q.length; hi++) {
      if (h[hi] === q[qi]) {
        qi++;
        streak++;
        score += 4 + streak * 2;
      } else {
        streak = 0;
      }
    }
    return qi === q.length ? score : 0;
  }

  function looksLikeDirectTarget(query) {
    const q = query.trim();
    if (!q) return false;
    if (q.startsWith('!')) return true;
    if (/^https?:\/\//i.test(q) || /^wsp:\/\//i.test(q)) return true;
    if (/^localhost(:\d+)?(\/|$)/i.test(q) || /^\d{1,3}(\.\d{1,3}){3}(:\d+)?(\/|$)/.test(q)) return true;
    return !/\s/.test(q) && /\.[a-z]{2,}(\/|$)/i.test(q);
  }

  function buildCommandItems(query) {
    const q = String(query || '').trim();
    const candidates = [];

    // 1. Open Tabs in this window
    (state.tabs || []).forEach((tab, idx) => {
      const title = tab.title || formatDisplayUrl(tab) || 'New Tab';
      const sub = formatDisplayUrl(tab) || 'about:newtab';
      const isCurrent = tab.id === state.activeTabId;
      candidates.push({
        id: `tab:${tab.id}`,
        group: 'Open Tabs',
        icon: 'tab',
        dotClass: `c-${tab.container || 'default'}`,
        title,
        subtitle: isCurrent ? `${sub} · Active` : sub,
        meta: `Tab ${idx + 1}`,
        searchText: `${title} ${sub} ${tab.container || ''} tab`,
        priority: isCurrent ? 2 : 3,
        run: () => api && api.switchTab(tab.id),
      });
    });

    // 2. Quick Navigation
    const navItems = [
      {
        id: 'nav:search',
        title: 'WSP Search',
        subtitle: 'Zero-telemetry local BM25 + live web engine',
        meta: '!s',
        keywords: 'wsp search engine query index',
        run: () => api && api.openInActiveTab('!s'),
      },
      {
        id: 'nav:proof',
        title: 'Benchmarks & 1.07T Proof',
        subtitle: 'Live WSP throughput & cryptographic benchmarks',
        meta: 'benchmarks',
        keywords: 'proof benchmarks 1.07t speed performance',
        run: () => api && api.openInActiveTab('benchmarks'),
      },
      {
        id: 'nav:security',
        title: 'Post-Quantum Security',
        subtitle: 'X25519MLKEM768 TLS 1.3 & Hybrid ML-DSA-65 diagnostics',
        meta: 'security',
        keywords: 'pq post quantum security tls mlkem mldsa',
        run: () => api && api.openInActiveTab('security'),
      },
      {
        id: 'nav:arch',
        title: 'Architecture & 14 SDKs',
        subtitle: 'Protocol specification & multi-language SDK matrix',
        meta: 'architecture',
        keywords: 'architecture 14 sdks docs protocol spec',
        run: () => api && api.openInActiveTab('architecture'),
      },
      {
        id: 'nav:local',
        title: 'WSP Local Lab',
        subtitle: 'Embedded Rust WSP/1 post-quantum local endpoint',
        meta: '!wsp',
        keywords: 'wsp local lab rust sidecar endpoint',
        run: () => api && api.openInActiveTab('!wsp'),
      },
    ];

    navItems.forEach((item) => {
      candidates.push({
        id: item.id,
        group: 'Navigate',
        icon: 'nav',
        title: item.title,
        subtitle: item.subtitle,
        meta: item.meta,
        searchText: `${item.title} ${item.subtitle} ${item.keywords}`,
        priority: 2,
        run: item.run,
      });
    });

    // 3. Actions
    const actions = [
      {
        id: 'act:new-tab',
        title: 'New Tab',
        subtitle: 'Open a fresh tab in the current window',
        meta: 'Ctrl+T',
        keywords: 'new tab open',
        run: () => api && api.newTab({}),
      },
      {
        id: 'act:new-win',
        title: 'New Window',
        subtitle: 'Launch an independent WSP Browser window',
        meta: 'Ctrl+N',
        keywords: 'new window',
        run: () => api && typeof api.newWindow === 'function' && api.newWindow({}),
      },
      {
        id: 'act:pq-vault',
        title: 'New Ephemeral PQ Vault Tab',
        subtitle: 'Memory-only zero-disk isolated container tab',
        meta: 'Vault',
        keywords: 'ephemeral pq vault private incognito container',
        run: () => api && api.newTab({ container: 'pq-vault' }),
      },
      {
        id: 'act:toggle-theme',
        title: `Switch to ${state.theme === 'dark' ? 'Light' : 'Dark'} Mode`,
        subtitle: 'Toggle Obsidian Dark / Frosted Alabaster Light glass',
        meta: state.theme === 'dark' ? 'Light' : 'Dark',
        keywords: 'toggle dark light mode theme appearance',
        run: () => api && api.setTheme(state.theme === 'dark' ? 'light' : 'dark'),
      },
      {
        id: 'act:layout-minimal',
        title: 'Switch Layout: Minimal',
        subtitle: 'Single 52px Liquid Glass bar until a second tab opens',
        meta: state.layout === 'minimal' ? 'Active' : 'Layout',
        keywords: 'switch layout minimal compact',
        run: () => api && api.setLayout('minimal'),
      },
      {
        id: 'act:layout-classic',
        title: 'Switch Layout: Classic',
        subtitle: 'Always-visible floating horizontal tab strip',
        meta: state.layout === 'classic' ? 'Active' : 'Layout',
        keywords: 'switch layout classic horizontal tabs',
        run: () => api && api.setLayout('classic'),
      },
      {
        id: 'act:layout-vertical',
        title: 'Switch Layout: Vertical',
        subtitle: 'Left frosted glass tab rail with hibernation controls',
        meta: state.layout === 'vertical' ? 'Active' : 'Layout',
        keywords: 'switch layout vertical sidebar rail',
        run: () => api && api.setLayout('vertical'),
      },
      {
        id: 'act:inspector',
        title: drawerOpen ? 'Close Inspector Drawer' : 'Open Connection Inspector',
        subtitle: 'Inspect Post-Quantum TLS 1.3 & Ad Shield status',
        meta: 'Panel',
        keywords: 'inspector drawer connection shield settings',
        run: () => toggleDrawer('connection'),
      },
    ];

    actions.forEach((act) => {
      candidates.push({
        id: act.id,
        group: 'Actions',
        icon: 'action',
        title: act.title,
        subtitle: act.subtitle,
        meta: act.meta,
        searchText: `${act.title} ${act.subtitle} ${act.keywords}`,
        priority: 1,
        run: act.run,
      });
    });

    // 4. Glass Tint Presets
    const accents = [
      { id: 'antigravity', label: 'Antigravity', sub: 'Iridescent sapphire-violet-emerald prism', orb: 'orb-antigravity' },
      { id: 'emerald', label: 'Emerald', sub: 'Post-quantum emerald liquid sheen', orb: 'orb-emerald' },
      { id: 'sapphire', label: 'Sapphire', sub: 'Cool cobalt & glacier sapphire refraction', orb: 'orb-sapphire' },
      { id: 'frost', label: 'Frost', sub: 'Pure monochrome frosted crystal glass', orb: 'orb-frost' },
    ];

    accents.forEach((acc) => {
      candidates.push({
        id: `accent:${acc.id}`,
        group: 'Glass Tint',
        swatchClass: acc.orb,
        title: `Glass Tint: ${acc.label}`,
        subtitle: acc.sub,
        meta: state.accent === acc.id ? 'Active' : 'Tint',
        searchText: `glass tint accent color theme ${acc.label} ${acc.sub}`,
        priority: 0,
        run: () => api && typeof api.setAccent === 'function' && api.setAccent(acc.id),
      });
    });

    let matched = [];
    if (!q) {
      matched = candidates;
    } else {
      matched = candidates
        .map((c) => ({ item: c, score: fuzzyScore(q, c.searchText) }))
        .filter((r) => r.score > 0)
        .sort((a, b) => b.score - a.score || b.item.priority - a.item.priority)
        .map((r) => r.item);

      // Direct search / URL / !bang fallback
      const isDirect = looksLikeDirectTarget(q);
      const fallbackItem = {
        id: 'fallback:direct',
        group: isDirect ? 'Navigate' : 'WSP Search',
        icon: isDirect ? 'nav' : 'search',
        title: isDirect ? `Open "${q}"` : `Search WSP for "${q}"`,
        subtitle: isDirect ? 'Navigate directly in the active tab' : 'Query zero-telemetry WSP Search engine',
        meta: 'Enter',
        run: () => {
          const tab = getActiveTab();
          if (tab && api && typeof api.navigate === 'function') {
            api.navigate(tab.id, q);
          } else if (api && typeof api.openInActiveTab === 'function') {
            api.openInActiveTab(q);
          }
        },
      };

      if (matched.length === 0) {
        matched = [fallbackItem];
      } else {
        matched.push(fallbackItem);
      }
    }

    return matched;
  }

  function renderCommandPaletteResults() {
    if (!elCmdResults) return;
    cmdItems = buildCommandItems(elCmdInput ? elCmdInput.value : '');
    if (cmdSelectedIndex >= cmdItems.length) {
      cmdSelectedIndex = 0;
    }
    if (cmdSelectedIndex < 0) {
      cmdSelectedIndex = Math.max(0, cmdItems.length - 1);
    }

    const fragment = document.createDocumentFragment();
    let lastGroup = null;

    cmdItems.forEach((item, index) => {
      if (item.group !== lastGroup) {
        lastGroup = item.group;
        const header = document.createElement('div');
        header.className = 'cmd-group-label';
        header.textContent = item.group;
        fragment.appendChild(header);
      }

      const row = document.createElement('button');
      row.type = 'button';
      row.className = `cmd-item${index === cmdSelectedIndex ? ' selected' : ''}`;
      row.setAttribute('role', 'option');
      row.setAttribute('aria-selected', index === cmdSelectedIndex ? 'true' : 'false');
      row.dataset.cmdIndex = String(index);

      let badgeHtml = '';
      if (item.swatchClass) {
        badgeHtml = `<span class="cmd-item-badge"><span class="cmd-item-swatch ${escapeHtml(item.swatchClass)}"></span></span>`;
      } else if (item.dotClass) {
        badgeHtml = `<span class="cmd-item-badge"><span class="c-dot ${escapeHtml(item.dotClass)}"></span></span>`;
      } else {
        badgeHtml = `<span class="cmd-item-badge">${CMD_ICONS[item.icon] || CMD_ICONS.action}</span>`;
      }

      row.innerHTML = `
        ${badgeHtml}
        <span class="cmd-item-main">
          <span class="cmd-item-title">${escapeHtml(item.title)}</span>
          <span class="cmd-item-sub">${escapeHtml(item.subtitle || '')}</span>
        </span>
        ${item.meta ? `<span class="cmd-item-meta">${escapeHtml(item.meta)}</span>` : ''}
      `;

      row.addEventListener('mouseenter', () => {
        if (cmdSelectedIndex !== index) {
          cmdSelectedIndex = index;
          syncCommandSelection();
        }
      });

      row.addEventListener('click', () => {
        executeCommandItem(item);
      });

      fragment.appendChild(row);
    });

    elCmdResults.innerHTML = '';
    elCmdResults.appendChild(fragment);
  }

  function syncCommandSelection() {
    if (!elCmdResults) return;
    const rows = elCmdResults.querySelectorAll('.cmd-item');
    rows.forEach((row) => {
      const idx = Number(row.dataset.cmdIndex);
      const isSelected = idx === cmdSelectedIndex;
      row.classList.toggle('selected', isSelected);
      row.setAttribute('aria-selected', isSelected ? 'true' : 'false');
      if (isSelected) {
        row.scrollIntoView({ block: 'nearest' });
      }
    });
  }

  function executeCommandItem(item) {
    if (!item) return;
    closeCommandPalette();
    if (typeof item.run === 'function') {
      item.run();
    }
  }

  function openCommandPalette() {
    if (!elCmdBackdrop) return;
    cmdPaletteOpen = true;
    cmdSelectedIndex = 0;
    if (elCmdPaletteBtn) elCmdPaletteBtn.classList.add('active');
    if (api && typeof api.setOverlayActive === 'function') {
      api.setOverlayActive(true);
    }
    elCmdBackdrop.classList.remove('hidden');
    if (elCmdInput) {
      elCmdInput.value = '';
    }
    renderCommandPaletteResults();
    requestAnimationFrame(() => {
      if (elCmdInput) elCmdInput.focus();
    });
  }

  function closeCommandPalette(skipOverlayReset) {
    if (!cmdPaletteOpen) return;
    cmdPaletteOpen = false;
    if (elCmdPaletteBtn) elCmdPaletteBtn.classList.remove('active');
    if (elCmdBackdrop) {
      elCmdBackdrop.classList.add('hidden');
    }
    if (!skipOverlayReset && api && typeof api.setOverlayActive === 'function') {
      api.setOverlayActive(false);
    }
  }

  function toggleCommandPalette() {
    if (cmdPaletteOpen) {
      closeCommandPalette();
    } else {
      openCommandPalette();
    }
  }

  // =========================================================
  // POINTER-EVENT TAB DRAG-TO-REORDER, DETACH & WINDOW MERGE
  // =========================================================
  function clearTabDropIndicators() {
    document.querySelectorAll('.tab-drop-before, .tab-drop-after').forEach((node) => {
      node.classList.remove('tab-drop-before', 'tab-drop-after');
    });
  }

  function hideTabDragGhost() {
    if (!elTabDragGhost) return;
    elTabDragGhost.classList.add('hidden');
    elTabDragGhost.classList.remove('is-detaching');
    if (elTabDragGhostCue) {
      elTabDragGhostCue.classList.add('hidden');
      elTabDragGhostCue.textContent = '';
    }
  }

  function positionTabDragGhost(clientX, clientY) {
    if (!elTabDragGhost) return;
    const x = Math.max(8, Math.min(window.innerWidth - 220, clientX + 14));
    const y = Math.max(6, Math.min(window.innerHeight - 40, clientY + 14));
    elTabDragGhost.style.transform = `translate3d(${Math.round(x)}px, ${Math.round(y)}px, 0)`;
  }

  function attachTabDragHandlers(el, tab, index, mode) {
    el.addEventListener('pointerdown', (e) => {
      if (e.button !== 0) return;
      if (e.target.closest('.tab-close-btn, .v-tab-act')) return;

      const drag = {
        el,
        tab,
        tabId: tab.id,
        startIndex: index,
        targetIndex: index,
        mode,
        pointerId: e.pointerId,
        startX: e.clientX,
        startY: e.clientY,
        started: false,
        detaching: false,
      };
      activeTabDrag = drag;

      const onPointerMove = (moveEvent) => {
        if (!activeTabDrag || activeTabDrag !== drag || moveEvent.pointerId !== drag.pointerId) return;

        const dist = Math.hypot(moveEvent.clientX - drag.startX, moveEvent.clientY - drag.startY);
        if (!drag.started) {
          if (dist <= 6) return;
          drag.started = true;
          try {
            el.setPointerCapture(drag.pointerId);
          } catch {
            // ignore if capture unavailable
          }
          document.body.classList.add('is-dragging-tab');
          el.classList.add('tab-dragging');

          if (elTabDragGhost) {
            const container = tab.container || 'default';
            if (elTabDragGhostDot) {
              elTabDragGhostDot.className = `c-dot c-${container}`;
            }
            if (elTabDragGhostTitle) {
              elTabDragGhostTitle.textContent = tab.title || formatDisplayUrl(tab) || 'New Tab';
            }
            elTabDragGhost.classList.remove('hidden');
          }
        }

        positionTabDragGhost(moveEvent.clientX, moveEvent.clientY);
        clearTabDropIndicators();

        let isOutsideStrip = false;
        if (mode === 'horizontal' && elTabStripRow) {
          const rect = elTabStripRow.getBoundingClientRect();
          const dyBelow = moveEvent.clientY - rect.bottom;
          const dyAbove = rect.top - moveEvent.clientY;
          isOutsideStrip =
            dyBelow > 44 ||
            dyAbove > 36 ||
            moveEvent.clientX < -24 ||
            moveEvent.clientX > window.innerWidth + 24;
        } else if (mode === 'vertical' && elVerticalSidebar) {
          const rect = elVerticalSidebar.getBoundingClientRect();
          const dxRight = moveEvent.clientX - rect.right;
          const dxLeft = rect.left - moveEvent.clientX;
          isOutsideStrip =
            dxRight > 90 ||
            dxLeft > 40 ||
            moveEvent.clientY < -24 ||
            moveEvent.clientY > window.innerHeight + 24;
        }

        if (isOutsideStrip) {
          drag.detaching = true;
          if (elTabDragGhost) elTabDragGhost.classList.add('is-detaching');
          if (elTabDragGhostCue) {
            elTabDragGhostCue.textContent =
              (state.windowCount || 1) > 1 ? 'Drop on window or detach' : 'Detach to new window';
            elTabDragGhostCue.classList.remove('hidden');
          }
          return;
        }

        drag.detaching = false;
        if (elTabDragGhost) elTabDragGhost.classList.remove('is-detaching');
        if (elTabDragGhostCue) elTabDragGhostCue.classList.add('hidden');

        const containerEl = mode === 'horizontal' ? elHorizontalTabs : elVerticalTabs;
        const selector = mode === 'horizontal' ? '.h-tab' : '.v-tab';
        const siblings = Array.from(containerEl.querySelectorAll(selector));
        const count = siblings.length;
        if (count === 0) return;

        let insertSlot = count;
        for (let i = 0; i < count; i++) {
          const r = siblings[i].getBoundingClientRect();
          const mid = mode === 'horizontal' ? r.left + r.width / 2 : r.top + r.height / 2;
          const pos = mode === 'horizontal' ? moveEvent.clientX : moveEvent.clientY;
          if (pos < mid) {
            insertSlot = i;
            break;
          }
        }

        if (insertSlot < count) {
          if (insertSlot !== drag.startIndex && insertSlot !== drag.startIndex + 1) {
            siblings[insertSlot].classList.add('tab-drop-before');
          }
        } else if (drag.startIndex !== count - 1) {
          siblings[count - 1].classList.add('tab-drop-after');
        }

        const adjusted = insertSlot > drag.startIndex ? insertSlot - 1 : insertSlot;
        drag.targetIndex = Math.max(0, Math.min(count - 1, adjusted));
      };

      const finishDrag = (endEvent) => {
        if (!activeTabDrag || activeTabDrag !== drag) return;
        if (endEvent && endEvent.pointerId !== drag.pointerId) return;

        window.removeEventListener('pointermove', onPointerMove);
        window.removeEventListener('pointerup', finishDrag);
        window.removeEventListener('pointercancel', finishDrag);

        const wasStarted = drag.started;
        const wasDetaching = drag.detaching;
        const finalIndex = drag.targetIndex;
        const isCommit = endEvent && endEvent.type === 'pointerup';

        try {
          if (el.hasPointerCapture && el.hasPointerCapture(drag.pointerId)) {
            el.releasePointerCapture(drag.pointerId);
          }
        } catch {
          // ignore
        }

        document.body.classList.remove('is-dragging-tab');
        el.classList.remove('tab-dragging');
        clearTabDropIndicators();
        hideTabDragGhost();
        activeTabDrag = null;

        if (wasStarted) {
          suppressNextTabClick = true;
          setTimeout(() => {
            suppressNextTabClick = false;
          }, 120);

          if (isCommit && api) {
            if (wasDetaching && typeof api.dropTabAtScreenPoint === 'function') {
              api.dropTabAtScreenPoint(drag.tabId, endEvent.screenX, endEvent.screenY);
            } else if (!wasDetaching && finalIndex !== drag.startIndex && typeof api.reorderTab === 'function') {
              api.reorderTab(drag.tabId, finalIndex);
            }
          }
        }

        if (pendingTabRerender) {
          pendingTabRerender = false;
          renderHorizontalTabs();
          renderVerticalTabs();
        }
      };

      window.addEventListener('pointermove', onPointerMove);
      window.addEventListener('pointerup', finishDrag);
      window.addEventListener('pointercancel', finishDrag);
    });
  }

  function renderHorizontalTabs() {
    if (activeTabDrag && activeTabDrag.started) {
      pendingTabRerender = true;
      return;
    }
    const tabs = state.tabs || [];
    elHorizontalTabs.innerHTML = '';

    tabs.forEach((tab, index) => {
      const isActive = tab.id === state.activeTabId;
      const container = tab.container || 'default';
      const el = document.createElement('div');
      el.className = `h-tab${isActive ? ' active' : ''}${tab.hibernated ? ' hibernated' : ''}`;
      el.dataset.tabId = tab.id;
      el.setAttribute('role', 'tab');
      el.setAttribute('aria-selected', isActive ? 'true' : 'false');
      el.title = tab.title || formatDisplayUrl(tab) || 'New Tab';

      const leftIndicator = isTabLoading(tab)
        ? '<span class="tab-spinner" aria-hidden="true"></span>'
        : `<span class="c-dot c-${escapeHtml(container)}" title="${escapeHtml(CONTAINER_LABELS[container] || container)}"></span>`;

      el.innerHTML = `
        ${leftIndicator}
        <span class="tab-title">${escapeHtml(tab.title || formatDisplayUrl(tab) || 'New Tab')}</span>
        <button type="button" class="tab-close-btn" title="Close Tab" aria-label="Close Tab">
          <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"><path d="M3 3l6 6M9 3l-6 6"/></svg>
        </button>
      `;

      attachTabDragHandlers(el, tab, index, 'horizontal');

      el.addEventListener('click', (e) => {
        if (suppressNextTabClick) return;
        if (e.target.closest('.tab-close-btn')) return;
        if (cmdPaletteOpen) closeCommandPalette(true);
        api && api.switchTab(tab.id);
      });

      el.addEventListener('auxclick', (e) => {
        if (e.button === 1) {
          e.preventDefault();
          api && api.closeTab(tab.id);
        }
      });

      el.querySelector('.tab-close-btn').addEventListener('click', (e) => {
        e.stopPropagation();
        api && api.closeTab(tab.id);
      });

      elHorizontalTabs.appendChild(el);
    });
  }

  function renderVerticalTabs() {
    if (activeTabDrag && activeTabDrag.started) {
      pendingTabRerender = true;
      return;
    }
    const tabs = state.tabs || [];
    elSidebarTabCount.textContent = String(tabs.length);
    elVerticalTabs.innerHTML = '';

    tabs.forEach((tab, index) => {
      const isActive = tab.id === state.activeTabId;
      const container = tab.container || 'default';
      const host = formatDisplayUrl(tab) || 'New Tab';
      const el = document.createElement('div');
      el.className = `v-tab${isActive ? ' active' : ''}${tab.hibernated ? ' hibernated' : ''}`;
      el.dataset.tabId = tab.id;
      el.setAttribute('role', 'tab');
      el.setAttribute('aria-selected', isActive ? 'true' : 'false');

      const leftIndicator = isTabLoading(tab)
        ? '<span class="tab-spinner" aria-hidden="true"></span>'
        : `<span class="c-dot c-${escapeHtml(container)}" title="${escapeHtml(CONTAINER_LABELS[container] || container)}"></span>`;

      el.innerHTML = `
        ${leftIndicator}
        <div class="v-tab-info">
          <div class="v-tab-title">${escapeHtml(tab.title || host)}</div>
          <div class="v-tab-host">${tab.hibernated ? 'Hibernated · ' : ''}${escapeHtml(host)}</div>
        </div>
        <div class="v-tab-actions">
          <button type="button" class="v-tab-act v-hibernate-btn${tab.hibernated ? ' is-hibernated' : ''}" title="${tab.hibernated ? 'Tab Hibernated' : 'Hibernate Tab (Save RAM)'}" aria-label="Hibernate Tab">
            <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.45" stroke-linecap="round" stroke-linejoin="round"><path d="M12.6 9.8A5.1 5.1 0 0 1 6.2 3.4a5.2 5.2 0 1 0 6.4 6.4z"/></svg>
          </button>
          <button type="button" class="v-tab-act v-close-btn" title="Close Tab" aria-label="Close Tab">
            <svg viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"><path d="M3 3l6 6M9 3l-6 6"/></svg>
          </button>
        </div>
      `;

      attachTabDragHandlers(el, tab, index, 'vertical');

      el.addEventListener('click', (e) => {
        if (suppressNextTabClick) return;
        if (e.target.closest('.v-tab-act')) return;
        if (cmdPaletteOpen) closeCommandPalette(true);
        api && api.switchTab(tab.id);
      });

      el.querySelector('.v-hibernate-btn').addEventListener('click', (e) => {
        e.stopPropagation();
        api && api.hibernateTab(tab.id);
      });

      el.querySelector('.v-close-btn').addEventListener('click', (e) => {
        e.stopPropagation();
        api && api.closeTab(tab.id);
      });

      elVerticalTabs.appendChild(el);
    });
  }

  function renderOmniboxAndControls() {
    const tab = getActiveTab();
    if (!tab) return;

    elBtnBack.disabled = !tab.canGoBack;
    elBtnForward.disabled = !tab.canGoForward;
    const loading = isTabLoading(tab);
    elBtnReload.classList.toggle('is-loading', loading);
    elBtnReload.title = loading ? 'Stop Loading' : 'Reload (Ctrl+R)';
    elLoadingBar.classList.toggle('active', loading);

    // Borderless Protocol Indicator
    const proto = getTabProtocol(tab);
    elProtocolPill.className = `protocol-pill protocol-${proto}`;

    if (proto === 'wsp-pq') {
      elProtocolIcon.innerHTML = '';
      elProtocolLabel.textContent = 'WSP';
      elProtocolPill.title =
        tab.internalPage === 'search'
          ? 'WSP Search · Zero-Telemetry Local + Web Engine'
          : 'WSP/1 · Post-Quantum TLS 1.3 (X25519MLKEM768)';
    } else if (proto === 'https') {
      elProtocolIcon.innerHTML = HTTPS_LOCK_SVG;
      elProtocolLabel.textContent = '';
      elProtocolPill.title = 'Standard Web (HTTPS Fallback) — Click to inspect';
    } else if (proto === 'http') {
      elProtocolIcon.innerHTML = '';
      elProtocolLabel.textContent = 'HTTP';
      elProtocolPill.title = 'Unencrypted HTTP — Click to inspect';
    } else if (proto === 'local') {
      elProtocolIcon.innerHTML = '';
      elProtocolLabel.textContent = 'Local';
      elProtocolPill.title = 'Localhost Application — Click to inspect';
    } else {
      elProtocolIcon.innerHTML = '';
      elProtocolLabel.textContent = '';
      elProtocolPill.title = 'Connection Inspector';
    }

    // Inline Container Pill (shown cleanly only for non-default containers)
    const container = tab.container || 'default';
    if (container !== 'default') {
      elActiveContainerBadge.classList.remove('hidden');
      elActiveContainerBadge.innerHTML = `<span class="c-dot c-${escapeHtml(container)}"></span>${escapeHtml(CONTAINER_LABELS[container] || container)}`;
    } else {
      elActiveContainerBadge.classList.add('hidden');
    }

    // Omnibox value (don't overwrite while user is actively typing)
    if (!omniboxFocused) {
      elOmniboxInput.value = formatDisplayUrl(tab);
    }

    // Shield count
    const blocked = Number(tab.blockedCount || 0);
    elShieldBtn.classList.toggle('active-blocking', Boolean(state.adblockEnabled));
    elShieldBtn.classList.toggle('disabled-blocking', !state.adblockEnabled);
    elShieldBtn.classList.toggle('has-blocked', Boolean(state.adblockEnabled) && blocked > 0);
    if (state.adblockEnabled && blocked > 0) {
      elShieldCount.textContent = blocked > 99 ? '99+' : String(blocked);
      elShieldCount.classList.remove('hidden');
    } else {
      elShieldCount.classList.add('hidden');
    }
    elShieldBtn.title = state.adblockEnabled
      ? `Shield Active · ${blocked} blocked on this page (${state.totalBlocked || 0} total)`
      : 'Shield Paused — Click to inspect';
  }

  function renderDrawer() {
    const tab = getActiveTab();

    // Connection pane
    if (tab) {
      const host = formatDisplayUrl(tab) || 'New Tab';
      document.getElementById('insp-host').textContent = host;
      document.getElementById('insp-url').textContent =
        tab.internalPage === 'ntp' ? 'about:newtab' : (tab.displayUrl || tab.url || 'about:newtab');

      const proto = getTabProtocol(tab);
      const badge = document.getElementById('insp-proto-badge');
      const desc = document.getElementById('insp-proto-desc');

      if (proto === 'wsp-pq') {
        badge.className = 'proto-tag tag-emerald';
        if (tab.internalPage === 'search') {
          badge.textContent = 'WSP Search';
          desc.textContent = 'WSP Search — zero-telemetry local BM25 + live web engine with privacy-safe indexing.';
        } else {
          badge.textContent = 'WSP/1';
          desc.textContent = 'Post-Quantum WSP/1 transport with X25519MLKEM768 key exchange and per-frame integrity.';
        }
      } else if (proto === 'https') {
        badge.className = 'proto-tag tag-https';
        badge.textContent = 'HTTPS';
        desc.textContent = 'Standard Web (HTTPS Fallback) — origin does not advertise WSP/1 yet.';
      } else if (proto === 'http') {
        badge.className = 'proto-tag tag-http';
        badge.textContent = 'HTTP';
        desc.textContent = 'Unencrypted HTTP connection — origin does not use TLS or WSP/1.';
      } else if (proto === 'local') {
        badge.className = 'proto-tag tag-muted';
        badge.textContent = 'Local';
        desc.textContent = 'Localhost application running directly on this machine.';
      } else {
        badge.className = 'proto-tag tag-muted';
        badge.textContent = 'New Tab';
        desc.textContent = 'WSP Browser local start page.';
      }

      const container = tab.container || 'default';
      document.getElementById('insp-container').innerHTML =
        `<span class="c-dot c-${escapeHtml(container)}"></span> ${escapeHtml(CONTAINER_LABELS[container] || container)}`;

      const tabBlocked = Number(tab.blockedCount || 0);
      document.getElementById('insp-tab-blocked-sub').textContent =
        `${tabBlocked} ${tabBlocked === 1 ? 'request' : 'requests'} blocked on this page`;

      const listEl = document.getElementById('blocked-domains-list');
      const domains = Array.isArray(tab.blockedDomains) ? tab.blockedDomains : [];
      if (domains.length === 0) {
        listEl.innerHTML = `<div class="empty-note">${state.adblockEnabled ? 'No trackers detected on this page.' : 'Ad & tracker blocking is paused.'}</div>`;
      } else {
        listEl.innerHTML = domains.slice(0, 40).map((d) =>
          `<div class="domain-row"><span>${escapeHtml(d)}</span><span class="domain-tag">Blocked</span></div>`
        ).join('');
      }
    }

    document.getElementById('insp-total-blocked').textContent = Number(state.totalBlocked || 0).toLocaleString();
    elAdblockToggle.checked = Boolean(state.adblockEnabled);

    // WSP status & PQ diagnostics
    const enginePill = document.getElementById('wsp-engine-pill');
    const wspOnline = state.wspStatus && (state.wspStatus.running || state.wspStatus.online || state.wspStatus.ready || state.wspStatus.port);
    if (lastLivePq || wspOnline) {
      enginePill.className = 'proto-tag tag-emerald';
      enginePill.textContent = 'WSP/1 Active';
    } else {
      enginePill.className = 'proto-tag tag-muted';
      enginePill.textContent = 'Starting';
    }

    if (lastLivePq) {
      const liveTls = lastLivePq.live_browser_tls;
      document.getElementById('pq-kex').textContent =
        (liveTls && liveTls.key_exchange_group) || 'X25519MLKEM768';
      document.getElementById('pq-cipher').textContent =
        (liveTls && liveTls.cipher_suite) || 'TLS13_AES_256_GCM_SHA384';
      document.getElementById('pq-early-data').textContent =
        liveTls && liveTls.early_data_enabled ? 'Enabled' : 'Disabled (Replay Safe)';
    }

    // Appearance & Glass selectors
    document.querySelectorAll('[data-set-layout]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.setLayout === state.layout);
    });
    document.querySelectorAll('[data-set-theme]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.setTheme === state.theme);
    });
    document.querySelectorAll('[data-set-accent]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.setAccent === (state.accent || 'antigravity'));
    });
    document.querySelectorAll('[data-set-engine]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.setEngine === state.searchEngine);
    });

    renderBangsList();
  }

  function renderBangsList() {
    const rawList = Array.isArray(state.bangsList) && state.bangsList.length > 0
      ? state.bangsList
      : DEFAULT_BANGS;

    const normalized = rawList.slice(0, 9).map((item) => {
      if (typeof item === 'string') return { bang: item, name: item.replace(/^!/, '') };
      return {
        bang: item.tag || item.bang || item.trigger || item.key || '!g',
        name: item.name || item.label || item.description || '',
      };
    });

    elBangsGrid.innerHTML = normalized.map((b) => `
      <button type="button" class="bang-pill" data-bang="${escapeHtml(b.bang)}">
        <span class="bang-code">${escapeHtml(b.bang)}</span>
        <span class="bang-name">${escapeHtml(b.name)}</span>
      </button>
    `).join('');

    elBangsGrid.querySelectorAll('.bang-pill').forEach((btn) => {
      btn.addEventListener('click', () => {
        const bang = btn.dataset.bang;
        if (bang === '!bench' || bang === '!pq') {
          api && api.openInActiveTab(bang);
          setDrawerOpen(false);
        } else {
          elOmniboxInput.focus();
          elOmniboxInput.value = `${bang} `;
          elOmniboxInput.setSelectionRange(elOmniboxInput.value.length, elOmniboxInput.value.length);
        }
      });
    });
  }

  function applyState(nextState) {
    if (!nextState) return;
    state = Object.assign({}, state, nextState);

    const layout = state.layout || 'minimal';
    const theme = state.theme || 'dark';
    const accent = state.accent || 'antigravity';
    const tabsCount = (state.tabs || []).length;

    root.setAttribute('data-theme', theme);
    root.setAttribute('data-accent', accent);
    root.setAttribute('data-layout', layout);
    root.setAttribute('data-tabs', tabsCount > 1 ? 'multi' : 'single');
    root.setAttribute('data-maximized', state.isMaximized ? 'true' : 'false');

    if (typeof state.drawerWidth === 'number') {
      const shouldBeOpen = state.drawerWidth > 0;
      if (shouldBeOpen !== drawerOpen) {
        drawerOpen = shouldBeOpen;
        root.setAttribute('data-drawer', drawerOpen ? 'open' : 'closed');
        elSideDrawer.setAttribute('aria-hidden', drawerOpen ? 'false' : 'true');
        elDrawerToggleBtn.classList.toggle('active', drawerOpen);
      }
    }

    renderHorizontalTabs();
    renderVerticalTabs();
    renderOmniboxAndControls();
    renderDrawer();
    if (cmdPaletteOpen) {
      renderCommandPaletteResults();
    }
  }

  async function refreshLivePqDiagnostics() {
    if (!api || typeof api.fetchWspApi !== 'function') return;
    try {
      const raw = await api.fetchWspApi('/api/state');
      const res = raw && typeof raw === 'object' && 'data' in raw ? raw.data : raw;
      if (res && res.post_quantum) {
        lastLivePq = res.post_quantum;
        renderDrawer();
      }
    } catch {
      // Quiet fallback when engine is still starting
    }
  }

  // =========================================================
  // EVENT WIRING
  // =========================================================
  function bindEvents() {
    // Window controls (both strip & toolbar instances)
    document.querySelectorAll('[data-win]').forEach((btn) => {
      btn.addEventListener('click', () => {
        api && api.windowControl(btn.dataset.win);
      });
    });

    // Brand pip -> NTP
    const brandPip = document.getElementById('brand-pip');
    brandPip.addEventListener('click', () => {
      if (cmdPaletteOpen) closeCommandPalette(true);
      api && api.openInActiveTab('newtab');
    });
    brandPip.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        if (cmdPaletteOpen) closeCommandPalette(true);
        api && api.openInActiveTab('newtab');
      }
    });

    // Navigation
    elBtnBack.addEventListener('click', () => {
      const tab = getActiveTab();
      if (tab && api) api.goBack(tab.id);
    });

    elBtnForward.addEventListener('click', () => {
      const tab = getActiveTab();
      if (tab && api) api.goForward(tab.id);
    });

    elBtnReload.addEventListener('click', () => {
      const tab = getActiveTab();
      if (!tab || !api) return;
      if (isTabLoading(tab)) {
        api.stop(tab.id);
      } else {
        api.reload(tab.id);
      }
    });

    // Omnibox
    elOmniboxInput.addEventListener('focus', () => {
      if (cmdPaletteOpen) closeCommandPalette();
      omniboxFocused = true;
      const tab = getActiveTab();
      elOmniboxInput.value = formatEditableUrl(tab);
      requestAnimationFrame(() => elOmniboxInput.select());
    });

    elOmniboxInput.addEventListener('blur', () => {
      omniboxFocused = false;
      const tab = getActiveTab();
      elOmniboxInput.value = formatDisplayUrl(tab);
    });

    elOmniboxForm.addEventListener('submit', (e) => {
      e.preventDefault();
      const val = elOmniboxInput.value.trim();
      if (!val || !api) return;
      const tab = getActiveTab();
      if (tab) {
        api.navigate(tab.id, val);
      } else {
        api.openInActiveTab(val);
      }
      elOmniboxInput.blur();
    });

    // Protocol pill & Shield -> Connection Inspector
    elProtocolPill.addEventListener('click', () => toggleDrawer('connection'));
    elShieldBtn.addEventListener('click', () => toggleDrawer('connection'));

    // Command Palette button & backdrop/input wiring
    if (elCmdPaletteBtn) {
      elCmdPaletteBtn.addEventListener('click', () => toggleCommandPalette());
    }
    if (elCmdBackdrop) {
      elCmdBackdrop.addEventListener('click', (e) => {
        if (e.target === elCmdBackdrop) {
          closeCommandPalette();
        }
      });
    }
    if (elCmdModal) {
      elCmdModal.addEventListener('click', (e) => e.stopPropagation());
    }
    if (elCmdInput) {
      elCmdInput.addEventListener('input', () => {
        cmdSelectedIndex = 0;
        renderCommandPaletteResults();
      });
      elCmdInput.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowDown') {
          e.preventDefault();
          if (cmdItems.length > 0) {
            cmdSelectedIndex = (cmdSelectedIndex + 1) % cmdItems.length;
            syncCommandSelection();
          }
        } else if (e.key === 'ArrowUp') {
          e.preventDefault();
          if (cmdItems.length > 0) {
            cmdSelectedIndex = (cmdSelectedIndex - 1 + cmdItems.length) % cmdItems.length;
            syncCommandSelection();
          }
        } else if (e.key === 'Enter') {
          e.preventDefault();
          const chosen = cmdItems[cmdSelectedIndex] || cmdItems[0];
          if (chosen) {
            executeCommandItem(chosen);
          } else {
            const raw = elCmdInput.value.trim();
            closeCommandPalette();
            if (raw && api) api.openInActiveTab(raw);
          }
        } else if (e.key === 'Escape') {
          e.preventDefault();
          closeCommandPalette();
        }
      });
    }

    // New Tab buttons
    ['strip-new-tab-btn', 'toolbar-new-tab-btn', 'sidebar-new-tab-top', 'sidebar-new-tab-btn'].forEach((id) => {
      const btn = document.getElementById(id);
      if (btn) {
        btn.addEventListener('click', () => {
          if (cmdPaletteOpen) closeCommandPalette(true);
          api && api.newTab({});
        });
      }
    });

    // New Window button
    const btnNewWindow = document.getElementById('toolbar-new-window-btn');
    if (btnNewWindow) {
      btnNewWindow.addEventListener('click', () => {
        if (api && typeof api.newWindow === 'function') {
          api.newWindow({});
        }
      });
    }

    // Layout quick cycle button
    document.getElementById('layout-cycle-btn').addEventListener('click', () => {
      const order = ['minimal', 'classic', 'vertical'];
      const next = order[(order.indexOf(state.layout) + 1) % order.length];
      api && api.setLayout(next);
    });

    // Theme 1-click toggle button
    document.getElementById('theme-toggle-btn').addEventListener('click', () => {
      const next = state.theme === 'dark' ? 'light' : 'dark';
      api && api.setTheme(next);
    });

    // Drawer toggle & close
    elDrawerToggleBtn.addEventListener('click', () => toggleDrawer());
    document.getElementById('drawer-close-btn').addEventListener('click', () => setDrawerOpen(false));

    // Drawer tabs
    document.querySelectorAll('.drawer-tab').forEach((btn) => {
      btn.addEventListener('click', () => setDrawerOpen(true, btn.dataset.drawerTab));
    });

    // Adblock toggle
    elAdblockToggle.addEventListener('change', () => {
      api && api.setAdblockEnabled(elAdblockToggle.checked);
    });

    // Quick open Proof & Security
    document.getElementById('open-proof-btn').addEventListener('click', () => {
      api && api.openInActiveTab('benchmarks');
      setDrawerOpen(false);
    });
    document.getElementById('open-security-btn').addEventListener('click', () => {
      api && api.openInActiveTab('security');
      setDrawerOpen(false);
    });
    document.getElementById('open-arch-btn').addEventListener('click', () => {
      api && api.openInActiveTab('architecture');
      setDrawerOpen(false);
    });

    // Layout selector buttons
    document.querySelectorAll('[data-set-layout]').forEach((btn) => {
      btn.addEventListener('click', () => api && api.setLayout(btn.dataset.setLayout));
    });

    // Theme selector buttons
    document.querySelectorAll('[data-set-theme]').forEach((btn) => {
      btn.addEventListener('click', () => api && api.setTheme(btn.dataset.setTheme));
    });

    // Glass Tint / Accent selector buttons
    document.querySelectorAll('[data-set-accent]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const nextAccent = btn.dataset.setAccent;
        if (api && typeof api.setAccent === 'function') {
          api.setAccent(nextAccent);
        } else {
          applyState({ accent: nextAccent });
        }
      });
    });

    // Search engine selector buttons
    document.querySelectorAll('[data-set-engine]').forEach((btn) => {
      btn.addEventListener('click', () => api && api.setSearchEngine(btn.dataset.setEngine));
    });

    // New container tab buttons (sidebar + drawer)
    document.querySelectorAll('[data-new-container]').forEach((btn) => {
      btn.addEventListener('click', () => {
        if (cmdPaletteOpen) closeCommandPalette(true);
        api && api.newTab({ container: btn.dataset.newContainer });
      });
    });

    // Keyboard shortcuts
    window.addEventListener('keydown', (e) => {
      const ctrl = e.ctrlKey || e.metaKey;
      if (e.key === 'Escape') {
        if (cmdPaletteOpen) {
          e.preventDefault();
          closeCommandPalette();
          return;
        }
        if (omniboxFocused) {
          elOmniboxInput.blur();
        } else if (drawerOpen) {
          setDrawerOpen(false);
        }
        return;
      }

      // In preview mode (outside Electron), handle Ctrl+K directly
      if (ctrl && !e.altKey && !e.shiftKey && e.key.toLowerCase() === 'k') {
        if (!api || typeof api.onToggleCommandPalette !== 'function') {
          e.preventDefault();
          toggleCommandPalette();
        }
        return;
      }

      if (cmdPaletteOpen) return;

      if (ctrl && e.key.toLowerCase() === 'n') {
        e.preventDefault();
        if (api && typeof api.newWindow === 'function') {
          api.newWindow(e.shiftKey ? { container: 'pq-vault' } : {});
        }
      } else if (ctrl && e.key.toLowerCase() === 't') {
        e.preventDefault();
        api && api.newTab({});
      } else if (ctrl && e.key.toLowerCase() === 'w') {
        e.preventDefault();
        const tab = getActiveTab();
        if (tab && api) api.closeTab(tab.id);
      } else if ((ctrl && e.key.toLowerCase() === 'l') || (e.altKey && e.key.toLowerCase() === 'd')) {
        e.preventDefault();
        elOmniboxInput.focus();
        elOmniboxInput.select();
      } else if ((ctrl && e.key.toLowerCase() === 'r') || e.key === 'F5') {
        e.preventDefault();
        const tab = getActiveTab();
        if (tab && api) api.reload(tab.id);
      } else if (ctrl && e.key === 'Tab') {
        e.preventDefault();
        const tabs = state.tabs || [];
        if (tabs.length > 1 && api) {
          const idx = tabs.findIndex((t) => t.id === state.activeTabId);
          const dir = e.shiftKey ? -1 : 1;
          const nextIdx = (idx + dir + tabs.length) % tabs.length;
          api.switchTab(tabs[nextIdx].id);
        }
      }
    });
  }

  async function init() {
    bindEvents();
    if (!api) {
      // Preview fallback if opened outside Electron
      applyState({
        tabs: [{
          id: 'preview-1',
          url: 'about:newtab',
          displayHost: '',
          internalPage: 'ntp',
          title: 'New Tab',
          loading: false,
          canGoBack: false,
          canGoForward: false,
          security: { protocol: 'newtab' },
          hibernated: false,
          container: 'default',
          blockedCount: 0,
          blockedDomains: [],
        }],
        activeTabId: 'preview-1',
        accent: 'antigravity',
      });
      return;
    }

    if (typeof api.onStateUpdate === 'function') {
      api.onStateUpdate((next) => applyState(next));
    }
    if (typeof api.onFocusOmnibox === 'function') {
      api.onFocusOmnibox(() => {
        if (cmdPaletteOpen) closeCommandPalette();
        elOmniboxInput.focus();
        elOmniboxInput.select();
      });
    }
    if (typeof api.onToggleCommandPalette === 'function') {
      api.onToggleCommandPalette(() => {
        toggleCommandPalette();
      });
    }

    try {
      const initial = await api.getState();
      applyState(initial);
    } catch {
      // Ignore initial race
    }

    refreshLivePqDiagnostics();
  }

  init();
})();
