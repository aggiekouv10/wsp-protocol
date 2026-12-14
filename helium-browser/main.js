'use strict';

/**
 * WSP Browser — Electron 45 Chromium Main Process
 *
 * Clean-room multi-window, multi-view desktop browser using modern
 * Electron 45 `BaseWindow` + `WebContentsView` architecture (no deprecated `<webview>`
 * or `BrowserView`), zero-reload live cross-window tab transfer, request-level
 * ad/tracker blocking, local zero-telemetry `!bangs`, built-in WSP Search Engine,
 * isolated container sessions, tab hibernation, Liquid Glass overlays, and embedded
 * Post-Quantum WSP/1 Rust sidecar integration with full HTTPS backwards compatibility.
 */

const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { app, BaseWindow, WebContentsView, ipcMain, session, net } = require('electron');

const { AdBlockEngine } = require('./adblock');
const { BANGS_LIST, SEARCH_ENGINES, resolveInput, toDisplayUrl } = require('./bangs');
const { WspSidecarManager } = require('./wsp-sidecar');

let WspSearchEngineClass = null;
try {
  ({ WspSearchEngine: WspSearchEngineClass } = require('./search-engine'));
} catch {
  WspSearchEngineClass = null;
}

const IS_SMOKE_TEST = process.env.HELIUM_SMOKE_TEST === '1';

const UI_DIR = path.join(__dirname, 'ui');
const APP_ICON_PATH = path.join(
  UI_DIR,
  'assets',
  process.platform === 'win32' ? 'wsp.ico' : 'wsp-logo.png'
);
const CHROME_HTML = path.join(UI_DIR, 'chrome.html');
const INTERNAL_FILES = {
  ntp: path.join(UI_DIR, 'ntp.html'),
  proof: path.join(UI_DIR, 'proof.html'),
  security: path.join(UI_DIR, 'security.html'),
  architecture: path.join(UI_DIR, 'architecture.html'),
  search: path.join(UI_DIR, 'search.html'),
};
const INTERNAL_URLS = {
  ntp: pathToFileURL(INTERNAL_FILES.ntp).href,
  proof: pathToFileURL(INTERNAL_FILES.proof).href,
  security: pathToFileURL(INTERNAL_FILES.security).href,
  architecture: pathToFileURL(INTERNAL_FILES.architecture).href,
  search: pathToFileURL(INTERNAL_FILES.search).href,
};
const BUILTIN_FILE_URL_SET = new Set([
  pathToFileURL(CHROME_HTML).href.toLowerCase(),
  INTERNAL_URLS.ntp.toLowerCase(),
  INTERNAL_URLS.proof.toLowerCase(),
  INTERNAL_URLS.security.toLowerCase(),
  INTERNAL_URLS.architecture.toLowerCase(),
  INTERNAL_URLS.search.toLowerCase(),
]);

const CONTAINERS = {
  default: {
    id: 'default',
    name: 'Default',
    partition: 'persist:helium-default',
    color: '#6ea8fe',
    ephemeral: false,
    description: 'Standard persistent browsing container',
  },
  work: {
    id: 'work',
    name: 'Work',
    partition: 'persist:helium-work',
    color: '#34d399',
    ephemeral: false,
    description: 'Isolated cookies, storage & cache for work',
  },
  personal: {
    id: 'personal',
    name: 'Personal',
    partition: 'persist:helium-personal',
    color: '#f59e0b',
    ephemeral: false,
    description: 'Isolated cookies, storage & cache for personal sites',
  },
  'pq-vault': {
    id: 'pq-vault',
    name: 'PQ Vault',
    partition: 'helium-ephemeral-pq',
    color: '#a78bfa',
    ephemeral: true,
    description: 'Memory-only zero-disk ephemeral PQ container',
  },
};

const adblock = new AdBlockEngine();
const wspSidecar = new WspSidecarManager({
  isPackaged: app.isPackaged,
  resourcesPath: process.resourcesPath,
  repoRoot: path.resolve(__dirname, '..'),
  userDataDir: app.getPath('userData'),
});

// Pre-seed Chromium's strict SPKI allowlist for our live local PQ lab server ONLY
const preReadySpkiPin = wspSidecar.getPreReadySpkiPin();
if (preReadySpkiPin) {
  app.commandLine.appendSwitch('ignore-certificate-errors-spki-list', preReadySpkiPin);
}
if (IS_SMOKE_TEST) {
  app.commandLine.appendSwitch('disable-gpu-sandbox');
}

const VALID_ACCENTS = new Set(['antigravity', 'emerald', 'sapphire', 'frost']);

// Global preferences shared across all open browser windows
const globalState = {
  layout: 'minimal', // 'minimal' | 'classic' | 'vertical'
  theme: 'dark', // 'dark' | 'light'
  accent: 'antigravity', // 'antigravity' | 'emerald' | 'sapphire' | 'frost'
  searchEngine: 'wsp-search', // 'wsp-search' | 'ddg' | 'google' | 'brave' | 'kagi' | 'wsp'
};

// Multi-window registry: windowId -> winState
const windows = new Map();
let wspApiSession = null;
let searchEngine = null;
let nextWinSeq = 1;
let nextTabSeq = 1;
const configuredSessions = new WeakSet();

function ensureSearchEngine() {
  if (searchEngine) return searchEngine;
  if (!WspSearchEngineClass) {
    try {
      ({ WspSearchEngine: WspSearchEngineClass } = require('./search-engine'));
    } catch {
      WspSearchEngineClass = null;
    }
  }
  if (!WspSearchEngineClass) return null;
  searchEngine = new WspSearchEngineClass({
    userDataDir: app.getPath('userData'),
    fetchFn: (url, init) => net.fetch(url, init),
    getWspStatus: () => wspSidecar.getStatus(),
  });
  return searchEngine;
}

function getContainerSpec(containerId) {
  return CONTAINERS[containerId] || CONTAINERS.default;
}

function getWspOrigin() {
  return (wspSidecar.browserTlsUrl || 'https://127.0.0.1:8446').replace(/\/+$/, '');
}

function isBuiltInPageUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== 'string') return false;
  const normalized = rawUrl.split('#')[0].split('?')[0].toLowerCase();
  return BUILTIN_FILE_URL_SET.has(normalized);
}

function getFirstWindow() {
  for (const ws of windows.values()) {
    if (ws && ws.win && !ws.win.isDestroyed()) {
      return ws;
    }
  }
  return null;
}

function getFocusedWindow() {
  for (const ws of windows.values()) {
    if (ws && ws.win && !ws.win.isDestroyed() && ws.win.isFocused()) {
      return ws;
    }
  }
  return getFirstWindow();
}

function getWindowForSender(sender) {
  if (sender && !sender.isDestroyed()) {
    const senderId = sender.id;
    for (const ws of windows.values()) {
      if (!ws || !ws.win || ws.win.isDestroyed()) continue;
      if (ws.chromeView && !ws.chromeView.webContents.isDestroyed() && ws.chromeView.webContents.id === senderId) {
        return ws;
      }
      if (ws.tabs.some((t) => t.webContentsId === senderId)) {
        return ws;
      }
    }
  }
  return getFocusedWindow();
}

function findTabById(tabId) {
  if (!tabId) return null;
  for (const ws of windows.values()) {
    const idx = ws.tabs.findIndex((t) => t.id === tabId);
    if (idx !== -1) {
      return { winState: ws, tab: ws.tabs[idx], index: idx };
    }
  }
  return null;
}

function findTabByWebContentsId(webContentsId) {
  if (typeof webContentsId !== 'number') return null;
  for (const ws of windows.values()) {
    const tab = ws.tabs.find((t) => t.webContentsId === webContentsId);
    if (tab) {
      return { winState: ws, tab };
    }
  }
  return null;
}

function isTrustedIpcSender(sender) {
  if (!sender || sender.isDestroyed()) return false;
  for (const ws of windows.values()) {
    if (ws.chromeView && !ws.chromeView.webContents.isDestroyed() && sender.id === ws.chromeView.webContents.id) {
      return true;
    }
  }
  return isBuiltInPageUrl(sender.getURL());
}

/**
 * Strictly pins TLS exceptions to ONLY `127.0.0.1:<tlsPort>` matching our live
 * local WSP Rust server's SPKI SHA-256 fingerprint. All public internet sites
 * remain under Chromium's full strict WebPKI verification (`-3`).
 */
function configureSessionPrivacyAndPinning(ses) {
  if (!ses || configuredSessions.has(ses)) {
    return ses;
  }
  configuredSessions.add(ses);

  // 1. Strict local-only SPKI certificate pinning
  ses.setCertificateVerifyProc((request, callback) => {
    const { hostname, certificate } = request;
    if (
      (hostname === '127.0.0.1' || hostname === 'localhost') &&
      certificate &&
      certificate.data &&
      wspSidecar.verifyCertPin(hostname, null, certificate.data)
    ) {
      callback(0); // OK — exact SPKI match for our local PQ WSP server
      return;
    }
    callback(-3); // Default Chromium strict WebPKI verification
  });

  // 2. Request-level ad & tracker blocking
  adblock.attachToSession(ses, (webContentsId) => {
    const found = findTabByWebContentsId(webContentsId);
    if (found) {
      const stats = adblock.getTabStats(webContentsId);
      found.tab.blockedCount = stats.blockedCount;
      found.tab.blockedDomains = stats.blockedDomains;
      scheduleBroadcastState(found.winState);
    } else {
      scheduleBroadcastState();
    }
  });

  // 3. Privacy-first permission defaults (deny unsolicited background tracking prompts)
  ses.setPermissionRequestHandler((webContents, permission, callback) => {
    const allowedByDefault = new Set(['clipboard-read', 'clipboard-sanitized-write', 'fullscreen', 'media']);
    if (allowedByDefault.has(permission)) {
      callback(true);
      return;
    }
    if (isBuiltInPageUrl(webContents.getURL())) {
      callback(true);
      return;
    }
    callback(false);
  });

  return ses;
}

function getSessionForContainer(containerId) {
  const spec = getContainerSpec(containerId);
  const ses = session.fromPartition(spec.partition);
  return configureSessionPrivacyAndPinning(ses);
}

/**
 * Computes the exact content viewport rectangle for the active tab's `WebContentsView`
 * so `chrome.html` top bar, vertical sidebar, and right-hand slide-out drawer NEVER
 * overlap or clip behind native Chromium child views.
 */
function computeContentBounds(winState) {
  if (!winState || !winState.win || winState.win.isDestroyed()) {
    return { x: 0, y: 52, width: 1440, height: 888 };
  }
  const { width, height } = winState.win.getContentBounds();
  let top = 88;
  let left = 0;

  if (globalState.layout === 'minimal') {
    top = winState.tabs.length <= 1 ? 52 : 88;
    left = 0;
  } else if (globalState.layout === 'classic') {
    top = 88;
    left = 0;
  } else if (globalState.layout === 'vertical') {
    top = 52;
    left = 236;
  }

  const maxDrawer = Math.max(0, width - left - 240);
  const right = Math.max(0, Math.min(Number(winState.drawerWidth) || 0, maxDrawer));

  return {
    x: left,
    y: top,
    width: Math.max(0, width - left - right),
    height: Math.max(0, height - top),
  };
}

function updateLayoutBounds(winState) {
  if (!winState) {
    for (const ws of windows.values()) {
      updateLayoutBounds(ws);
    }
    return;
  }
  if (!winState.win || winState.win.isDestroyed()) return;
  const { width, height } = winState.win.getContentBounds();

  if (winState.chromeView) {
    winState.chromeView.setBounds({ x: 0, y: 0, width, height });
  }
  if (winState.attachedContentView) {
    winState.attachedContentView.setBounds(computeContentBounds(winState));
  }
}

function detectInternalPage(rawUrl) {
  if (!rawUrl) return null;
  const normalized = rawUrl.split('#')[0].split('?')[0].toLowerCase();
  if (normalized === INTERNAL_URLS.ntp.toLowerCase()) return 'ntp';
  if (normalized === INTERNAL_URLS.proof.toLowerCase()) return 'proof';
  if (normalized === INTERNAL_URLS.security.toLowerCase()) return 'security';
  if (normalized === INTERNAL_URLS.architecture.toLowerCase()) return 'architecture';
  if (normalized === INTERNAL_URLS.search.toLowerCase()) return 'search';
  return null;
}

function classifyUrlSecurity(rawUrl, internalPage) {
  const pageKind = internalPage || detectInternalPage(rawUrl);
  if (pageKind === 'search') {
    const liveTls = wspSidecar.pqTls && wspSidecar.pqTls.live_browser_tls;
    return {
      isWsp: true,
      isSecure: true,
      security: {
        protocol: 'wsp-pq',
        label: 'WSP Search · Zero-Telemetry Local + Web Engine',
        pq: true,
        keyExchange: (liveTls && liveTls.key_exchange_group) || 'X25519MLKEM768',
        cipher: (liveTls && liveTls.cipher_suite) || 'TLS13_AES_256_GCM_SHA384',
        spkiPin: wspSidecar.spkiPin,
      },
    };
  }
  if (pageKind === 'proof' || pageKind === 'security' || pageKind === 'architecture') {
    const liveTls = wspSidecar.pqTls && wspSidecar.pqTls.live_browser_tls;
    return {
      isWsp: true,
      isSecure: true,
      security: {
        protocol: 'wsp-pq',
        label: 'WSP/1 · Post-Quantum TLS 1.3',
        pq: true,
        keyExchange: (liveTls && liveTls.key_exchange_group) || 'X25519MLKEM768',
        cipher: (liveTls && liveTls.cipher_suite) || 'TLS13_AES_256_GCM_SHA384',
        spkiPin: wspSidecar.spkiPin,
      },
    };
  }
  if (pageKind === 'ntp' || isBuiltInPageUrl(rawUrl)) {
    return {
      isWsp: false,
      isSecure: true,
      security: {
        protocol: 'newtab',
        label: 'WSP Browser',
        pq: false,
        keyExchange: null,
        cipher: null,
      },
    };
  }

  try {
    const parsed = new URL(rawUrl);
    if (parsed.origin === getWspOrigin()) {
      const liveTls = wspSidecar.pqTls && wspSidecar.pqTls.live_browser_tls;
      return {
        isWsp: true,
        isSecure: true,
        security: {
          protocol: 'wsp-pq',
          label: 'WSP/1 · Post-Quantum TLS 1.3',
          pq: true,
          keyExchange: (liveTls && liveTls.key_exchange_group) || 'X25519MLKEM768',
          cipher: (liveTls && liveTls.cipher_suite) || 'TLS13_AES_256_GCM_SHA384',
          spkiPin: wspSidecar.spkiPin,
        },
      };
    }

    const isLocalHost =
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === 'localhost' ||
      parsed.hostname === '::1';

    if (isLocalHost) {
      return {
        isWsp: false,
        isSecure: parsed.protocol === 'https:',
        security: {
          protocol: 'local',
          label: 'Localhost Application',
          pq: false,
          keyExchange: null,
          cipher: null,
        },
      };
    }

    if (parsed.protocol === 'https:') {
      return {
        isWsp: false,
        isSecure: true,
        security: {
          protocol: 'https',
          label: 'Standard Web (HTTPS Fallback)',
          pq: false,
          keyExchange: 'TLS 1.3',
          cipher: null,
        },
      };
    }

    return {
      isWsp: false,
      isSecure: false,
      security: {
        protocol: parsed.protocol.replace(':', ''),
        label: 'Unencrypted HTTP',
        pq: false,
        keyExchange: null,
        cipher: null,
      },
    };
  } catch {
    return {
      isWsp: false,
      isSecure: false,
      security: {
        protocol: 'unknown',
        label: 'Unknown',
        pq: false,
        keyExchange: null,
        cipher: null,
      },
    };
  }
}

function defaultTitleFor(internalPage, rawUrl) {
  if (internalPage === 'ntp') return 'New Tab';
  if (internalPage === 'architecture') return 'Architecture & SDK';
  if (internalPage === 'proof') return 'WSP Benchmarks & Proof';
  if (internalPage === 'security') return 'Post-Quantum Security';
  if (internalPage === 'search') {
    try {
      const q = (new URL(rawUrl).searchParams.get('q') || '').trim();
      return q ? `${q} · WSP Search` : 'WSP Search';
    } catch {
      return 'WSP Search';
    }
  }
  try {
    const parsed = new URL(rawUrl);
    if (parsed.origin === getWspOrigin()) return 'WSP/1 PQ Local';
    return parsed.hostname || rawUrl;
  } catch {
    return rawUrl || 'New Tab';
  }
}

function serializeTab(tab) {
  const containerSpec = getContainerSpec(tab.container);
  return {
    id: tab.id,
    windowId: tab.windowId,
    title: tab.title,
    url: tab.url,
    displayUrl: tab.displayUrl,
    internalPage: tab.internalPage,
    favicon: tab.favicon,
    container: containerSpec.id,
    containerName: containerSpec.name,
    containerColor: containerSpec.color,
    ephemeral: containerSpec.ephemeral,
    isLoading: tab.isLoading,
    canGoBack: tab.canGoBack,
    canGoForward: tab.canGoForward,
    hibernated: tab.hibernated,
    isWsp: tab.isWsp,
    isSecure: tab.isSecure,
    security: tab.security,
    blockedCount: tab.blockedCount,
    blockedDomains: tab.blockedDomains,
  };
}

function getSerializedState(winState) {
  const ws = winState || getFocusedWindow();
  if (!ws) {
    return {
      windowId: null,
      windowCount: windows.size,
      tabs: [],
      activeTabId: null,
      layout: globalState.layout,
      theme: globalState.theme,
      accent: globalState.accent,
      searchEngine: globalState.searchEngine,
      adblockEnabled: adblock.isEnabled(),
      totalBlocked: adblock.totalBlocked,
      drawerWidth: 0,
      overlayActive: false,
      containers: Object.values(CONTAINERS),
      searchEngines: Object.values(SEARCH_ENGINES).map((e) => ({ id: e.id, name: e.name })),
      wspStatus: wspSidecar.getStatus(),
      isMaximized: false,
      bangsList: BANGS_LIST,
    };
  }
  return {
    windowId: ws.id,
    windowCount: windows.size,
    tabs: ws.tabs.map(serializeTab),
    activeTabId: ws.activeTabId,
    layout: globalState.layout,
    theme: globalState.theme,
    accent: globalState.accent,
    searchEngine: globalState.searchEngine,
    adblockEnabled: adblock.isEnabled(),
    totalBlocked: adblock.totalBlocked,
    drawerWidth: ws.drawerWidth,
    overlayActive: Boolean(ws.overlayActive),
    containers: Object.values(CONTAINERS),
    searchEngines: Object.values(SEARCH_ENGINES).map((e) => ({ id: e.id, name: e.name })),
    wspStatus: wspSidecar.getStatus(),
    isMaximized: ws.isMaximized,
    bangsList: BANGS_LIST,
  };
}

function broadcastStateNow(winState) {
  if (!winState) {
    for (const ws of windows.values()) {
      broadcastStateNow(ws);
    }
    return;
  }
  if (winState.broadcastTimer) {
    clearTimeout(winState.broadcastTimer);
    winState.broadcastTimer = null;
  }
  if (!winState.win || winState.win.isDestroyed()) return;

  const payload = getSerializedState(winState);

  if (winState.chromeView && !winState.chromeView.webContents.isDestroyed()) {
    winState.chromeView.webContents.send('helium:state-update', payload);
  }

  for (const tab of winState.tabs) {
    if (tab.view && !tab.view.webContents.isDestroyed()) {
      const currentUrl = tab.view.webContents.getURL();
      if (isBuiltInPageUrl(currentUrl)) {
        tab.view.webContents.send('helium:state-update', payload);
      }
    }
  }
}

function scheduleBroadcastState(winState) {
  if (!winState) {
    for (const ws of windows.values()) {
      scheduleBroadcastState(ws);
    }
    return;
  }
  if (winState.broadcastTimer) return;
  winState.broadcastTimer = setTimeout(() => broadcastStateNow(winState), 50);
}

function handleKeyboardShortcut(winState, event, input) {
  if (input.type !== 'keyDown') return;
  const ws = (winState && winState.win && !winState.win.isDestroyed()) ? winState : getFocusedWindow();
  if (!ws) return;

  const mod = process.platform === 'darwin' ? input.meta : input.control;
  const key = (input.key || '').toLowerCase();

  if (mod && !input.alt && !input.shift && key === 'n') {
    event.preventDefault();
    createBrowserWindow({ openInitialTab: true });
    return;
  }
  if (mod && !input.alt && input.shift && key === 'n') {
    event.preventDefault();
    createBrowserWindow({ openInitialTab: true, initialContainer: 'pq-vault' });
    return;
  }
  if (mod && !input.alt && !input.shift && key === 't') {
    event.preventDefault();
    createTab(ws, { url: '', activate: true });
    return;
  }
  if (mod && !input.alt && !input.shift && key === 'w') {
    event.preventDefault();
    if (ws.activeTabId) closeTab(ws.activeTabId);
    return;
  }
  if (mod && !input.alt && !input.shift && key === 'k') {
    event.preventDefault();
    if (ws.chromeView && !ws.chromeView.webContents.isDestroyed()) {
      ws.chromeView.webContents.focus();
      ws.chromeView.webContents.send('helium:toggle-command-palette');
    }
    return;
  }
  if (mod && !input.alt && !input.shift && key === 'l') {
    event.preventDefault();
    if (ws.chromeView && !ws.chromeView.webContents.isDestroyed()) {
      ws.chromeView.webContents.focus();
      ws.chromeView.webContents.send('helium:focus-omnibox');
    }
    return;
  }
  if ((mod && !input.alt && key === 'r') || key === 'f5') {
    event.preventDefault();
    reloadTab(ws.activeTabId, ws);
    return;
  }
  if (
    (input.alt && !mod && key === 'arrowleft') ||
    (process.platform === 'darwin' && mod && !input.alt && !input.shift && (key === '[' || key === 'arrowleft'))
  ) {
    event.preventDefault();
    goBackTab(ws.activeTabId, ws);
    return;
  }
  if (
    (input.alt && !mod && key === 'arrowright') ||
    (process.platform === 'darwin' && mod && !input.alt && !input.shift && (key === ']' || key === 'arrowright'))
  ) {
    event.preventDefault();
    goForwardTab(ws.activeTabId, ws);
    return;
  }
  if (mod && key === 'tab' && ws.tabs.length > 1) {
    event.preventDefault();
    const idx = ws.tabs.findIndex((t) => t.id === ws.activeTabId);
    if (idx !== -1) {
      const delta = input.shift ? -1 : 1;
      const nextIdx = (idx + delta + ws.tabs.length) % ws.tabs.length;
      switchTab(ws.tabs[nextIdx].id);
    }
    return;
  }
  if (mod && !input.alt && !input.shift && /^[1-9]$/.test(key)) {
    const idx = key === '9' ? ws.tabs.length - 1 : Number(key) - 1;
    if (ws.tabs[idx]) {
      event.preventDefault();
      switchTab(ws.tabs[idx].id);
    }
    return;
  }
  if ((mod && input.shift && key === 'i') || key === 'f12') {
    event.preventDefault();
    const active = ws.tabs.find((t) => t.id === ws.activeTabId);
    if (active && active.view && !active.view.webContents.isDestroyed()) {
      active.view.webContents.toggleDevTools();
    }
  }
}

function safeLoadUrl(webContents, targetUrl, fallbackTitle) {
  if (!webContents || webContents.isDestroyed()) return Promise.resolve();

  // If a built-in local HTML file does not exist yet on disk, render a clean placeholder
  if (targetUrl.startsWith('file://')) {
    const internalPage = detectInternalPage(targetUrl);
    if (internalPage && !fs.existsSync(INTERNAL_FILES[internalPage])) {
      const html = `<!doctype html><html><head><meta charset="utf-8"><title>${fallbackTitle || 'WSP'}</title><style>body{background:#070910;color:#e5e7eb;font-family:system-ui,sans-serif;display:grid;place-items:center;height:100vh;margin:0}</style></head><body><div><h2>WSP Browser</h2><p>Built-in page (${internalPage}) ready.</p></div></body></html>`;
      return webContents.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(html)}`).catch(() => {});
    }
  }

  return webContents.loadURL(targetUrl).catch((err) => {
    // ERR_ABORTED (-3) is normal on rapid redirects or user-cancelled loads
    if (err && err.code === 'ERR_ABORTED') return;
  });
}

function getOwningWindowForTab(tab) {
  if (tab && tab.windowId && windows.has(tab.windowId)) {
    return windows.get(tab.windowId);
  }
  const found = tab ? findTabById(tab.id) : null;
  return found ? found.winState : getFocusedWindow();
}

function attachTabViewEvents(tab) {
  const wc = tab.view.webContents;
  tab.webContentsId = wc.id;

  const syncNavHistory = () => {
    if (wc.isDestroyed()) return;
    tab.canGoBack = wc.navigationHistory ? wc.navigationHistory.canGoBack() : wc.canGoBack();
    tab.canGoForward = wc.navigationHistory ? wc.navigationHistory.canGoForward() : wc.canGoForward();
  };

  const syncUrlState = (loadedUrl) => {
    if (!loadedUrl) return;
    tab.url = loadedUrl;
    tab.internalPage = detectInternalPage(loadedUrl);
    tab.displayUrl = toDisplayUrl(loadedUrl, {
      wspOrigin: getWspOrigin(),
      internalUrls: INTERNAL_URLS,
    });
    const sec = classifyUrlSecurity(loadedUrl, tab.internalPage);
    tab.isWsp = sec.isWsp;
    tab.isSecure = sec.isSecure;
    tab.security = sec.security;
    if (!tab.title || tab.title === 'Loading...') {
      tab.title = defaultTitleFor(tab.internalPage, loadedUrl);
    }
    syncNavHistory();
    scheduleBroadcastState(getOwningWindowForTab(tab));
  };

  wc.on('did-start-navigation', (_event, url, isInPlace, isMainFrame) => {
    if (isMainFrame && !isInPlace) {
      adblock.resetTab(wc.id);
      tab.blockedCount = 0;
      tab.blockedDomains = [];
      tab.favicon = '';
      syncUrlState(url);
    }
  });

  wc.on('did-start-loading', () => {
    tab.isLoading = true;
    scheduleBroadcastState(getOwningWindowForTab(tab));
  });

  wc.on('did-stop-loading', () => {
    tab.isLoading = false;
    syncNavHistory();
    scheduleBroadcastState(getOwningWindowForTab(tab));

    // Privacy-safe automatic local search indexing (NEVER index ephemeral PQ Vault or internal pages)
    if (
      tab.container !== 'pq-vault' &&
      !tab.internalPage &&
      tab.url &&
      /^https?:\/\//i.test(tab.url) &&
      !wc.isDestroyed()
    ) {
      const eng = ensureSearchEngine();
      if (eng && typeof eng.indexPage === 'function') {
        const snapshotUrl = tab.url;
        const snapshotTitle = tab.title;
        const snapshotIsWsp = Boolean(tab.isWsp);
        wc.executeJavaScript(
          `(() => {
            try {
              const title = document.title || '';
              const meta = document.querySelector('meta[name="description"]');
              const snippet = (meta && meta.getAttribute('content')) || '';
              const headings = Array.from(document.querySelectorAll('h1, h2'))
                .slice(0, 5)
                .map((el) => (el.innerText || el.textContent || '').trim())
                .filter(Boolean);
              const text = ((document.body && document.body.innerText) || '').replace(/\\s+/g, ' ').trim().slice(0, 1500);
              return { title, snippet, headings, text };
            } catch {
              return null;
            }
          })()`,
          true
        )
          .then((extracted) => {
            if (!extracted) return;
            try {
              eng.indexPage({
                url: snapshotUrl,
                title: extracted.title || snapshotTitle || '',
                snippet: extracted.snippet || (extracted.text || '').slice(0, 220),
                text: extracted.text || '',
                headings: extracted.headings || [],
                isWsp: snapshotIsWsp,
              });
            } catch {
              // Non-fatal indexing failure
            }
          })
          .catch(() => {});
      }
    }
  });

  wc.on('did-navigate', (_event, url) => {
    syncUrlState(url);
  });

  wc.on('did-navigate-in-page', (_event, url, isMainFrame) => {
    if (isMainFrame) {
      syncUrlState(url);
    }
  });

  wc.on('page-title-updated', (_event, title) => {
    if (title) {
      tab.title = title;
      scheduleBroadcastState(getOwningWindowForTab(tab));
    }
  });

  wc.on('page-favicon-updated', (_event, favicons) => {
    if (Array.isArray(favicons) && favicons.length > 0) {
      tab.favicon = favicons[0];
      scheduleBroadcastState(getOwningWindowForTab(tab));
    }
  });

  wc.on('did-fail-load', (_event, errorCode, errorDescription, _validatedURL, isMainFrame) => {
    if (!isMainFrame || errorCode === -3) return; // ignore subframes and ERR_ABORTED
    tab.isLoading = false;
    tab.title = `Unable to load (${errorDescription || errorCode})`;
    scheduleBroadcastState(getOwningWindowForTab(tab));
  });

  // Open target="_blank" links cleanly in a new tab in the same window & isolated container
  wc.setWindowOpenHandler(({ url }) => {
    if (url && /^https?:\/\//i.test(url)) {
      const ws = getOwningWindowForTab(tab);
      if (ws) {
        createTab(ws, { url, container: tab.container, activate: true });
      }
    }
    return { action: 'deny' };
  });

  wc.on('before-input-event', (event, input) => {
    handleKeyboardShortcut(getOwningWindowForTab(tab), event, input);
  });
}

function createTabView(tab) {
  if (tab.view && !tab.view.webContents.isDestroyed()) {
    return tab.view;
  }

  const containerSession = getSessionForContainer(tab.container);
  const view = new WebContentsView({
    webPreferences: {
      session: containerSession,
      preload: path.join(__dirname, 'preload-page.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: true,
    },
  });

  view.setBackgroundColor(globalState.theme === 'light' ? '#eef2f8' : '#070910');
  tab.view = view;
  tab.hibernated = false;
  attachTabViewEvents(tab);
  return view;
}

function setOverlayActive(winState, active) {
  if (!winState || !winState.win || winState.win.isDestroyed()) return false;
  const next = Boolean(active);
  winState.overlayActive = next;

  if (next) {
    if (winState.attachedContentView) {
      try {
        winState.win.contentView.removeChildView(winState.attachedContentView);
      } catch {
        // ignore if already detached
      }
      winState.attachedContentView = null;
    }
    if (winState.chromeView && !winState.chromeView.webContents.isDestroyed()) {
      winState.chromeView.webContents.focus();
    }
  } else {
    const activeTab = winState.tabs.find((t) => t.id === winState.activeTabId) || winState.tabs[0] || null;
    attachActiveTabView(winState, activeTab);
  }

  updateLayoutBounds(winState);
  return winState.overlayActive;
}

function setAccent(accent) {
  if (VALID_ACCENTS.has(accent)) {
    globalState.accent = accent;
    broadcastStateNow();
  }
  return globalState.accent;
}

function attachActiveTabView(winState, tab) {
  if (!winState || !winState.win || winState.win.isDestroyed()) return;

  if (winState.attachedContentView) {
    try {
      winState.win.contentView.removeChildView(winState.attachedContentView);
    } catch {
      // ignore if already detached
    }
    winState.attachedContentView = null;
  }

  if (winState.overlayActive || !tab || tab.hibernated) {
    updateLayoutBounds(winState);
    return;
  }

  if (!tab.view || tab.view.webContents.isDestroyed()) {
    createTabView(tab);
    safeLoadUrl(tab.view.webContents, tab.url, tab.title);
  }

  winState.attachedContentView = tab.view;
  winState.win.contentView.addChildView(winState.attachedContentView);
  updateLayoutBounds(winState);
}

function createTab(winState, opts = {}) {
  const ws = winState || getFocusedWindow();
  if (!ws || !ws.win || ws.win.isDestroyed()) return null;

  const containerSpec = getContainerSpec(opts.container);
  const resolved = resolveInput(opts.url !== undefined ? opts.url : '', {
    searchEngine: globalState.searchEngine,
    wspOrigin: getWspOrigin(),
    internalUrls: INTERNAL_URLS,
  });

  const sec = classifyUrlSecurity(resolved.url, resolved.internalPage);
  const tab = {
    id: `tab-${nextTabSeq++}`,
    windowId: ws.id,
    title: defaultTitleFor(resolved.internalPage, resolved.url),
    url: resolved.url,
    displayUrl: resolved.displayUrl,
    internalPage: resolved.internalPage || null,
    favicon: '',
    container: containerSpec.id,
    isLoading: false,
    canGoBack: false,
    canGoForward: false,
    hibernated: false,
    isWsp: sec.isWsp,
    isSecure: sec.isSecure,
    security: sec.security,
    blockedCount: 0,
    blockedDomains: [],
    view: null,
    webContentsId: null,
  };

  ws.tabs.push(tab);

  const shouldActivate = opts.activate !== false || !ws.activeTabId;
  if (shouldActivate) {
    ws.overlayActive = false;
    ws.activeTabId = tab.id;
    createTabView(tab);
    attachActiveTabView(ws, tab);
    safeLoadUrl(tab.view.webContents, tab.url, tab.title);
  } else {
    createTabView(tab);
    safeLoadUrl(tab.view.webContents, tab.url, tab.title);
  }

  // Minimal layout switches top height from 52 -> 88 when crossing 1 -> 2 tabs
  updateLayoutBounds(ws);
  broadcastStateNow(ws);
  return serializeTab(tab);
}

function switchTab(tabId) {
  const found = findTabById(tabId);
  if (!found) return null;
  const { winState, tab } = found;

  winState.overlayActive = false;
  winState.activeTabId = tab.id;
  if (tab.hibernated || !tab.view || tab.view.webContents.isDestroyed()) {
    tab.hibernated = false;
    createTabView(tab);
    attachActiveTabView(winState, tab);
    safeLoadUrl(tab.view.webContents, tab.url, tab.title);
  } else {
    attachActiveTabView(winState, tab);
  }

  broadcastStateNow(winState);
  return serializeTab(tab);
}

function destroyTabView(winState, tab) {
  if (!tab || !tab.view) return;
  const view = tab.view;
  if (winState && winState.attachedContentView === view && winState.win && !winState.win.isDestroyed()) {
    try {
      winState.win.contentView.removeChildView(view);
    } catch {
      // ignore
    }
    winState.attachedContentView = null;
  }
  if (typeof tab.webContentsId === 'number') {
    adblock.removeTab(tab.webContentsId);
  }
  try {
    if (!view.webContents.isDestroyed()) {
      view.webContents.close();
    }
  } catch {
    // ignore
  }
  tab.view = null;
  tab.webContentsId = null;
  tab.isLoading = false;
}

function closeTab(tabId) {
  const found = findTabById(tabId);
  if (!found) return false;
  const { winState, index } = found;

  const [removed] = winState.tabs.splice(index, 1);
  destroyTabView(winState, removed);

  if (winState.tabs.length === 0) {
    winState.activeTabId = null;
    if (windows.size > 1 && winState.win && !winState.win.isDestroyed()) {
      winState.win.close();
    } else {
      createTab(winState, { url: '', activate: true });
    }
    return true;
  }

  if (winState.activeTabId === removed.id) {
    const nextTab = winState.tabs[Math.min(index, winState.tabs.length - 1)];
    switchTab(nextTab.id);
  } else {
    // Update bounds in case minimal layout dropped from 2 tabs -> 1 tab
    updateLayoutBounds(winState);
    broadcastStateNow(winState);
  }
  return true;
}

function hibernateTab(tabId) {
  const found = findTabById(tabId);
  if (!found) return null;
  const { winState, tab } = found;

  const wasActive = winState.activeTabId === tab.id;
  destroyTabView(winState, tab);
  tab.hibernated = true;

  if (wasActive) {
    const otherAwake = winState.tabs.find((t) => t.id !== tab.id && !t.hibernated);
    if (otherAwake) {
      winState.activeTabId = otherAwake.id;
      attachActiveTabView(winState, otherAwake);
    } else {
      updateLayoutBounds(winState);
    }
  }

  broadcastStateNow(winState);
  return serializeTab(tab);
}

function reorderTab(tabId, newIndex) {
  const found = findTabById(tabId);
  if (!found) return null;
  const { winState, tab, index } = found;

  const clamped = Math.max(0, Math.min(winState.tabs.length - 1, Math.round(Number(newIndex) || 0)));
  if (clamped !== index) {
    winState.tabs.splice(index, 1);
    winState.tabs.splice(clamped, 0, tab);
  }

  updateLayoutBounds(winState);
  broadcastStateNow(winState);
  return serializeTab(tab);
}

/**
 * Transfers a live tab (and its active `WebContentsView` with ZERO reload!)
 * from its source window into `targetWindowId` at `targetIndex`.
 */
function moveTabToWindow(tabId, targetWindowId, targetIndex) {
  const found = findTabById(tabId);
  if (!found) return null;
  const { winState: srcWin, tab, index: srcIdx } = found;

  const dstWin = windows.get(targetWindowId);
  if (!dstWin || !dstWin.win || dstWin.win.isDestroyed()) return null;

  if (srcWin.id === dstWin.id) {
    const reordered = reorderTab(tabId, targetIndex !== undefined ? targetIndex : srcIdx);
    return { tab: reordered, windowId: dstWin.id, index: dstWin.tabs.findIndex((t) => t.id === tabId) };
  }

  // 1. Detach live WebContentsView from source window WITHOUT destroying it
  if (tab.view && srcWin.attachedContentView === tab.view) {
    if (srcWin.win && !srcWin.win.isDestroyed()) {
      try {
        srcWin.win.contentView.removeChildView(tab.view);
      } catch {
        // ignore if already removed
      }
    }
    srcWin.attachedContentView = null;
  }

  // 2. Remove tab from source window's list
  srcWin.tabs.splice(srcIdx, 1);
  const shouldCloseSrc = srcWin.tabs.length === 0;

  if (!shouldCloseSrc) {
    if (srcWin.activeTabId === tab.id) {
      const nextTab = srcWin.tabs[Math.min(srcIdx, srcWin.tabs.length - 1)];
      srcWin.activeTabId = nextTab.id;
      if (nextTab.hibernated || !nextTab.view || nextTab.view.webContents.isDestroyed()) {
        nextTab.hibernated = false;
        createTabView(nextTab);
        attachActiveTabView(srcWin, nextTab);
        safeLoadUrl(nextTab.view.webContents, nextTab.url, nextTab.title);
      } else {
        attachActiveTabView(srcWin, nextTab);
      }
    } else {
      updateLayoutBounds(srcWin);
    }
    broadcastStateNow(srcWin);
  }

  // 3. Insert into destination window & attach live WebContentsView
  const insertIdx =
    typeof targetIndex === 'number' && Number.isFinite(targetIndex)
      ? Math.max(0, Math.min(dstWin.tabs.length, Math.round(targetIndex)))
      : dstWin.tabs.length;

  tab.windowId = dstWin.id;
  dstWin.tabs.splice(insertIdx, 0, tab);
  dstWin.overlayActive = false;
  dstWin.activeTabId = tab.id;

  if (tab.hibernated) {
    tab.hibernated = false;
    createTabView(tab);
    attachActiveTabView(dstWin, tab);
    safeLoadUrl(tab.view.webContents, tab.url, tab.title);
  } else {
    attachActiveTabView(dstWin, tab);
  }

  if (!IS_SMOKE_TEST && dstWin.win && !dstWin.win.isDestroyed()) {
    dstWin.win.focus();
  }
  updateLayoutBounds(dstWin);
  broadcastStateNow(dstWin);

  // 4. Close source window cleanly AFTER destination window has safely taken ownership
  if (shouldCloseSrc && srcWin.win && !srcWin.win.isDestroyed()) {
    srcWin.activeTabId = null;
    srcWin.win.close();
  }

  return {
    tab: serializeTab(tab),
    windowId: dstWin.id,
    index: insertIdx,
  };
}

function detachTabToNewWindow(tabId, screenX, screenY) {
  const found = findTabById(tabId);
  if (!found) return null;
  const { winState: srcWin, tab } = found;

  // Never destroy the sole remaining window when dragging its only tab
  if (srcWin.tabs.length <= 1) {
    if (
      srcWin.win &&
      !srcWin.win.isDestroyed() &&
      !srcWin.win.isMaximized() &&
      typeof screenX === 'number' &&
      Number.isFinite(screenX) &&
      typeof screenY === 'number' &&
      Number.isFinite(screenY)
    ) {
      srcWin.win.setPosition(Math.round(screenX - 160), Math.max(0, Math.round(screenY - 24)));
    }
    if (!IS_SMOKE_TEST && srcWin.win && !srcWin.win.isDestroyed()) {
      srcWin.win.focus();
    }
    return {
      tab: serializeTab(tab),
      windowId: srcWin.id,
      detached: false,
    };
  }

  const winOpts = { openInitialTab: false };
  if (
    typeof screenX === 'number' &&
    Number.isFinite(screenX) &&
    typeof screenY === 'number' &&
    Number.isFinite(screenY)
  ) {
    winOpts.x = Math.round(screenX - 160);
    winOpts.y = Math.max(0, Math.round(screenY - 24));
  }

  const dstWin = createBrowserWindow(winOpts);
  const moved = moveTabToWindow(tabId, dstWin.id, 0);
  return {
    ...(moved || {}),
    detached: true,
    windowId: dstWin.id,
  };
}

function dropTabAtScreenPoint(tabId, screenX, screenY) {
  const found = findTabById(tabId);
  if (!found) return null;
  const { winState: srcWin } = found;

  const hasCoords =
    typeof screenX === 'number' &&
    Number.isFinite(screenX) &&
    typeof screenY === 'number' &&
    Number.isFinite(screenY);

  if (hasCoords) {
    for (const ws of windows.values()) {
      if (ws.id === srcWin.id || !ws.win || ws.win.isDestroyed() || ws.win.isMinimized()) {
        continue;
      }
      const b = ws.win.getBounds();
      const insideHorizontal = screenX >= b.x - 10 && screenX <= b.x + b.width + 10;
      const insideVertical = screenY >= b.y - 12 && screenY <= b.y + b.height;
      if (!insideHorizontal || !insideVertical) continue;

      const inTopChromeZone = screenY <= b.y + 110;
      const inVerticalSidebarZone = globalState.layout === 'vertical' && screenX <= b.x + 240;

      if (inTopChromeZone || inVerticalSidebarZone) {
        let targetIndex = ws.tabs.length;
        if (inVerticalSidebarZone && !inTopChromeZone) {
          const relY = Math.max(0, screenY - (b.y + 88));
          targetIndex = Math.max(0, Math.min(ws.tabs.length, Math.floor(relY / 44)));
        } else {
          const relX = Math.max(0, screenX - (b.x + 8));
          const tabW = Math.max(112, Math.min(210, (b.width - 196) / Math.max(1, ws.tabs.length)));
          targetIndex = Math.max(0, Math.min(ws.tabs.length, Math.floor(relX / tabW)));
        }
        const merged = moveTabToWindow(tabId, ws.id, targetIndex);
        return { ...(merged || {}), merged: true };
      }
    }
  }

  return detachTabToNewWindow(tabId, screenX, screenY);
}

function resolveTabTarget(tabId, fallbackWin) {
  if (tabId) {
    const found = findTabById(tabId);
    if (found) return found;
  }
  const ws = fallbackWin || getFocusedWindow();
  if (!ws || !ws.activeTabId) return null;
  return findTabById(ws.activeTabId);
}

function navigateTab(tabId, rawInput, fallbackWin) {
  const found = resolveTabTarget(tabId, fallbackWin);
  if (!found) return null;
  const { winState, tab } = found;

  const resolved = resolveInput(rawInput, {
    searchEngine: globalState.searchEngine,
    wspOrigin: getWspOrigin(),
    internalUrls: INTERNAL_URLS,
  });

  const sec = classifyUrlSecurity(resolved.url, resolved.internalPage);
  tab.url = resolved.url;
  tab.displayUrl = resolved.displayUrl;
  tab.internalPage = resolved.internalPage || null;
  tab.title = defaultTitleFor(tab.internalPage, resolved.url);
  tab.isWsp = sec.isWsp;
  tab.isSecure = sec.isSecure;
  tab.security = sec.security;

  if (winState.activeTabId === tab.id && winState.overlayActive) {
    winState.overlayActive = false;
  }

  if (tab.hibernated || !tab.view || tab.view.webContents.isDestroyed()) {
    tab.hibernated = false;
    createTabView(tab);
    if (winState.activeTabId === tab.id) {
      attachActiveTabView(winState, tab);
    }
  } else if (winState.activeTabId === tab.id && winState.attachedContentView !== tab.view) {
    attachActiveTabView(winState, tab);
  }

  safeLoadUrl(tab.view.webContents, tab.url, tab.title);
  broadcastStateNow(winState);
  return { tab: serializeTab(tab), resolved };
}

function goBackTab(tabId, fallbackWin) {
  const found = resolveTabTarget(tabId, fallbackWin);
  if (!found || !found.tab.view || found.tab.view.webContents.isDestroyed()) return false;
  const wc = found.tab.view.webContents;
  if (wc.navigationHistory && wc.navigationHistory.canGoBack()) {
    wc.navigationHistory.goBack();
    return true;
  }
  if (wc.canGoBack()) {
    wc.goBack();
    return true;
  }
  return false;
}

function goForwardTab(tabId, fallbackWin) {
  const found = resolveTabTarget(tabId, fallbackWin);
  if (!found || !found.tab.view || found.tab.view.webContents.isDestroyed()) return false;
  const wc = found.tab.view.webContents;
  if (wc.navigationHistory && wc.navigationHistory.canGoForward()) {
    wc.navigationHistory.goForward();
    return true;
  }
  if (wc.canGoForward()) {
    wc.goForward();
    return true;
  }
  return false;
}

function reloadTab(tabId, fallbackWin) {
  const found = resolveTabTarget(tabId, fallbackWin);
  if (!found) return false;
  const { tab } = found;
  if (tab.hibernated || !tab.view || tab.view.webContents.isDestroyed()) {
    switchTab(tab.id);
    return true;
  }
  tab.view.webContents.reload();
  return true;
}

function stopTab(tabId, fallbackWin) {
  const found = resolveTabTarget(tabId, fallbackWin);
  if (!found || !found.tab.view || found.tab.view.webContents.isDestroyed()) return false;
  found.tab.view.webContents.stop();
  found.tab.isLoading = false;
  scheduleBroadcastState(found.winState);
  return true;
}

function createBrowserWindow(opts = {}) {
  const bg = globalState.theme === 'light' ? '#eef2f8' : '#070910';
  const winOpts = {
    width: Number(opts.width) || 1440,
    height: Number(opts.height) || 940,
    minWidth: 960,
    minHeight: 640,
    frame: false,
    title: 'WSP Browser',
    icon: fs.existsSync(APP_ICON_PATH) ? APP_ICON_PATH : undefined,
    backgroundColor: bg,
    show: !IS_SMOKE_TEST,
  };

  if (typeof opts.x === 'number' && Number.isFinite(opts.x) && typeof opts.y === 'number' && Number.isFinite(opts.y)) {
    winOpts.x = Math.round(opts.x);
    winOpts.y = Math.round(opts.y);
  } else if (windows.size > 0) {
    const refWin = getFocusedWindow();
    if (refWin && refWin.win && !refWin.win.isDestroyed()) {
      const refBounds = refWin.win.getBounds();
      winOpts.x = refBounds.x + 32;
      winOpts.y = refBounds.y + 32;
    }
  }

  const win = new BaseWindow(winOpts);

  const chromeView = new WebContentsView({
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });
  chromeView.setBackgroundColor(bg);
  win.contentView.addChildView(chromeView);

  const winState = {
    id: `win-${nextWinSeq++}`,
    win,
    chromeView,
    attachedContentView: null,
    tabs: [],
    activeTabId: null,
    drawerWidth: 0,
    overlayActive: false,
    isMaximized: false,
    broadcastTimer: null,
  };

  windows.set(winState.id, winState);

  chromeView.webContents.on('before-input-event', (event, input) => {
    handleKeyboardShortcut(winState, event, input);
  });

  if (fs.existsSync(CHROME_HTML)) {
    chromeView.webContents.loadFile(CHROME_HTML).catch(() => {});
  } else {
    const placeholder = '<!doctype html><html><body style="background:#070910;color:#e5e7eb;font-family:system-ui">WSP Browser</body></html>';
    chromeView.webContents.loadURL(`data:text/html;charset=utf-8,${encodeURIComponent(placeholder)}`).catch(() => {});
  }

  win.on('resize', () => updateLayoutBounds(winState));
  win.on('maximize', () => {
    winState.isMaximized = true;
    updateLayoutBounds(winState);
    broadcastStateNow(winState);
  });
  win.on('unmaximize', () => {
    winState.isMaximized = false;
    updateLayoutBounds(winState);
    broadcastStateNow(winState);
  });
  win.on('closed', () => {
    if (winState.broadcastTimer) {
      clearTimeout(winState.broadcastTimer);
      winState.broadcastTimer = null;
    }
    // Destroy any tabs still belonging to this window (tabs transferred out are already removed)
    const remainingTabs = winState.tabs.splice(0, winState.tabs.length);
    for (const t of remainingTabs) {
      destroyTabView(winState, t);
    }
    winState.attachedContentView = null;
    winState.chromeView = null;
    winState.win = null;
    windows.delete(winState.id);
    // Inform remaining open windows of updated windowCount
    broadcastStateNow();
  });

  updateLayoutBounds(winState);

  if (opts.openInitialTab !== false) {
    createTab(winState, {
      url: opts.initialUrl !== undefined ? opts.initialUrl : '',
      container: opts.initialContainer || 'default',
      activate: true,
    });
  } else {
    broadcastStateNow();
  }

  return winState;
}

function registerIpcHandlers() {
  const guarded = (channel, handler) => {
    ipcMain.handle(channel, (event, ...args) => {
      if (!isTrustedIpcSender(event.sender)) {
        throw new Error(`Unauthorized IPC sender for ${channel}`);
      }
      return handler(event, ...args);
    });
  };

  guarded('helium:window-control', (event, action) => {
    const ws = getWindowForSender(event.sender);
    if (!ws || !ws.win || ws.win.isDestroyed()) return false;
    if (action === 'minimize') {
      ws.win.minimize();
    } else if (action === 'maximize') {
      if (ws.win.isMaximized()) {
        ws.win.unmaximize();
      } else {
        ws.win.maximize();
      }
    } else if (action === 'close') {
      ws.win.close();
    }
    return true;
  });

  guarded('helium:new-window', (_event, opts) => {
    const o = opts || {};
    const ws = createBrowserWindow({
      openInitialTab: true,
      initialUrl: o.url !== undefined ? o.url : '',
      initialContainer: o.container || 'default',
      x: o.x,
      y: o.y,
    });
    return { windowId: ws.id };
  });

  guarded('helium:set-layout', (_event, layout) => {
    if (['minimal', 'classic', 'vertical'].includes(layout)) {
      globalState.layout = layout;
      updateLayoutBounds();
      broadcastStateNow();
    }
    return globalState.layout;
  });

  guarded('helium:set-theme', (_event, theme) => {
    if (['dark', 'light'].includes(theme)) {
      globalState.theme = theme;
      const bg = theme === 'light' ? '#eef2f8' : '#070910';
      for (const ws of windows.values()) {
        if (ws.win && !ws.win.isDestroyed()) {
          ws.win.setBackgroundColor(bg);
        }
        if (ws.chromeView) {
          ws.chromeView.setBackgroundColor(bg);
        }
        for (const tab of ws.tabs) {
          if (tab.view) {
            tab.view.setBackgroundColor(bg);
          }
        }
      }
      broadcastStateNow();
    }
    return globalState.theme;
  });

  guarded('helium:set-accent', (_event, accent) => setAccent(accent));

  guarded('helium:set-overlay-active', (event, active) => {
    const ws = getWindowForSender(event.sender);
    return setOverlayActive(ws, Boolean(active));
  });

  guarded('helium:set-search-engine', (_event, engine) => {
    if (SEARCH_ENGINES[engine]) {
      globalState.searchEngine = engine;
      broadcastStateNow();
    }
    return globalState.searchEngine;
  });

  guarded('helium:set-drawer-width', (event, width) => {
    const ws = getWindowForSender(event.sender);
    if (!ws) return 0;
    const parsed = Math.max(0, Math.min(640, Math.round(Number(width) || 0)));
    ws.drawerWidth = parsed;
    updateLayoutBounds(ws);
    broadcastStateNow(ws);
    return ws.drawerWidth;
  });

  guarded('helium:set-adblock-enabled', (_event, enabled) => {
    adblock.setEnabled(Boolean(enabled));
    broadcastStateNow();
    return adblock.isEnabled();
  });

  guarded('helium:new-tab', (event, opts) => createTab(getWindowForSender(event.sender), opts || {}));
  guarded('helium:switch-tab', (_event, tabId) => switchTab(tabId));
  guarded('helium:close-tab', (_event, tabId) => closeTab(tabId));
  guarded('helium:hibernate-tab', (_event, tabId) => hibernateTab(tabId));
  guarded('helium:navigate', (event, tabId, input) => navigateTab(tabId, input, getWindowForSender(event.sender)));
  guarded('helium:go-back', (event, tabId) => goBackTab(tabId, getWindowForSender(event.sender)));
  guarded('helium:go-forward', (event, tabId) => goForwardTab(tabId, getWindowForSender(event.sender)));
  guarded('helium:reload', (event, tabId) => reloadTab(tabId, getWindowForSender(event.sender)));
  guarded('helium:stop', (event, tabId) => stopTab(tabId, getWindowForSender(event.sender)));
  guarded('helium:open-in-active-tab', (event, input) => {
    const ws = getWindowForSender(event.sender);
    return navigateTab(ws && ws.activeTabId, input, ws);
  });

  // Live Zero-Reload Tab Reorder, Detach & Cross-Window Merge
  guarded('helium:reorder-tab', (_event, tabId, newIndex) => reorderTab(tabId, newIndex));
  guarded('helium:detach-tab-to-new-window', (_event, tabId, screenX, screenY) =>
    detachTabToNewWindow(tabId, screenX, screenY)
  );
  guarded('helium:move-tab-to-window', (_event, tabId, targetWindowId, targetIndex) =>
    moveTabToWindow(tabId, targetWindowId, targetIndex)
  );
  guarded('helium:drop-tab-at-screen-point', (_event, tabId, screenX, screenY) =>
    dropTabAtScreenPoint(tabId, screenX, screenY)
  );

  guarded('helium:get-state', (event) => getSerializedState(getWindowForSender(event.sender)));
  guarded('helium:get-wsp-status', () => wspSidecar.getStatus());
  guarded('helium:fetch-wsp-api', async (_event, apiPath, method = 'GET', body = null) => {
    const res = await wspSidecar.fetchWspApi(apiPath, method, body);
    if (apiPath && apiPath.startsWith('/api/state') && res && res.ok) {
      scheduleBroadcastState();
    }
    return res;
  });

  // Custom WSP Search Engine IPC
  guarded('helium:search-query', async (_event, query, opts) => {
    const eng = ensureSearchEngine();
    if (!eng) {
      return { query: String(query || ''), results: [], error: 'WSP Search Engine not loaded' };
    }
    return eng.search(query, opts || {});
  });

  guarded('helium:search-suggest', async (_event, query) => {
    const eng = ensureSearchEngine();
    if (!eng) return [];
    return eng.suggest(query);
  });

  guarded('helium:search-crawl-url', async (_event, url) => {
    const eng = ensureSearchEngine();
    if (!eng) return { ok: false, error: 'WSP Search Engine not loaded' };
    return eng.crawlAndIndexUrl(url);
  });

  guarded('helium:search-index-stats', () => {
    const eng = ensureSearchEngine();
    if (!eng) return { totalDocs: 0, userDocs: 0, seededDocs: 0 };
    return eng.getIndexStats();
  });

  guarded('helium:search-clear-index', () => {
    const eng = ensureSearchEngine();
    if (!eng) return { ok: false };
    return eng.clearUserIndex();
  });
}

/**
 * Strict certificate-error gate: ONLY trusts our live local PQ WSP server
 * (`127.0.0.1:<tlsPort>`) when the leaf certificate's SPKI SHA-256 matches
 * the exact pin reported by the embedded `wsp` sidecar. All other hosts fail closed.
 */
app.on('certificate-error', (event, _webContents, url, _error, certificate, callback) => {
  try {
    const parsed = new URL(url);
    const port = parsed.port || '443';
    if (
      (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost') &&
      Number(port) === Number(wspSidecar.tlsPort) &&
      certificate &&
      certificate.data &&
      wspSidecar.verifyCertPin(parsed.hostname, port, certificate.data)
    ) {
      event.preventDefault();
      callback(true);
      return;
    }
  } catch {
    // reject below
  }
  callback(false);
});

async function runSmokeTest() {
  const report = {
    passed: false,
    checks: {},
  };

  try {
    const assert = (cond, msg) => {
      if (!cond) throw new Error(`Smoke assertion failed: ${msg}`);
    };

    const win1 = getFirstWindow();
    assert(win1 && win1.win && !win1.win.isDestroyed(), 'primary window exists');

    // 1. Verify layout viewport geometry (minimal 1-tab vs 2-tab, classic, vertical, drawer=400)
    const winBounds = win1.win.getContentBounds();
    globalState.layout = 'minimal';
    win1.drawerWidth = 0;
    const bMin1 = computeContentBounds(win1);
    assert(win1.tabs.length === 1 && bMin1.y === 52 && bMin1.x === 0, `minimal 1-tab bounds=${JSON.stringify(bMin1)}`);

    // 2. Verify bangs & omnibox routing
    const rBangG = resolveInput('!g post quantum', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rBangG.kind === 'bang' && rBangG.url.includes('google.com/search?q=post%20quantum'), 'bang !g');
    const rBangBench = resolveInput('!bench', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rBangBench.internalPage === 'proof' && rBangBench.displayUrl === 'benchmarks', 'bang !bench');
    const rBangPq = resolveInput('!pq', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rBangPq.internalPage === 'security' && rBangPq.displayUrl === 'security', 'bang !pq');
    const rBangWsp = resolveInput('!wsp', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rBangWsp.kind === 'wsp' && rBangWsp.url.startsWith('https://127.0.0.1:'), 'bang !wsp');
    const rBare = resolveInput('github.com', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rBare.url === 'https://github.com', 'bare domain github.com');
    const rLocal = resolveInput('localhost:3000', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rLocal.url === 'http://localhost:3000', 'localhost:3000 uses http');
    const rSearchDdg = resolveInput('helium browser', { searchEngine: 'ddg', internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rSearchDdg.kind === 'search' && rSearchDdg.url.startsWith('https://duckduckgo.com/?q='), 'explicit ddg search');
    report.checks.bangs = 'ok';

    // 3. Verify request-level adblock & tracking-param stripping
    const evAd = adblock.evaluateUrl('https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js', 'script');
    assert(evAd.action === 'block', 'blocks googlesyndication ad script');
    const evGa = adblock.evaluateUrl('https://www.google-analytics.com/g/collect?v=2', 'xhr');
    assert(evGa.action === 'block', 'blocks google-analytics beacon');
    const evUtm = adblock.evaluateUrl('https://example.com/article?id=42&utm_source=x&fbclid=abc', 'mainFrame');
    assert(evUtm.action === 'redirect' && evUtm.redirectURL === 'https://example.com/article?id=42', 'strips utm & fbclid');
    const evClean = adblock.evaluateUrl('https://github.com/electron/electron', 'mainFrame');
    assert(evClean.action === 'allow', 'allows normal github.com');
    const evLocalWsp = adblock.evaluateUrl('https://127.0.0.1:8446/api/state', 'xhr');
    assert(evLocalWsp.action === 'allow', 'allows local WSP server');
    report.checks.adblock = { status: 'ok', summary: adblock.getSummary() };

    // 4. Verify container isolation across all 4 sessions
    const sesDefault = getSessionForContainer('default');
    const sesWork = getSessionForContainer('work');
    const sesPersonal = getSessionForContainer('personal');
    const sesPq = getSessionForContainer('pq-vault');
    assert(
      sesDefault !== sesWork && sesWork !== sesPersonal && sesPersonal !== sesPq && sesDefault !== sesPq,
      '4 distinct container sessions'
    );
    assert(sesPq.isPersistent() === false, 'pq-vault session is memory-only ephemeral');
    assert(sesDefault.isPersistent() === true, 'default session is persistent');
    report.checks.containers = {
      status: 'ok',
      count: 4,
      pqVaultEphemeral: !sesPq.isPersistent(),
    };

    // 5. Create second tab in `work` container -> verify layout geometry changes + drawer shrinking
    const tab2 = createTab(win1, { url: 'benchmarks', container: 'work', activate: true });
    assert(win1.tabs.length === 2, '2 tabs open');
    const bMin2 = computeContentBounds(win1);
    assert(bMin2.y === 88 && bMin2.x === 0, `minimal 2-tab bounds=${JSON.stringify(bMin2)}`);
    globalState.layout = 'classic';
    assert(computeContentBounds(win1).y === 88, 'classic layout top=88');
    globalState.layout = 'vertical';
    const bVert = computeContentBounds(win1);
    assert(bVert.y === 52 && bVert.x === 236, `vertical bounds=${JSON.stringify(bVert)}`);
    win1.drawerWidth = 400;
    const bDrawer = computeContentBounds(win1);
    assert(bDrawer.width === winBounds.width - 236 - 400, `drawer shrinks width cleanly: ${JSON.stringify(bDrawer)}`);
    globalState.layout = 'minimal';
    win1.drawerWidth = 0;
    updateLayoutBounds(win1);
    report.checks.layout = 'ok';

    // 6. Test external HTTPS navigation (`https://example.com`) + tab hibernation & wake
    const tab3 = createTab(win1, { url: 'https://example.com', container: 'pq-vault', activate: true });
    await new Promise((r) => setTimeout(r, 800));
    const tab3Obj = win1.tabs.find((t) => t.id === tab3.id);
    assert(tab3Obj && new URL(tab3Obj.url).hostname === 'example.com', 'tab3 navigated to https://example.com');

    hibernateTab(tab3.id);
    assert(tab3Obj.hibernated === true && tab3Obj.view === null, 'tab3 hibernated and view destroyed');
    switchTab(tab3.id);
    assert(tab3Obj.hibernated === false && tab3Obj.view !== null, 'tab3 woke on switchTab');
    report.checks.tabsAndHibernation = {
      status: 'ok',
      tabCount: win1.tabs.length,
      exampleUrl: tab3Obj.url,
      hibernatedAndWoke: true,
    };

    // 7. Test WSP Rust sidecar + API connectivity
    const wspStatus = wspSidecar.getStatus();
    const apiState = await wspSidecar.fetchWspApi('/api/state', 'GET');
    assert(apiState && apiState.ok && apiState.data && apiState.data.post_quantum, `WSP /api/state failed: ${JSON.stringify(apiState)}`);
    report.checks.wspSidecar = {
      status: 'ok',
      running: wspStatus.running,
      managedByBrowser: wspStatus.managedByBrowser,
      transport: apiState.transport,
      browserTlsUrl: wspStatus.browserTlsUrl,
      spkiPinned: Boolean(wspStatus.spkiPin),
      tlsKeyExchange: apiState.data.post_quantum.tls_key_exchange,
      liveBrowserTls: apiState.data.post_quantum.live_browser_tls || null,
    };

    // 8. Multi-Window + Tab Reorder + Zero-Reload Detach + Cross-Window Merge
    assert(win1.tabs.length === 3, 'win1 has 3 tabs before reorder/detach test');
    const tab2Obj = win1.tabs.find((t) => t.id === tab2.id);
    const origView = tab2Obj.view;
    const origWcId = tab2Obj.webContentsId;
    assert(origView && typeof origWcId === 'number', 'tab2 has live WebContentsView before transfer');

    // Reorder tab3 to index 0
    reorderTab(tab3.id, 0);
    assert(win1.tabs[0].id === tab3.id, 'reorderTab moved tab3 to index 0');

    // Detach tab2 to a brand-new window (zero reload)
    const detached = detachTabToNewWindow(tab2.id, 360, 180);
    assert(detached && detached.detached === true && windows.size === 2, `detachTabToNewWindow opened 2nd window: ${JSON.stringify(detached)}`);
    const win2 = windows.get(detached.windowId);
    assert(win2 && win2.tabs.length === 1 && win2.tabs[0].id === tab2.id, 'win2 owns detached tab2');
    assert(tab2Obj.view === origView && tab2Obj.webContentsId === origWcId, 'zero-reload live WebContentsView preserved across detach');

    // Merge tab2 back into win1 at index 1 -> win2 auto-closes cleanly
    const merged = moveTabToWindow(tab2.id, win1.id, 1);
    assert(merged && merged.windowId === win1.id && win1.tabs[1].id === tab2.id, 'moveTabToWindow merged tab2 back at index 1');
    assert(tab2Obj.view === origView && tab2Obj.webContentsId === origWcId, 'zero-reload live WebContentsView preserved across merge');
    await new Promise((r) => setTimeout(r, 100));
    assert(windows.size === 1, `empty source window closed cleanly (windows.size=${windows.size})`);

    // Cleanly close extra tabs down to 1 to verify minimal auto-hide recovery
    closeTab(tab3.id);
    closeTab(tab2.id);
    assert(win1.tabs.length === 1 && computeContentBounds(win1).y === 52, 'minimal layout restored to top=52 on 1 tab');
    report.checks.multiWindowAndTabs = {
      status: 'ok',
      reordered: true,
      detachedZeroReload: true,
      mergedZeroReload: true,
      emptyWindowAutoClosed: true,
    };

    // 9. WSP Search Engine (default omnibox routing + instant answer + BM25 index)
    const rWspSearch = resolveInput('post quantum lattice', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(
      rWspSearch.kind === 'search' &&
        rWspSearch.internalPage === 'search' &&
        rWspSearch.searchEngine === 'wsp-search' &&
        rWspSearch.displayUrl === 'post quantum lattice' &&
        rWspSearch.url.startsWith(INTERNAL_URLS.search),
      `default wsp-search omnibox routing failed: ${JSON.stringify(rWspSearch)}`
    );
    const rBangS = resolveInput('!s ml-kem', { internalUrls: INTERNAL_URLS, wspOrigin: getWspOrigin() });
    assert(rBangS.internalPage === 'search' && rBangS.displayUrl === 'ml-kem', 'bang !s routes to WSP Search');
    const dispSearch = toDisplayUrl(`${INTERNAL_URLS.search}?q=wsp%20benchmark`, { internalUrls: INTERNAL_URLS });
    assert(dispSearch === 'wsp benchmark', `toDisplayUrl search query extraction failed: ${dispSearch}`);

    const eng = ensureSearchEngine();
    assert(eng !== null, 'WspSearchEngine loaded and instantiated');

    eng.indexPage({
      url: 'https://smoke.wsp.test/pq-guide',
      title: 'Smoke Post Quantum Lattice Guide',
      snippet: 'X25519MLKEM768 smoke verification document',
      text: 'X25519MLKEM768 post quantum lattice key exchange smoke verification protocol benchmark',
      headings: ['Smoke Post Quantum Verification'],
      isWsp: true,
    });

    const resMath = await eng.search('2 + 2 * 10', { mode: 'local', liveWeb: false, includeWeb: false });
    const instant = resMath && (resMath.instantAnswer || resMath.instant || resMath.answer);
    const instantText = instant ? JSON.stringify(instant) : '';
    assert(instant && instantText.includes('22'), `WSP Search instant answer failed: ${JSON.stringify(resMath)}`);

    const resBm25 = await eng.search('X25519MLKEM768 smoke verification', { mode: 'local', liveWeb: false, includeWeb: false });
    assert(
      resBm25 && Array.isArray(resBm25.results) && resBm25.results.some((r) => r.url === 'https://smoke.wsp.test/pq-guide'),
      `WSP Search BM25 index match failed: ${JSON.stringify(resBm25)}`
    );

    const idxStats = eng.getIndexStats();
    eng.clearUserIndex();
    report.checks.wspSearch = {
      status: 'ok',
      defaultEngine: globalState.searchEngine,
      instantAnswerOk: true,
      bm25IndexedMatchOk: true,
      statsSample: idxStats,
    };

    // 10. Liquid Glass Accent Theme + Zero-Clip Command Palette Overlay
    assert(globalState.accent === 'antigravity', `default accent expected antigravity, got ${globalState.accent}`);
    assert(setAccent('emerald') === 'emerald' && getSerializedState(win1).accent === 'emerald', 'setAccent emerald');
    assert(setAccent('sapphire') === 'sapphire' && getSerializedState(win1).accent === 'sapphire', 'setAccent sapphire');
    assert(setAccent('frost') === 'frost' && getSerializedState(win1).accent === 'frost', 'setAccent frost');
    assert(setAccent('invalid-accent') === 'frost', 'invalid accent ignored');
    assert(setAccent('antigravity') === 'antigravity' && getSerializedState(win1).accent === 'antigravity', 'restore antigravity accent');

    const activeTabBeforeOverlay = win1.tabs.find((t) => t.id === win1.activeTabId);
    const activeViewBeforeOverlay = activeTabBeforeOverlay && activeTabBeforeOverlay.view;
    assert(activeViewBeforeOverlay !== null, 'active tab has live view before overlay test');
    setOverlayActive(win1, true);
    assert(win1.overlayActive === true && win1.attachedContentView === null, 'overlay detaches attachedContentView cleanly');
    assert(activeTabBeforeOverlay.view === activeViewBeforeOverlay, 'overlay preserves live tab.view without destroying it');
    setOverlayActive(win1, false);
    assert(
      win1.overlayActive === false && win1.attachedContentView === activeViewBeforeOverlay,
      'overlay release re-attaches exact same live WebContentsView with zero reload'
    );
    report.checks.liquidGlass = {
      status: 'ok',
      accent: globalState.accent,
      overlayZeroReload: true,
    };

    // Close any stray extra windows before exit
    for (const ws of Array.from(windows.values())) {
      if (ws.id !== win1.id && ws.win && !ws.win.isDestroyed()) {
        ws.win.close();
      }
    }

    report.passed = true;
    process.stdout.write(`HELIUM_SMOKE_PASS ${JSON.stringify(report)}\n`);
    wspSidecar.stop();
    app.exit(0);
  } catch (err) {
    report.passed = false;
    report.error = err && err.stack ? err.stack : String(err);
    process.stderr.write(`HELIUM_SMOKE_FAIL ${JSON.stringify(report)}\n`);
    wspSidecar.stop();
    app.exit(1);
  }
}

app.whenReady().then(async () => {
  // Dedicated session for internal Chromium `net.fetch` calls to `https://127.0.0.1:8446`
  // so API calls exercise genuine BoringSSL X25519MLKEM768 Post-Quantum TLS 1.3
  wspApiSession = session.fromPartition('helium-wsp-api-internal');
  configureSessionPrivacyAndPinning(wspApiSession);
  wspSidecar.setElectronNetFetch((url, init) => net.fetch(url, { ...init, session: wspApiSession }));

  // Initialize built-in WSP Search Engine
  ensureSearchEngine();

  // Pre-configure all 4 container sessions upfront
  for (const id of Object.keys(CONTAINERS)) {
    getSessionForContainer(id);
  }

  registerIpcHandlers();

  // Create initial browser window (tab opened right after sidecar is primed)
  const primaryWin = createBrowserWindow({ openInitialTab: false });

  // Start or reuse embedded Rust PQ `wsp` sidecar (`wsp.exe` on Windows, `wsp` on macOS/Linux)
  await wspSidecar.ensureRunning();

  // Prime one PQ TLS 1.3 handshake to populate live_browser_tls telemetry
  if (wspSidecar.running) {
    await wspSidecar.fetchWspApi('/api/state', 'GET').catch(() => {});
  }

  // Open initial New Tab in the primary window
  createTab(primaryWin, { url: '', container: 'default', activate: true });

  if (IS_SMOKE_TEST) {
    await runSmokeTest();
  }
});

app.on('activate', async () => {
  // macOS dock re-activation: re-open a window when none are open
  if (windows.size === 0) {
    if (!wspSidecar.running) {
      await wspSidecar.ensureRunning();
    }
    createBrowserWindow({ openInitialTab: true });
  }
});

app.on('before-quit', () => {
  wspSidecar.stop();
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    wspSidecar.stop();
    app.quit();
  }
});
