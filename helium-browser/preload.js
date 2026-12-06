'use strict';

/**
 * Preload script for the WSP Browser Chrome Shell (`ui/chrome.html`).
 * Runs with `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`.
 */

const { contextBridge, ipcRenderer } = require('electron');

const heliumAPI = Object.freeze({
  windowControl: (action) => ipcRenderer.invoke('helium:window-control', action),
  newWindow: (opts) => ipcRenderer.invoke('helium:new-window', opts || {}),
  setLayout: (layout) => ipcRenderer.invoke('helium:set-layout', layout),
  setTheme: (theme) => ipcRenderer.invoke('helium:set-theme', theme),
  setAccent: (accent) => ipcRenderer.invoke('helium:set-accent', accent),
  setOverlayActive: (active) => ipcRenderer.invoke('helium:set-overlay-active', Boolean(active)),
  setSearchEngine: (engine) => ipcRenderer.invoke('helium:set-search-engine', engine),
  setDrawerWidth: (width) => ipcRenderer.invoke('helium:set-drawer-width', width),
  setAdblockEnabled: (enabled) => ipcRenderer.invoke('helium:set-adblock-enabled', enabled),

  newTab: (opts) => ipcRenderer.invoke('helium:new-tab', opts || {}),
  switchTab: (tabId) => ipcRenderer.invoke('helium:switch-tab', tabId),
  closeTab: (tabId) => ipcRenderer.invoke('helium:close-tab', tabId),
  hibernateTab: (tabId) => ipcRenderer.invoke('helium:hibernate-tab', tabId),
  navigate: (tabId, input) => ipcRenderer.invoke('helium:navigate', tabId, input),

  reorderTab: (tabId, newIndex) => ipcRenderer.invoke('helium:reorder-tab', tabId, newIndex),
  detachTabToNewWindow: (tabId, screenX, screenY) =>
    ipcRenderer.invoke('helium:detach-tab-to-new-window', tabId, screenX, screenY),
  moveTabToWindow: (tabId, targetWindowId, targetIndex) =>
    ipcRenderer.invoke('helium:move-tab-to-window', tabId, targetWindowId, targetIndex),
  dropTabAtScreenPoint: (tabId, screenX, screenY) =>
    ipcRenderer.invoke('helium:drop-tab-at-screen-point', tabId, screenX, screenY),

  goBack: (tabId) => ipcRenderer.invoke('helium:go-back', tabId),
  goForward: (tabId) => ipcRenderer.invoke('helium:go-forward', tabId),
  reload: (tabId) => ipcRenderer.invoke('helium:reload', tabId),
  stop: (tabId) => ipcRenderer.invoke('helium:stop', tabId),
  openInActiveTab: (input) => ipcRenderer.invoke('helium:open-in-active-tab', input),

  getState: () => ipcRenderer.invoke('helium:get-state'),
  onStateUpdate: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const listener = (_event, state) => callback(state);
    ipcRenderer.on('helium:state-update', listener);
    return () => ipcRenderer.removeListener('helium:state-update', listener);
  },

  onFocusOmnibox: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const listener = () => callback();
    ipcRenderer.on('helium:focus-omnibox', listener);
    return () => ipcRenderer.removeListener('helium:focus-omnibox', listener);
  },

  onToggleCommandPalette: (callback) => {
    if (typeof callback !== 'function') return () => {};
    const listener = () => callback();
    ipcRenderer.on('helium:toggle-command-palette', listener);
    return () => ipcRenderer.removeListener('helium:toggle-command-palette', listener);
  },

  getWspStatus: () => ipcRenderer.invoke('helium:get-wsp-status'),
  fetchWspApi: (apiPath, method = 'GET', body = null) =>
    ipcRenderer.invoke('helium:fetch-wsp-api', apiPath, method, body),

  searchQuery: (query, opts) => ipcRenderer.invoke('helium:search-query', query, opts || {}),
  searchSuggest: (query) => ipcRenderer.invoke('helium:search-suggest', query),
  searchCrawlUrl: (url) => ipcRenderer.invoke('helium:search-crawl-url', url),
  searchIndexStats: () => ipcRenderer.invoke('helium:search-index-stats'),
  searchClearIndex: () => ipcRenderer.invoke('helium:search-clear-index'),
});

contextBridge.exposeInMainWorld('heliumAPI', heliumAPI);
