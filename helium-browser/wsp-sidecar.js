'use strict';

/**
 * Embedded Rust Post-Quantum `wsp` Sidecar Manager (Windows / macOS / Linux)
 *
 * - Reuses an already-running local `wsp demo` if healthy on 127.0.0.1:8090
 *   (or the address recorded in `results/wsp_browser_launch.json`).
 * - Otherwise spawns `wsp` (`wsp.exe` on Windows, `wsp` on macOS/Linux) with
 *   `demo --dashboard-addr 127.0.0.1:8090 --browser-tls-addr 127.0.0.1:8446`
 *   from `process.resourcesPath` (packaged) or `../target/release` (dev).
 * - Resolves the native C-ABI shared library cleanly per OS (`wsp.dll` on Windows,
 *   `libwsp.dylib` on macOS, `libwsp.so` on Linux).
 * - Strictly pins TLS trust to ONLY `127.0.0.1:<tlsPort>` matching the live server's
 *   exact SPKI SHA-256 fingerprint (never disabling TLS verification for public sites).
 * - Exposes `fetchWspApi(apiPath, method, body)` over PQ TLS 1.3 `https://127.0.0.1:8446`
 *   with strict fingerprint check and automatic fallback to `127.0.0.1:8090` + bundled JSON artifacts.
 */

const fs = require('fs');
const path = require('path');
const net = require('net');
const http = require('http');
const https = require('https');
const crypto = require('crypto');
const { spawn } = require('child_process');

const DEFAULT_DASHBOARD_ADDR = '127.0.0.1:8090';
const DEFAULT_BROWSER_TLS_ADDR = '127.0.0.1:8446';

const WSP_BIN_NAME = process.platform === 'win32' ? 'wsp.exe' : 'wsp';
const WSP_LIB_NAME =
  process.platform === 'win32'
    ? 'wsp.dll'
    : process.platform === 'darwin'
      ? 'libwsp.dylib'
      : 'libwsp.so';

function isRegularFile(filePath) {
  try {
    return Boolean(filePath && fs.statSync(filePath).isFile());
  } catch {
    return false;
  }
}

function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function computeSpkiSha256Base64(certPemOrDer) {
  if (!certPemOrDer) return null;
  try {
    const x509 = new crypto.X509Certificate(certPemOrDer);
    const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
    return crypto.createHash('sha256').update(spkiDer).digest('base64');
  } catch {
    return null;
  }
}

function readJsonSafe(filePath) {
  try {
    if (!filePath || !fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return null;
  }
}

function parseHostPort(urlOrAddr, fallbackHost, fallbackPort) {
  if (!urlOrAddr) {
    return { host: fallbackHost, port: fallbackPort };
  }
  try {
    const normalized = urlOrAddr.includes('://') ? urlOrAddr : `https://${urlOrAddr}`;
    const u = new URL(normalized);
    return {
      host: u.hostname || fallbackHost,
      port: Number(u.port || fallbackPort),
    };
  } catch {
    return { host: fallbackHost, port: fallbackPort };
  }
}

function httpJsonRequest(urlString, method = 'GET', body = null, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlString);
    } catch (err) {
      reject(err);
      return;
    }

    const payload = body !== null && body !== undefined
      ? (typeof body === 'string' ? body : JSON.stringify(body))
      : null;

    const headers = { Accept: 'application/json' };
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: `${parsed.pathname}${parsed.search}`,
        method: method.toUpperCase(),
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let data = null;
          try {
            data = text ? JSON.parse(text) : null;
          } catch {
            data = { raw: text };
          }
          resolve({ status: res.statusCode || 0, ok: res.statusCode >= 200 && res.statusCode < 300, data });
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`HTTP timeout after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    if (payload !== null) {
      req.write(payload);
    }
    req.end();
  });
}

function pinnedHttpsJsonRequest(urlString, expectedSpkiPin, method = 'GET', body = null, timeoutMs = 2500) {
  return new Promise((resolve, reject) => {
    let parsed;
    try {
      parsed = new URL(urlString);
    } catch (err) {
      reject(err);
      return;
    }

    if (parsed.hostname !== '127.0.0.1' && parsed.hostname !== 'localhost') {
      reject(new Error('Pinned HTTPS client only permits loopback WSP server'));
      return;
    }

    const payload = body !== null && body !== undefined
      ? (typeof body === 'string' ? body : JSON.stringify(body))
      : null;

    const headers = { Accept: 'application/json' };
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }

    const req = https.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: method.toUpperCase(),
        headers,
        timeout: timeoutMs,
        // Self-signed lab certificate verified STRICTLY against `expectedSpkiPin` below
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let data = null;
          try {
            data = text ? JSON.parse(text) : null;
          } catch {
            data = { raw: text };
          }
          resolve({ status: res.statusCode || 0, ok: res.statusCode >= 200 && res.statusCode < 300, data });
        });
      }
    );

    req.on('socket', (socket) => {
      socket.on('secureConnect', () => {
        if (!expectedSpkiPin) return;
        const peer = socket.getPeerCertificate(false);
        const observedPin = peer && peer.raw ? computeSpkiSha256Base64(peer.raw) : null;
        if (!observedPin || observedPin !== expectedSpkiPin) {
          req.destroy(new Error(`WSP TLS SPKI pin mismatch: expected ${expectedSpkiPin}, got ${observedPin}`));
        }
      });
    });

    req.on('timeout', () => {
      req.destroy(new Error(`HTTPS timeout after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    if (payload !== null) {
      req.write(payload);
    }
    req.end();
  });
}

class WspSidecarManager {
  constructor(opts = {}) {
    this.isPackaged = Boolean(opts.isPackaged);
    this.resourcesPath = opts.resourcesPath || process.resourcesPath || '';
    this.repoRoot = opts.repoRoot || path.resolve(__dirname, '..');
    this.userDataDir = opts.userDataDir || path.join(this.repoRoot, 'results');

    this.child = null;
    this.managedByBrowser = false;
    this.running = false;
    this.lastError = null;
    this.lastCheckedMs = 0;

    this.dashboardHttpUrl = `http://${DEFAULT_DASHBOARD_ADDR}`;
    this.browserTlsUrl = `https://${DEFAULT_BROWSER_TLS_ADDR}`;
    this.tlsHost = '127.0.0.1';
    this.tlsPort = 8446;
    this.spkiPin = null;
    this.endpoints = null;
    this.pqTls = null;
    this.netFetch = null;

    this.loadLaunchJsonSync();
  }

  /**
   * Inject Electron's `net.fetch` bound to a strictly SPKI-pinned session so
   * API calls exercise Chromium's BoringSSL `X25519MLKEM768` Post-Quantum TLS 1.3 stack.
   */
  setElectronNetFetch(fn) {
    this.netFetch = typeof fn === 'function' ? fn : null;
  }

  getLaunchJsonPath() {
    if (this.isPackaged) {
      return path.join(this.userDataDir, 'results', 'wsp_browser_launch.json');
    }
    return path.join(this.repoRoot, 'results', 'wsp_browser_launch.json');
  }

  resolveWspBinaryPath() {
    const candidates = [];
    if (process.env.WSP_BIN_PATH) {
      candidates.push(process.env.WSP_BIN_PATH);
    }
    if (this.isPackaged && this.resourcesPath) {
      candidates.push(path.join(this.resourcesPath, WSP_BIN_NAME));
    }
    candidates.push(path.join(this.repoRoot, 'target', 'release', WSP_BIN_NAME));
    candidates.push(path.join(this.repoRoot, 'target', 'debug', WSP_BIN_NAME));

    for (const candidate of candidates) {
      if (isRegularFile(candidate)) {
        return candidate;
      }
    }
    return null;
  }

  resolveWspLibraryPath() {
    const candidates = [];
    if (process.env.WSP_LIB_PATH) {
      candidates.push(process.env.WSP_LIB_PATH);
    }
    if (this.isPackaged && this.resourcesPath) {
      candidates.push(path.join(this.resourcesPath, WSP_LIB_NAME));
    }
    candidates.push(path.join(this.repoRoot, 'target', 'release', WSP_LIB_NAME));
    candidates.push(path.join(this.repoRoot, 'target', 'debug', WSP_LIB_NAME));

    for (const candidate of candidates) {
      if (isRegularFile(candidate)) {
        return candidate;
      }
    }
    return null;
  }

  loadLaunchJsonSync() {
    const info = readJsonSafe(this.getLaunchJsonPath()) ||
      readJsonSafe(path.join(this.repoRoot, 'results', 'wsp_browser_launch.json'));
    if (!info) return null;

    if (info.browser_tls_url) {
      this.browserTlsUrl = info.browser_tls_url.replace(/\/+$/, '');
      const hp = parseHostPort(this.browserTlsUrl, '127.0.0.1', 8446);
      this.tlsHost = hp.host;
      this.tlsPort = hp.port;
    } else if (info.browser_tls_addr) {
      this.browserTlsUrl = `https://${info.browser_tls_addr}`;
      const hp = parseHostPort(info.browser_tls_addr, '127.0.0.1', 8446);
      this.tlsHost = hp.host;
      this.tlsPort = hp.port;
    }
    if (info.dashboard_http_url) {
      this.dashboardHttpUrl = info.dashboard_http_url.replace(/\/+$/, '');
    }
    if (info.spki_pin) {
      this.spkiPin = info.spki_pin;
    }
    return info;
  }

  /**
   * Synchronous read before `app.whenReady()` to seed Chromium's SPKI allowlist switch.
   */
  getPreReadySpkiPin() {
    this.loadLaunchJsonSync();
    return this.spkiPin;
  }

  /**
   * Strictly checks whether a certificate presentation belongs to our live local
   * WSP PQ server (`127.0.0.1:<tlsPort>`) AND matches the exact SPKI SHA-256 pin.
   * Never returns true for any public internet hostname or mismatched certificate.
   */
  verifyCertPin(hostname, port, certPemOrDer) {
    if (!this.spkiPin) {
      this.loadLaunchJsonSync();
    }
    if (!this.spkiPin) {
      return false;
    }
    const cleanHost = (hostname || '').toLowerCase();
    if (cleanHost !== '127.0.0.1' && cleanHost !== 'localhost') {
      return false;
    }
    if (port !== undefined && port !== null && String(port) !== '' && Number(port) !== Number(this.tlsPort)) {
      return false;
    }
    const observed = computeSpkiSha256Base64(certPemOrDer);
    return Boolean(observed && observed === this.spkiPin);
  }

  syncStateFromApiPayload(payload) {
    if (!payload || typeof payload !== 'object') return;
    if (payload.endpoints) {
      this.endpoints = payload.endpoints;
      const bt = payload.endpoints.wsp_browser_tls;
      if (bt && bt.addr) {
        this.browserTlsUrl = `https://${bt.addr}`;
        const hp = parseHostPort(bt.addr, '127.0.0.1', 8446);
        this.tlsHost = hp.host;
        this.tlsPort = hp.port;
      }
      if (bt && bt.spki_sha256_base64) {
        this.spkiPin = bt.spki_sha256_base64;
      }
    }
    if (payload.post_quantum) {
      this.pqTls = payload.post_quantum;
    }
  }

  async probeDashboardUrl(baseUrl) {
    try {
      const res = await httpJsonRequest(`${baseUrl.replace(/\/+$/, '')}/api/state`, 'GET', null, 1200);
      if (res.ok && res.data && Array.isArray(res.data.protocol_versions)) {
        this.dashboardHttpUrl = baseUrl.replace(/\/+$/, '');
        this.syncStateFromApiPayload(res.data);
        this.running = true;
        this.lastError = null;
        this.lastCheckedMs = Date.now();
        return true;
      }
    } catch {
      // not running on this address
    }
    return false;
  }

  async checkExistingServer() {
    this.loadLaunchJsonSync();
    const candidates = new Set([
      this.dashboardHttpUrl,
      `http://${DEFAULT_DASHBOARD_ADDR}`,
      'http://127.0.0.1:8080',
    ]);
    for (const url of candidates) {
      if (!url) continue;
      const alive = await this.probeDashboardUrl(url);
      if (alive) {
        return true;
      }
    }
    return false;
  }

  async ensureRunning() {
    // 1. Reuse an already-running local `wsp demo` if healthy
    if (await this.checkExistingServer()) {
      return this.getStatus();
    }

    // 2. Spawn embedded `wsp demo` (`wsp.exe` on Windows, `wsp` on macOS/Linux)
    const binPath = this.resolveWspBinaryPath();
    if (!binPath) {
      this.running = false;
      this.lastError = `${WSP_BIN_NAME} binary not found in resources or target/release`;
      this.lastCheckedMs = Date.now();
      return this.getStatus();
    }

    const cwd = this.isPackaged ? this.userDataDir : this.repoRoot;
    try {
      fs.mkdirSync(path.join(cwd, 'results'), { recursive: true });
    } catch {
      // ignore
    }

    const trySpawn = async (dashAddr, tlsAddr) => {
      const args = [
        'demo',
        '--dashboard-addr',
        dashAddr,
        '--browser-tls-addr',
        tlsAddr,
      ];

      if (this.isPackaged) {
        const packagedBench = path.join(this.resourcesPath, 'benchmark_report.json');
        if (fs.existsSync(packagedBench)) {
          args.push('--results-path', packagedBench);
        }
        args.push('--db-path', path.join(this.userDataDir, 'wsp_demo.db'));
      }

      let stderrTail = '';
      let exitedEarly = false;
      try {
        this.child = spawn(binPath, args, {
          cwd,
          stdio: ['ignore', 'pipe', 'pipe'],
          windowsHide: process.platform === 'win32',
        });
        this.managedByBrowser = true;

        this.child.stderr.on('data', (chunk) => {
          stderrTail = (stderrTail + chunk.toString('utf8')).slice(-1000);
        });
        this.child.on('exit', (code) => {
          exitedEarly = true;
          this.running = false;
          this.child = null;
          if (code !== 0 && code !== null) {
            this.lastError = `${WSP_BIN_NAME} exited with code ${code}: ${stderrTail.trim()}`;
          }
        });
        this.child.on('error', (err) => {
          exitedEarly = true;
          this.running = false;
          this.lastError = `Failed to spawn ${WSP_BIN_NAME}: ${err.message}`;
        });
      } catch (err) {
        this.lastError = `Failed to spawn ${WSP_BIN_NAME}: ${err.message}`;
        return { ok: false, portInUse: false };
      }

      const probeUrl = `http://${dashAddr}`;
      const deadline = Date.now() + 8000;
      while (Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 200));
        this.loadLaunchJsonSync();
        if (await this.probeDashboardUrl(probeUrl)) {
          return { ok: true, portInUse: false };
        }
        if (exitedEarly || !this.child) {
          const portInUse = /10048|EADDRINUSE|AddrInUse|address already in use/i.test(stderrTail);
          return { ok: false, portInUse };
        }
      }
      return { ok: false, portInUse: false };
    };

    const firstAttempt = await trySpawn(DEFAULT_DASHBOARD_ADDR, DEFAULT_BROWSER_TLS_ADDR);
    if (firstAttempt.ok) {
      return this.getStatus();
    }

    // If default port 8090 is occupied by another process, fall back to ephemeral loopback ports
    if (firstAttempt.portInUse) {
      try {
        const freeDashPort = await findFreePort();
        const freeTlsPort = await findFreePort();
        this.lastError = null;
        const retryAttempt = await trySpawn(
          `127.0.0.1:${freeDashPort}`,
          `127.0.0.1:${freeTlsPort}`
        );
        if (retryAttempt.ok) {
          return this.getStatus();
        }
      } catch (err) {
        this.lastError = `Fallback port spawn failed: ${err.message}`;
      }
    }

    this.lastError = this.lastError || `Timed out waiting for ${WSP_BIN_NAME} sidecar to become healthy`;
    this.lastCheckedMs = Date.now();
    return this.getStatus();
  }

  readLocalFallbackArtifact(apiPath) {
    const cleanPath = (apiPath || '').split('?')[0];
    const map = {
      '/api/trillion-proof': [
        path.join(this.repoRoot, 'results', 'trillion_scale_report.json'),
        path.join(this.resourcesPath, 'trillion_scale_report.json'),
      ],
      '/api/wsp-transport-vs-quic': [
        path.join(this.repoRoot, 'results', 'wsp_transport_vs_quic.json'),
        path.join(this.resourcesPath, 'wsp_transport_vs_quic.json'),
      ],
      '/api/mega-proof': [
        path.join(this.repoRoot, 'results', 'mega_verification_report.json'),
        path.join(this.resourcesPath, 'mega_verification_report.json'),
      ],
      '/api/exponential-proof': [
        path.join(this.repoRoot, 'results', 'exponential_proof.json'),
        path.join(this.resourcesPath, 'exponential_proof.json'),
      ],
      '/api/billion-proof': [
        path.join(this.repoRoot, 'results', 'billion_scale_proof.json'),
        path.join(this.resourcesPath, 'billion_scale_proof.json'),
      ],
      '/api/benchmarks': [
        path.join(this.repoRoot, 'results', 'r1_paired', 'benchmark_report.json'),
        path.join(this.repoRoot, 'results', 'benchmark_report.json'),
        path.join(this.resourcesPath, 'benchmark_report.json'),
      ],
      '/api/frontier': [
        path.join(this.repoRoot, 'results', 'frontier_stress_report.json'),
        path.join(this.resourcesPath, 'frontier_stress_report.json'),
      ],
      '/api/contention': [
        path.join(this.repoRoot, 'results', 'contention', 'benchmark_report.json'),
      ],
      '/api/formal-verification': [
        path.join(this.repoRoot, 'results', 'formal_verification_report.json'),
        path.join(this.resourcesPath, 'formal_verification_report.json'),
      ],
      '/api/kms-chaos-stress': [
        path.join(this.repoRoot, 'results', 'kms_chaos_stress_report.json'),
        path.join(this.resourcesPath, 'kms_chaos_stress_report.json'),
      ],
    };

    const files = map[cleanPath];
    if (!files) return null;
    for (const file of files) {
      const data = readJsonSafe(file);
      if (data) {
        return { ok: true, status: 200, source: 'local-artifact', data };
      }
    }
    return null;
  }

  /**
   * Calls the local WSP Rust engine API over PQ TLS 1.3 `https://127.0.0.1:8446`
   * (with strict SPKI fingerprint verification) and falls back to `http://127.0.0.1:8090`
   * or bundled JSON benchmark artifacts if needed.
   */
  async fetchWspApi(apiPath, method = 'GET', body = null) {
    if (typeof apiPath !== 'string' || !apiPath.startsWith('/api/')) {
      return { ok: false, status: 400, error: 'Invalid WSP API path (must start with /api/)' };
    }

    const upperMethod = String(method || 'GET').toUpperCase();
    if (!['GET', 'POST', 'PUT', 'DELETE'].includes(upperMethod)) {
      return { ok: false, status: 405, error: `Unsupported HTTP method: ${upperMethod}` };
    }

    const tlsUrl = `${this.browserTlsUrl}${apiPath}`;
    const httpUrl = `${this.dashboardHttpUrl}${apiPath}`;

    // 1. Primary path: Electron Chromium `net.fetch` over genuine PQ TLS 1.3 (X25519MLKEM768)
    if (this.netFetch && this.spkiPin) {
      try {
        const init = {
          method: upperMethod,
          headers: { Accept: 'application/json' },
        };
        if (body !== null && body !== undefined && upperMethod !== 'GET') {
          init.headers['Content-Type'] = 'application/json';
          init.body = typeof body === 'string' ? body : JSON.stringify(body);
        }
        const res = await this.netFetch(tlsUrl, init);
        const text = await res.text();
        let data = null;
        try {
          data = text ? JSON.parse(text) : null;
        } catch {
          data = { raw: text };
        }
        if (res.ok) {
          this.running = true;
          this.lastCheckedMs = Date.now();
          if (apiPath.startsWith('/api/state') && data) {
            this.syncStateFromApiPayload(data);
          }
          return { ok: true, status: res.status, transport: 'pq-tls13-chromium', data };
        }
        if (res.status === 404) {
          const fallback = this.readLocalFallbackArtifact(apiPath);
          if (fallback) return fallback;
        }
        return { ok: false, status: res.status, transport: 'pq-tls13-chromium', data };
      } catch {
        // Fall through to Node SPKI-pinned HTTPS / local HTTP bridge
      }
    }

    // 2. Secondary path: Node HTTPS strictly pinned to SPKI SHA-256
    if (this.spkiPin) {
      try {
        const res = await pinnedHttpsJsonRequest(tlsUrl, this.spkiPin, upperMethod, body, 2500);
        if (res.ok) {
          this.running = true;
          this.lastCheckedMs = Date.now();
          if (apiPath.startsWith('/api/state') && res.data) {
            this.syncStateFromApiPayload(res.data);
          }
          return { ok: true, status: res.status, transport: 'pq-tls13-node', data: res.data };
        }
        if (res.status === 404) {
          const fallback = this.readLocalFallbackArtifact(apiPath);
          if (fallback) return fallback;
        }
      } catch {
        // Node's OpenSSL may not advertise X25519MLKEM768 required by fail-closed rustls;
        // fall through cleanly to local loopback dashboard HTTP bridge.
      }
    }

    // 3. Fallback path: Local loopback HTTP bridge (127.0.0.1:8090)
    try {
      const res = await httpJsonRequest(httpUrl, upperMethod, body, 2500);
      if (res.ok) {
        this.running = true;
        this.lastCheckedMs = Date.now();
        if (apiPath.startsWith('/api/state') && res.data) {
          this.syncStateFromApiPayload(res.data);
        }
        return { ok: true, status: res.status, transport: 'local-http-bridge', data: res.data };
      }
      if (res.status === 404) {
        const fallback = this.readLocalFallbackArtifact(apiPath);
        if (fallback) return fallback;
      }
      return { ok: false, status: res.status, transport: 'local-http-bridge', data: res.data };
    } catch (err) {
      const fallback = this.readLocalFallbackArtifact(apiPath);
      if (fallback) return fallback;
      this.running = false;
      this.lastError = err.message;
      return { ok: false, status: 0, error: err.message };
    }
  }

  getStatus() {
    return {
      running: this.running,
      managedByBrowser: this.managedByBrowser,
      platform: process.platform,
      binaryName: WSP_BIN_NAME,
      libraryName: WSP_LIB_NAME,
      libraryPath: this.resolveWspLibraryPath(),
      browserTlsUrl: this.browserTlsUrl,
      dashboardHttpUrl: this.dashboardHttpUrl,
      tlsHost: this.tlsHost,
      tlsPort: this.tlsPort,
      spkiPin: this.spkiPin,
      endpoints: this.endpoints,
      pqTls: this.pqTls,
      error: this.lastError,
      lastCheckedMs: this.lastCheckedMs,
    };
  }

  stop() {
    if (this.child && this.managedByBrowser) {
      try {
        this.child.kill();
      } catch {
        // ignore
      }
      this.child = null;
      this.managedByBrowser = false;
      this.running = false;
    }
  }
}

module.exports = {
  WspSidecarManager,
  computeSpkiSha256Base64,
  WSP_BIN_NAME,
  WSP_LIB_NAME,
};
