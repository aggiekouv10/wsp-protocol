#!/usr/bin/env node
/**
 * WSP-TP Headless Vector PDF Pitch-Deck Exporter
 * Zero external npm dependencies (uses local Electron binary).
 *
 * Loads `pitch-deck/WSP_AI_IDE_PROPOSAL.html` headlessly inside Electron,
 * prints exact A4 Landscape vector PDF with backgrounds preserved, writes
 * `pitch-deck/WSP_AI_IDE_PROPOSAL.pdf`, validates the `%PDF-` header and
 * non-empty byte size, and exits with code 0.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const HTML_PATH = path.join(ROOT, 'pitch-deck', 'WSP_AI_IDE_PROPOSAL.html');
const PDF_PATH = path.join(ROOT, 'pitch-deck', 'WSP_AI_IDE_PROPOSAL.pdf');

function resolveElectronBinary() {
  if (process.env.ELECTRON_PATH && fs.existsSync(process.env.ELECTRON_PATH)) {
    return process.env.ELECTRON_PATH;
  }

  const isWin = process.platform === 'win32';
  const isMac = process.platform === 'darwin';

  const candidates = isWin
    ? [
        path.join(ROOT, 'helium-browser', 'node_modules', 'electron', 'dist', 'electron.exe'),
        path.join(ROOT, 'node_modules', 'electron', 'dist', 'electron.exe'),
      ]
    : isMac
      ? [
          path.join(ROOT, 'helium-browser', 'node_modules', 'electron', 'dist', 'Electron.app', 'Contents', 'MacOS', 'Electron'),
          path.join(ROOT, 'node_modules', 'electron', 'dist', 'Electron.app', 'Contents', 'MacOS', 'Electron'),
        ]
      : [
          path.join(ROOT, 'helium-browser', 'node_modules', 'electron', 'dist', 'electron'),
          path.join(ROOT, 'node_modules', 'electron', 'dist', 'electron'),
        ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  // Fallback to global `electron` on PATH (Linux/macOS CI or global install)
  return isWin ? 'electron.exe' : 'electron';
}

if (!fs.existsSync(HTML_PATH)) {
  console.error(`[FAIL] Missing HTML pitch deck at ${HTML_PATH}. Run 'node scripts/generate_pitch_deck.mjs' first.`);
  process.exit(1);
}

const electronBin = resolveElectronBinary();
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wsp-pdf-export-'));
const runnerPath = path.join(tmpDir, 'export-runner.cjs');

const htmlUrl = pathToFileURL(HTML_PATH).href;

const electronRunnerSource = `'use strict';
const fs = require('node:fs');
const { app, BrowserWindow } = require('electron');

const targetUrl = ${JSON.stringify(htmlUrl)};
const outPdf = ${JSON.stringify(PDF_PATH)};
const userDataDir = ${JSON.stringify(path.join(tmpDir, 'user-data'))};

app.setPath('userData', userDataDir);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-gpu');
app.commandLine.appendSwitch('no-sandbox');
if (process.platform === 'linux') {
  app.commandLine.appendSwitch('disable-dev-shm-usage');
}

app.whenReady().then(async () => {
  let win;
  try {
    win = new BrowserWindow({
      show: false,
      width: 1400,
      height: 990,
      webPreferences: {
        sandbox: false,
        contextIsolation: true,
        backgroundThrottling: false,
      },
    });

    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('Timed out waiting for did-finish-load')), 25000);
      win.webContents.once('did-finish-load', () => {
        clearTimeout(timer);
        resolve();
      });
      win.webContents.once('did-fail-load', (_e, code, desc) => {
        clearTimeout(timer);
        reject(new Error('did-fail-load: ' + code + ' ' + desc));
      });
      win.loadURL(targetUrl).catch((err) => {
        clearTimeout(timer);
        reject(err);
      });
    });

    // Wait for fonts & layout to settle cleanly
    await win.webContents.executeJavaScript(
      'Promise.resolve(document.fonts && document.fonts.ready).then(() => new Promise(r => setTimeout(r, 250)))'
    );

    const pdfBuffer = await win.webContents.printToPDF({
      landscape: true,
      printBackground: true,
      pageSize: 'A4',
      margins: { top: 0, bottom: 0, left: 0, right: 0 },
      preferCSSPageSize: true,
    });

    fs.writeFileSync(outPdf, pdfBuffer);
    win.destroy();
    app.exit(0);
  } catch (err) {
    console.error('[Electron PDF export error]', err && err.stack ? err.stack : err);
    if (win && !win.isDestroyed()) win.destroy();
    app.exit(1);
  }
});
`;

fs.writeFileSync(runnerPath, electronRunnerSource, 'utf8');

try {
  const args = ['--no-sandbox', '--disable-gpu', runnerPath];
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;

  const res = spawnSync(electronBin, args, {
    cwd: ROOT,
    env,
    stdio: 'inherit',
    timeout: 60000,
  });

  if (res.error) {
    console.error(`[FAIL] Failed to spawn Electron (${electronBin}): ${res.error.message}`);
    process.exit(1);
  }
  if (res.status !== 0) {
    console.error(`[FAIL] Electron exited with code ${res.status}`);
    process.exit(res.status || 1);
  }

  if (!fs.existsSync(PDF_PATH)) {
    console.error(`[FAIL] Expected PDF output was not created at ${PDF_PATH}`);
    process.exit(1);
  }

  const pdfBytes = fs.readFileSync(PDF_PATH);
  const header = pdfBytes.subarray(0, 5).toString('ascii');
  if (pdfBytes.length < 1024 || header !== '%PDF-') {
    console.error(`[FAIL] Invalid PDF output (bytes=${pdfBytes.length}, header=${JSON.stringify(header)})`);
    process.exit(1);
  }

  console.log(
    `[PASS] Exported vector PDF: ${path.relative(ROOT, PDF_PATH)} (${pdfBytes.length.toLocaleString('en-US')} bytes, header=${header})`
  );
  process.exit(0);
} finally {
  fs.rmSync(tmpDir, { recursive: true, force: true });
}
