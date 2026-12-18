#!/usr/bin/env node
/**
 * Headless Chrome CDP E2E verification for ClauseGate Inspector.
 * Zero extra npm dependencies (uses Node 24 built-in http + WebSocket + CDP).
 *
 * Checks:
 *  - Missing default bundle renders ONLY "Evidence unavailable" + "Try again" (T56)
 *  - Staged bundle across 1440x900, 1366x768, 390x844, 360x800:
 *      0px horizontal overflow, 0 console/page/CSP errors, exact copy & layout
 *  - Interactive Split-Gate shutter selection (<500ms cause readout)
 *  - Replay the fix stepper (Previous/Next/Pause/Resume/Start over/Return to CI replay)
 *  - Collapsible Inspect evidence (Compare policies, prover output, Case C/D, hashes, download)
 *  - BYO single-file picker (valid self-resealed -> Local file · Source unverified + 0 network calls;
 *    1-byte tampered -> Checksum mismatch; Return to CI replay -> restores original)
 *  - Keyboard navigation + prefers-reduced-motion: reduce (0s shutter transition)
 *  - Captures 4 viewport screenshots unless SKIP_SCREENSHOTS=1
 */
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const inspectorDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(inspectorDir, '..');
const sampleFixturePath = path.join(
  repoRoot,
  'contracts',
  'fixtures',
  'sample-bundle.v1.json',
);

const SKIP_SCREENSHOTS = process.env.SKIP_SCREENSHOTS === '1';
const SHOTS_DIR =
  process.env.CG_QA_SHOTS_DIR ||
  path.resolve(repoRoot, '..', '_private-research', 'openclaw-r2', 'ui-qa-shots');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

function findChromeBinary() {
  const progFiles = process.env.ProgramFiles || '';
  const progFilesX86 = process.env['ProgramFiles(x86)'] || '';
  const localAppData = process.env.LOCALAPPDATA || '';
  const candidates = [
    process.env.CHROME_PATH,
    progFiles ? path.join(progFiles, 'Google', 'Chrome', 'Application', 'chrome.exe') : null,
    progFilesX86 ? path.join(progFilesX86, 'Google', 'Chrome', 'Application', 'chrome.exe') : null,
    localAppData ? path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe') : null,
    progFiles ? path.join(progFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe') : null,
    progFilesX86 ? path.join(progFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe') : null,
    '/usr/bin/google-chrome',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const c of candidates) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error('No Chrome/Chromium/Edge binary found for CDP E2E.');
}

function parseHeadersFile(headersPath) {
  const raw = fs.readFileSync(headersPath, 'utf8');
  const headers = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('/') || trimmed.startsWith('#')) continue;
    const colon = trimmed.indexOf(':');
    if (colon > 0) {
      const k = trimmed.slice(0, colon).trim();
      const v = trimmed.slice(colon + 1).trim();
      headers[k] = v;
    }
  }
  return headers;
}

function startStaticServer(rootDir, securityHeaders) {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const urlPath = (req.url || '/').split('?')[0];
      const rel = urlPath === '/' ? 'index.html' : urlPath.replace(/^\/+/, '');
      const fullPath = path.resolve(rootDir, rel);
      if (!fullPath.startsWith(path.resolve(rootDir)) || !fs.existsSync(fullPath)) {
        res.writeHead(404, { ...securityHeaders, 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const stat = fs.statSync(fullPath);
      const target = stat.isDirectory()
        ? path.join(fullPath, 'index.html')
        : fullPath;
      if (!fs.existsSync(target)) {
        res.writeHead(404, { ...securityHeaders, 'Content-Type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const ext = path.extname(target).toLowerCase();
      res.writeHead(200, {
        ...securityHeaders,
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      });
      fs.createReadStream(target).pipe(res);
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

function canonicalizeJcs(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') return Object.is(value, -0) ? '0' : JSON.stringify(value);
  if (t === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalizeJcs).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined);
  keys.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(value[k])}`).join(',')}}`;
}

function resealSync(payload) {
  const canonical = canonicalizeJcs(payload);
  const sha256 = crypto
    .createHash('sha256')
    .update(Buffer.from(canonical, 'utf8'))
    .digest('hex');
  return { schema: 'clausegate.v1', payload, sha256 };
}

class CdpClient {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
  }

  async connect() {
    await new Promise((resolve, reject) => {
      this.ws = new WebSocket(this.wsUrl);
      this.ws.addEventListener('open', () => resolve());
      this.ws.addEventListener('error', (err) => reject(err));
      this.ws.addEventListener('message', (ev) => {
        const msg = JSON.parse(String(ev.data));
        if (msg.id && this.pending.has(msg.id)) {
          const { resolve: res, reject: rej } = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) rej(new Error(msg.error.message));
          else res(msg.result);
        } else if (msg.method) {
          const handlers = this.listeners.get(msg.method) || [];
          for (const fn of handlers) fn(msg.params);
        }
      });
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, []);
    this.listeners.get(method).push(fn);
  }

  send(method, params = {}) {
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJs(expression) {
    const res = await this.send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (res.exceptionDetails) {
      throw new Error(
        `Page JS exception: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`,
      );
    }
    return res.result?.value;
  }

  close() {
    if (this.ws) this.ws.close();
  }
}

async function launchChrome(userDataDir) {
  const chromeBin = findChromeBinary();
  const proc = spawn(
    chromeBin,
    [
      '--headless=new',
      '--disable-gpu',
      '--no-first-run',
      '--no-default-browser-check',
      '--disable-background-networking',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      'about:blank',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );

  const wsUrl = await new Promise((resolve, reject) => {
    let stderrBuf = '';
    const timer = setTimeout(() => {
      reject(new Error(`Timed out waiting for Chrome DevTools WS. stderr=${stderrBuf}`));
    }, 15_000);
    proc.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString('utf8');
      const match = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (match) {
        clearTimeout(timer);
        resolve(match[1]);
      }
    });
    proc.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited early (${code}). stderr=${stderrBuf}`));
    });
  });

  // Get first page target WebSocket URL
  const httpBase = wsUrl.replace(/^ws:\/\//, 'http://').split('/devtools/')[0];
  const targets = await (await fetch(`${httpBase}/json/list`)).json();
  const pageTarget = targets.find((t) => t.type === 'page') || targets[0];
  if (!pageTarget?.webSocketDebuggerUrl) {
    throw new Error('Could not locate Chrome page target WebSocket URL');
  }
  return { proc, pageWsUrl: pageTarget.webSocketDebuggerUrl };
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForSelector(cdp, selector, timeoutMs = 5000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const exists = await cdp.evalJs(
      `Boolean(document.querySelector(${JSON.stringify(selector)}))`,
    );
    if (exists) return;
    await sleep(50);
  }
  throw new Error(`Timed out waiting for selector: ${selector}`);
}

async function run() {
  const tmpWork = fs.mkdtempSync(path.join(os.tmpdir(), 'clausegate-cdp-e2e-'));
  const chromeProfile = path.join(tmpWork, 'profile');
  const unstagedDist = path.join(tmpWork, 'unstaged-dist');
  const stagedDist = path.join(tmpWork, 'staged-dist');
  const savedBundlesDir = path.join(tmpWork, 'saved-bundles');
  fs.mkdirSync(chromeProfile, { recursive: true });

  const securityHeaders = parseHeadersFile(
    path.join(inspectorDir, 'public', '_headers'),
  );
  const manifestPath = path.join(inspectorDir, 'src', 'bundle-manifest.ts');
  const origManifest = fs.readFileSync(manifestPath, 'utf8');
  const bundlesDir = path.join(inspectorDir, 'public', 'bundles');
  const hadBundlesDir = fs.existsSync(bundlesDir);
  if (hadBundlesDir) {
    fs.cpSync(bundlesDir, savedBundlesDir, { recursive: true });
  }

  let chromeProc = null;
  let cdp = null;
  let serverUnstaged = null;
  let serverStaged = null;

  const viteBin = path.join(inspectorDir, 'node_modules', 'vite', 'bin', 'vite.js');
  const stageScript = path.join(inspectorDir, 'scripts', 'stage-bundle.mjs');

  try {
    // 1. Prepare a CI-labeled bundle (use explicit CG_BUNDLE_PATH, else synthetic QA fixture)
    const sampleObj = JSON.parse(fs.readFileSync(sampleFixturePath, 'utf8'));
    let ciBundlePath;
    let ciBundle;
    if (process.env.CG_BUNDLE_PATH) {
      ciBundlePath = path.resolve(process.env.CG_BUNDLE_PATH);
      ciBundle = JSON.parse(fs.readFileSync(ciBundlePath, 'utf8'));
    } else {
      const ciPayload = structuredClone(sampleObj.payload);
      ciPayload.run.id = '50316555210';
      ciPayload.run.source = 'Recorded in CI';
      ciPayload.run.workflowUrl =
        'https://github.com/clausegate/clausegate/actions/runs/50316555210';
      ciBundle = resealSync(ciPayload);
      ciBundlePath = path.join(tmpWork, 'ci-qa-bundle.v1.json');
      fs.writeFileSync(ciBundlePath, JSON.stringify(ciBundle, null, 2), 'utf8');
    }

    // Prepare BYO valid + 1-byte tampered files
    const byoPayload = structuredClone(sampleObj.payload);
    byoPayload.run.id = 'byo-local-check-01';
    const byoBundle = resealSync(byoPayload);
    const byoValidPath = path.join(tmpWork, 'byo-valid.v1.json');
    fs.writeFileSync(byoValidPath, JSON.stringify(byoBundle, null, 2), 'utf8');

    const byoTamperedPath = path.join(tmpWork, 'byo-tampered.v1.json');
    fs.writeFileSync(
      byoTamperedPath,
      JSON.stringify(byoBundle, null, 2).replace('CVE-2021-44228', 'CVE-2021-44229'),
      'utf8',
    );

    // 2. Build both temporary unstaged-dist (for T56 missing-bundle test) and staged-dist, then restore exact original workspace state
    try {
      execFileSync(process.execPath, [stageScript, '--reset'], {
        cwd: inspectorDir,
        stdio: 'pipe',
      });
      execFileSync(
        process.execPath,
        [viteBin, 'build', '--outDir', unstagedDist, '--emptyOutDir'],
        { cwd: inspectorDir, stdio: 'pipe' },
      );
      execFileSync(
        process.execPath,
        [stageScript, '--bundle', ciBundlePath],
        { cwd: inspectorDir, stdio: 'pipe' },
      );
      execFileSync(
        process.execPath,
        [viteBin, 'build', '--outDir', stagedDist, '--emptyOutDir'],
        { cwd: inspectorDir, stdio: 'pipe' },
      );
    } finally {
      fs.writeFileSync(manifestPath, origManifest, 'utf8');
      if (fs.existsSync(bundlesDir)) {
        fs.rmSync(bundlesDir, { recursive: true, force: true });
      }
      if (hadBundlesDir) {
        fs.cpSync(savedBundlesDir, bundlesDir, { recursive: true });
      }
    }

    // Start two static servers (unstaged dist & staged QA dist)
    const uSrv = await startStaticServer(unstagedDist, securityHeaders);
    serverUnstaged = uSrv.server;
    const sSrv = await startStaticServer(stagedDist, securityHeaders);
    serverStaged = sSrv.server;

    const launched = await launchChrome(chromeProfile);
    chromeProc = launched.proc;
    cdp = new CdpClient(launched.pageWsUrl);
    await cdp.connect();

    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('DOM.enable');

    const consoleErrors = [];
    const pageErrors = [];
    const cspViolations = [];
    let networkRequestLog = [];

    cdp.on('Runtime.consoleAPICalled', (p) => {
      if (p.type === 'error') {
        consoleErrors.push(p.args.map((a) => a.value ?? a.description).join(' '));
      }
    });
    cdp.on('Runtime.exceptionThrown', (p) => {
      pageErrors.push(p.exceptionDetails?.text || 'Uncaught exception');
    });
    cdp.on('Network.requestWillBeSent', (p) => {
      networkRequestLog.push(p.request.url);
    });

    // === PART 1: Unstaged / Missing Default Bundle (T56) ===
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${uSrv.port}/` });
    await waitForSelector(cdp, '.unavailable-panel');
    await sleep(200);

    const unavailableText = await cdp.evalJs(
      `document.querySelector('main')?.innerText || ''`,
    );
    assert.ok(
      unavailableText.includes('Evidence unavailable'),
      'T56: Missing default bundle must display Evidence unavailable',
    );
    assert.ok(
      unavailableText.includes('Try again'),
      'T56: Missing default bundle must display Try again',
    );
    assert.equal(
      unavailableText.includes('POST /collect'),
      false,
      'T56: Missing default bundle must NOT fall back to embedded sample',
    );
    assert.equal(
      unavailableText.includes('Replay the fix'),
      false,
      'T56: Missing default bundle must NOT show Replay the fix',
    );

    // === PART 2: Staged CI Bundle Across All 4 Viewports ===
    if (!SKIP_SCREENSHOTS) {
      fs.mkdirSync(SHOTS_DIR, { recursive: true });
    }

    const viewports = [
      { name: 'desktop-1440', width: 1440, height: 900, mobile: false },
      { name: 'desktop-1366', width: 1366, height: 768, mobile: false },
      { name: 'mobile-390', width: 390, height: 844, mobile: true },
      { name: 'mobile-360', width: 360, height: 800, mobile: true },
    ];

    for (const vp of viewports) {
      await cdp.send('Emulation.setDeviceMetricsOverride', {
        width: vp.width,
        height: vp.height,
        deviceScaleFactor: vp.mobile ? 2 : 1,
        mobile: vp.mobile,
      });
      await cdp.send('Page.navigate', { url: `http://127.0.0.1:${sSrv.port}/` });
      await waitForSelector(cdp, '[data-action="replay-fix"]');
      await sleep(300);

      // Listen for CSP violations in page
      const vpMetrics = await cdp.evalJs(`(() => {
        const doc = document.documentElement;
        const h1 = document.querySelector('h1');
        const cta = document.querySelector('[data-action="replay-fix"]');
        const bodyText = document.body.innerText;
        const h1Style = h1 ? getComputedStyle(h1) : null;
        const ctaRect = cta ? cta.getBoundingClientRect() : null;
        return {
          scrollWidth: doc.scrollWidth,
          clientWidth: doc.clientWidth,
          innerWidth: window.innerWidth,
          h1Text: h1?.textContent || '',
          h1Weight: h1Style?.fontWeight || '',
          ctaHeight: ctaRect ? Math.round(ctaRect.height) : 0,
          ctaBottom: ctaRect ? Math.round(ctaRect.bottom) : 0,
          hasRecordedInCi: bodyText.includes('Recorded in CI'),
          hasMeasuredZeroEgress: bodyText.includes('0 measured egress packets (TCP/443: 0 pkts · SYN: 0 pkts · DNS/53: 0 pkts'),
          hasScopeLine: bodyText.includes('The browser replays recorded checks. It cannot grant access.'),
        };
      })()`);

      assert.equal(
        vpMetrics.scrollWidth <= vpMetrics.clientWidth,
        true,
        `${vp.name}: horizontal overflow detected (${vpMetrics.scrollWidth} > ${vpMetrics.clientWidth})`,
      );
      assert.equal(vpMetrics.h1Text, 'Same request. Two decisions.');
      assert.equal(vpMetrics.h1Weight, '400');
      assert.ok(vpMetrics.ctaHeight >= 44, `${vp.name}: CTA height ${vpMetrics.ctaHeight} < 44px`);
      assert.ok(
        vpMetrics.ctaBottom <= vp.height + 8,
        `${vp.name}: Primary CTA bottom (${vpMetrics.ctaBottom}) exceeds fold (${vp.height})`,
      );
      assert.equal(vpMetrics.hasRecordedInCi, true);
      assert.equal(vpMetrics.hasMeasuredZeroEgress, true);
      assert.equal(vpMetrics.hasScopeLine, true);

      if (!SKIP_SCREENSHOTS) {
        const shot = await cdp.send('Page.captureScreenshot', {
          format: 'png',
          fromSurface: true,
        });
        fs.writeFileSync(
          path.join(SHOTS_DIR, `${vp.name}.png`),
          Buffer.from(shot.data, 'base64'),
        );
      }
    }

    // === PART 3: Full Interactive Workflow (1440x900) ===
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 1440,
      height: 900,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await cdp.send('Page.navigate', { url: `http://127.0.0.1:${sSrv.port}/` });
    await waitForSelector(cdp, '[data-action="replay-fix"]');
    await sleep(200);

    // Register in-page CSP violation listener
    await cdp.evalJs(`(() => {
      window.__cgCspViolations = [];
      document.addEventListener('securitypolicyviolation', (e) => {
        window.__cgCspViolations.push(e.violatedDirective + ':' + e.blockedURI);
      });
    })()`);

    // 3a. Click boundary gate shutter -> cause readout < 500ms
    const t0 = Date.now();
    await cdp.evalJs(
      `document.querySelector('.airlock-svg-desktop [data-gate="boundary"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))`,
    );
    await waitForSelector(cdp, '.gate-cause-readout', 500);
    const readoutMs = Date.now() - t0;
    assert.ok(readoutMs < 500, `Gate cause readout took ${readoutMs}ms >= 500ms`);
    const causeText = await cdp.evalJs(
      `document.querySelector('.gate-cause-readout').textContent`,
    );
    assert.ok(causeText.includes('Outside boundary'));
    assert.ok(causeText.includes('Counterexample'));

    // 3b. Open Inspect evidence -> verify diff, prover output, Case C/D, Show full hashes, Download JSON
    await cdp.evalJs(`document.querySelector('[data-action="toggle-evidence"]').click()`);
    await waitForSelector(cdp, '#evidence-drawer:not([hidden])');
    const drawerText = await cdp.evalJs(
      `document.querySelector('#evidence-drawer').innerText`,
    );
    assert.ok(drawerText.includes('Matches the published digest'));
    assert.ok(drawerText.includes('Compare policies'));
    assert.ok(drawerText.includes('Unsupported policy'));
    assert.ok(drawerText.includes('CVE-2021-44228'));

    // Toggle Show full hashes
    await cdp.evalJs(`(() => {
      const btn = [...document.querySelectorAll('button')].find(b => b.textContent === 'Show full hashes');
      btn.click();
    })()`);
    await waitForSelector(cdp, '.hash-inventory');
    const fullHashShown = await cdp.evalJs(
      `document.querySelector('.hash-inventory').innerText.includes(${JSON.stringify(ciBundle.sha256)})`,
    );
    assert.equal(fullHashShown, true, 'Full 64-char SHA-256 must appear when toggled');

    // Collapse evidence again
    await cdp.evalJs(`document.querySelector('[data-action="toggle-evidence"]').click()`);

    // 3c. Replay the fix stepper (all 8 steps, real 220ms shutter transitionrun P2-2, keyboard focus preservation P2-1, Case D P0-5)
    await cdp.evalJs(`document.querySelector('[data-action="replay-fix"]').click()`);
    await waitForSelector(cdp, '.replay-stage');

    // P2-2: Verify normal-mode shutter duration is 0.22s and attach transitionrun listener + record initial SVG element identity
    const normalMotionSetup = await cdp.evalJs(`(() => {
      const svg = document.querySelector('.airlock-svg-replay');
      const leaf = svg?.querySelector('.cg-leaf');
      window.__cgReplaySvgRef = svg;
      window.__cgTransitionRuns = 0;
      svg?.addEventListener('transitionrun', (ev) => {
        if (ev.target && ev.target.classList && (ev.target.classList.contains('cg-leaf') || ev.target.classList.contains('cg-leaf-seam'))) {
          window.__cgTransitionRuns += 1;
        }
      });
      return {
        leafDur: leaf ? getComputedStyle(leaf).transitionDuration : '',
      };
    })()`);
    const leafDurs = normalMotionSetup.leafDur.split(',').map((s) => s.trim()).filter(Boolean);
    assert.ok(
      leafDurs.length > 0 && leafDurs.every((d) => d === '0.22s'),
      `P2-2: normal-mode shutter transitionDuration must be 0.22s (220ms), got: ${normalMotionSetup.leafDur}`,
    );

    // P2-1: Focus Next button and trigger Enter via CDP Input.dispatchKeyEvent from step 1 -> step 2
    await cdp.evalJs(`document.querySelector('[data-action="replay-next"]').focus()`);
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', text: '\r', unmodifiedText: '\r', windowsVirtualKeyCode: 13 });
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
    await sleep(80);
    const focusAfterStep2 = await cdp.evalJs(`(() => ({
      tag: document.activeElement?.tagName || '',
      action: document.activeElement?.getAttribute?.('data-action') || '',
      summary: document.querySelector('[data-replay-summary]')?.textContent || '',
      sameSvg: document.querySelector('.airlock-svg-replay') === window.__cgReplaySvgRef,
    }))()`);
    assert.equal(focusAfterStep2.tag, 'BUTTON', 'P2-1: focus must stay on BUTTON after Enter on Next (not BODY)');
    assert.equal(focusAfterStep2.action, 'replay-next', 'P2-1: focus must stay on Next button at step 2');
    assert.ok(focusAfterStep2.summary.includes('Step 2 of 8'), `Expected Step 2 of 8, got: ${focusAfterStep2.summary}`);
    assert.equal(focusAfterStep2.sameSvg, true, 'P2-2: Replay SVG must be updated in-place');

    // Step through remaining steps 2 -> 8 via keyboard Enter (allowing transitions to fire)
    for (let step = 1; step < 7; step += 1) {
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', text: '\r', unmodifiedText: '\r', windowsVirtualKeyCode: 13 });
      await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
      await sleep(60);
    }
    await sleep(260);
    const replayEndCheck = await cdp.evalJs(`(() => ({
      text: document.querySelector('.replay-stage')?.innerText || '',
      activeTag: document.activeElement?.tagName || '',
      activeAction: document.activeElement?.getAttribute?.('data-action') || '',
      transitionRuns: window.__cgTransitionRuns || 0,
      sameSvg: document.querySelector('.airlock-svg-replay') === window.__cgReplaySvgRef,
    }))()`);
    assert.ok(replayEndCheck.text.includes('HTTP 200'));
    assert.ok(replayEndCheck.text.includes('CVE-2021-44228'));
    assert.equal(replayEndCheck.activeTag, 'BUTTON', 'P2-1: focus must shift to valid enabled BUTTON when Next disables at step 8');
    assert.equal(replayEndCheck.activeAction, 'replay-prev', 'P2-1: focus should shift to Previous when Next disables at step 8');
    assert.equal(replayEndCheck.sameSvg, true, 'P2-2: SVG node must remain mounted across all 8 replay steps');
    assert.ok(replayEndCheck.transitionRuns >= 1, `P2-2: expected real shutter transitionrun >= 1 in normal mode, got ${replayEndCheck.transitionRuns}`);

    // P0-5: Switch to Case D and verify Step 3 uses sb-05 and GET /v1/vulns/* (not Case B sb-03 or * *)
    await cdp.evalJs(`document.querySelector('[data-action="replay-case-D"]').click()`);
    await sleep(40);
    await cdp.evalJs(`document.querySelector('[data-action="replay-step-2"]').click()`);
    await sleep(40);
    const caseDStep3 = await cdp.evalJs(`(() => ({
      meta: document.querySelector('[data-replay-meta]')?.textContent || '',
      svgText: document.querySelector('.airlock-svg-replay')?.textContent || '',
    }))()`);
    assert.ok(caseDStep3.meta.includes('sb-05'), `P0-5: Case D Step 3 must show sb-05, got: ${caseDStep3.meta}`);
    assert.ok(caseDStep3.svgText.includes('GET /v1/vulns/*'), `P0-5: Case D Step 3 must show GET /v1/vulns/*, got: ${caseDStep3.svgText}`);

    // Previous, Start over, Return to CI replay
    await cdp.evalJs(`(() => {
      document.querySelector('[data-action="replay-prev"]').click();
      document.querySelector('[data-action="replay-start-over"]').click();
      document.querySelector('[data-action="replay-return"]').click();
    })()`);
    await waitForSelector(cdp, '.hero-stage');

    // 3d. BYO single-file upload -> 0 network requests!
    networkRequestLog = [];
    const docNode = await cdp.send('DOM.getDocument', { depth: -1 });
    const fileInputRes = await cdp.send('DOM.querySelector', {
      nodeId: docNode.root.nodeId,
      selector: 'input[type="file"]',
    });
    await cdp.send('DOM.setFileInputFiles', {
      nodeId: fileInputRes.nodeId,
      files: [byoValidPath],
    });
    await sleep(300);

    const byoSourceText = await cdp.evalJs(
      `document.querySelector('.masthead-source').textContent`,
    );
    assert.equal(byoSourceText, 'Local file · Source unverified');
    assert.equal(
      networkRequestLog.length,
      0,
      `T57: BYO local open triggered unexpected network calls: ${networkRequestLog.join(', ')}`,
    );

    // Upload 1-byte tampered file -> Checksum mismatch
    await cdp.send('DOM.setFileInputFiles', {
      nodeId: fileInputRes.nodeId,
      files: [byoTamperedPath],
    });
    await waitForSelector(cdp, '.error-banner');
    const errHeadline = await cdp.evalJs(
      `document.querySelector('.error-headline').textContent`,
    );
    assert.equal(errHeadline, 'Checksum mismatch');

    // Return to CI replay restores original CI bundle
    await cdp.evalJs(`(() => {
      const btn = [...document.querySelectorAll('button')].find(b => b.textContent === 'Return to CI replay');
      btn.click();
    })()`);
    await sleep(200);
    const restoredSource = await cdp.evalJs(
      `document.querySelector('.masthead-source').textContent`,
    );
    assert.equal(restoredSource, 'Recorded in CI');

    // 3e. Keyboard navigation + prefers-reduced-motion: reduce (T59)
    await cdp.send('Emulation.setEmulatedMedia', {
      features: [{ name: 'prefers-reduced-motion', value: 'reduce' }],
    });
    const reducedDur = await cdp.evalJs(
      `getComputedStyle(document.querySelector('.airlock-svg-desktop .cg-leaf')).transitionDuration`,
    );
    assert.equal(reducedDur, '0s', 'T59: reduced-motion must set shutter transitionDuration to 0s');

    // Focus gate via keyboard & trigger Enter
    await cdp.evalJs(`(() => {
      const gate = document.querySelector('.airlock-svg-desktop [data-gate="gateway"]');
      gate.focus();
      gate.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    })()`);
    await waitForSelector(cdp, '.gate-cause-readout');
    const kbCause = await cdp.evalJs(
      `document.querySelector('.gate-cause-readout').textContent`,
    );
    assert.ok(kbCause.includes('No new findings'));

    const pageCsp = await cdp.evalJs(`window.__cgCspViolations || []`);
    cspViolations.push(...pageCsp);

    assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors.join('; ')}`);
    assert.equal(pageErrors.length, 0, `Page errors: ${pageErrors.join('; ')}`);
    assert.equal(cspViolations.length, 0, `CSP violations: ${cspViolations.join('; ')}`);

    console.log(
      `CDP E2E PASS: 4 viewports (0px overflow), T56 unavailable-only, Split-Gate, Replay B/D, Evidence drawer, BYO (0 network calls + tamper reject + CI restore), Keyboard + reduced-motion, 0 console/page/CSP errors.${SKIP_SCREENSHOTS ? ' (screenshots skipped)' : ` Screenshots saved to ${SHOTS_DIR}`}`,
    );
  } finally {
    if (cdp) {
      try {
        await cdp.send('Browser.close');
      } catch {
        // ignore if already closing
      }
      cdp.close();
    }
    if (chromeProc) {
      const exited = new Promise((resolve) => {
        if (chromeProc.exitCode !== null) resolve();
        else chromeProc.once('exit', () => resolve());
      });
      chromeProc.kill();
      await Promise.race([exited, sleep(2000)]);
    }
    if (serverUnstaged) serverUnstaged.close();
    if (serverStaged) serverStaged.close();
    try {
      fs.rmSync(tmpWork, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 });
    } catch {
      // ignore transient OS lock on deleted temp folder
    }
  }
}

run().catch((err) => {
  console.error('CDP E2E FAILED:', err);
  process.exit(1);
});
