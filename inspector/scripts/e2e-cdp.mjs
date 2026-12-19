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
 *  - Replay wildcard narrowing stepper (Previous/Next/Start over/Back to comparison)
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
  path.join(os.tmpdir(), 'clausegate-ui-qa-shots');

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

    await cdp.send('Page.addScriptToEvaluateOnNewDocument', {
      source: "window.__studioCsp=[]; document.addEventListener('securitypolicyviolation', e=>window.__studioCsp.push(e.violatedDirective))",
    });
    await cdp.send('Log.enable');
    cdp.on('Log.entryAdded', ({entry}) => {
      if (entry.level === 'error') consoleErrors.push(entry.text);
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
      unavailableText.includes('Replay wildcard narrowing'),
      false,
      'T56: Missing default bundle must NOT show Replay wildcard narrowing',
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
        const activeSvg = document.querySelector(window.innerWidth <= 720 ? '.airlock-svg-mobile' : '.airlock-svg-desktop');
        const svgText = activeSvg ? activeSvg.textContent || '' : '';
        const svgScale = activeSvg ? activeSvg.getBoundingClientRect().width / (activeSvg.viewBox.baseVal.width || 1) : 1;
        const sub12Svg = activeSvg
          ? [...activeSvg.querySelectorAll('text')].filter((t) => {
              const fs = parseFloat(getComputedStyle(t).fontSize || '0') * svgScale;
              return fs < 12;
            }).length
          : 0;
        return {
          scrollWidth: doc.scrollWidth,
          clientWidth: doc.clientWidth,
          scrollHeight: doc.scrollHeight,
          innerHeight: window.innerHeight,
          innerWidth: window.innerWidth,
          h1Text: h1?.textContent || '',
          h1Weight: h1Style?.fontWeight || '',
          ctaHeight: ctaRect ? Math.round(ctaRect.height) : 0,
          ctaBottom: ctaRect ? Math.round(ctaRect.bottom) : 0,
          sub12Svg,
          hasBothShuttersLabeled:
            svgText.includes('Gateway risk check') &&
            svgText.includes('No new findings') &&
            svgText.includes('Team boundary') &&
            svgText.includes('Outside boundary'),
          hasRecordedInCi: bodyText.includes('Recorded in CI'),
          hasCleanZeroEgress: bodyText.includes('No request sent (0 measured TCP/443, SYN, or DNS/53 packets).'),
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
      assert.equal(
        vpMetrics.scrollHeight <= vp.height + 4,
        true,
        `${vp.name}: Compare hero height ${vpMetrics.scrollHeight}px exceeds 1.0x viewport ${vp.height}px`,
      );
      assert.equal(vpMetrics.sub12Svg, 0, `${vp.name}: found ${vpMetrics.sub12Svg} SVG <text> nodes < 12px`);
      assert.equal(vpMetrics.hasBothShuttersLabeled, true, `${vp.name}: both shutters must be labeled on SVG`);
      assert.equal(vpMetrics.hasRecordedInCi, true);
      assert.equal(vpMetrics.hasCleanZeroEgress, true);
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
      networkRequestLog = [];
      await cdp.evalJs(`document.querySelector('[data-action="studio-toggle"]').click()`);
      await waitForSelector(cdp, '.studio');
      if (!SKIP_SCREENSHOTS) {
        const shot = await cdp.send('Page.captureScreenshot', { format: 'png' });
        fs.writeFileSync(path.join(SHOTS_DIR, vp.name + '-studio.png'), Buffer.from(shot.data, 'base64'));
      }
      const checks = await cdp.evalJs(`(async () => {
        const get = selector => document.querySelector(selector);
        const set = (input, value) => { input.value = value; input.dispatchEvent(new Event('input')); };
        const state = () => get('.studio-verdict').dataset.state;
        const preset = get('.studio-heading select');
        const initial = state();
        set(preset, 'Multi-Service Incident Ops');
        const ops = get('.studio-verdict code').textContent;
        set(preset, 'Package Release Audit');
        const yaml = get('.studio pre').textContent;
        const toggle = get('.studio-rule input');
        toggle.click();
        const disabled = state();
        toggle.click();
        get('[data-action=add-rule]').click();
        const review = state();
        const conflict = get('.studio-issues').textContent;
        set(get('.studio-rule:last-child select'), 'deny');
        const blocked = state();
        const overflow = Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth,
          ...Array.from(document.querySelectorAll('.studio input, .studio select, .studio button'),
            el => el.getBoundingClientRect().right - innerWidth));
        get('.studio-rule:last-child [data-action=remove-rule]').click();
        set(get('.studio-fields input'), 'viewer');
        const role = state();
        set(get('.studio-fields input'), 'auditor');
        let copy = '';
        Object.defineProperty(navigator, 'clipboard', {value: {writeText: async text => { copy = text; }}});
        get('[data-action=copy-policy]').click();
        await Promise.resolve();
        return { initial, ops, disabled, review, blocked, role, overflow,
          conflict: conflict.includes('shadows'), copied: copy === yaml && yaml.includes('registry.npmjs.org'),
          csp: window.__studioCsp };
      })()`);
      assert.deepEqual(checks, { initial: 'allow', ops: 'incident_status', disabled: 'deny', review: 'escalate',
        blocked: 'deny', role: 'deny', overflow: 0, conflict: true, copied: true, csp: [] }, vp.name + JSON.stringify(checks));
      assert.equal(networkRequestLog.length, 0, 'Studio must stay offline');
      if (vp.width === 1440) {
        await cdp.send('Browser.setDownloadBehavior', {behavior: 'allow', downloadPath: tmpWork});
        await cdp.evalJs(`document.querySelector('[data-action=save-policy]').click()`);
        const file = path.join(tmpWork, 'policy.yaml');
        for (let i = 0; i < 40 && !fs.existsSync(file); i++) await sleep(50);
        assert.equal(fs.readFileSync(file, 'utf8'), await cdp.evalJs("document.querySelector('.studio pre').textContent"));
      }
      console.log(vp.name, 'Studio PASS, overflow', checks.overflow);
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

    // 3a. Click boundary gate shutter -> cause readout < 500ms with 0px vertical CLS
    const ctaTopBefore = await cdp.evalJs(
      `Math.round(document.querySelector('[data-action="replay-fix"]').getBoundingClientRect().top)`,
    );
    const t0 = Date.now();
    await cdp.evalJs(
      `document.querySelector('.airlock-svg-desktop [data-gate="boundary"]').dispatchEvent(new MouseEvent('click', { bubbles: true }))`,
    );
    await waitForSelector(cdp, '.gate-cause-readout', 500);
    const readoutMs = Date.now() - t0;
    const ctaTopAfter = await cdp.evalJs(
      `Math.round(document.querySelector('[data-action="replay-fix"]').getBoundingClientRect().top)`,
    );
    assert.ok(readoutMs < 500, `Gate cause readout took ${readoutMs}ms >= 500ms`);
    assert.ok(Math.abs(ctaTopAfter - ctaTopBefore) <= 2, `Gate click caused vertical CLS: ${ctaTopBefore} -> ${ctaTopAfter}`);
    const causeText = await cdp.evalJs(
      `document.querySelector('.gate-cause-readout').textContent`,
    );
    assert.ok(causeText.includes('Outside boundary'));
    assert.ok(causeText.includes('Counterexample'));

    // 3b. Open Inspect evidence -> verify open summary/egress/diff, collapsed <details>, formatted counterexample, focus retention
    await cdp.evalJs(`document.querySelector('[data-action="toggle-evidence"]').click()`);
    await waitForSelector(cdp, '#evidence-drawer:not([hidden])');
    const drawerInitial = await cdp.evalJs(`(() => {
      const d = document.querySelector('#evidence-drawer');
      const details = [...d.querySelectorAll('details')];
      return {
        text: d.innerText,
        detailsCount: details.length,
        openDetailsCount: details.filter((x) => x.open).length,
        hasTablist: Boolean(d.querySelector('[role="tablist"]')),
      };
    })()`);
    assert.ok(drawerInitial.text.includes('Matches the published digest'));
    assert.ok(drawerInitial.text.includes('TCP/443: 0 pkts'));
    assert.ok(drawerInitial.text.includes('Compare policies'));
    assert.equal(drawerInitial.detailsCount, 3, 'Prover, Case C/D, and Ledger must be <details>');
    assert.equal(drawerInitial.openDetailsCount, 0, 'Secondary drawer sections must be collapsed by default');
    assert.equal(drawerInitial.hasTablist, true, 'Policy diff switcher must use role=tablist');

    // Expand <details> sections to verify formatted counterexample, Case C/D, and 56-row ledger
    await cdp.evalJs(`document.querySelectorAll('#evidence-drawer details summary').forEach((s) => s.click())`);
    const expandedDrawerText = await cdp.evalJs(
      `document.querySelector('#evidence-drawer').innerText`,
    );
    assert.ok(expandedDrawerText.includes('Unsupported policy'));
    assert.ok(expandedDrawerText.includes('CVE-2021-44228'));
    assert.ok(expandedDrawerText.includes('Counterexample: POST /collect'));
    assert.equal(expandedDrawerText.includes('{"domain"'), false, 'Counterexample must use formatted summary, not raw JSON');

    // Toggle Show full hashes -> verify focus stays on button (not BODY)
    await cdp.evalJs(`(() => {
      const btn = document.querySelector('[data-action="toggle-full-hashes"]');
      btn.focus();
      btn.click();
    })()`);
    await waitForSelector(cdp, '.hash-inventory');
    const hashFocusCheck = await cdp.evalJs(`(() => ({
      hasFullSha: document.querySelector('.hash-inventory').innerText.includes(${JSON.stringify(ciBundle.sha256)}),
      activeAction: document.activeElement?.getAttribute?.('data-action') || '',
      activeTag: document.activeElement?.tagName || '',
    }))()`);
    assert.equal(hashFocusCheck.hasFullSha, true, 'Full 64-char SHA-256 must appear when toggled');
    assert.equal(hashFocusCheck.activeTag, 'BUTTON');
    assert.equal(hashFocusCheck.activeAction, 'toggle-full-hashes');

    // Collapse evidence again
    await cdp.evalJs(`document.querySelector('[data-action="toggle-evidence"]').click()`);

    // 3c. Replay the fix stepper (Case D default, 4-milestone rail, 3 controls, 220ms transitions, focus retention, Arrow keys)
    await cdp.evalJs(`document.querySelector('[data-action="replay-fix"]').click()`);
    await waitForSelector(cdp, '.replay-stage');

    const replayInit = await cdp.evalJs(`(() => {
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
        caseDActive: document.querySelector('[data-action="replay-case-D"]')?.getAttribute('aria-pressed') === 'true',
        milestoneCount: document.querySelectorAll('[data-milestone-id]').length,
        hasResume: Boolean(document.querySelector('[data-action="replay-play-pause"]')),
      };
    })()`);
    const leafDurs = replayInit.leafDur.split(',').map((s) => s.trim()).filter(Boolean);
    assert.ok(
      leafDurs.length > 0 && leafDurs.every((d) => d === '0.22s'),
      `P2-2: normal-mode shutter transitionDuration must be 0.22s (220ms), got: ${replayInit.leafDur}`,
    );
    assert.equal(replayInit.caseDActive, true, 'Case D · OpenClaw turn must be the default Replay case');
    assert.equal(replayInit.milestoneCount, 4, 'Replay must use 4-milestone rail');
    assert.equal(replayInit.hasResume, false, 'Resume auto-play button must be ablated');

    // Focus Next button and trigger Enter via CDP Input.dispatchKeyEvent from step 1 -> step 2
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
    const replayEndCheck = await cdp.evalJs(`(() => {
      const svg = document.querySelector('.airlock-svg-replay');
      const gate2 = svg?.querySelector('[data-shutter="2"]');
      const outcome = svg?.querySelector('[data-replay-outcome="true"]');
      const g2Rect = gate2?.getBoundingClientRect();
      const outRect = outcome?.getBoundingClientRect();
      return {
        text: document.querySelector('.replay-stage')?.innerText || '',
        nextLabel: document.querySelector('[data-replay-next-label]')?.textContent || '',
        activeTag: document.activeElement?.tagName || '',
        activeAction: document.activeElement?.getAttribute?.('data-action') || '',
        transitionRuns: window.__cgTransitionRuns || 0,
        sameSvg: svg === window.__cgReplaySvgRef,
        outcomeRightOfGate2: Boolean(g2Rect && outRect && outRect.left > g2Rect.right),
      };
    })()`);
    assert.ok(replayEndCheck.text.includes('HTTP 200'));
    assert.ok(replayEndCheck.text.includes('CVE-2021-44228'));
    assert.equal(replayEndCheck.nextLabel, 'Start over', 'Next CTA must become Start over on Step 8');
    assert.equal(replayEndCheck.activeTag, 'BUTTON');
    assert.equal(replayEndCheck.activeAction, 'replay-next');
    assert.equal(replayEndCheck.sameSvg, true, 'P2-2: SVG node must remain mounted across all 8 replay steps');
    assert.equal(replayEndCheck.outcomeRightOfGate2, true, 'F6: Step 8 outcome must render right of Gate 2');
    assert.ok(replayEndCheck.transitionRuns >= 1, `P2-2: expected real shutter transitionrun >= 1 in normal mode, got ${replayEndCheck.transitionRuns}`);

    // Verify Case D Step 3 via milestone jump (Too broad) uses sb-05 and GET /v1/vulns/*
    await cdp.evalJs(`document.querySelector('[data-action="replay-milestone-1"]').click()`);
    await sleep(40);
    const caseDStep3 = await cdp.evalJs(`(() => ({
      meta: document.querySelector('[data-replay-meta]')?.textContent || '',
      svgText: document.querySelector('.airlock-svg-replay')?.textContent || '',
      hasBroadToken: Boolean(document.querySelector('.airlock-svg-replay .cg-token-broad')),
    }))()`);
    assert.ok(caseDStep3.meta.includes('sb-05'), `P0-5: Case D Step 3 must show sb-05, got: ${caseDStep3.meta}`);
    assert.ok(caseDStep3.svgText.includes('GET /v1/vulns/*'), `P0-5: Case D Step 3 must show GET /v1/vulns/*, got: ${caseDStep3.svgText}`);
    assert.equal(caseDStep3.hasBroadToken, true, 'Step 3 must visually highlight wildcard * token');

    // ArrowRight -> Step 4 must highlight narrowed advisory token; switch to Case B -> sb-03
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'ArrowRight', code: 'ArrowRight' });
    await cdp.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'ArrowRight', code: 'ArrowRight' });
    await sleep(40);
    const step4Check = await cdp.evalJs(`(() => ({
      summary: document.querySelector('[data-replay-summary]')?.textContent || '',
      hasNarrowToken: Boolean(document.querySelector('.airlock-svg-replay .cg-token-narrow')),
    }))()`);
    assert.ok(step4Check.summary.includes('Step 4 of 8'));
    assert.equal(step4Check.hasNarrowToken, true, 'Step 4 must visually highlight narrowed advisory token');

    await cdp.evalJs(`document.querySelector('[data-action="replay-case-B"]').click()`);
    await sleep(40);
    await cdp.evalJs(`document.querySelector('[data-action="replay-milestone-1"]').click()`);
    await sleep(40);
    const caseBStep3Meta = await cdp.evalJs(`document.querySelector('[data-replay-meta]')?.textContent || ''`);
    assert.ok(caseBStep3Meta.includes('sb-03'), `Case B Step 3 must show sb-03, got: ${caseBStep3Meta}`);

    // Previous, Start over via Step 8, Back to comparison
    await cdp.evalJs(`(() => {
      document.querySelector('[data-action="replay-prev"]').click();
      document.querySelector('[data-action="replay-milestone-3"]').click();
      document.querySelector('[data-action="replay-next"]').click();
      document.querySelector('[data-action="replay-back"]').click();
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
        await Promise.race([cdp.send('Browser.close'), sleep(1000)]);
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
      await Promise.race([exited, sleep(1500)]);
      if (chromeProc.exitCode === null) {
        try { chromeProc.kill('SIGKILL'); } catch { /* ignore */ }
      }
    }
    if (serverUnstaged) {
      serverUnstaged.closeAllConnections?.();
      serverUnstaged.close();
    }
    if (serverStaged) {
      serverStaged.closeAllConnections?.();
      serverStaged.close();
    }
    try {
      fs.rmSync(tmpWork, { recursive: true, force: true, maxRetries: 8, retryDelay: 150 });
    } catch {
      // ignore transient OS lock on deleted temp folder
    }
  }
}

run()
  .then(() => process.exit(0))
  .catch((err) => {
    console.error('CDP E2E FAILED:', err);
    process.exit(1);
  });
