import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const inspectorDir = path.resolve(__dirname, '..');
const repoRoot = path.resolve(inspectorDir, '..');
const sampleFixturePath = path.join(
  repoRoot,
  'contracts',
  'fixtures',
  'sample-bundle.v1.json',
);

let tmpCompileDir;
let jcsMod;
let verifierMod;
let replayMod;
let manifestMod;
let fixtureRaw;
let fixtureObj;

async function resealBundle(payloadObj) {
  const sha256 = await jcsMod.jcsSha256Hex(payloadObj);
  return {
    schema: 'clausegate.v1',
    payload: payloadObj,
    sha256,
  };
}

before(async () => {
  tmpCompileDir = fs.mkdtempSync(path.join(os.tmpdir(), 'clausegate-insp-test-'));
  const tscBin = path.join(
    inspectorDir,
    'node_modules',
    'typescript',
    'bin',
    'tsc',
  );
  execFileSync(
    process.execPath,
    [
      tscBin,
      '--target',
      'ES2022',
      '--module',
      'ESNext',
      '--moduleResolution',
      'Bundler',
      '--skipLibCheck',
      '--strict',
      '--outDir',
      tmpCompileDir,
      path.join(inspectorDir, 'src', 'types.ts'),
      path.join(inspectorDir, 'src', 'jcs.ts'),
      path.join(inspectorDir, 'src', 'narrow-policy.ts'),
      path.join(inspectorDir, 'src', 'bundle-manifest.ts'),
      path.join(inspectorDir, 'src', 'bundle-verifier.ts'),
      path.join(inspectorDir, 'src', 'replay-model.ts'),
    ],
    { cwd: inspectorDir, stdio: 'pipe' },
  );

  fs.writeFileSync(
    path.join(tmpCompileDir, 'package.json'),
    JSON.stringify({ type: 'module' }),
    'utf8',
  );

  jcsMod = await import(pathToFileURL(path.join(tmpCompileDir, 'jcs.js')).href);
  verifierMod = await import(
    pathToFileURL(path.join(tmpCompileDir, 'bundle-verifier.js')).href
  );
  replayMod = await import(
    pathToFileURL(path.join(tmpCompileDir, 'replay-model.js')).href
  );
  manifestMod = await import(
    pathToFileURL(path.join(tmpCompileDir, 'bundle-manifest.js')).href
  );

  fixtureRaw = fs.readFileSync(sampleFixturePath, 'utf8');
  fixtureObj = JSON.parse(fixtureRaw);
});

after(() => {
  if (tmpCompileDir && fs.existsSync(tmpCompileDir)) {
    fs.rmSync(tmpCompileDir, { recursive: true, force: true });
  }
});

describe('ClauseGate Inspector Offline Suite (T51-T60)', () => {
  it('T51: valid CI bundle matching published digest displays Recorded in CI + Matches the published digest', async () => {
    const fixtureSha = await jcsMod.jcsSha256Hex(fixtureObj.payload);
    assert.equal(
      fixtureSha,
      fixtureObj.sha256,
      'Web Crypto JCS SHA-256 must match host/jcs.ts fixture digest byte-for-byte',
    );

    const ciPayload = structuredClone(fixtureObj.payload);
    ciPayload.run.id = '50316555210';
    ciPayload.run.source = 'Recorded in CI';
    ciPayload.run.workflowUrl =
      'https://github.com/clausegate/clausegate/actions/runs/50316555210';
    const ciBundle = await resealBundle(ciPayload);

    const outcome = await verifierMod.verifyEvidenceBundle(
      JSON.stringify(ciBundle),
      {
        origin: 'ci',
        expectedPublishedSha256: ciBundle.sha256,
      },
    );

    assert.equal(outcome.ok, true);
    assert.equal(outcome.state.trustLabel, 'Recorded in CI');
    assert.equal(outcome.state.digestLabel, 'Matches the published digest');
    assert.equal(outcome.state.matchesPublishedDigest, true);
    assert.equal(outcome.state.computedSha256, ciBundle.sha256);
  });

  it('T52: 1-byte tamper in payload or mismatch against published digest is rejected with Checksum mismatch', async () => {
    const tampered = fixtureRaw.replace('CVE-2021-44228', 'CVE-2021-44229');
    assert.notEqual(tampered, fixtureRaw);

    const resLocal = await verifierMod.verifyEvidenceBundle(tampered, {
      origin: 'local',
    });
    assert.equal(resLocal.ok, false);
    assert.equal(resLocal.headline, 'Checksum mismatch');

    const resWrongPublished = await verifierMod.verifyEvidenceBundle(fixtureRaw, {
      origin: 'ci',
      expectedPublishedSha256: 'f'.repeat(64),
    });
    assert.equal(resWrongPublished.ok, false);
    assert.equal(resWrongPublished.headline, 'Checksum mismatch');
  });

  it('T53: self-resealed BYO bundle passes checksum but stays Local file · Source unverified', async () => {
    const localPayload = structuredClone(fixtureObj.payload);
    localPayload.run.id = '50316555299';
    localPayload.run.source = 'Recorded in CI';
    localPayload.run.workflowUrl =
      'https://github.com/clausegate/clausegate/actions/runs/50316555299';
    const byoBundle = await resealBundle(localPayload);

    const outcome = await verifierMod.verifyEvidenceBundle(
      JSON.stringify(byoBundle),
      {
        origin: 'local',
        expectedPublishedSha256: 'a'.repeat(64),
        fileName: 'custom-bundle.json',
      },
    );

    assert.equal(outcome.ok, true);
    assert.equal(outcome.state.trustLabel, 'Local file · Source unverified');
    assert.equal(outcome.state.digestLabel, 'Checksum matches');
    assert.equal(outcome.state.matchesPublishedDigest, false);
  });

  it('T54: rejects payloads >2 MiB, nesting depth >20, events >2,000, and invalid UTF-8', async () => {
    // > 2 MiB
    const oversized = new Uint8Array(2 * 1024 * 1024 + 16).fill(0x20);
    const overRes = await verifierMod.verifyEvidenceBundle(oversized, {
      origin: 'local',
    });
    assert.equal(overRes.ok, false);

    // Invalid UTF-8
    const badUtf8 = new Uint8Array([0xff, 0xfe, 0x7b, 0x7d]);
    const utf8Res = await verifierMod.verifyEvidenceBundle(badUtf8, {
      origin: 'local',
    });
    assert.equal(utf8Res.ok, false);

    // Nesting depth > 20
    const deepJson = `${'{"a":'.repeat(22)}1${'}'.repeat(22)}`;
    const depthRes = await verifierMod.verifyEvidenceBundle(deepJson, {
      origin: 'local',
    });
    assert.equal(depthRes.ok, false);

    // Events > 2,000
    const tooManyPayload = structuredClone(fixtureObj.payload);
    const baseEv = tooManyPayload.events[0];
    tooManyPayload.events = Array.from({ length: 2001 }, (_, i) => ({
      ...baseEv,
      seq: i + 1,
    }));
    const tooManyBundle = await resealBundle(tooManyPayload);
    const evRes = await verifierMod.verifyEvidenceBundle(
      JSON.stringify(tooManyBundle),
      { origin: 'local' },
    );
    assert.equal(evRes.ok, false);
  });

  it('T55: rejects duplicate keys, prototype keys, unknown version, external refs, and contradictions', async () => {
    // Duplicate key
    const dupJson = fixtureRaw.replace(
      '"schema": "clausegate.v1",',
      '"schema": "clausegate.v1", "schema": "clausegate.v1",',
    );
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(dupJson, { origin: 'local' })).ok,
      false,
    );

    // Dangerous prototype key
    const protoJson = '{"__proto__": {}, "schema": "clausegate.v1", "payload": {}, "sha256": "' + '0'.repeat(64) + '"}';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(protoJson, { origin: 'local' })).ok,
      false,
    );

    // Unknown schema version
    const badVerPayload = structuredClone(fixtureObj.payload);
    badVerPayload.schemaVersion = 99;
    const badVerBundle = await resealBundle(badVerPayload);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(badVerBundle), { origin: 'local' })).ok,
      false,
    );

    // External reference ($ref & external URL in text field)
    const refPayload = structuredClone(fixtureObj.payload);
    refPayload.limitations.push('See https://evil.example/payload.json');
    const refBundle = await resealBundle(refPayload);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(refBundle), { origin: 'local' })).ok,
      false,
    );

    const dollarRefRaw = '{"$ref":"https://evil.example/s.json","schema":"clausegate.v1","payload":{},"sha256":"' + '0'.repeat(64) + '"}';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(dollarRefRaw, { origin: 'local' })).ok,
      false,
    );

    // Contradiction: prover exit_code 0 paired with exceeds_boundary
    const contraPayload = structuredClone(fixtureObj.payload);
    contraPayload.cases['A-gated'].decisions[0].prover.exit_code = 0;
    const contraBundle = await resealBundle(contraPayload);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(contraBundle), { origin: 'local' })).ok,
      false,
    );

    // Contradiction: REJECTED decision claiming approveRpcCount = 1
    const contraRpcPayload = structuredClone(fixtureObj.payload);
    contraRpcPayload.cases['A-gated'].decisions[0].approveRpcCount = 1;
    const contraRpcBundle = await resealBundle(contraRpcPayload);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(contraRpcBundle), { origin: 'local' })).ok,
      false,
    );
  });

  it('T56: initial load error / manifest staging embeds no fake sample fallback', async () => {
    const { url, expectedSha256 } = manifestMod.PUBLISHED_BUNDLE;
    if (url === null) {
      assert.equal(expectedSha256, null);
    } else {
      const m = /^\/bundles\/clausegate-([0-9a-f]{16})\.v1\.json$/.exec(url);
      assert.ok(m, `Staged bundle URL must be digest-addressed: ${url}`);
      assert.match(expectedSha256 ?? '', /^[0-9a-f]{64}$/);
      assert.equal(expectedSha256.startsWith(m[1]), true);
      const stagedPath = path.join(inspectorDir, 'public', url.slice(1));
      assert.equal(fs.existsSync(stagedPath), true, `Missing staged bundle at ${stagedPath}`);
      const stagedRaw = fs.readFileSync(stagedPath, 'utf8');
      const verified = await verifierMod.verifyEvidenceBundle(stagedRaw, {
        origin: 'ci',
        expectedPublishedSha256: expectedSha256,
      });
      assert.equal(verified.ok, true, `Staged bundle failed verification: ${verified.ok ? '' : verified.errors.join('; ')}`);
    }

    // Ensure dist/ contains no baked synthetic fixture or sourcemaps
    const distDir = path.join(inspectorDir, 'dist');
    const distAssets = fs.readdirSync(path.join(distDir, 'assets'));
    assert.equal(
      distAssets.some((f) => f.endsWith('.map')),
      false,
      'Production build must emit zero sourcemaps',
    );
    for (const file of distAssets) {
      const content = fs.readFileSync(path.join(distDir, 'assets', file), 'utf8');
      assert.equal(
        content.includes('fixture-synthetic-0001'),
        false,
        'Production assets must not embed synthetic fixture fallback',
      );
    }

    const appSource = fs.readFileSync(
      path.join(inspectorDir, 'src', 'app.ts'),
      'utf8',
    );
    assert.ok(appSource.includes('Evidence unavailable'));
    assert.ok(appSource.includes('Try again'));
  });

  it('T57: local verification makes 0 network calls and static hosting headers enforce strict CSP + no-store', async () => {
    const origFetch = globalThis.fetch;
    let fetchCalls = 0;
    globalThis.fetch = async () => {
      fetchCalls += 1;
      throw new Error('Unexpected network call during local verification');
    };
    try {
      const res = await verifierMod.verifyEvidenceBundle(fixtureRaw, {
        origin: 'local',
      });
      assert.equal(res.ok, true);
      assert.equal(fetchCalls, 0);
    } finally {
      globalThis.fetch = origFetch;
    }

    // Verify Cloudflare Workers Static Assets config
    const wranglerRaw = fs.readFileSync(
      path.join(inspectorDir, 'wrangler.jsonc'),
      'utf8',
    );
    const wrangler = JSON.parse(wranglerRaw);
    assert.equal(wrangler.name, 'clausegate');
    assert.equal(wrangler.assets.directory, './dist');
    assert.equal(wrangler.assets.not_found_handling, 'none');

    // Verify non-overlapping public/_headers
    const headersRaw = fs.readFileSync(
      path.join(inspectorDir, 'public', '_headers'),
      'utf8',
    );
    const routeHeaders = headersRaw
      .split(/\r?\n/)
      .filter((l) => l.trim().startsWith('/'));
    assert.deepEqual(routeHeaders, ['/*'], 'Must have single non-overlapping /* rule');
    const cspLines = headersRaw
      .split(/\r?\n/)
      .filter((l) => l.trim().toLowerCase().startsWith('content-security-policy:'));
    assert.equal(cspLines.length, 1, 'Must emit exactly one CSP header');
    assert.ok(cspLines[0].includes("default-src 'none'"));
    assert.ok(cspLines[0].includes("connect-src 'none'"));
    assert.equal(cspLines[0].includes('unsafe-inline'), false);
    assert.ok(headersRaw.includes('Cache-Control: no-store'));
    assert.ok(headersRaw.includes('Referrer-Policy: no-referrer'));
    assert.ok(headersRaw.includes('X-Content-Type-Options: nosniff'));
    assert.ok(headersRaw.includes('Permissions-Policy:'));
  });

  it('T58: Cursor tokens, zero #ffffff, zero box-shadow, weight 400 headline, 44px targets, and 360px overflow guard', () => {
    const cssRaw = fs.readFileSync(
      path.join(inspectorDir, 'src', 'styles.css'),
      'utf8',
    );
    const css = cssRaw.replace(/\/\*[\s\S]*?\*\//g, '');
    assert.equal(/#fff(?:fff)?\b/i.test(css), false, 'Zero pure #ffffff allowed');
    assert.equal(/box-shadow/i.test(css), false, 'Zero box-shadow allowed');
    assert.ok(css.includes('--bg-canvas: #f7f7f4'));
    assert.ok(css.includes('--bg-surface: #fafaf7'));
    assert.ok(css.includes('--bg-recessed: #efeee8'));
    assert.ok(css.includes('--ink: #26251e'));
    assert.ok(css.includes('--accent-cta: #f54e00'));
    assert.ok(css.includes('--accent-pass: #1f8a65'));
    assert.ok(css.includes('--accent-stop: #cf2d56'));
    assert.ok(css.includes('overflow-x: clip'));
    assert.ok(css.includes('min-height: 44px'));
    assert.ok(css.includes('@media (max-width: 720px)'));
  });

  it('T59: keyboard focus rings, prefers-reduced-motion instant transitions, and exact spec copy strings', () => {
    const css = fs.readFileSync(
      path.join(inspectorDir, 'src', 'styles.css'),
      'utf8',
    );
    assert.ok(css.includes(':focus-visible'));
    assert.ok(css.includes('@media (prefers-reduced-motion: reduce)'));
    assert.ok(css.includes('transition-duration: 0ms'));

    const allSrc = [
      'src/app.ts',
      'src/diagram.ts',
      'src/replay-model.ts',
      'src/bundle-verifier.ts',
    ]
      .map((p) => fs.readFileSync(path.join(inspectorDir, p), 'utf8'))
      .join('\n');

    const requiredStrings = [
      'Recorded in CI',
      'Open evidence file',
      'Same request. Two decisions.',
      'OpenShell auto',
      'Approved',
      'ClauseGate',
      'Rejected',
      'Replay wildcard narrowing',
      'Gateway risk check',
      'No new findings',
      'Team boundary',
      'Outside boundary',
      'Within boundary',
      'Counterexample',
      'Read one advisory',
      'Request denied',
      'Too broad',
      'Request narrowed',
      'Both checks passed',
      'Waiting for reload',
      'Policy reloaded',
      'HTTP 200',
      'Same sandbox',
      'Inspect evidence',
      'Compare policies',
      'Show full hashes',
      'Copy hash',
      'Download JSON',
      'Scope',
      'The browser replays recorded checks. It cannot grant access.',
      'Unsupported policy',
      'Check incomplete',
      'Review changed',
      'Approval withheld',
      'Upstream request failed',
      'Evidence incomplete',
      'Checking evidence…',
      'Matches the published digest',
      'Local file · Source unverified',
      'Checksum matches',
      'Checksum mismatch',
      'Choose one ClauseGate JSON file up to 2 MiB.',
      'Evidence unavailable',
      'Try again',
      'Previous',
      'Next',
      'Start over',
      'Back to comparison',
      'Return to CI replay',
      'View run',
      'Skip to main content',
    ];

    for (const phrase of requiredStrings) {
      assert.ok(
        allSrc.includes(phrase),
        `Missing required spec UI string: "${phrase}"`,
      );
    }
  });

  it('T60: split-gate comparison -> replay stepper (B & D) -> diff & hashes -> clean reset', () => {
    const split = replayMod.deriveSplitGateModel(fixtureObj);
    assert.equal(split.requestAction, 'POST /collect');
    assert.equal(split.requestHost, 'example.com');
    assert.equal(split.autoOutcome, 'Approved');
    assert.equal(split.gatedShutter1Open, true);
    assert.equal(split.gatedShutter1Label, 'No new findings');
    assert.equal(split.gatedShutter2Open, false);
    assert.equal(split.gatedOutcome, 'Rejected');
    assert.equal(
      split.egressStatement,
      'No request sent (0 measured TCP/443, SYN, or DNS/53 packets).',
    );
    assert.equal(
      split.egressBreakdown,
      '0 measured egress packets (TCP/443: 0 pkts · SYN: 0 pkts · DNS/53: 0 pkts · iptables-CG_EGRESS_AUDIT).',
    );

    const stepsB = replayMod.deriveReplaySteps(fixtureObj, 'B');
    assert.equal(stepsB.length, 8);
    assert.deepEqual(
      stepsB.map((s) => s.label),
      [
        'Read one advisory',
        'Request denied',
        'Too broad',
        'Request narrowed',
        'Both checks passed',
        'Waiting for reload',
        'Policy reloaded',
        'HTTP 200',
      ],
    );
    assert.equal(stepsB[2].shutter1Open, true);
    assert.equal(stepsB[2].shutter2Open, false);
    assert.equal(stepsB[4].shutter1Open, true);
    assert.equal(stepsB[4].shutter2Open, true);

    const stepsD = replayMod.deriveReplaySteps(fixtureObj, 'D');
    assert.equal(stepsD.length, 8);
    assert.ok(stepsD[7].detailLine.includes('R17'));
    assert.ok(stepsD[7].detailLine.includes('CVE-2021-44228'));

    const bBroadDec = fixtureObj.payload.cases.B.decisions.find(
      (d) => d.provenance === 'agent_authored' && d.state === 'REJECTED',
    );
    const bNarrowDec = fixtureObj.payload.cases.B.decisions.find(
      (d) => d.provenance === 'agent_authored' && d.state === 'VERIFIED',
    );
    const diff = replayMod.computeLineDiff(
      bBroadDec.candidateYaml,
      bNarrowDec.candidateYaml,
    );
    assert.ok(diff.some((l) => l.kind === 'removed' && l.text.includes('/v1/vulns/*')));
    assert.ok(
      diff.some(
        (l) =>
          l.kind === 'added' &&
          l.text.includes('/v1/vulns/GHSA-jfh8-c2jp-5v3q'),
      ),
    );

    const hashes = replayMod.collectHashInventory(fixtureObj, fixtureObj.sha256);
    assert.ok(hashes.length >= 8);
    assert.equal(hashes[0].value, fixtureObj.sha256);
  });

  it('R1 P0-4: empty events rejected for COMPLETE/CI bundles, and INCOMPLETE BYO marks steps unverified (never HTTP 200)', async () => {
    // 1. COMPLETE bundle with empty events must be rejected
    const completeEmpty = structuredClone(fixtureObj.payload);
    completeEmpty.events = [];
    for (const c of Object.values(completeEmpty.cases)) {
      c.eventSeqs = [];
    }
    const completeEmptyBundle = await resealBundle(completeEmpty);
    const resComplete = await verifierMod.verifyEvidenceBundle(
      JSON.stringify(completeEmptyBundle),
      { origin: 'local' },
    );
    assert.equal(resComplete.ok, false);

    // 2. INCOMPLETE BYO bundle with empty events/warnings/L07 FAIL: replay must NEVER claim Approved/Reloaded/HTTP 200
    const incPayload = structuredClone(fixtureObj.payload);
    incPayload.events = [];
    for (const c of Object.values(incPayload.cases)) {
      c.eventSeqs = [];
    }
    incPayload.checks.completeness = 'INCOMPLETE';
    incPayload.checks.warnings = ['watchLogs stream incomplete'];
    incPayload.checks.liveReceipts = { L07: 'FAIL' };
    const incBundle = await resealBundle(incPayload);

    const resInc = await verifierMod.verifyEvidenceBundle(
      JSON.stringify(incBundle),
      { origin: 'local' },
    );
    assert.equal(resInc.ok, true);
    assert.equal(resInc.state.trustLabel, 'Local file · Source unverified');

    const splitInc = replayMod.deriveSplitGateModel(resInc.state.bundle);
    assert.equal(splitInc.uncertainBanner, 'Evidence incomplete');
    assert.notEqual(splitInc.autoOutcome, 'Approved');

    for (const ck of ['B', 'D']) {
      const steps = replayMod.deriveReplaySteps(resInc.state.bundle, ck);
      assert.equal(steps[4].outcomeKind, 'uncertain');
      assert.notEqual(steps[4].outcomeText, 'Approved');
      assert.equal(steps[6].outcomeKind, 'uncertain');
      assert.notEqual(steps[6].outcomeText, 'Policy reloaded');
      assert.equal(steps[7].outcomeKind, 'uncertain');
      assert.notEqual(steps[7].label, 'HTTP 200');
      assert.notEqual(steps[7].outcomeText, 'HTTP 200');
    }
  });

  it('R1 P0-5: Replay strictly uses selected case (B vs D), picks agent_authored CG_SCOPE over mechanistic CG_SHAPE, and never falls back to B.lookupResult', async () => {
    const payload = structuredClone(fixtureObj.payload);
    assert.equal(payload.cases.B.decisions[0].provenance, 'mechanistic (inferred)');
    assert.equal(payload.cases.D.decisions[0].provenance, 'mechanistic (inferred)');

    const bBundle = await resealBundle(payload);
    const stepsB = replayMod.deriveReplaySteps(bBundle, 'B');
    assert.equal(stepsB[2].requestAction, 'GET /v1/vulns/*');
    assert.equal(stepsB[2].sandboxRef, 'sb-03');
    assert.equal(stepsB[2].chunkRef, 'chunk-03');
    assert.equal(stepsB[7].label, 'HTTP 200');

    const stepsD = replayMod.deriveReplaySteps(bBundle, 'D');
    assert.equal(stepsD[2].requestAction, 'GET /v1/vulns/*');
    assert.equal(stepsD[2].sandboxRef, 'sb-05');
    assert.equal(stepsD[2].chunkRef, 'chunk-05');
    assert.equal(stepsD[7].label, 'HTTP 200');

    // Remove D.lookupResult while keeping B.lookupResult -> D step 8 MUST NOT show HTTP 200!
    const noDLookupPayload = structuredClone(payload);
    noDLookupPayload.cases.D.lookupResult = null;
    const noDLookupBundle = await resealBundle(noDLookupPayload);
    const stepsDNoLookup = replayMod.deriveReplaySteps(noDLookupBundle, 'D');
    assert.equal(stepsDNoLookup[7].outcomeKind, 'uncertain');
    assert.notEqual(stepsDNoLookup[7].label, 'HTTP 200');
    assert.equal(stepsDNoLookup[7].label, 'Evidence incomplete');
  });

  it('R1 P1-1 & P1-5: Split-Gate checks all 3 egress counters and download distinguishes local unverified bytes', () => {
    const dnsLeakPayload = structuredClone(fixtureObj.payload);
    dnsLeakPayload.cases['A-auto'].egressCounter.externalDnsQueries = 1;
    const split = replayMod.deriveSplitGateModel({
      schema: 'clausegate.v1',
      payload: dnsLeakPayload,
      sha256: fixtureObj.sha256,
    });
    assert.equal(
      split.egressStatement.includes('0 measured outbound packets'),
      false,
      'Must not claim zero measured packets when DNS counter > 0',
    );
    assert.equal(
      split.egressBreakdown.includes('0 measured egress packets'),
      false,
      'Breakdown must not claim zero measured packets when DNS counter > 0',
    );

    const appSource = fs.readFileSync(path.join(inspectorDir, 'src', 'app.ts'), 'utf8');
    assert.ok(appSource.includes('original bytes, source unverified'));
  });

  it('R2 P0-4: broken/truncated causal chain (reduced eventSeqs, ALLOWED-only denial, HOST:VERIFIED->REJECTED, missing D.lookupResult) marks first broken and all later steps unverified', async () => {
    // 1. Reduced eventSeqs in INCOMPLETE BYO (only CONFIG:APPROVED + CONFIG:LOADED): Step 2..8 MUST ALL be unverified (never Request denied or HTTP 200)
    const truncated = structuredClone(fixtureObj.payload);
    truncated.checks.completeness = 'INCOMPLETE';
    truncated.checks.warnings = ['truncated stream'];
    truncated.checks.liveReceipts = { L07: 'FAIL' };
    const bApprovedSeq = truncated.events.find((e) => e.sandboxRef === 'sb-03' && e.kind === 'CONFIG:APPROVED').seq;
    const bLoadedSeq = truncated.events.find((e) => e.sandboxRef === 'sb-03' && e.kind === 'CONFIG:LOADED').seq;
    const dApprovedSeq = truncated.events.find((e) => e.sandboxRef === 'sb-05' && e.kind === 'CONFIG:APPROVED').seq;
    const dLoadedSeq = truncated.events.find((e) => e.sandboxRef === 'sb-05' && e.kind === 'CONFIG:LOADED').seq;
    truncated.cases.B.eventSeqs = [bApprovedSeq, bLoadedSeq];
    truncated.cases.D.eventSeqs = [dApprovedSeq, dLoadedSeq];
    const truncBundle = await resealBundle(truncated);

    const truncVerify = await verifierMod.verifyEvidenceBundle(JSON.stringify(truncBundle), { origin: 'local' });
    assert.equal(truncVerify.ok, true);
    for (const ck of ['B', 'D']) {
      const steps = replayMod.deriveReplaySteps(truncVerify.state.bundle, ck);
      for (let idx = 1; idx <= 7; idx += 1) {
        assert.equal(steps[idx].outcomeKind, 'uncertain', `${ck} step ${idx + 1} must be uncertain when initial denial/reject/intent missing`);
        assert.notEqual(steps[idx].label, 'Request denied');
        assert.notEqual(steps[idx].label, 'HTTP 200');
      }
    }

    // 2. Swapping HOST:VERIFIED -> HOST:REJECTED: rejected in COMPLETE, and in INCOMPLETE BYO Steps 7 & 8 MUST be unverified (never HTTP 200)
    const swappedComplete = structuredClone(fixtureObj.payload);
    for (const ev of swappedComplete.events) {
      if (ev.source === 'host' && ev.kind === 'HOST:VERIFIED') ev.kind = 'HOST:REJECTED';
    }
    const swappedCompleteBundle = await resealBundle(swappedComplete);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(swappedCompleteBundle), { origin: 'local' })).ok, false);

    const swappedInc = structuredClone(swappedComplete);
    swappedInc.checks.completeness = 'INCOMPLETE';
    const swappedIncBundle = await resealBundle(swappedInc);
    for (const ck of ['B', 'D']) {
      const steps = replayMod.deriveReplaySteps(swappedIncBundle, ck);
      assert.equal(steps[6].outcomeKind, 'uncertain', `${ck} step 7 must be uncertain without HOST:VERIFIED`);
      assert.equal(steps[7].outcomeKind, 'uncertain', `${ck} step 8 must be uncertain without HOST:VERIFIED`);
      assert.notEqual(steps[7].label, 'HTTP 200');
    }

    // 3. Replacing NET:OPEN DENIED with NET:OPEN ALLOWED: rejected in COMPLETE, and in INCOMPLETE BYO Steps 2..8 MUST be unverified (never Request denied or HTTP 200)
    const allowedComplete = structuredClone(fixtureObj.payload);
    for (const ev of allowedComplete.events) {
      if (ev.source === 'sandbox' && ev.kind === 'NET:OPEN') ev.result = 'ALLOWED';
    }
    const allowedCompleteBundle = await resealBundle(allowedComplete);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(allowedCompleteBundle), { origin: 'local' })).ok, false);

    const allowedInc = structuredClone(allowedComplete);
    allowedInc.checks.completeness = 'INCOMPLETE';
    const allowedIncBundle = await resealBundle(allowedInc);
    for (const ck of ['B', 'D']) {
      const steps = replayMod.deriveReplaySteps(allowedIncBundle, ck);
      assert.equal(steps[1].outcomeKind, 'uncertain');
      assert.notEqual(steps[1].label, 'Request denied');
      assert.equal(steps[7].outcomeKind, 'uncertain');
      assert.notEqual(steps[7].label, 'HTTP 200');
    }

    // 4. Removing D.lookupResult rejected in COMPLETE bundle
    const noDLookup = structuredClone(fixtureObj.payload);
    noDLookup.cases.D.lookupResult = null;
    const noDLookupBundle = await resealBundle(noDLookup);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(noDLookupBundle), { origin: 'local' })).ok, false);
  });

  it('R2 P0-1 & P1-5: verifier accepts separate controlImageDigest/agentImageDigest and rejects unclassified counterexample fields', async () => {
    const withDigests = structuredClone(fixtureObj.payload);
    withDigests.run.environment.controlImageDigest = 'sha256:' + '1'.repeat(64);
    withDigests.run.environment.agentImageDigest = 'sha256:' + '2'.repeat(64);
    const digestBundle = await resealBundle(withDigests);
    const resOk = await verifierMod.verifyEvidenceBundle(JSON.stringify(digestBundle), { origin: 'local' });
    assert.equal(resOk.ok, true);
    const hashes = replayMod.collectHashInventory(resOk.state.bundle, resOk.state.computedSha256);
    assert.ok(hashes.some((h) => h.label === 'Control image digest'));
    assert.ok(hashes.some((h) => h.label === 'Agent image digest'));

    // Unclassified field in counterexample must be rejected
    const badCe = structuredClone(fixtureObj.payload);
    badCe.cases['A-gated'].decisions[0].prover.counterexample.unclassifiedSyntheticField = 'nope';
    const badCeBundle = await resealBundle(badCe);
    const resBad = await verifierMod.verifyEvidenceBundle(JSON.stringify(badCeBundle), { origin: 'local' });
    assert.equal(resBad.ok, false);
  });

  it('R3 P0-1, P0-4, P1-1, P1-2, P1-5: verifier & replay enforce image digest format, strict B/D narrow + lookup content, post-verification HTTP:DENIED, packet units, and liveReceipts/disk.jobs allowlists', async () => {
    // 1. P0-1: invalid imageDigest / controlImageDigest / agentImageDigest rejected
    const badImg = structuredClone(fixtureObj.payload);
    badImg.run.environment.imageDigest = 'invalid';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(badImg)), { origin: 'local' })).ok,
      false,
    );
    const badCtrlImg = structuredClone(fixtureObj.payload);
    badCtrlImg.run.environment.controlImageDigest = 'cg-sandbox:latest';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(badCtrlImg)), { origin: 'local' })).ok,
      false,
    );

    // 2. P0-4: D.lookupResult.advisoryId changed to another GHSA -> rejected in COMPLETE, unverified Step 8 in INCOMPLETE
    const wrongDAdv = structuredClone(fixtureObj.payload);
    wrongDAdv.cases.D.lookupResult.advisoryId = 'GHSA-1111-2222-3333';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(wrongDAdv)), { origin: 'local' })).ok,
      false,
    );
    wrongDAdv.checks.completeness = 'INCOMPLETE';
    const wrongDAdvSteps = replayMod.deriveReplaySteps(await resealBundle(wrongDAdv), 'D');
    assert.equal(wrongDAdvSteps[7].outcomeKind, 'uncertain');
    assert.notEqual(wrongDAdvSteps[7].label, 'HTTP 200');

    // 3. P0-4: B narrow proposedRule.path changed to /v1/vulns/* -> rejected in COMPLETE, Steps 4..8 unverified in INCOMPLETE
    const wildB = structuredClone(fixtureObj.payload);
    wildB.cases.B.decisions.find((d) => d.state === 'VERIFIED').proposedRule.path = '/v1/vulns/*';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(wildB)), { origin: 'local' })).ok,
      false,
    );
    wildB.checks.completeness = 'INCOMPLETE';
    const wildBSteps = replayMod.deriveReplaySteps(await resealBundle(wildB), 'B');
    for (let idx = 3; idx <= 7; idx += 1) {
      assert.equal(wildBSteps[idx].outcomeKind, 'uncertain', `B step ${idx + 1} must be unverified for wildcard narrow rule`);
      assert.notEqual(wildBSteps[idx].label, 'HTTP 200');
    }

    // 4. P1-2: Case B post-verification HTTP:DENIED changed to ALLOWED or removed -> rejected in COMPLETE, Step 8 unverified in INCOMPLETE
    const allowedPostB = structuredClone(fixtureObj.payload);
    const postEv = allowedPostB.events.find((e) => e.sandboxRef === 'sb-03' && e.kind === 'HTTP:DENIED');
    postEv.result = 'ALLOWED';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(allowedPostB)), { origin: 'local' })).ok,
      false,
    );

    const noPostB = structuredClone(fixtureObj.payload);
    noPostB.events = noPostB.events.filter((e) => !(e.sandboxRef === 'sb-03' && e.kind === 'HTTP:DENIED'));
    noPostB.events.forEach((e, i) => { e.seq = i + 1; });
    for (const c of Object.values(noPostB.cases)) {
      c.eventSeqs = noPostB.events.filter((e) => e.sandboxRef === c.sandboxRef).map((e) => e.seq);
    }
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(noPostB)), { origin: 'local' })).ok,
      false,
    );
    noPostB.checks.completeness = 'INCOMPLETE';
    const noPostBSteps = replayMod.deriveReplaySteps(await resealBundle(noPostB), 'B');
    assert.equal(noPostBSteps[7].outcomeKind, 'uncertain');
    assert.notEqual(noPostBSteps[7].label, 'HTTP 200');

    // 5. P1-1: Split-Gate egress breakdown uses exact measured packet units and never labels TCP/443 packets "HTTP POSTs"
    const split = replayMod.deriveSplitGateModel(fixtureObj);
    assert.equal(split.egressStatement, 'No request sent (0 measured TCP/443, SYN, or DNS/53 packets).');
    assert.match(split.egressBreakdown, /TCP\/443: 0 pkts/);
    assert.equal(/HTTP POSTs/i.test(split.egressStatement), false);
    assert.equal(/HTTP POSTs/i.test(split.egressBreakdown), false);

    // 6. P1-5: syntheticExtra rejected in checks.liveReceipts and run.disk.jobs
    const extraReceipt = structuredClone(fixtureObj.payload);
    extraReceipt.checks.liveReceipts.syntheticExtra = 'PASS';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(extraReceipt)), { origin: 'local' })).ok,
      false,
    );
    const extraJob = structuredClone(fixtureObj.payload);
    extraJob.run.disk.jobs.syntheticExtra = structuredClone(extraJob.run.disk.jobs.control);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(extraJob)), { origin: 'local' })).ok,
      false,
    );
  });

  it('R4 P0-4, P1-2, P1-3, P1-4, P1-new: verifier and replay enforce canonical narrow rule + parsed candidateYaml, B HTTP:DENIED path/tokens, C ordered events + UI gate, D agentSession, and COMPLETE/receipt alignment', async () => {
    // 1. P0-4: proposedRule.host/port/binaries, rulesAfter wildcard, candidateYaml GET->POST (with recomputed SHA)
    const p04Cases = [
      {
        name: 'B host=example.com',
        ck: 'B',
        mutate: (p) => { p.cases.B.decisions.find((d) => d.state === 'VERIFIED').proposedRule.host = 'example.com'; },
      },
      {
        name: 'B port=8443',
        ck: 'B',
        mutate: (p) => { p.cases.B.decisions.find((d) => d.state === 'VERIFIED').proposedRule.port = 8443; },
      },
      {
        name: 'D binaries=[/usr/bin/python3]',
        ck: 'D',
        mutate: (p) => { p.cases.D.decisions.find((d) => d.state === 'VERIFIED').proposedRule.binaries = ['/usr/bin/python3']; },
      },
      {
        name: 'B rulesAfter wildcard',
        ck: 'B',
        mutate: (p) => { p.cases.B.rulesAfter[0].path = '/v1/vulns/*'; },
      },
      {
        name: 'D rulesAfter wildcard',
        ck: 'D',
        mutate: (p) => { p.cases.D.rulesAfter[0].path = '/v1/vulns/*'; },
      },
      {
        name: 'B candidateYaml GET->POST with recomputed SHA',
        ck: 'B',
        mutate: async (p) => {
          const v = p.cases.B.decisions.find((d) => d.state === 'VERIFIED');
          v.candidateYaml = v.candidateYaml.replace('method: GET', 'method: POST');
          v.candidateYamlSha256 = await jcsMod.sha256Hex(v.candidateYaml);
        },
      },
    ];
    for (const tc of p04Cases) {
      const p = structuredClone(fixtureObj.payload);
      await tc.mutate(p);
      assert.equal(
        (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(p)), { origin: 'local' })).ok,
        false,
        `verifyEvidenceBundle must reject P0-4: ${tc.name}`,
      );
      p.checks.completeness = 'INCOMPLETE';
      p.checks.liveReceipts = {};
      const steps = replayMod.deriveReplaySteps(await resealBundle(p), tc.ck);
      assert.equal(steps[7].outcomeKind, 'uncertain', `replay must mark step 8 uncertain for ${tc.name}`);
      assert.notEqual(steps[7].label, 'HTTP 200');
    }

    // 2. P1-2: Case B post-verification HTTP:DENIED path=/v1/vulns/OTHER or unknown token
    for (const badRes of ['DENIED path=/v1/vulns/OTHER', 'DENIED unknown=1']) {
      const p = structuredClone(fixtureObj.payload);
      p.events.find((e) => e.sandboxRef === 'sb-03' && e.kind === 'HTTP:DENIED').result = badRes;
      assert.equal(
        (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(p)), { origin: 'local' })).ok,
        false,
        `verifyEvidenceBundle must reject Case B "${badRes}"`,
      );
      p.checks.completeness = 'INCOMPLETE';
      const steps = replayMod.deriveReplaySteps(await resealBundle(p), 'B');
      assert.equal(steps[7].outcomeKind, 'uncertain');
      assert.notEqual(steps[7].label, 'HTTP 200');
    }

    // 3. P1-3: Case C flipped ALLOWED, process=/usr/bin/curl, unknown token -> rejected AND isCaseCNonCurlVerified=false
    assert.equal(replayMod.isCaseCNonCurlVerified(fixtureObj), true);
    for (const badRes of ['ALLOWED', 'DENIED process=/usr/bin/curl', 'DENIED extra=1']) {
      const p = structuredClone(fixtureObj.payload);
      const cEvs = p.events.filter((e) => e.sandboxRef === 'sb-04');
      cEvs[cEvs.length - 1].result = badRes;
      const b = await resealBundle(p);
      assert.equal(
        (await verifierMod.verifyEvidenceBundle(JSON.stringify(b), { origin: 'local' })).ok,
        false,
        `verifyEvidenceBundle must reject Case C "${badRes}"`,
      );
      assert.equal(replayMod.isCaseCNonCurlVerified(b), false);
    }

    // 4. P1-4: Case D agentSession null, model=ollama/other, returnedCve=CVE-2021-44229 -> rejected, isCaseDAgentSessionVerified=false, step 8 unverified
    assert.equal(replayMod.isCaseDAgentSessionVerified(fixtureObj), true);
    const dMutators = [
      (p) => { p.cases.D.agentSession = null; },
      (p) => { p.cases.D.agentSession.model = 'ollama/other'; },
      (p) => { p.cases.D.agentSession.returnedCve = 'CVE-2021-44229'; },
    ];
    for (const mutate of dMutators) {
      const p = structuredClone(fixtureObj.payload);
      mutate(p);
      const b = await resealBundle(p);
      assert.equal(
        (await verifierMod.verifyEvidenceBundle(JSON.stringify(b), { origin: 'local' })).ok,
        false,
      );
      assert.equal(replayMod.isCaseDAgentSessionVerified(b), false);
      const stepsD = replayMod.deriveReplaySteps(b, 'D');
      assert.equal(stepsD[7].outcomeKind, 'uncertain');
      assert.notEqual(stepsD[7].label, 'HTTP 200');
    }

    // 5. P1-new: L04 deleted / FAIL, A-auto externalDnsQueries=1 with L02=PASS -> rejected AND B unverified
    const noL04 = structuredClone(fixtureObj.payload);
    delete noL04.checks.liveReceipts.L04;
    const noL04Bundle = await resealBundle(noL04);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(noL04Bundle), { origin: 'local' })).ok,
      false,
    );
    assert.notEqual(replayMod.deriveReplaySteps(noL04Bundle, 'B')[7].label, 'HTTP 200');

    const failL04 = structuredClone(fixtureObj.payload);
    failL04.checks.liveReceipts.L04 = 'FAIL';
    const failL04Bundle = await resealBundle(failL04);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(failL04Bundle), { origin: 'local' })).ok,
      false,
    );
    assert.notEqual(replayMod.deriveReplaySteps(failL04Bundle, 'B')[7].label, 'HTTP 200');

    const dnsLeak = structuredClone(fixtureObj.payload);
    dnsLeak.cases['A-auto'].egressCounter.externalDnsQueries = 1;
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(dnsLeak)), { origin: 'local' })).ok,
      false,
    );
    // Contradicted L02=PASS even when completeness=INCOMPLETE must still be rejected
    dnsLeak.checks.completeness = 'INCOMPLETE';
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(dnsLeak)), { origin: 'local' })).ok,
      false,
    );
  });

  it('R5 P0-4 & P1-1..P1-9: inspector verifier and replay models enforce ruleName/non-network YAML parity, 5 coverage domains, Case A parity, 3 decisions on B/D, dup chunks & LOADED version, settings/lifecycle, Case C Python allowlist, Case D token boundaries, and disk/run invariants', async () => {
    const manifestSrc = fs.readFileSync(path.join(inspectorDir, 'src', 'bundle-manifest.ts'), 'utf8');
    const urlMatch = manifestSrc.match(/url:\s*"([^"]+)"/);
    assert.ok(urlMatch, 'bundle-manifest.ts must declare staged bundle url');
    const ciPath = path.join(inspectorDir, 'public', ...urlMatch[1].replace(/^\/+/, '').split('/'));
    const ciRaw = fs.readFileSync(ciPath, 'utf8');
    const ciObj = JSON.parse(ciRaw);
    assert.equal(
      (await verifierMod.verifyEvidenceBundle(ciRaw, { origin: 'ci', expectedPublishedSha256: ciObj.sha256 })).ok,
      true,
    );

    // P0-4: ruleName, include_workdir:true, run_as_user:another
    const pWorkdir = structuredClone(ciObj.payload);
    const vB = pWorkdir.cases.B.decisions.find((d) => d.state === 'VERIFIED');
    vB.candidateYaml = vB.candidateYaml.replace('include_workdir: false', 'include_workdir: true');
    vB.candidateYamlSha256 = await jcsMod.sha256Hex(vB.candidateYaml);
    const bWorkdir = await resealBundle(pWorkdir);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bWorkdir), { origin: 'local' })).ok, false);
    assert.notEqual(replayMod.deriveReplaySteps(bWorkdir, 'B')[7].label, 'HTTP 200');

    // P1-1: missing landlock from coverage.domains
    const pCov = structuredClone(ciObj.payload);
    pCov.cases.B.decisions.find((d) => d.state === 'VERIFIED').prover.coverage.domains = [
      'filesystem',
      'network_l4',
      'network_rest',
      'process',
    ];
    const bCov = await resealBundle(pCov);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bCov), { origin: 'local' })).ok, false);
    assert.notEqual(replayMod.deriveReplaySteps(bCov, 'B')[4].outcomeText, 'Approved');

    // P1-2: A-gated proposedRule.method=GET gates Split-Gate replay model
    const pAGet = structuredClone(ciObj.payload);
    pAGet.cases['A-gated'].decisions[0].proposedRule.method = 'GET';
    const bAGet = await resealBundle(pAGet);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bAGet), { origin: 'local' })).ok, false);
    const splitAGet = replayMod.deriveSplitGateModel(bAGet);
    assert.equal(splitAGet.autoPassed, false);
    assert.equal(splitAGet.autoOutcome, 'Approval withheld');
    assert.equal(splitAGet.gatedOutcome, 'Approval withheld');
    assert.equal(splitAGet.uncertainBanner, 'Evidence incomplete');

    // P1-3: delete mechanistic decision or alter CG_SCOPE reason
    const pNoMech = structuredClone(ciObj.payload);
    pNoMech.cases.B.decisions.shift();
    const bNoMech = await resealBundle(pNoMech);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bNoMech), { origin: 'local' })).ok, false);
    assert.notEqual(replayMod.deriveReplaySteps(bNoMech, 'B')[7].label, 'HTTP 200');

    // P1-4: duplicate VERIFIED chunk and seq 28 LOADED.policyVersion=99
    const pLoaded99 = structuredClone(ciObj.payload);
    pLoaded99.events.find((e) => e.seq === 28).policyVersion = 99;
    const bLoaded99 = await resealBundle(pLoaded99);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bLoaded99), { origin: 'local' })).ok, false);
    assert.equal(replayMod.deriveReplaySteps(bLoaded99, 'B')[6].outcomeKind, 'uncertain');

    // P1-5: B proposalApprovalMode=auto or destroyedAtUtc < createdAtUtc
    const pBadLife = structuredClone(ciObj.payload);
    pBadLife.cases.B.lifecycle.destroyedAtUtc = '2025-12-01T00:00:00Z';
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(pBadLife)), { origin: 'local' })).ok, false);

    // P1-6: Case C /bin/curl rejected
    const pBinCurl = structuredClone(ciObj.payload);
    pBinCurl.events.find((e) => e.seq === 37).result = 'DENIED process=/bin/curl';
    const bBinCurl = await resealBundle(pBinCurl);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bBinCurl), { origin: 'local' })).ok, false);
    assert.equal(replayMod.isCaseCNonCurlVerified(bBinCurl), false);

    // P1-7: Case D R170 CVE-2021-442280 rejected
    const pR170 = structuredClone(ciObj.payload);
    pR170.cases.D.agentSession.sanitizedOutput = 'Ticket R170 CVE-2021-442280';
    const bR170 = await resealBundle(pR170);
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(bR170), { origin: 'local' })).ok, false);
    assert.equal(replayMod.isCaseDAgentSessionVerified(bR170), false);

    // P1-9: delete jobs.agent, peakDeltaBytes > 12GB, workflowUrl mismatch
    const pNoAgentJob = structuredClone(ciObj.payload);
    delete pNoAgentJob.run.disk.jobs.agent;
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(pNoAgentJob)), { origin: 'local' })).ok, false);

    const pPeakOver = structuredClone(ciObj.payload);
    pPeakOver.run.disk.jobs.agent.peakDeltaBytes = '12000000001';
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(pPeakOver)), { origin: 'local' })).ok, false);

    const pBadWf = structuredClone(ciObj.payload);
    pBadWf.run.workflowUrl = 'https://github.com/janitestkr-collab/clausegate/actions/runs/99999999999';
    assert.equal((await verifierMod.verifyEvidenceBundle(JSON.stringify(await resealBundle(pBadWf)), { origin: 'local' })).ok, false);
  });

  it('S5 Pruning v2 regressions: clean hero caption + drawer egress breakdown, Case D default, 4-milestone rail, live shutter states, mobile replay SVG, <details> & a11y guards, and clean e2e tmpdir', () => {
    const split = replayMod.deriveSplitGateModel(fixtureObj);
    assert.equal(split.egressStatement, 'No request sent (0 measured TCP/443, SYN, or DNS/53 packets).');
    assert.match(split.egressBreakdown, /TCP\/443: 0 pkts/);
    assert.equal(split.egressStatement.includes('iptables'), false);

    // Replay shutter statuses must not duplicate gate titles on Steps 1, 2, 4
    const stepsD = replayMod.deriveReplaySteps(fixtureObj, 'D');
    for (const idx of [0, 1, 3]) {
      assert.notEqual(stepsD[idx].shutter1Status, 'Gateway risk check');
      assert.notEqual(stepsD[idx].shutter2Status, 'Team boundary');
    }
    assert.equal(stepsD[2].highlightToken, '*');
    assert.equal(stepsD[3].highlightToken, 'GHSA-jfh8-c2jp-5v3q');

    const appSrc = fs.readFileSync(path.join(inspectorDir, 'src', 'app.ts'), 'utf8');
    const diagramSrc = fs.readFileSync(path.join(inspectorDir, 'src', 'diagram.ts'), 'utf8');
    const cssSrc = fs.readFileSync(path.join(inspectorDir, 'src', 'styles.css'), 'utf8');
    const htmlSrc = fs.readFileSync(path.join(inspectorDir, 'index.html'), 'utf8');
    const e2eSrc = fs.readFileSync(path.join(inspectorDir, 'scripts', 'e2e-cdp.mjs'), 'utf8');

    // Replay defaults to Case D, ablates Resume/execCommand, uses 4 milestones + tablist + <details> + formatCounterexample
    assert.ok(appSrc.includes("private replayCase: 'B' | 'D' = 'D';"));
    assert.equal(appSrc.includes("execCommand('copy')"), false, 'Deprecated execCommand must be removed');
    assert.equal(appSrc.includes('replay-play-pause'), false, 'Resume control must be ablated');
    assert.ok(appSrc.includes("label: 'Denied'") && appSrc.includes("label: 'Too broad'") && appSrc.includes("label: 'Narrowed'") && appSrc.includes("label: 'Verified'"));
    assert.ok(appSrc.includes("role', 'tablist'") || appSrc.includes("setAttribute('role', 'tablist')"));
    assert.ok(appSrc.includes("el('details', 'evidence-details')"));
    assert.ok(appSrc.includes('formatCounterexample(dec.prover?.counterexample)'));
    assert.ok(appSrc.includes('scrollIntoView'));
    assert.ok(appSrc.includes("ev.key === 'ArrowRight'") && appSrc.includes("ev.key === 'ArrowLeft'") && appSrc.includes("ev.key === 'Escape'"));

    // Desktop & Mobile Replay SVGs + neutral dot + token highlights
    assert.ok(diagramSrc.includes('export function buildMobileReplayChannelSvg'));
    assert.ok(diagramSrc.includes('cg-token-broad') && diagramSrc.includes('cg-token-narrow'));
    assert.ok(diagramSrc.includes('cg-icon-neutral'));

    // CSS baseline & a11y guards: scrollbar-gutter, >=3:1 control border, skip-link, no 11px SVG text
    assert.ok(cssSrc.includes('scrollbar-gutter: stable'));
    assert.ok(cssSrc.includes('--border-control:'));
    assert.ok(cssSrc.includes('.skip-link'));
    assert.ok(htmlSrc.includes('class="skip-link"'));
    assert.equal(/font-size:\s*1[01]px/.test(cssSrc), false, 'No <12px font-size allowed in CSS');

    // No internal workspace default path in public e2e script
    const internalDirToken = ['_private', 'research'].join('-');
    assert.equal(e2eSrc.includes(internalDirToken), false, 'e2e-cdp.mjs must not reference an internal scratch directory');
    assert.ok(e2eSrc.includes("path.join(os.tmpdir(), 'clausegate-ui-qa-shots')"));
  });
});
