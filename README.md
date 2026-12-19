# ClauseGate

**Same request. Two decisions.** Formal team-boundary gatekeeping for NVIDIA OpenShell (`v0.1.12`) Policy Advisor.

NVIDIA OpenShell's optional Policy Advisor `auto` mode can approve an agent's `POST /collect` request to `example.com` while reporting `prover: no new findings`—because the gateway's incremental check asks whether a rule introduces a new risk relative to the current policy, not whether it stays inside your team's allowed scope. ClauseGate intercepts proposals on the host, pairs the gateway risk check with an independent `openshell-prover --boundary` check against an operator-owned ceiling policy, and rejects overbroad rules while allowing bounded requests to narrow and reload in the same sandbox.

- **Live Evidence Inspector:** https://clausegate.quiet-ledger-27a12e8884b5.workers.dev/ *(read-only static CI replay; never approves requests)*
- **Demo Video (80s, 1080p60):** https://youtu.be/eI3XQoTc3r0
- **Recorded CI proof for Cases A–D only:** `50411439386` (attempt `1`, proof tag `v0.1.0-proof`, commit `a0429ca239bde4630a7a50f319aba422e3ec637f`) — https://github.com/janitestkr-collab/clausegate/actions/runs/50411439386
- **Published Bundle RFC 8785 JCS SHA-256:** `197276cc214537f171d6a4a1f8d4cc9ee13538a6efba5088f23ef599c42d163e` (`inspector/public/bundles/clausegate-197276cc214537f1.v1.json`)

![ClauseGate live Split-Gate comparison (1440×900)](docs/evidence/live-compare-1440.png)

## Try Policy Studio locally

![Package Release Audit in the live Policy Studio. Disabling npm_metadata drops required lookups from 3/3 to 2/3, flags Express 5.1.0 and leaves two allowed rules for the auditor.](docs/evidence/live-studio-1440.png)

Build the host and Inspector as below, then run `npm run preview` in `inspector/`. Open **Policy Studio** and choose **Package Release Audit**. Set the role to `guest`, then click **Test** beside `npm_metadata`. Test changes only the method, host and path. The request stays denied until you enter `auditor`. Disable `npm_metadata` to see required lookups fall from **3/3 → 2/3** with Express 5.1.0 missing. The local simulation evaluates the same six requests for the selected role under the original and edited rules. Each preset keeps its edits until reset or reload.

**Download policy.yaml** and **Copy YAML** show the selected role and the number of exported allow rules. Zero grants produce a deny-all network map (`network_policies: {}`). **Save editable boundary** preserves every role, action and switch as JSON-form YAML for ClauseGate. Studio never applies a policy. Local tests parse the generated YAML and check decisions in ClauseGate. OpenShell loading, prover acceptance and runtime enforcement of Studio exports remain unverified. The production build embeds the staged CI bytes and verifies them in memory under `connect-src 'none'` when served with `public/_headers`.

### Use a team boundary on the host

```sh
# From the repo root after npm run build
node dist/host/team-cli.js contracts/team-boundary.yaml GET pypi.org /pypi/flask/3.1.0/json auditor
node dist/host/team-cli.js contracts/team-boundary.yaml > policy.yaml
npm run case:e
npm run case:e -- --live
npm run benchmark:policy
```

Edit [the team example](contracts/team-boundary.yaml) or use a Studio boundary. The host accepts the original [OpenShell v1 fixture](contracts/boundary.yaml) and a v2 document with an operator-selected `role` and a list of named `rules`. A rule matches a DNS host, method, exact path or slash-terminated prefix, and a role or `*`. Paths exclude queries, escapes and dot segments. Disabled rules are ignored. Deny takes precedence over escalate, then allow. Ties use exact match, longer prefix, specific role, then ascending name. No match denies. The CLI prints overlaps and fully shadowed rules to stderr.

One export covers one trusted role, HTTPS port 443 and `/usr/bin/curl` with the reference filesystem and process defaults. Review those defaults before applying. OpenShell does not authenticate the tester’s role. Bind each role to its own sandbox. Only allows are granted. Overlapping exceptions become [OpenShell deny_rules](https://docs.nvidia.com/openshell/v0.1.12/how-it-works/policies/network-rules) and descendants use `/**`. Keep the v2 source for escalation semantics.

`ClauseGateEngine` accepts either file via `boundaryPath`. It holds escalations for review and passes the full candidate plus a native ceiling to the independent prover. Approval still requires one concrete proposal at a time, pinned source and compiled bytes, gateway validation, provenance and the configured approval gates. Multiple boundary rules do not authorize bulk approvals. The v2 gateway test uses mocks. The existing OpenClaw harness and sealed bundle remain scoped to Cases A–D. No live OpenShell v2 or Case E CI run is claimed.

### Case E and benchmark scope

`npm run case:e` checks all six decisions locally. With `--live`, Node sends **three allowed GETs from the host** and validates npm Express 5.1.0, PyPI Flask 3.1.0 and the GitHub release. The other decisions stay local in both modes, with **one escalate** (archive) and **two deny** (publish and issues). None of those three requests is sent or recorded as a sandbox block.

An optional standalone runner uses the unedited Studio auditor preset from [contracts/presets.ts](contracts/presets.ts). After `npm run build`, export offline with `node proof/case-e-openshell.mjs > policy.yaml`. To try it on Linux with an existing OpenShell v0.1.12 gateway and a trusted local image built from this repository, run:

```sh
docker build -f sandbox/Dockerfile -t cg-sandbox:latest .
node proof/case-e-openshell.mjs --run
```

This opt-in smoke check creates a temporary sandbox with the generated policy, checks HTTP 200 on the three allowed GETs using curl, then deletes the sandbox. The remaining decisions are still local. This path is separate from CI and has no recorded run here.

The local benchmark replays fixed OSV and release traces with the same engine. Before human input, 4/5 OSV and 5/6 release requests reach allow or deny. All five required reads are allowed. Two escalations remain. The script measures warmed in-process decision time over 10,000 trace iterations, excluding compilation and I/O. Human time, operational savings and end-to-end latency are unmeasured.

## 60-Second Walkthrough (Recorded Outcomes)

1. Open the live inspector above: the default **Split-Gate** view compares identical `POST /collect` bytes to `example.com` across `OpenShell auto` (`Approved`) and `ClauseGate` (`Gateway risk check: No new findings` → `Team boundary: Outside boundary` → `Rejected`), with `0` measured outbound non-local packets (`FORWARD`-chain IPv4/IPv6 `iptables`/`ip6tables`; no code transmits to `example.com`).
2. Click **Replay wildcard narrowing** to step through **OpenClaw turn (Case D)** (real OpenClaw `2026.12.15` + `@openclaw/openshell-sandbox` + local CPU Ollama `qwen3:4b-instruct-2507-q4_K_M` turn on synthetic ticket `R17`, or switch to **Scripted control (Case B)**): `GET /v1/vulns/*` is rejected with `CG_SCOPE` and a concrete counterexample, narrowed to `GET /v1/vulns/GHSA-jfh8-c2jp-5v3q`, approved with a pinned `reviewToken`, reloaded in the same sandbox, and completes `HTTP 200` (`CVE-2021-44228`).
   - **Recorded metrics (run `50411439386`):** `0` unauthorized approvals · `0` manual approvals · `0` sandbox replacements · `18.8s` (`18,837 ms`) Case B denial-to-response policy loop · `66.3s` Case D sandbox lifetime (`23:51:26Z`–`23:52:32Z` within the `14m 39s` CPU-only agent CI job; no external manual baseline measured).
3. Expand **Inspect evidence** for policy diffs, `openshell-prover` JSON outputs (`exit 0/1/3`), Case B post-approval outside-path `HTTP 403` + `HTTP:DENIED`, Case C Landlock `EACCES` & non-curl Python binary-identity blocks, full SHA-256 hashes, and the 56-event audit ledger—or click **Open evidence file** to verify a bundle strictly in browser memory (`0` network calls).

## Why a Zero-Egress Base + Ceiling Boundary?

- Sandboxes boot with `network_policies: {}` (`contracts/base.yaml`) so compromised or prompt-injected startup steps have zero ambient egress.
- `contracts/boundary.yaml` represents an operator-owned ceiling policy (in this reference proof, scoped to one public read-only `api.osv.dev` advisory path so the workflow runs with zero secrets).
- Inside the sandbox, `/usr/local/bin/cg-advisory` performs the deterministic `policy.local` retry loop rather than letting untrusted LLM tokens parse raw gateway rejection strings or draft raw YAML—an intentional prompt-injection boundary. OpenClaw interprets ticket `R17`, launches and invokes the sandbox via `@openclaw/openshell-sandbox`, and returns the verified alias.
- Because OpenShell `v0.1.12`'s `PolicyChunk` protobuf does not yet carry a gateway-attested `origin` field, the proof harness exchanges correlation-only `/tmp` markers to tag `agent_authored` provenance; those files carry zero authority to grant access (every decision still requires `openshell-prover` exit `0`, protobuf synthesis parity, and a pinned `reviewToken`).

## Repository Layout

- `contracts/` — Base policy (`base.yaml`), boundary policy (`boundary.yaml`), Case C non-applied REST audit fixture (`audit-unsupported.yaml`), synthetic provider profile (`cg-demo-provider.yaml`), JSON Schema (`clausegate.v1.schema.json`), TypeScript types (`types.ts`), and synthetic fixture (`fixtures/sample-bundle.v1.json`).
- `host/` — Node 24 TypeScript ESM gatekeeper daemon built on pinned `@ai-openshell/sdk@0.1.13` raw RPCs (`getDraftPolicy`, `approveDraftChunk` with pinned `reviewToken` + `requestId`, `rejectDraftChunk`, `getSandboxPolicyStatus`) and `sandbox.watchLogs`, plus two-tier container image attribution, protobuf candidate synthesis verification, strict YAML allowlist projection, `openshell-prover` `execFile` runner, durable intent journal, allowlist sanitizer, pseudonymizer, and RFC 8785 JCS SHA-256 bundler.
- `sandbox/` — Pinned `python:3.12-slim` Dockerfile and read-only deterministic `/usr/local/bin/cg-advisory` helper.
- `proof/` — Local Case E and policy benchmark scripts, GitHub Actions proof scripts for Cases A–D and bundle merger/verifier.
- `inspector/` — Plain Vite + strict TypeScript + plain CSS static evidence inspector (zero runtime dependencies, Web Crypto RFC 8785 JCS verification, strict zero-dep YAML/semantic verification, memory-only local BYO verification, strict CSP `_headers`, Cloudflare Workers Static Assets `wrangler.jsonc`).
- `tests/unit/` — Offline host unit, regression and team policy tests using `node --test`.
- `.github/workflows/clausegate-proof.yml` — Manual (`workflow_dispatch`, `contents: read`, SHA-pinned actions) three-stage CI proof pipeline (`control`, `agent`, `merge-verify`).

## Setup & Local Verification (Offline)

Requires Node `>=24.16.0 <25` (or `>=26.1.0`). No local Docker, Ollama, or OpenClaw installation is required for offline verification.

| Revision | Host + Inspector | Evidence scope |
| --- | --- | --- |
| `v0.1.0-proof` | 87 + 18 | CI `50411439386` recorded 105/105, Cases A–D |
| `v1-submitted-20261219` | 87 + 19 | One post-CI Inspector regression test |
| `v2-submitted-20261219` | 90 + 19 | Studio and local Case E |
| v2.1 | 93 + 19 | Role retention, deny-all export and workflow comparison |

```bash
# Host gatekeeper & bundler (93 tests)
npm ci
npm run typecheck
npm run build
npm test
npm run verify-fixture

# Static evidence inspector (19 tests)
cd inspector
npm ci
npm test
```

## Reproducing the Live Proof in GitHub Actions (No Paid Key)

1. Fork this repository and enable GitHub Actions on standard `ubuntu-24.04` runners (requires free minutes and `~8 GB` temporary disk headroom during the Ollama CPU job).
2. Open **Actions → ClauseGate proof → Run workflow** on tag `v0.1.0-proof` (commit `a0429ca239bde4630a7a50f319aba422e3ec637f`).
   - `control` runs host tests (`87`), Case A (`A-auto` vs `A-gated` with `FORWARD`-chain non-local IPv4/IPv6 packet counters), Case B (denial → mechanistic draft rejected → broad `GET /v1/vulns/*` rejected → narrow `GET /v1/vulns/GHSA-jfh8-c2jp-5v3q` approved & reloaded → live OSV `HTTP 200` → outside path `HTTP 403` + supervisor `HTTP:DENIED`), and Case C (Landlock `EACCES` vs plain Docker with UID parity, non-curl Python blocked by binary identity paired with same-sandbox `curl` `HTTP 200`, non-applied REST `audit` fixture `openshell-prover` exit `3`, synthetic `cg-demo` provider placeholder).
   - `agent` runs Case D with `openclaw@2026.12.15`, `@openclaw/openshell-sandbox@2026.12.15`, and local CPU Ollama `qwen3:4b-instruct-2507-q4_K_M` (`16384` context, `q8_0` KV cache) on synthetic ticket `R17`.
   - `merge-verify` seals `clausegate.v1.json` with RFC 8785 JCS SHA-256, runs inspector tests and headless Chrome CDP E2E (`SKIP_SCREENSHOTS=1 npm run e2e:cdp`), and re-seals with per-job disk peaks (`control`: 376.9 MB, `agent`: 7.84 GB, `merge-verify`: 103.7 MB).
3. Download the `clausegate-evidence-bundle` artifact and open `clausegate.v1.json` in the inspector via **Open evidence file**.
   - **Failure recovery:** If a CI download step times out transiently (e.g., `curl` exit `28` or `ollama.com` stall), trigger a fresh `workflow_dispatch` so all three jobs share the same `runId` and `attempt=1`.

*Live deployment verification (`L08`):* Deployed from pre-docs commit `c5c3484` to Cloudflare Workers Static Assets (`6d3ab8c5-c5da-4934-9dc5-9ae7922cd52a`) at `https://clausegate.quiet-ledger-27a12e8884b5.workers.dev/`. Verified live `HTTP 200` on `/` and `/favicon.svg`, `HTTP 404` on `/_headers`, single strict CSP + `Cache-Control: no-store`, exact live bundle digest parity (`64,339` bytes, SHA-256 `3a9e2c5a6555357d10315f420e45cc70437ec0263ffebd18a2b9730217eaee5f`), and 3-tier E2E (Macro/Meso/Micro, `0` console/CSP/4xx/5xx errors, `0px` overflow at `360px`–`1440px`) on Chrome `158` and Edge `159` (both Chromium; Firefox, WebKit/Safari, and physical iOS/Android devices are unverified). Additional live captures: [Step 3 wildcard rejected](docs/evidence/live-replay-s3-1440.png) · [Step 8 HTTP 200 verified](docs/evidence/live-replay-s8-1440.png) · [Mobile 390px comparison](docs/evidence/live-compare-390.png).

The original submitted source remains at `v1-submitted-20261219`. The local utility upgrade changes the host, contracts, proof scripts and Inspector after that tag.

## Scope & License

- The original proof tag uses a single advisory. The sandbox helper and strict browser evidence checks retain that contract. Studio scenarios are separate simulations.
- **Control-plane separation:** OpenShell's `auto` mode is an explicit opt-in; the gateway risk check and `openshell-prover` boundary check answer different questions. Case B verifies the post-approval outside-path `HTTP 403` probe (`sb-03`); Case D verifies the OpenClaw + local Ollama turn (`sb-05`).
- **Trust & integrity limits:** The host gatekeeper assumes exclusive single-writer control of approvals for the sandbox under review. Supported YAML v1 fields are projected via a strict allowlist; unsupported shapes fail closed. `openshell-prover` includes structural fast paths, so this project does not claim Z3 SMT ran on every check. Bundle SHA-256 digests use RFC 8785 JCS over `payload` for tamper detection against a published CI digest and are not a cryptographic publisher signature.
- **License:** Project source code is MIT-licensed ([LICENSE](LICENSE)); third-party components and licenses are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
