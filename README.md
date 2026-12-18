# ClauseGate

Dual-prover Policy Advisor gatekeeper for NVIDIA OpenShell sandboxes (`v0.1.12`).

ClauseGate pairs OpenShell's gateway incremental risk check (`prover: no new findings`) with an independent host-side `openshell-prover` full-policy boundary check before any Policy Advisor proposal can be approved.

- **Live Evidence Inspector:** https://clausegate.quiet-ledger-27a12e8884b5.workers.dev/ *(read-only static replay; never approves requests)*
- **Recorded CI Proof Run:** `50390839285` (attempt `1`, proof tag `v0.1.0-proof`, commit `e5b9c36cfe3428be288c420b3ed50fdd562d16ff`) — https://github.com/janitestkr-collab/clausegate/actions/runs/50390839285
- **Published Bundle RFC 8785 JCS SHA-256:** `39bff2da45256082d28b2ec896b4a8eef9eb8302ad503afb8f228caaa715f672` (`inspector/public/bundles/clausegate-39bff2da45256082.v1.json`)

## Repository Layout

- `contracts/` — Team base policy (`base.yaml`), boundary policy (`boundary.yaml`), Case C non-applied REST audit fixture (`audit-unsupported.yaml`), synthetic provider profile (`cg-demo-provider.yaml`), JSON Schema (`clausegate.v1.schema.json`), TypeScript contract types (`types.ts`), and deterministic synthetic sample bundle (`fixtures/sample-bundle.v1.json`).
- `host/` — Node 24 TypeScript ESM gatekeeper daemon built on pinned `@ai-openshell/sdk@0.1.13` raw RPCs (`getDraftPolicy`, `approveDraftChunk` with pinned `reviewToken` + `requestId`, `rejectDraftChunk`, `getSandboxPolicyStatus`) and `sandbox.watchLogs`, plus protobuf candidate synthesis verification, strict YAML allowlist projection, `openshell-prover` `execFile` runner, durable intent journal, allowlist sanitizer, pseudonymizer, and RFC 8785 JCS SHA-256 bundler.
- `sandbox/` — Pinned `python:3.12-slim` Dockerfile and read-only deterministic `/usr/local/bin/cg-advisory` lookup tool.
- `proof/` — Reproducible GitHub Actions (`ubuntu-24.04`) proof scripts for Cases A, B, C, and D, plus bundle merger/verifier.
- `inspector/` — Plain Vite + strict TypeScript + plain CSS static evidence inspector (zero runtime dependencies, Web Crypto RFC 8785 JCS verification, memory-only local BYO file verification, strict CSP `_headers`, Cloudflare Workers Static Assets `wrangler.jsonc`).
- `tests/unit/` — Offline host unit test suite (`T01`–`T50` plus 25 regression tests = `75` total) using `node --test`.
- `.github/workflows/clausegate-proof.yml` — Manual (`workflow_dispatch`, `contents: read`, SHA-pinned actions) three-stage CI proof pipeline (`control`, `agent`, `merge-verify`).

## Local Verification (Offline)

Requires Node `>=24.16.0 <25` (or `>=26.1.0`). No local Docker, Ollama, or OpenClaw installation is required for offline tests (`T01`–`T60` plus 31 regression tests = `91` total: `75` host + `16` inspector).

```bash
# Host gatekeeper & bundler (T01–T50 + 25 regressions)
npm ci
npm run typecheck
npm run build
npm test
npm run verify-fixture

# Static evidence inspector (T51–T60 + 6 regressions)
cd inspector
npm ci
npm test
```

## Reproducing the Live Proof in GitHub Actions (No Paid Key)

1. Fork this repository and enable GitHub Actions on a standard `ubuntu-24.04` runner with free minutes and storage available.
2. Open **Actions → ClauseGate proof → Run workflow** on release tag `v0.1.0-proof` (commit `e5b9c36cfe3428be288c420b3ed50fdd562d16ff`).
   - `control` runs `T01`–`T50` plus 25 regressions, Case A (`A-auto` vs `A-gated` on identical `POST /collect` bytes with host `FORWARD`-chain non-local IPv4/IPv6 `iptables`/`ip6tables` packet counters), Case B (denial → mechanistic draft rejected → broad `GET /v1/vulns/*` rejected → narrow `GET /v1/vulns/GHSA-jfh8-c2jp-5v3q` approved & reloaded → live OSV HTTP 200 `CVE-2021-44228` → outside path `HTTP 403` + supervisor `HTTP:DENIED`), and Case C (Landlock `EACCES` vs plain Docker with UID parity, non-curl Python blocked by binary identity paired with same-sandbox `curl` HTTP 200 control and ordered `ALLOWED` → `DENIED` events, non-applied REST `audit` fixture `openshell-prover` exit `3`, synthetic `cg-demo` provider placeholder check).
   - `agent` runs Case D with `openclaw@2026.12.15`, `@openclaw/openshell-sandbox@2026.12.15`, and local CPU Ollama `qwen3:4b-instruct-2507-q4_K_M` (`16384` context, `q8_0` KV cache) on synthetic ticket `R17`.
   - `merge-verify` seals `clausegate.v1.json` with RFC 8785 JCS SHA-256, runs `inspector` tests (`T51`–`T60` + 6 regressions), runs headless Chrome CDP verification (`SKIP_SCREENSHOTS=1 npm run e2e:cdp`), and re-seals with the full-job disk peak and exact parsed test counts (`91/91`).
3. Download the `clausegate-evidence-bundle` artifact and open `clausegate.v1.json` locally in the inspector (`Open evidence file`). It is verified strictly in browser memory with zero network calls.

*Note on commit history:* Follow-up commits after `v0.1.0-proof` (`e5b9c36`) only update documentation, inspector bundle staging, and post-deploy evidence without modifying `host/`, `sandbox/`, `contracts/`, `proof/`, or `.github/` (verify with `git diff v0.1.0-proof -- host sandbox contracts proof .github`).

## Scope & License

- OpenShell's `auto` proposal approval mode is an explicit opt-in; the gateway risk check and `openshell-prover` boundary check answer different questions.
- The host gatekeeper assumes exclusive control of approvals for the sandbox under review.
- Supported YAML v1 policy fields are projected via a strict allowlist; unsupported shapes fail closed.
- Bundle SHA-256 digests use RFC 8785 JCS over `payload` for tamper detection against a published CI digest and are not a cryptographic publisher signature.
- Project source code is MIT-licensed (`LICENSE`); third-party components and licenses are documented in `THIRD-PARTY-NOTICES.md`.
