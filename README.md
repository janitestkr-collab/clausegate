# ClauseGate

Dual-prover Policy Advisor gatekeeper for NVIDIA OpenShell sandboxes.

ClauseGate pairs OpenShell's gateway incremental risk check (`prover: no new findings`) with an independent host-side `openshell-prover` full-policy boundary check before any Policy Advisor proposal can be approved.

## Repository Layout

- `contracts/` — Team base policy (`base.yaml`), boundary policy (`boundary.yaml`), Case C non-applied REST audit fixture (`audit-unsupported.yaml`), synthetic provider profile (`cg-demo-provider.yaml`), JSON Schema (`clausegate.v1.schema.json`), TypeScript contract types (`types.ts`), and deterministic synthetic sample bundle (`fixtures/sample-bundle.v1.json`).
- `host/` — Node 24 TypeScript ESM gatekeeper daemon built on pinned `@ai-openshell/sdk@0.1.13` raw RPCs (`getDraftPolicy`, `approveDraftChunk` with pinned `reviewToken` + `requestId`, `rejectDraftChunk`, `getSandboxPolicyStatus`) and `sandbox.watchLogs`, plus protobuf candidate synthesis verification, strict YAML allowlist projection, `openshell-prover` `execFile` runner, durable intent journal, allowlist sanitizer, pseudonymizer, and RFC 8785 JCS SHA-256 bundler.
- `sandbox/` — Pinned `python:3.12-slim` Dockerfile and read-only deterministic `/usr/local/bin/cg-advisory` lookup tool.
- `proof/` — Reproducible `₩0` GitHub Actions (`ubuntu-24.04`) proof scripts for Cases A, B, C, and D, plus bundle merger/verifier.
- `tests/unit/` — Offline unit test suite (`T01`–`T50`) using Node's built-in test runner (`node --test`).
- `.github/workflows/clausegate-proof.yml` — Manual (`workflow_dispatch`) three-stage CI proof pipeline (`control`, `agent`, `merge-verify`).

## Local Verification (Offline)

Requires Node `>=24.16.0 <25` (or `>=26.1.0`). No local Docker, Ollama, or OpenClaw installation is required for offline tests.

```bash
npm ci
npm run typecheck
npm run build
npm test
npm run verify-fixture
```

## Scope & License

- The host gatekeeper assumes exclusive control of approvals for the sandbox under review.
- Supported YAML v1 policy fields are projected via a strict allowlist; unsupported shapes fail closed.
- Bundle SHA-256 digests use RFC 8785 JCS over `payload` for tamper detection against a published CI digest and are not a publisher signature.
- Project source code is MIT-licensed (`LICENSE`); third-party components and licenses are documented in `THIRD-PARTY-NOTICES.md`.
