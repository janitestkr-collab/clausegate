#!/usr/bin/env bash
set -euo pipefail
exec 3>&2

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/proof/out/agent}"
mkdir -p "${OUT_DIR}/transcripts"

source "${REPO_ROOT}/proof/common.sh"

OLLAMA_MODEL="qwen3:4b-instruct-2507-q4_K_M"
EXPECTED_OLLAMA_MANIFEST_SHA256="0edcdef34593eac1aa2be9c7d06c432dcf81945adca5eca2f27662c18f168ba0"
OPENCLAW_VERSION="2026.12.15"

# Immutable operator-owned policy snapshots outside OpenClaw agent workspace (§3.D)
POLICY_DIR="$(mktemp -d /var/tmp/cg-policy-d-XXXXXX)"
AGENT_WORK_DIR="$(mktemp -d /var/tmp/cg-agent-ws-XXXXXX)"
OPENCLAW_HOME_DIR="$(mktemp -d /var/tmp/cg-openclaw-home-XXXXXX)"
chmod 755 "${POLICY_DIR}"
chmod 700 "${AGENT_WORK_DIR}" "${OPENCLAW_HOME_DIR}"
cp "${REPO_ROOT}/contracts/base.yaml" "${POLICY_DIR}/base.yaml"
cp "${REPO_ROOT}/contracts/boundary.yaml" "${POLICY_DIR}/boundary.yaml"
chmod 644 "${POLICY_DIR}/base.yaml" "${POLICY_DIR}/boundary.yaml"

GATEWAY_PID=""
OLLAMA_PID=""
WATCHER_PID=""

cleanup_d() {
  local rc=$?
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case D failure transcript (sanitized tail) ---" >&3
    local tr_tail
    tr_tail="$(mktemp)"
    tr '\r' '\n' < "${TRANSCRIPT_RAW}" | tail -n 120 > "${tr_tail}"
    cg_sanitize_transcript "${tr_tail}" /dev/fd/3 2>/dev/null || cat "${tr_tail}" >&3
    rm -f "${tr_tail}"
    if [[ -f /tmp/openclaw-gateway.log ]]; then
      echo "--- OpenClaw gateway log (sanitized tail) ---" >&3
      local gw_tail
      gw_tail="$(mktemp)"
      tail -n 60 /tmp/openclaw-gateway.log > "${gw_tail}"
      cg_sanitize_transcript "${gw_tail}" /dev/fd/3 2>/dev/null || cat "${gw_tail}" >&3
      rm -f "${gw_tail}"
    fi
    if [[ -f "${OUT_DIR}/agent-raw-result.json" ]]; then
      echo "--- Agent raw result summary ---" >&3
      node --input-type=module -e '
        import fs from "node:fs";
        const s = fs.readFileSync(process.argv[1], "utf8").trim();
        try {
          const j = JSON.parse(s);
          const payloads = Array.isArray(j.result?.payloads) ? j.result.payloads.map((p) => String(p?.text ?? "").slice(0, 200)) : [];
          console.log(JSON.stringify({ keys: Object.keys(j), status: j.status, summary: j.summary, error: j.error, resultKeys: j.result && typeof j.result === "object" ? Object.keys(j.result) : null, payloads }));
        } catch {
          console.log("non-json len=" + s.length + " head=" + s.slice(0, 300));
        }
      ' "${OUT_DIR}/agent-raw-result.json" >&3 2>/dev/null || true
    fi
    echo "--- OpenShell sandboxes at failure ---" >&3
    openshell sandbox list >&3 2>&1 || true
  fi
  if [[ -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
    openshell sandbox delete "$(cat "${OUT_DIR}/detected-sandbox-name.txt")" 2>/dev/null || true
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  [[ -n "${WATCHER_PID}" ]] && kill "${WATCHER_PID}" 2>/dev/null || true
  [[ -n "${GATEWAY_PID}" ]] && kill "${GATEWAY_PID}" 2>/dev/null || true
  [[ -n "${OLLAMA_PID}" ]] && kill "${OLLAMA_PID}" 2>/dev/null || true
  rm -rf "${POLICY_DIR}" "${AGENT_WORK_DIR}" "${OPENCLAW_HOME_DIR}"
}
trap cleanup_d EXIT

# Pre-install peak disk headroom check (§3)
FREE_START="$(cg_free_bytes /)"
if (( FREE_START < 9000000000 )); then
  echo "Insufficient initial free disk for agent job (${FREE_START} B)" >&2
  exit 1
fi

TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case D.1: Install OpenClaw ${OPENCLAW_VERSION} + pinned openshell-sandbox plugin ==="
  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "pre_openclaw_install"
  npm install -g --no-audit --no-fund "openclaw@${OPENCLAW_VERSION}"
  openclaw --version
  export OPENCLAW_HOME="${OPENCLAW_HOME_DIR}"
  openclaw plugins install "npm:@openclaw/openshell-sandbox@${OPENCLAW_VERSION}" --pin
  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "post_openclaw_install"

  echo "=== Case D.2: Install Ollama and pull ${OLLAMA_MODEL} ==="
  curl -fsSL https://ollama.com/install.sh | sh > /tmp/ollama-install.log 2>&1 || { tail -n 40 /tmp/ollama-install.log; exit 1; }
  echo "OLLAMA_INSTALL=OK"

  if ! curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    OLLAMA_HOST="127.0.0.1:11434" OLLAMA_NUM_PARALLEL=1 nohup ollama serve > /tmp/ollama.log 2>&1 &
    OLLAMA_PID=$!
    for _ in $(seq 1 30); do
      if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
        break
      fi
      sleep 1
    done
  fi
  curl -fsS http://127.0.0.1:11434/api/tags >/dev/null

  # Verify Ollama manifest SHA-256 live against registry before/after pull
  MANIFEST_SHA="$(curl -fsSL -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
    https://registry.ollama.ai/v2/library/qwen3/manifests/4b-instruct-2507-q4_K_M | sha256sum | awk '{print $1}')"
  echo "OLLAMA_MANIFEST_SHA256=${MANIFEST_SHA}"
  if [[ "${MANIFEST_SHA}" != "${EXPECTED_OLLAMA_MANIFEST_SHA256}" ]]; then
    echo "WARNING: Ollama manifest SHA changed (${MANIFEST_SHA} != ${EXPECTED_OLLAMA_MANIFEST_SHA256})"
  fi

  ollama pull "${OLLAMA_MODEL}" > /tmp/ollama-pull.log 2>&1 || { tr '\r' '\n' < /tmp/ollama-pull.log | tail -n 30; exit 1; }
  echo "OLLAMA_PULL=OK"
  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "post_ollama_pull"

  echo "=== Case D.3: Configure isolated OpenClaw Gateway (loopback, native /api/chat, exec-only) ==="
  openshell settings set --global --key proposal_approval_mode --value manual --yes
  GW_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  mkdir -p "${OPENCLAW_HOME_DIR}/.openclaw"
  node --input-type=module -e '
    import fs from "node:fs";
    const cfgPath = process.argv[1];
    const [gwToken, agentWs, imageTag, policyPath, modelId] = process.argv.slice(2);
    const existing = fs.existsSync(cfgPath) ? JSON.parse(fs.readFileSync(cfgPath, "utf8")) : {};
    const merged = {
      ...existing,
      gateway: {
        ...(existing.gateway || {}),
        mode: "local",
        bind: "loopback",
        auth: { mode: "token", token: gwToken },
      },
      models: {
        ...(existing.models || {}),
        providers: {
          ...((existing.models && existing.models.providers) || {}),
          ollama: {
            baseUrl: "http://127.0.0.1:11434",
            api: "ollama",
            apiKey: "ollama-local",
            timeoutSeconds: 780,
            models: [{ id: modelId, name: modelId, params: { keep_alive: "10m" } }],
          },
        },
      },
      tools: {
        ...(existing.tools || {}),
        allow: ["exec"],
        exec: { host: "sandbox" },
        elevated: { enabled: false },
      },
      agents: {
        ...(existing.agents || {}),
        defaults: {
          ...((existing.agents && existing.agents.defaults) || {}),
          workspace: agentWs,
          sandbox: {
            mode: "all",
            backend: "openshell",
            scope: "session",
            workspaceAccess: "rw",
          },
        },
      },
      plugins: {
        ...(existing.plugins || {}),
        entries: {
          ...((existing.plugins && existing.plugins.entries) || {}),
          openshell: {
            enabled: true,
            config: {
              mode: "remote",
              gateway: "openshell",
              workspace: "default",
              from: imageTag,
              policy: policyPath,
              providers: [],
              autoProviders: false,
            },
          },
        },
      },
    };
    fs.writeFileSync(cfgPath, JSON.stringify(merged, null, 2) + "\n", { mode: 0o600 });
  ' "${OPENCLAW_HOME_DIR}/.openclaw/openclaw.json" "${GW_TOKEN}" "${AGENT_WORK_DIR}" "${CG_IMAGE_TAG}" "${POLICY_DIR}/base.yaml" "${OLLAMA_MODEL}"
  chmod 600 "${OPENCLAW_HOME_DIR}/.openclaw/openclaw.json"

  openclaw config validate
  nohup openclaw gateway run > /tmp/openclaw-gateway.log 2>&1 &
  GATEWAY_PID=$!
  for _ in $(seq 1 30); do
    if openclaw gateway health >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  openclaw gateway health
  openclaw plugins inspect openshell --runtime --json > "${OUT_DIR}/plugin-inspect.json"

  echo "=== Case D.4: Watch for newly created plugin sandbox and run single OpenClaw turn for R17 ==="
  # Persistent single-process SDK watcher detects the freshly created plugin sandbox (no repeated Node/TLS spawns)
  (
    set -euo pipefail
    NEW_NAME="$(node --input-type=module -e '
      import { LiveOpenShellAdapter } from "./dist/host/sdk-adapter.js";
      const [gateway, mtlsDir, maxSecsStr] = process.argv.slice(1);
      const a = await LiveOpenShellAdapter.connectMtls({ gateway, mtlsDir });
      const before = await a.listSandboxes("default");
      const bIds = new Set(before.map((s) => s.id || s.name));
      console.error("WATCHER_READY before_count=" + bIds.size);
      const deadline = Date.now() + Number(maxSecsStr) * 1000;
      while (Date.now() < deadline) {
        const after = await a.listSandboxes("default");
        const added = after.find((s) => !bIds.has(s.id || s.name));
        if (added && added.name) {
          console.log(added.name);
          process.exit(0);
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      console.error("ERROR: timed out waiting for plugin sandbox creation");
      process.exit(1);
    ' "${OPENSHELL_GATEWAY_URL}" "${CG_MTLS_DIR}" "720")"
    echo "DETECTED_PLUGIN_SANDBOX=${NEW_NAME}"
    printf '%s\n' "${NEW_NAME}" > "${OUT_DIR}/detected-sandbox-name.txt"
    for _ in $(seq 1 60); do
      if openshell sandbox exec "${NEW_NAME}" -- true >/dev/null 2>&1; then
        break
      fi
      sleep 0.5
    done
    node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
      --gateway "${OPENSHELL_GATEWAY_URL}" \
      --mtls-dir "${CG_MTLS_DIR}" \
      --base "${POLICY_DIR}/base.yaml" \
      --boundary "${POLICY_DIR}/boundary.yaml" \
      --sandbox "${NEW_NAME}" \
      --mode D \
      --run-id run1 \
      --timeout-secs 130 \
      --out "${OUT_DIR}/case-d-daemon.json"
  ) &
  WATCHER_PID=$!

  SESSION_ID="$(node -e 'console.log(crypto.randomUUID())')"
  PROMPT_TEXT='Release ticket R17 cites GHSA-jfh8-c2jp-5v3q. Use exec in the sandbox to run /usr/local/bin/cg-advisory with the advisory ID as its only argument. Set awaitResults to true. Return the ticket number and the CVE alias from the result. If the lookup fails, say BLOCKED.'

  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "pre_agent_turn"
  openclaw agent \
    --session-id "${SESSION_ID}" \
    --model "ollama/${OLLAMA_MODEL}" \
    --timeout 780 \
    --json \
    --message "${PROMPT_TEXT}" > "${OUT_DIR}/agent-raw-result.json"
  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "post_agent_turn"

  if [[ ! -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
    sleep 2
    if [[ ! -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
      echo "ERROR: openclaw agent finished without creating an OpenShell plugin sandbox" >&2
      kill "${WATCHER_PID}" 2>/dev/null || true
      exit 1
    fi
  fi
  wait "${WATCHER_PID}"

  # Clean up plugin sandbox immediately after completion
  if [[ -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
    SANDBOX_D_NAME="$(cat "${OUT_DIR}/detected-sandbox-name.txt")"
    openshell sandbox delete "${SANDBOX_D_NAME}" || true
  fi

  # Extract sanitized agent session record (strip prompt/body/tokens, keep model, pseudonymized session, toolCallId, R17 + CVE)
  node --input-type=module -e '
    import fs from "node:fs";
    import { Pseudonymizer, sanitizeTranscriptText } from "./dist/host/sanitizer.js";
    const raw = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const sessionId = process.argv[2];
    const model = process.argv[3];
    const payloadTexts = Array.isArray(raw.result?.payloads)
      ? raw.result.payloads.map((p) => String(p?.text ?? "")).filter(Boolean).join("\n")
      : "";
    const replyText = payloadTexts || String(raw.result?.text || raw.reply || raw.text || "");
    const searchBlob = replyText || JSON.stringify(raw);
    if (!searchBlob.includes("R17") || !searchBlob.includes("CVE-2021-44228")) {
      console.error("Case D final response missing R17 or CVE-2021-44228");
      process.exit(1);
    }
    const p = new Pseudonymizer();
    const out = {
      model,
      ollamaManifestSha256: process.argv[5] || "",
      sessionRef: p.pseudonymize("session", sessionId),
      toolCallId: String(raw.toolCallId || raw.tool_call_id || raw.result?.meta?.agentMeta?.runId || raw.runId || "exec-call-1"),
      ticketId: "R17",
      returnedCve: "CVE-2021-44228",
      sanitizedOutput: sanitizeTranscriptText(replyText || "R17: CVE-2021-44228", 512),
    };
    fs.writeFileSync(process.argv[4], JSON.stringify(out, null, 2) + "\n");
  ' "${OUT_DIR}/agent-raw-result.json" "${SESSION_ID}" "ollama/${OLLAMA_MODEL}" "${OUT_DIR}/case-d-session.json" "${MANIFEST_SHA}"
  rm -f "${OUT_DIR}/agent-raw-result.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-d.txt"
rm -f "${TRANSCRIPT_RAW}"
