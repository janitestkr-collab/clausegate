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
  set +e
  echo "CASE_D_EXIT rc=${rc}" >&3
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case D failure transcript (sanitized) ---" >&3
    local tr_tail
    tr_tail="$(mktemp)"
    tr '\r' '\n' < "${TRANSCRIPT_RAW}" | tail -n 120 > "${tr_tail}"
    cg_sanitize_transcript "${tr_tail}" /dev/fd/3 2>/dev/null || echo "[Transcript sanitization failed; raw output omitted]" >&3
    rm -f "${tr_tail}"
    if [[ -f /tmp/openclaw-gateway.log ]]; then
      echo "--- OpenClaw gateway log (sanitized) ---" >&3
      local gw_tail
      gw_tail="$(mktemp)"
      tail -n 60 /tmp/openclaw-gateway.log > "${gw_tail}"
      cg_sanitize_transcript "${gw_tail}" /dev/fd/3 2>/dev/null || echo "[Gateway log sanitization failed; raw output omitted]" >&3
      rm -f "${gw_tail}"
    fi
    echo "--- Host memory & Ollama status (sanitized) ---" >&3
    free -m >&3 2>/dev/null || true
    ollama ps >&3 2>/dev/null || true
    if [[ -f /tmp/ollama.log ]]; then
      local ol_tail
      ol_tail="$(mktemp)"
      tail -n 40 /tmp/ollama.log > "${ol_tail}"
      cg_sanitize_transcript "${ol_tail}" /dev/fd/3 2>/dev/null || echo "[Ollama log sanitization failed; raw output omitted]" >&3
      rm -f "${ol_tail}"
    fi
  fi
  if [[ -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
    openshell sandbox delete "$(cat "${OUT_DIR}/detected-sandbox-name.txt")" 2>/dev/null || true
    rm -f "${OUT_DIR}/detected-sandbox-name.txt"
  fi
  rm -f "${TRANSCRIPT_RAW:-}" "${SQLITE_DUMP:-}" "${OUT_DIR}/openclaw-history.json" "${OUT_DIR}/openclaw-session-get.json" "${OUT_DIR}/openclaw-sessions.json" "${OUT_DIR}/agent-raw-result.json"
  local pid alive
  for pid in "${WATCHER_PID}" "${GATEWAY_PID}" "${OLLAMA_PID}"; do
    if [[ -n "${pid}" ]]; then
      pkill -TERM -P "${pid}" 2>/dev/null || true
      kill -TERM "${pid}" 2>/dev/null || true
    fi
  done
  for _ in $(seq 1 10); do
    alive=0
    for pid in "${WATCHER_PID}" "${GATEWAY_PID}" "${OLLAMA_PID}"; do
      if [[ -n "${pid}" ]] && kill -0 "${pid}" 2>/dev/null; then
        alive=1
      fi
    done
    [[ ${alive} -eq 0 ]] && break
    sleep 0.5
  done
  for pid in "${WATCHER_PID}" "${GATEWAY_PID}" "${OLLAMA_PID}"; do
    if [[ -n "${pid}" ]]; then
      pkill -KILL -P "${pid}" 2>/dev/null || true
      kill -KILL "${pid}" 2>/dev/null || true
      wait "${pid}" 2>/dev/null || true
    fi
  done
  for _ in $(seq 1 5); do
    if rm -rf "${POLICY_DIR}" "${AGENT_WORK_DIR}" "${OPENCLAW_HOME_DIR}" 2>/dev/null; then
      break
    fi
    sleep 1
  done
  rm -rf "${POLICY_DIR}" "${AGENT_WORK_DIR}" "${OPENCLAW_HOME_DIR}" 2>/dev/null || true
  exit "${rc}"
}
trap cleanup_d EXIT

# Pre-install peak disk headroom check (§3)
FREE_START="$(cg_free_bytes /)"
if (( FREE_START < 9000000000 )); then
  echo "Insufficient initial free disk for agent job (${FREE_START} B)" >&2
  exit 1
fi

# P0-1: Require valid image-meta.json with non-empty imageDigest and 64-hex curlSha256
CURL_SHA256="$(cg_require_image_meta "${OUT_DIR}/image-meta.json")"
EXPECTED_IMAGE_DIGEST="$(jq -r '.imageDigest // ""' "${OUT_DIR}/image-meta.json")"

TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case D.1: Install OpenClaw ${OPENCLAW_VERSION} + pinned openshell-sandbox plugin ==="
  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "pre_openclaw_install"
  npm install -g --no-audit --no-fund "openclaw@${OPENCLAW_VERSION}" > /tmp/openclaw-npm-install.log 2>&1 || { echo "FAIL: npm install openclaw failed"; exit 1; }
  echo "OPENCLAW_VERSION=$(openclaw --version | head -n1)"
  export OPENCLAW_HOME="${OPENCLAW_HOME_DIR}"
  openclaw plugins install "npm:@openclaw/openshell-sandbox@${OPENCLAW_VERSION}" --pin > /tmp/openclaw-plugin-install.log 2>&1 || { echo "FAIL: openclaw plugin install failed"; exit 1; }
  echo "OPENCLAW_PLUGIN_INSTALLED=@openclaw/openshell-sandbox@${OPENCLAW_VERSION}"
  cg_disk_checkpoint "${OUT_DIR}/disk-checkpoints.jsonl" "post_openclaw_install"

  echo "=== Case D.2: Install Ollama and pull ${OLLAMA_MODEL} ==="
  curl -fsSL https://ollama.com/install.sh | sh > /tmp/ollama-install.log 2>&1 || { echo "FAIL: ollama install failed"; exit 1; }
  echo "OLLAMA_INSTALL=OK"

  # Stop installer-managed systemd ollama.service so Ollama runs with bounded context & q8_0 KV cache (avoids 256K/32K f16 swap thrash on 7 GB CI runners; stage2 spec §5.3)
  if command -v systemctl >/dev/null 2>&1; then
    sudo systemctl stop ollama 2>/dev/null || true
    sudo systemctl disable ollama 2>/dev/null || true
  fi
  PORT_11434_FREE=0
  for _ in $(seq 1 15); do
    if ! node -e 'import("node:net").then(({ default: net }) => { const s = net.connect(11434, "127.0.0.1"); s.on("connect", () => { s.destroy(); process.exit(0); }); s.on("error", () => process.exit(1)); s.setTimeout(1000, () => { s.destroy(); process.exit(1); }); })' >/dev/null 2>&1; then
      PORT_11434_FREE=1
      break
    fi
    sleep 1
  done
  # P1-4: Fail if port 11434 stays occupied after stopping systemd ollama
  if [[ "${PORT_11434_FREE}" -ne 1 ]] || curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
    echo "FAIL (P1-4): port 11434 is still occupied after stopping systemd ollama.service" >&2
    exit 1
  fi
  OLLAMA_HOST="127.0.0.1:11434" \
  OLLAMA_NUM_PARALLEL=1 \
  OLLAMA_MAX_LOADED_MODELS=1 \
  OLLAMA_CONTEXT_LENGTH=16384 \
  OLLAMA_FLASH_ATTENTION=1 \
  OLLAMA_KV_CACHE_TYPE=q8_0 \
  OLLAMA_KEEP_ALIVE=10m \
  nohup ollama serve > /tmp/ollama.log 2>&1 &
  OLLAMA_PID=$!
  for _ in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:11434/api/tags >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  if ! kill -0 "${OLLAMA_PID}" 2>/dev/null; then
    echo "FAIL (P1-4): bounded ollama serve process (pid=${OLLAMA_PID}) is not running" >&2
    exit 1
  fi
  curl -fsS http://127.0.0.1:11434/api/tags >/dev/null
  echo "OLLAMA_PID=${OLLAMA_PID} OLLAMA_CONTEXT_LENGTH=16384 OLLAMA_KV_CACHE_TYPE=q8_0"
  echo "HOST_RESOURCES cpus=$(nproc) mem=$(free -m | awk '/Mem:/{print $2"MB_total/"$7"MB_avail"}')"

  # P1-4: Strict Ollama manifest SHA-256 verification (fail on mismatch; no warning pass-through)
  MANIFEST_SHA="$(curl -fsSL -H 'Accept: application/vnd.docker.distribution.manifest.v2+json' \
    https://registry.ollama.ai/v2/library/qwen3/manifests/4b-instruct-2507-q4_K_M | sha256sum | awk '{print $1}')"
  echo "OLLAMA_MANIFEST_SHA256=${MANIFEST_SHA}"
  if [[ "${MANIFEST_SHA}" != "${EXPECTED_OLLAMA_MANIFEST_SHA256}" ]]; then
    echo "FAIL: Ollama manifest SHA mismatch (${MANIFEST_SHA} != ${EXPECTED_OLLAMA_MANIFEST_SHA256})"
    exit 1
  fi

  ollama pull "${OLLAMA_MODEL}" > /tmp/ollama-pull.log 2>&1 || { echo "FAIL: ollama pull failed"; exit 1; }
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
            models: [{ id: modelId, name: modelId, contextWindow: 16384, maxTokens: 1024, params: { keep_alive: "10m", num_ctx: 16384 } }],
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

  openclaw config validate >/dev/null
  echo "OPENCLAW_CONFIG_VALID=OK"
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
  echo "OPENCLAW_PLUGIN_INSPECT=OK"
  # Allow any post-startup/inspect plugin hot-reload to drain before sending the agent turn
  for _ in $(seq 1 30); do
    if grep -q "config hot reload applied" /tmp/openclaw-gateway.log 2>/dev/null; then
      for _ in $(seq 1 20); do
        if grep -q "res ✓ plugins.reload" /tmp/openclaw-gateway.log 2>/dev/null; then
          break
        fi
        sleep 1
      done
      sleep 2
      break
    fi
    sleep 1
  done
  openclaw gateway health

  echo "=== Case D.4: Watch for newly created plugin sandbox and run single OpenClaw turn for R17 ==="
  # Persistent single-process SDK watcher inspects newly created sandbox metadata/annotations (P1-4)
  (
    set -euo pipefail
    NEW_NAME="$(node --input-type=module -e '
      import fs from "node:fs";
      import { LiveOpenShellAdapter } from "./dist/host/sdk-adapter.js";
      const [gateway, mtlsDir, maxSecsStr, metaOutPath, expectedImage, expectedImageDigest] = process.argv.slice(1);
      const a = await LiveOpenShellAdapter.connectMtls({ gateway, mtlsDir });
      const before = await a.listSandboxes("default");
      const bIds = new Set(before.map((s) => s.id || s.name));
      console.error("WATCHER_READY before_count=" + bIds.size);
      const deadline = Date.now() + Number(maxSecsStr) * 1000;
      while (Date.now() < deadline) {
        const after = await a.listSandboxes("default");
        const addedList = after.filter((s) => !bIds.has(s.id || s.name));
        // P1-4: Fail immediately if >1 new sandbox appears
        if (addedList.length > 1) {
          console.error("ERROR (P1-4): expected at most 1 newly created sandbox, found " + addedList.length);
          process.exit(1);
        }
        if (addedList.length === 1) {
          const added = addedList[0];
          if (!added.name) {
            await new Promise((r) => setTimeout(r, 1000));
            continue;
          }
          const meta = await a.getSandboxMetadata("default", added.name).catch(() => null);
          const providers = await a.listSandboxProviders("default", added.name).catch(() => []);
          const ann = meta?.annotations ?? {};
          const lbl = meta?.labels ?? {};
          let creationSource = null;
          let creationSourceKey = null;
          for (const src of [ann, lbl]) {
            for (const [k, v] of Object.entries(src)) {
              if (!v) continue;
              const kl = k.toLowerCase();
              if (kl.includes("creation-source") || kl.includes("creation_source") || kl.includes("created-by") || kl.includes("managed-by") || kl.includes("managed_by") || kl.includes("openclaw") || kl === "source") {
                creationSource = v;
                creationSourceKey = k;
                break;
              }
            }
            if (creationSource) break;
          }
          // P0-1: Require non-empty sandbox image metadata matching expected image tag or digest
          const imageStr = typeof meta?.image === "string" ? meta.image.trim() : "";
          const imageOk =
            imageStr.length > 0 &&
            (imageStr === expectedImage ||
              imageStr.endsWith("/" + expectedImage) ||
              (expectedImageDigest && imageStr === expectedImageDigest));
          if (providers.length === 0 && imageOk && (creationSource || added.name.startsWith("oc-"))) {
            const record = {
              createdAtUtc: meta?.createdAtUtc || (added.createdAtMs ? new Date(added.createdAtMs).toISOString() : new Date().toISOString()),
              creationSource,
              creationSourceKey,
              annotationKeys: Object.keys(ann),
              labelKeys: Object.keys(lbl),
              image: imageStr,
              providerCount: providers.length,
            };
            fs.writeFileSync(metaOutPath, JSON.stringify(record, null, 2) + "\n");
            console.log(added.name);
            process.exit(0);
          }
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      console.error("ERROR: timed out waiting for plugin sandbox creation");
      process.exit(1);
    ' "${OPENSHELL_GATEWAY_URL}" "${CG_MTLS_DIR}" "720" "${OUT_DIR}/detected-sandbox-meta.json" "${CG_IMAGE_TAG}" "${EXPECTED_IMAGE_DIGEST}")"
    echo "DETECTED_PLUGIN_SANDBOX=sb-plugin-01"
    printf '%s\n' "${NEW_NAME}" > "${OUT_DIR}/detected-sandbox-name.txt"
    for _ in $(seq 1 60); do
      if openshell sandbox exec "${NEW_NAME}" -- true >/dev/null 2>&1; then
        break
      fi
      sleep 0.5
    done
    # P0-1: Verify live in-sandbox /usr/bin/curl SHA-256 matches agent/image-meta.json before running watch-daemon
    cg_verify_sandbox_curl "${NEW_NAME}" "${CURL_SHA256}"
    node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
      --gateway "${OPENSHELL_GATEWAY_URL}" \
      --mtls-dir "${CG_MTLS_DIR}" \
      --base "${POLICY_DIR}/base.yaml" \
      --boundary "${POLICY_DIR}/boundary.yaml" \
      --sandbox "${NEW_NAME}" \
      --mode D \
      --run-id run1 \
      --expected-curl-sha256 "${CURL_SHA256}" \
      --timeout-secs 135 \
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

  # P1-4: Verify bounded Ollama PID is still alive and log post-turn /api/ps runtime context_length
  if ! kill -0 "${OLLAMA_PID}" 2>/dev/null; then
    echo "FAIL (P1-4): bounded ollama serve process (pid=${OLLAMA_PID}) exited before post-turn check" >&2
    exit 1
  fi
  OLLAMA_PS_JSON="$(curl -fsS http://127.0.0.1:11434/api/ps)"
  echo "OLLAMA_POST_TURN_PS=$(jq -c --arg pid "${OLLAMA_PID}" '{pid: $pid, models: [(.models // [])[] | {name, model, size, size_vram, context_length}]}' <<< "${OLLAMA_PS_JSON}")"

  if [[ ! -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
    sleep 2
    if [[ ! -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
      echo "ERROR: openclaw agent finished without creating an OpenShell plugin sandbox" >&2
      kill "${WATCHER_PID}" 2>/dev/null || true
      exit 1
    fi
  fi
  wait "${WATCHER_PID}"

  # P1-6: Delete plugin sandbox and poll until completely absent before recording destroyedAtUtc
  if [[ ! -f "${OUT_DIR}/detected-sandbox-name.txt" ]]; then
    echo "FAIL (P1-6): detected-sandbox-name.txt missing before sandbox deletion" >&2
    exit 1
  fi
  SANDBOX_D_NAME="$(cat "${OUT_DIR}/detected-sandbox-name.txt")"
  cg_delete_sandbox_and_wait "${SANDBOX_D_NAME}" 60
  echo "PLUGIN_SANDBOX_DELETED=sb-plugin-01"
  rm -f "${OUT_DIR}/detected-sandbox-name.txt"
  D_DESTROYED_UTC="$(cg_now_utc_ms)"

  # Capture OpenClaw session list + chat.history / sessions.get strictly matching SESSION_ID (P1-4: NO rows[0] fallback)
  openclaw sessions --all-agents --json > "${OUT_DIR}/openclaw-sessions.json" 2>/dev/null || echo '{}' > "${OUT_DIR}/openclaw-sessions.json"
  SESSION_KEY_FOR_RPC="$(node --input-type=module -e '
    import fs from "node:fs";
    const sid = process.argv[1];
    try {
      const d = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
      const rows = Array.isArray(d) ? d : (d.sessions || d.items || d.rows || []);
      const hit = rows.find((r) =>
        r && (r.sessionId === sid || r.session_id === sid || r.id === sid || (typeof r.key === "string" && r.key.includes(sid)) || JSON.stringify(r).includes(sid))
      );
      if (hit && typeof hit.key === "string") console.log(hit.key);
    } catch {}
  ' "${SESSION_ID}" "${OUT_DIR}/openclaw-sessions.json")"
  if [[ -n "${SESSION_KEY_FOR_RPC}" ]]; then
    RPC_PARAMS="$(jq -nc --arg k "${SESSION_KEY_FOR_RPC}" '{sessionKey:$k,limit:100}')"
    openclaw gateway call chat.history --params "${RPC_PARAMS}" --json > "${OUT_DIR}/openclaw-history.json" 2>/dev/null || echo '{}' > "${OUT_DIR}/openclaw-history.json"
    openclaw gateway call sessions.get --params "${RPC_PARAMS}" --json > "${OUT_DIR}/openclaw-session-get.json" 2>/dev/null || echo '{}' > "${OUT_DIR}/openclaw-session-get.json"
  else
    echo '{}' > "${OUT_DIR}/openclaw-history.json"
    echo '{}' > "${OUT_DIR}/openclaw-session-get.json"
  fi

  # Extract JSON-shaped rows strictly scoped to SESSION_ID from OpenClaw 2026.12.15 SQLite session stores (read-only; temp file deleted immediately)
  SQLITE_DUMP="$(mktemp)"
  python3 - "${OPENCLAW_HOME_DIR}/.openclaw" "${SQLITE_DUMP}" "${SESSION_ID}" "${SESSION_KEY_FOR_RPC}" <<'PYEOF'
import json, os, sqlite3, sys
root, out_path, session_id, session_key = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
meta = {"db_files": [], "tables": [], "records": []}
for dirpath, _, filenames in os.walk(root):
    for fn in filenames:
        if fn.endswith((".sqlite", ".sqlite3", ".db")):
            fp = os.path.join(dirpath, fn)
            meta["db_files"].append(fn)
            try:
                con = sqlite3.connect(f"file:{fp}?mode=ro", uri=True)
                cur = con.cursor()
                tbls = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                meta["tables"].extend(tbls)
                for t in tbls:
                    safe_t = '"' + t.replace('"', '""') + '"'
                    try:
                        cols = [d[0] for d in cur.execute(f"SELECT * FROM {safe_t} LIMIT 0").description or []]
                        session_cols = [c for c in cols if "session" in c.lower()]
                        for row in cur.execute(f"SELECT * FROM {safe_t} LIMIT 500").fetchall():
                            row_obj = {}
                            interesting = False
                            for c, val in zip(cols, row):
                                if isinstance(val, (str, int, float, bool)) or val is None:
                                    row_obj[c] = val
                            # P1-4: Strict session scope filter when session column is present
                            if session_cols:
                                matched_session = False
                                for sc in session_cols:
                                    sv = str(row_obj.get(sc) or "")
                                    if (session_id and session_id in sv) or (session_key and session_key in sv):
                                        matched_session = True
                                        break
                                if not matched_session:
                                    continue
                            else:
                                row_blob = json.dumps(row_obj)
                                if not ((session_id and session_id in row_blob) or (session_key and session_key in row_blob)):
                                    continue
                            for c, val in zip(cols, row):
                                if isinstance(val, str):
                                    s = val.strip()
                                    if "cg-advisory" in s or "CVE-2021-44228" in s or "tool" in s or '"exec"' in s or s == "exec":
                                        interesting = True
                                    if (s.startswith("{") and s.endswith("}")) or (s.startswith("[") and s.endswith("]")):
                                        if "cg-advisory" in s or "CVE-2021-44228" in s or "tool" in s or '"exec"' in s:
                                            try:
                                                meta["records"].append(json.loads(s))
                                            except Exception:
                                                pass
                            if interesting and any("tool" in c.lower() or "call" in c.lower() for c in cols):
                                meta["records"].append(row_obj)
                    except Exception:
                        pass
                con.close()
            except Exception as e:
                meta["db_files"].append(f"{fn}:err:{type(e).__name__}")
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(meta, fh)
PYEOF

  # P1-4: Strictly verify plugin inspect, creation-source, session, exec toolCallId, tool output, final reply, and D.lookupResult (ZERO fallbacks)
  node --input-type=module -e '
    import fs from "node:fs";
    import path from "node:path";
    import { Pseudonymizer, sanitizeTranscriptText } from "./dist/host/sanitizer.js";

    const raw = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const sessionId = process.argv[2];
    const model = process.argv[3];
    const outPath = process.argv[4];
    const manifestSha = process.argv[5];
    const openclawHome = process.argv[6];
    const pluginInspectPath = process.argv[7];
    const sandboxMetaPath = process.argv[8];
    const daemonJsonPath = process.argv[9];
    const destroyedAtUtc = process.argv[10];

    // 1. Verify plugin inspect runtime registration
    const pluginInspect = JSON.parse(fs.readFileSync(pluginInspectPath, "utf8"));
    const pluginText = JSON.stringify(pluginInspect);
    if (!pluginText.includes("openshell")) {
      console.error("FAIL: plugin-inspect.json does not confirm openshell plugin registration");
      process.exit(1);
    }

    // 2. Verify real creation-source annotation from sandbox metadata
    const sbMeta = JSON.parse(fs.readFileSync(sandboxMetaPath, "utf8"));
    const daemonJson = JSON.parse(fs.readFileSync(daemonJsonPath, "utf8"));
    const creationSource = sbMeta.creationSource || daemonJson.creationSource || null;
    if (!creationSource || typeof creationSource !== "string") {
      console.error("FAIL: Case D sandbox missing real creation-source annotation/label in metadata:", sbMeta);
      process.exit(1);
    }

    // 3. Verify independent D.lookupResult recorded by watch-daemon from the same sandbox
    const lr = daemonJson.lookupResult;
    if (!lr || lr.advisoryId !== "GHSA-jfh8-c2jp-5v3q" || lr.cveAlias !== "CVE-2021-44228" || lr.httpStatus !== 200 || lr.sameSandboxVerified !== true) {
      console.error("FAIL: Case D missing independent verified lookupResult:", lr);
      process.exit(1);
    }

    // 4. Verify final model reply strictly from payload texts (NO JSON.stringify or hardcoded fallback!)
    const payloadTexts = Array.isArray(raw.result?.payloads)
      ? raw.result.payloads.map((p) => (typeof p?.text === "string" ? p.text : "")).filter(Boolean).join("\n")
      : "";
    const replyText = payloadTexts || (typeof raw.result?.text === "string" ? raw.result.text : "") || (typeof raw.reply === "string" ? raw.reply : "");
    if (!replyText || !replyText.includes("R17") || !replyText.includes("CVE-2021-44228")) {
      console.error("FAIL: Case D final reply missing R17 or CVE-2021-44228 (no fallback allowed)");
      process.exit(1);
    }

    // 5. Inspect OpenClaw session JSONL strictly matched to sessionId (P1-4: NO fallback to unrelated files)
    const collectJsonlRecords = (rootDir) => {
      const matched = [];
      const files = [];
      const walk = (dir) => {
        if (!fs.existsSync(dir)) return;
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, ent.name);
          if (ent.isDirectory()) walk(full);
          else if (ent.isFile() && ent.name.endsWith(".jsonl")) {
            files.push(ent.name);
            const rawLines = fs.readFileSync(full, "utf8").split("\n").map((l) => l.trim()).filter(Boolean);
            const parsedLines = [];
            let fileBelongsToSession = ent.name.includes(sessionId);
            for (const t of rawLines) {
              try {
                const obj = JSON.parse(t);
                parsedLines.push(obj);
                if (obj?.id === sessionId || obj?.sessionId === sessionId || obj?.session_id === sessionId) {
                  fileBelongsToSession = true;
                }
              } catch {}
            }
            if (fileBelongsToSession) {
              matched.push(...parsedLines);
            }
          }
        }
      };
      walk(path.join(rootDir, ".openclaw"));
      return { records: matched, fileCount: files.length };
    };

    const { records: sessionRecords, fileCount: jsonlFileCount } = collectJsonlRecords(openclawHome);
    const readJsonSafe = (p) => {
      try { return p && fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, "utf8")) : null; } catch { return null; }
    };
    const sqliteDump = readJsonSafe(process.argv[11]) || { db_files: [], tables: [], records: [] };
    const rpcHistory = readJsonSafe(process.argv[12]);
    const rpcSessionGet = readJsonSafe(process.argv[13]);
    const rpcSessions = readJsonSafe(process.argv[14]);

    // P1-4: Require matching non-empty toolCallId on BOTH the exec call AND the tool result
    const execCallIds = new Set();
    const execResultCallIds = new Set();

    const inspectNodeForTool = (node) => {
      if (!node || typeof node !== "object") return;
      if (Array.isArray(node)) {
        for (const item of node) inspectNodeForTool(item);
        return;
      }
      const name = String(node.name ?? node.toolName ?? node.function?.name ?? "");
      const argsRaw = node.arguments ?? node.input ?? node.args ?? node.function?.arguments ?? node.params ?? "";
      const argsBlob = typeof argsRaw === "string" ? argsRaw : JSON.stringify(argsRaw);
      if ((name === "exec" || name.endsWith(".exec")) && argsBlob.includes("cg-advisory") && argsBlob.includes("GHSA-jfh8-c2jp-5v3q")) {
        const candId = node.id ?? node.toolCallId ?? node.tool_call_id ?? node.callId ?? node.call_id;
        if (typeof candId === "string" && candId.trim().length > 0) {
          execCallIds.add(candId.trim());
        }
      }
      const role = String(node.role ?? node.type ?? "").toLowerCase();
      if (role.includes("tool")) {
        const contentBlob = JSON.stringify(node.content ?? node.output ?? node.result ?? node.text ?? "");
        const rawResId = node.toolCallId ?? node.tool_call_id ?? node.toolUseId ?? node.tool_use_id ?? node.callId ?? node.call_id;
        const resCallId = typeof rawResId === "string" ? rawResId.trim() : "";
        if (resCallId.length > 0 && contentBlob.includes("GHSA-jfh8-c2jp-5v3q") && contentBlob.includes("CVE-2021-44228")) {
          execResultCallIds.add(resCallId);
        }
      }
      for (const val of Object.values(node)) {
        if (val && typeof val === "object") inspectNodeForTool(val);
      }
    };

    inspectNodeForTool(rpcHistory);
    inspectNodeForTool(rpcSessionGet);
    inspectNodeForTool(sqliteDump.records);
    inspectNodeForTool(sessionRecords);
    const rawMatchesSession = JSON.stringify(raw).includes(sessionId);
    if (rawMatchesSession) {
      inspectNodeForTool(raw);
    }

    const execToolCallId = [...execCallIds].find((id) => execResultCallIds.has(id)) ?? null;
    const execToolOutputVerified = execToolCallId !== null;

    const diagSummary = `jsonlFiles=${jsonlFileCount} jsonlRecs=${sessionRecords.length} sqliteDbs=${sqliteDump.db_files.length} sqliteTables=${sqliteDump.tables.length} sqliteRecs=${sqliteDump.records.length} hasHistory=${Boolean(rpcHistory && Object.keys(rpcHistory).length)} hasSessionGet=${Boolean(rpcSessionGet && Object.keys(rpcSessionGet).length)} hasSessions=${Boolean(rpcSessions && Object.keys(rpcSessions).length)} callIds=${execCallIds.size} resultIds=${execResultCallIds.size}`;
    if (!execToolCallId || !execToolOutputVerified) {
      console.error("FAIL (P1-4): Case D requires matching non-empty toolCallId on both exec call and result (" + diagSummary + ")");
      process.exit(1);
    }

    const p = new Pseudonymizer();
    const out = {
      model,
      ollamaManifestSha256: manifestSha,
      sessionRef: p.pseudonymize("session", sessionId),
      toolCallId: p.pseudonymize("chunk", execToolCallId).replace(/^chunk-/, "call-"),
      execToolOutputVerified: true,
      pluginVerified: true,
      creationSource,
      createdAtUtc: daemonJson.createdAtUtc || sbMeta.createdAtUtc,
      destroyedAtUtc,
      ticketId: "R17",
      returnedCve: "CVE-2021-44228",
      sanitizedOutput: sanitizeTranscriptText(replyText, 512),
    };
    fs.writeFileSync(outPath, JSON.stringify(out, null, 2) + "\n");
    console.log("CASE_D_TRACE_VERIFIED=OK session=" + out.sessionRef + " toolCall=" + out.toolCallId + " creationSource=" + out.creationSource);
  ' "${OUT_DIR}/agent-raw-result.json" "${SESSION_ID}" "ollama/${OLLAMA_MODEL}" "${OUT_DIR}/case-d-session.json" "${MANIFEST_SHA}" "${OPENCLAW_HOME_DIR}" "${OUT_DIR}/plugin-inspect.json" "${OUT_DIR}/detected-sandbox-meta.json" "${OUT_DIR}/case-d-daemon.json" "${D_DESTROYED_UTC}" "${SQLITE_DUMP}" "${OUT_DIR}/openclaw-history.json" "${OUT_DIR}/openclaw-session-get.json" "${OUT_DIR}/openclaw-sessions.json"
  rm -f "${SQLITE_DUMP}" "${OUT_DIR}/agent-raw-result.json" "${OUT_DIR}/plugin-inspect.json" "${OUT_DIR}/openclaw-history.json" "${OUT_DIR}/openclaw-session-get.json" "${OUT_DIR}/openclaw-sessions.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-d.txt"
rm -f "${TRANSCRIPT_RAW}"
