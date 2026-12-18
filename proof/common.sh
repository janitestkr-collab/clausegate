#!/usr/bin/env bash
set -euo pipefail

CG_COMMON_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CG_REPO_ROOT="$(cd "${CG_COMMON_DIR}/.." && pwd)"

export OPENSHELL_VERSION="0.1.12"
export OPENSHELL_DEB_SHA256="569556584c17f2a4e79a99ccf2ab0699a513819f640913b204715966ff1d7384"
export OPENSHELL_GATEWAY_URL="https://127.0.0.1:17670"
export OPENSHELL_LOCAL_TLS_DIR="${HOME}/.local/state/openshell/tls"
export CG_MTLS_DIR="${HOME}/.config/openshell/gateways/openshell/mtls"
export CG_IMAGE_TAG="cg-sandbox:latest"
export CG_DISK_BUDGET_DELTA_BYTES="12000000000"
export CG_DISK_MIN_HEADROOM_BYTES="1000000000"

cg_free_bytes() {
  local target="$1"
  if [[ -d "$target" ]]; then
    df -B1 --output=avail "$target" | tail -n1 | tr -d '[:space:]'
  else
    df -B1 --output=avail / | tail -n1 | tr -d '[:space:]'
  fi
}

cg_dev_id() {
  local target="$1"
  if [[ -d "$target" ]]; then
    stat -c %d "$target" | tr -d '[:space:]'
  else
    stat -c %d / | tr -d '[:space:]'
  fi
}

cg_now_utc_ms() {
  date -u +%Y-%m-%dT%H:%M:%S.%3NZ
}

cg_write_job_provenance() {
  local out_file="$1"
  local job_name="$2"
  mkdir -p "$(dirname "$out_file")"
  jq -n \
    --arg job "$job_name" \
    --arg runId "${GITHUB_RUN_ID:-local-merge}" \
    --arg attempt "${GITHUB_RUN_ATTEMPT:-1}" \
    --arg commit "${GITHUB_SHA:-0000000000000000000000000000000000000000}" \
    --arg recordedAtUtc "$(cg_now_utc_ms)" \
    '{job: $job, runId: $runId, attempt: $attempt, commit: ($commit | ascii_downcase), recordedAtUtc: $recordedAtUtc}' \
    > "$out_file"
}

cg_disk_checkpoint() {
  local out_file="$1"
  local stage="$2"
  local now_utc root_b docker_b tmp_b
  now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  root_b="$(cg_free_bytes /)"
  docker_b="$(cg_free_bytes /var/lib/docker)"
  tmp_b="$(cg_free_bytes /tmp)"
  mkdir -p "$(dirname "$out_file")"
  printf '{"stage":"%s","atUtc":"%s","rootFreeBytes":"%s","dockerFreeBytes":"%s","tmpFreeBytes":"%s"}\n' \
    "$stage" "$now_utc" "$root_b" "$docker_b" "$tmp_b" >> "$out_file"
}

cg_start_disk_monitor() {
  local log_file="$1"
  local pid_file="$2"
  mkdir -p "$(dirname "$log_file")"
  local start_root start_docker start_tmp dev_root dev_docker dev_tmp
  start_root="$(cg_free_bytes /)"
  start_docker="$(cg_free_bytes /var/lib/docker)"
  start_tmp="$(cg_free_bytes /tmp)"
  dev_root="$(cg_dev_id /)"
  dev_docker="$(cg_dev_id /var/lib/docker)"
  dev_tmp="$(cg_dev_id /tmp)"
  printf '{"root":{"dev":"%s","startFree":"%s"},"docker":{"dev":"%s","startFree":"%s"},"tmp":{"dev":"%s","startFree":"%s"}}\n' \
    "$dev_root" "$start_root" "$dev_docker" "$start_docker" "$dev_tmp" "$start_tmp" > "${log_file}.start"
  (
    while true; do
      local now_utc root_b docker_b tmp_b d_root d_docker d_tmp
      now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      root_b="$(cg_free_bytes /)"
      docker_b="$(cg_free_bytes /var/lib/docker)"
      tmp_b="$(cg_free_bytes /tmp)"
      d_root="$(cg_dev_id /)"
      d_docker="$(cg_dev_id /var/lib/docker)"
      d_tmp="$(cg_dev_id /tmp)"
      printf '%s %s %s %s %s %s %s\n' "$now_utc" "$root_b" "$docker_b" "$tmp_b" "$d_root" "$d_docker" "$d_tmp" >> "$log_file"
      sleep 2
    done
  ) &
  echo $! > "$pid_file"
}

cg_snapshot_disk_summary() {
  local log_file="$1"
  local checkpoints_file="$2"
  local summary_out="$3"
  node "${CG_COMMON_DIR}/disk-summarize.mjs" "$log_file" "$checkpoints_file" "$summary_out"
}

cg_stop_disk_monitor_and_summarize() {
  local log_file="$1"
  local pid_file="$2"
  local checkpoints_file="$3"
  local summary_out="$4"
  if [[ -f "$pid_file" ]]; then
    kill "$(cat "$pid_file")" 2>/dev/null || true
    wait "$(cat "$pid_file")" 2>/dev/null || true
    rm -f "$pid_file"
  fi
  node "${CG_COMMON_DIR}/disk-summarize.mjs" "$log_file" "$checkpoints_file" "$summary_out"
}

# P0-1: Require valid image-meta.json with ^sha256:[0-9a-f]{64}$ imageDigest and 64-hex curlSha256
cg_require_image_meta() {
  local meta_file="$1"
  if [[ ! -f "$meta_file" ]]; then
    echo "FAIL (P0-1): required image metadata missing: ${meta_file}" >&2
    return 1
  fi
  local digest curl_sha
  digest="$(jq -r '.imageDigest // ""' "$meta_file" | tr '[:upper:]' '[:lower:]')"
  curl_sha="$(jq -r '.curlSha256 // ""' "$meta_file" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): invalid or missing ^sha256:[0-9a-f]{64}$ imageDigest in ${meta_file} (got=${digest})" >&2
    return 1
  fi
  if [[ ! "$curl_sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): invalid or missing 64-hex curlSha256 in ${meta_file}" >&2
    return 1
  fi
  printf '%s\n' "$curl_sha"
}

# P0-1: Extract validated ^sha256:[0-9a-f]{64}$ imageDigest from image-meta.json
cg_get_image_digest() {
  local meta_file="$1"
  if [[ ! -f "$meta_file" ]]; then
    echo "FAIL (P0-1): required image metadata missing: ${meta_file}" >&2
    return 1
  fi
  local digest
  digest="$(jq -r '.imageDigest // ""' "$meta_file" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): invalid or missing ^sha256:[0-9a-f]{64}$ imageDigest in ${meta_file} (got=${digest})" >&2
    return 1
  fi
  printf '%s\n' "$digest"
}

# P0-1: Verify running sandbox's immutable container image ID/digest (Docker or OpenShell k3s/containerd runtime — never tag-only)
cg_verify_sandbox_image() {
  local sb_name="$1"
  local expected_digest="$2"
  local expected_lower
  expected_lower="$(printf '%s' "$expected_digest" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$expected_lower" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): expected imageDigest is not valid ^sha256:[0-9a-f]{64}$ (got=${expected_digest})" >&2
    return 1
  fi
  node "${CG_REPO_ROOT}/dist/host/cli.js" verify-sandbox-image \
    --sandbox "$sb_name" \
    --expected-image-digest "$expected_lower" \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}"
}

# P0-1: Verify live in-sandbox /usr/bin/curl realpath and SHA-256 match image-meta.json
cg_verify_sandbox_curl() {
  local sb_name="$1"
  local expected_sha="$2"
  local expected_lower
  expected_lower="$(printf '%s' "$expected_sha" | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$expected_lower" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): expected curl SHA-256 is not valid 64-hex" >&2
    return 1
  fi
  local out real_path actual_sha
  out="$(openshell sandbox exec "$sb_name" -- sh -c 'readlink -f /usr/bin/curl && /usr/bin/sha256sum /usr/bin/curl')"
  real_path="$(sed -n '1p' <<< "$out" | tr -d '\r\n')"
  actual_sha="$(sed -n '2p' <<< "$out" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  if [[ "$real_path" != "/usr/bin/curl" || "$actual_sha" != "$expected_lower" ]]; then
    echo "FAIL (P0-1): in-sandbox /usr/bin/curl mismatch for ${sb_name} (realpath=${real_path} actual=${actual_sha} expected=${expected_lower})" >&2
    return 1
  fi
}

# P1-6: Delete sandbox and poll mTLS listSandboxes until completely absent before recording destroyedAtUtc
cg_delete_sandbox_and_wait() {
  local sb_name="$1"
  local timeout_secs="${2:-60}"
  openshell sandbox delete "$sb_name"
  node --input-type=module -e '
    import { pathToFileURL } from "node:url";
    const [sdkPath, gateway, mtlsDir, sbName, timeoutStr] = process.argv.slice(1);
    const { LiveOpenShellAdapter } = await import(pathToFileURL(sdkPath).href);
    const adapter = await LiveOpenShellAdapter.connectMtls({ gateway, mtlsDir });
    const deadline = Date.now() + Number(timeoutStr) * 1000;
    while (Date.now() < deadline) {
      const list = await adapter.listSandboxes("default");
      if (!list.some((s) => s.name === sbName)) {
        process.exit(0);
      }
      await new Promise((r) => setTimeout(r, 1000));
    }
    console.error("FAIL (P1-6): sandbox still present after deletion timeout: " + sbName);
    process.exit(1);
  ' "${CG_REPO_ROOT}/dist/host/sdk-adapter.js" "${OPENSHELL_GATEWAY_URL}" "${CG_MTLS_DIR}" "$sb_name" "$timeout_secs"
}

cg_install_openshell() {
  local meta_out="$1"
  local base_url="https://github.com/ai-openshell/openshell/releases/download/v${OPENSHELL_VERSION}"
  local tmp_dir
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' RETURN

  local deb_name="openshell_${OPENSHELL_VERSION}-1_amd64.deb"
  curl -fsSL "${base_url}/${deb_name}" -o "${tmp_dir}/${deb_name}"
  echo "${OPENSHELL_DEB_SHA256}  ${tmp_dir}/${deb_name}" | sha256sum -c -

  sudo apt-get update -qq
  sudo apt-get install -y -qq --no-install-recommends jq iptables "${tmp_dir}/${deb_name}"
  rm -rf "${tmp_dir}"

  local cli_ver prover_ver prover_sha
  cli_ver="$(openshell --version 2>&1 | head -n1)"
  prover_ver="$(/usr/bin/openshell-prover --version 2>&1 | head -n1)"
  prover_sha="$(sha256sum /usr/bin/openshell-prover | awk '{print $1}')"

  mkdir -p "$(dirname "$meta_out")"
  jq -n \
    --arg runner "ubuntu-24.04" \
    --arg kernel "$(uname -r)" \
    --arg lsms "$(cat /sys/kernel/security/lsm 2>/dev/null || echo unknown)" \
    --arg nodeVersion "$(node -v)" \
    --arg openshellVersion "$OPENSHELL_VERSION" \
    --arg openshellCli "$cli_ver" \
    --arg openshellDebSha256 "$OPENSHELL_DEB_SHA256" \
    --arg proverVersion "$OPENSHELL_VERSION" \
    --arg proverCli "$prover_ver" \
    --arg proverBinarySha256 "$prover_sha" \
    --arg sdkVersion "0.1.13" \
    '{
      runner: $runner,
      kernel: $kernel,
      lsms: ($lsms | split(",")),
      nodeVersion: $nodeVersion,
      openshellVersion: $openshellVersion,
      openshellCli: $openshellCli,
      openshellDebSha256: $openshellDebSha256,
      proverVersion: $proverVersion,
      proverCli: $proverCli,
      proverBinarySha256: $proverBinarySha256,
      sdkVersion: $sdkVersion
    }' > "$meta_out"
}

cg_start_gateway() {
  export OPENSHELL_LOCAL_TLS_DIR="${HOME}/.local/state/openshell/tls"
  export CG_MTLS_DIR="${HOME}/.config/openshell/gateways/openshell/mtls"
  mkdir -p "${OPENSHELL_LOCAL_TLS_DIR}" "${HOME}/.local/state/openshell/gateway" "${CG_MTLS_DIR}"
  chmod 700 "${OPENSHELL_LOCAL_TLS_DIR}" "${CG_MTLS_DIR}"

  /usr/bin/openshell-gateway config preflight
  /usr/bin/openshell-gateway generate-certs --output-dir "${OPENSHELL_LOCAL_TLS_DIR}" --server-san host.openshell.internal
  cp "${OPENSHELL_LOCAL_TLS_DIR}/ca.crt" "${CG_MTLS_DIR}/ca.crt"
  cp "${OPENSHELL_LOCAL_TLS_DIR}/client/tls.crt" "${CG_MTLS_DIR}/tls.crt"
  cp "${OPENSHELL_LOCAL_TLS_DIR}/client/tls.key" "${CG_MTLS_DIR}/tls.key"
  chmod 600 "${CG_MTLS_DIR}/"*

  # Omit custom gateway.toml per §2.1 & Day-0 receipt
  nohup /usr/bin/openshell-gateway > /tmp/openshell-gateway.log 2>&1 &
  for _ in $(seq 1 30); do
    if curl -sS --max-time 2 \
      --cacert "${CG_MTLS_DIR}/ca.crt" \
      --cert "${CG_MTLS_DIR}/tls.crt" \
      --key "${CG_MTLS_DIR}/tls.key" \
      -o /dev/null "${OPENSHELL_GATEWAY_URL}/"; then
      break
    fi
    sleep 1
  done

  openshell gateway add "${OPENSHELL_GATEWAY_URL}" --local --name openshell
  openshell settings set --global --key agent_policy_proposals_enabled --value true --yes
  openshell settings set --global --key ocsf_json_enabled --value true --yes
}

cg_build_sandbox_image() {
  local repo_root="$1"
  local meta_out="$2"
  docker build -q -f "${repo_root}/sandbox/Dockerfile" -t "${CG_IMAGE_TAG}" "${repo_root}"
  local image_id curl_sha tool_sha
  image_id="$(docker image inspect --format '{{.Id}}' "${CG_IMAGE_TAG}" | tr '[:upper:]' '[:lower:]')"
  curl_sha="$(docker run --rm --entrypoint /usr/bin/sha256sum "${CG_IMAGE_TAG}" /usr/bin/curl | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  tool_sha="$(docker run --rm --entrypoint /usr/bin/sha256sum "${CG_IMAGE_TAG}" /usr/local/bin/cg-advisory | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"
  if [[ ! "$image_id" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): built image ID does not match ^sha256:[0-9a-f]{64}$ (got=${image_id})" >&2
    return 1
  fi
  if [[ ! "$curl_sha" =~ ^[0-9a-f]{64}$ || ! "$tool_sha" =~ ^[0-9a-f]{64}$ ]]; then
    echo "FAIL (P0-1): invalid 64-hex curlSha256 or toolSha256 from built image" >&2
    return 1
  fi

  jq -n \
    --arg imageDigest "$image_id" \
    --arg curlSha256 "$curl_sha" \
    --arg toolSha256 "$tool_sha" \
    '{imageDigest: $imageDigest, curlSha256: $curlSha256, toolSha256: $toolSha256}' > "$meta_out"
}

cg_sanitize_transcript() {
  local in_file="$1"
  local out_file="$2"
  node --input-type=module -e '
    import fs from "node:fs";
    import { sanitizeTranscriptStrict } from "./dist/host/sanitizer.js";
    const raw = fs.readFileSync(process.argv[1], "utf8");
    const clean = sanitizeTranscriptStrict(raw);
    fs.writeFileSync(process.argv[2], clean, "utf8");
  ' "$in_file" "$out_file"
}
