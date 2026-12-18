#!/usr/bin/env bash
set -euo pipefail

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
  local start_root
  start_root="$(cg_free_bytes /)"
  printf '%s\n' "$start_root" > "${log_file}.start"
  (
    while true; do
      local now_utc root_b docker_b tmp_b
      now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      root_b="$(cg_free_bytes /)"
      docker_b="$(cg_free_bytes /var/lib/docker)"
      tmp_b="$(cg_free_bytes /tmp)"
      printf '%s %s %s %s\n' "$now_utc" "$root_b" "$docker_b" "$tmp_b" >> "$log_file"
      sleep 2
    done
  ) &
  echo $! > "$pid_file"
}

cg_stop_disk_monitor_and_summarize() {
  local log_file="$1"
  local pid_file="$2"
  local checkpoints_file="$3"
  local summary_out="$4"
  if [[ -f "$pid_file" ]]; then
    kill "$(cat "$pid_file")" 2>/dev/null || true
    rm -f "$pid_file"
  fi
  node --input-type=module -e '
    import fs from "node:fs";
    const logFile = process.argv[1];
    const cpFile = process.argv[2];
    const outFile = process.argv[3];
    const budgetDelta = BigInt(process.env.CG_DISK_BUDGET_DELTA_BYTES || "12000000000");
    const minHeadroom = BigInt(process.env.CG_DISK_MIN_HEADROOM_BYTES || "1000000000");
    const startRoot = BigInt(fs.readFileSync(logFile + ".start", "utf8").trim());
    let minFree = startRoot;
    if (fs.existsSync(logFile)) {
      for (const line of fs.readFileSync(logFile, "utf8").trim().split("\n")) {
        if (!line) continue;
        const parts = line.split(/\s+/);
        const rootB = BigInt(parts[1] || "0");
        if (rootB > 0n && rootB < minFree) minFree = rootB;
      }
    }
    const peakDelta = startRoot > minFree ? startRoot - minFree : 0n;
    const withinBudget = peakDelta <= budgetDelta && minFree >= minHeadroom;
    const checkpoints = fs.existsSync(cpFile)
      ? fs.readFileSync(cpFile, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l))
      : [];
    const summary = {
      peakDeltaBytes: peakDelta.toString(),
      minFreeBytes: minFree.toString(),
      withinBudget,
      checkpoints,
    };
    fs.writeFileSync(outFile, JSON.stringify(summary, null, 2) + "\n");
    if (!withinBudget) {
      console.error("DISK BUDGET EXCEEDED:", summary);
      process.exit(1);
    }
  ' "$log_file" "$checkpoints_file" "$summary_out"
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
  image_id="$(docker image inspect --format '{{.Id}}' "${CG_IMAGE_TAG}")"
  curl_sha="$(docker run --rm --entrypoint /usr/bin/sha256sum "${CG_IMAGE_TAG}" /usr/bin/curl | awk '{print $1}')"
  tool_sha="$(docker run --rm --entrypoint /usr/bin/sha256sum "${CG_IMAGE_TAG}" /usr/local/bin/cg-advisory | awk '{print $1}')"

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
    import { sanitizeTranscriptText } from "./dist/host/sanitizer.js";
    const raw = fs.readFileSync(process.argv[1], "utf8");
    fs.writeFileSync(process.argv[2], sanitizeTranscriptText(raw), "utf8");
  ' "$in_file" "$out_file"
}
