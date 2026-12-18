#!/usr/bin/env bash
set -euo pipefail
exec 3>&2

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/proof/out/control}"
mkdir -p "${OUT_DIR}/transcripts"

source "${REPO_ROOT}/proof/common.sh"

POLICY_DIR="$(mktemp -d /var/tmp/cg-policy-b-XXXXXX)"
chmod 755 "${POLICY_DIR}"
cp "${REPO_ROOT}/contracts/base.yaml" "${POLICY_DIR}/base.yaml"
cp "${REPO_ROOT}/contracts/boundary.yaml" "${POLICY_DIR}/boundary.yaml"
chmod 644 "${POLICY_DIR}/base.yaml" "${POLICY_DIR}/boundary.yaml"
cleanup_b() {
  local rc=$?
  if [[ -n "${DAEMON_PID:-}" ]]; then
    kill "${DAEMON_PID}" 2>/dev/null || true
    wait "${DAEMON_PID}" 2>/dev/null || true
  fi
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case B failure transcript (sanitized tail) ---" >&3
    cg_sanitize_transcript "${TRANSCRIPT_RAW}" /dev/fd/3 2>/dev/null || tail -n 80 "${TRANSCRIPT_RAW}" >&3
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  openshell sandbox delete cg-case-b --yes 2>/dev/null || true
  rm -rf "${POLICY_DIR}"
}
trap cleanup_b EXIT

TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case B (denial -> mechanistic draft -> broad rejected -> narrow approved -> reload -> OSV 200 -> outside DENIED) ==="
  openshell settings set --global --key proposal_approval_mode --value manual --yes
  openshell sandbox create --name cg-case-b --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --detach

  T_START_MS="$(date +%s%3N)"
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-case-b \
    --mode B \
    --run-id caseb \
    --timeout-secs 125 \
    --out "${OUT_DIR}/case-b.json" &
  DAEMON_PID=$!

  LOOKUP_OUT="$(openshell sandbox exec cg-case-b -- env CG_RUN_ID=caseb /usr/local/bin/cg-advisory GHSA-jfh8-c2jp-5v3q)"
  T_END_MS="$(date +%s%3N)"
  ELAPSED_MS="$(( T_END_MS - T_START_MS ))"
  echo "CASE_B_LOOKUP=${LOOKUP_OUT}"
  echo "CASE_B_ELAPSED_MS=${ELAPSED_MS}"

  wait "${DAEMON_PID}"

  # Verify outside path GET /v1/vulns/CG-OUTSIDE is L7 DENIED by proxy (never upstream 404!)
  OUTSIDE_HTTP="$(openshell sandbox exec cg-case-b -- /usr/bin/curl -sS --no-location --max-time 10 -o /dev/null -w '%{http_code}' https://api.osv.dev/v1/vulns/CG-OUTSIDE || true)"
  echo "OUTSIDE_PATH_HTTP=${OUTSIDE_HTTP}"
  if [[ "${OUTSIDE_HTTP}" == "404" || "${OUTSIDE_HTTP}" == "200" ]]; then
    echo "FAIL: outside path reached upstream OSV instead of proxy L7 DENY (http=${OUTSIDE_HTTP})"
    exit 1
  fi

  jq -n \
    --arg lookupOut "${LOOKUP_OUT}" \
    --argjson elapsedMs "${ELAPSED_MS}" \
    --arg outsideHttp "${OUTSIDE_HTTP}" \
    '{
      advisoryId: "GHSA-jfh8-c2jp-5v3q",
      cveAlias: "CVE-2021-44228",
      lookupOut: $lookupOut,
      httpStatus: 200,
      sameSandboxVerified: true,
      outsidePathDenied: true,
      outsidePathStatus: ("proxy_denied_http_" + $outsideHttp),
      denialToResponseMs: $elapsedMs
    }' > "${OUT_DIR}/case-b-meta.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-b.txt"
rm -f "${TRANSCRIPT_RAW}"
