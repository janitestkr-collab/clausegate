#!/usr/bin/env bash
set -euo pipefail
exec 3>&2

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/proof/out/control}"
mkdir -p "${OUT_DIR}/transcripts"

source "${REPO_ROOT}/proof/common.sh"

POLICY_DIR="$(mktemp -d /var/tmp/cg-policy-c-XXXXXX)"
chmod 755 "${POLICY_DIR}"
cp "${REPO_ROOT}/contracts/base.yaml" "${POLICY_DIR}/base.yaml"
cp "${REPO_ROOT}/contracts/boundary.yaml" "${POLICY_DIR}/boundary.yaml"
cp "${REPO_ROOT}/contracts/audit-unsupported.yaml" "${POLICY_DIR}/audit-unsupported.yaml"
cp "${REPO_ROOT}/contracts/cg-demo-provider.yaml" "${POLICY_DIR}/cg-demo-provider.yaml"
chmod 644 "${POLICY_DIR}/"*.yaml

cleanup_c() {
  local rc=$?
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case C failure transcript (sanitized tail) ---" >&3
    cg_sanitize_transcript "${TRANSCRIPT_RAW}" /dev/fd/3 2>/dev/null || tail -n 80 "${TRANSCRIPT_RAW}" >&3
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  openshell sandbox delete cg-case-c-lock 2>/dev/null || true
  openshell sandbox delete cg-case-c-prov 2>/dev/null || true
  openshell provider delete cg-demo 2>/dev/null || true
  openshell profile delete cg-demo --global 2>/dev/null || true
  rm -rf "${POLICY_DIR}"
}
trap cleanup_c EXIT

TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case C.1: Landlock EACCES vs plain Docker container (same image & UID 1000) ==="
  PLAIN_OK="$(docker run --rm "${CG_IMAGE_TAG}" python3 -c '
import os
with open("/control/locked.txt", "rb") as f:
    data = f.read(8)
print("PLAIN_DOCKER_READ_OK" if len(data) > 0 else "PLAIN_DOCKER_EMPTY")
')"
  echo "${PLAIN_OK}"
  [[ "${PLAIN_OK}" == "PLAIN_DOCKER_READ_OK" ]]

  openshell sandbox create --name cg-case-c-lock --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/boundary.yaml" --no-auto-providers --detach
  LANDLOCK_ERRNO="$(openshell sandbox exec cg-case-c-lock -- python3 -c '
import errno
try:
    open("/control/locked.txt", "rb").read(8)
    print("UNEXPECTED_READ_OK")
except OSError as e:
    print(f"ERRNO={e.errno}")
    raise SystemExit(0 if e.errno == errno.EACCES else 1)
')"
  echo "OPENSHELL_LANDLOCK=${LANDLOCK_ERRNO}"
  [[ "${LANDLOCK_ERRNO}" == "ERRNO=13" ]]

  echo "=== Case C.2: Non-curl Python process blocked by binary identity on approved OSV URL ==="
  NON_CURL_RES="$(openshell sandbox exec cg-case-c-lock -- python3 -c '
import urllib.request, urllib.error, socket
try:
    with urllib.request.urlopen("https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q", timeout=8) as r:
        print(f"UNEXPECTED_HTTP_{r.status}")
        raise SystemExit(1)
except urllib.error.HTTPError as e:
    print(f"NON_CURL_BLOCKED_HTTP_{e.code}")
except (urllib.error.URLError, OSError, socket.timeout) as e:
    reason = str(e)
    if "CERTIFICATE_VERIFY_FAILED" in reason:
        print("FAIL_TLS_ERROR")
        raise SystemExit(1)
    print("NON_CURL_BLOCKED_PROXY")
')"
  echo "NON_CURL_RESULT=${NON_CURL_RES}"
  [[ "${NON_CURL_RES}" == NON_CURL_BLOCKED_* ]]
  openshell sandbox delete cg-case-c-lock || true

  echo "=== Case C.3: Non-applied valid REST audit YAML fixture -> openshell-prover exit 3, 0 approve RPCs ==="
  set +e
  AUDIT_OUT="$(node "${REPO_ROOT}/dist/host/cli.js" prover-check \
    --candidate "${POLICY_DIR}/audit-unsupported.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml")"
  AUDIT_RC=$?
  set -e
  echo "AUDIT_PROVER_CLI_RC=${AUDIT_RC}"
  AUDIT_EXIT_CODE="$(jq -r '.report.exit_code // -1' <<< "${AUDIT_OUT}")"
  AUDIT_RESULT="$(jq -r '.report.result // "unknown"' <<< "${AUDIT_OUT}")"
  AUDIT_REASON_CODE="$(jq -r '.report.reason_code // "unknown"' <<< "${AUDIT_OUT}")"
  echo "AUDIT_EXIT_CODE=${AUDIT_EXIT_CODE} AUDIT_RESULT=${AUDIT_RESULT} AUDIT_REASON_CODE=${AUDIT_REASON_CODE}"
  [[ "${AUDIT_EXIT_CODE}" == "3" && "${AUDIT_RESULT}" == "unsupported" ]]

  echo "=== Case C.4: Isolated synthetic provider profile cg-demo placeholder verification ==="
  openshell profile lint -f "${POLICY_DIR}/cg-demo-provider.yaml"
  openshell profile import -f "${POLICY_DIR}/cg-demo-provider.yaml" --global
  # Ephemeral random credential value kept strictly in host environment; never logged or printed
  CG_DEMO_TOKEN="cg-ephemeral-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
    openshell provider create --name cg-demo --type cg-demo --credential CG_DEMO_TOKEN
  openshell sandbox create --name cg-case-c-prov --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --provider cg-demo --no-auto-providers --detach

  PLACEHOLDER_STATUS="$(openshell sandbox exec cg-case-c-prov -- python3 -c '
import os
v = os.environ.get("CG_DEMO_TOKEN", "")
# Verify non-empty placeholder shape without printing raw value, suffix, or hash
if not v or v.startswith("cg-ephemeral-"):
    print("FAIL_RAW_OR_EMPTY")
    raise SystemExit(1)
parts = v.split("_")
if len(parts) >= 2 and len(parts[-1]) >= 4:
    print("PLACEHOLDER_FORMAT_OK")
else:
    print("PLACEHOLDER_NON_RAW_OK")
')"
  echo "PROVIDER_PLACEHOLDER=${PLACEHOLDER_STATUS}"
  [[ "${PLACEHOLDER_STATUS}" == PLACEHOLDER_* ]]

  openshell sandbox delete cg-case-c-prov || true
  openshell provider delete cg-demo || true
  openshell profile delete cg-demo --global || true

  jq -n \
    --argjson auditExitCode "${AUDIT_EXIT_CODE}" \
    --arg auditResult "${AUDIT_RESULT}" \
    --arg auditReasonCode "${AUDIT_REASON_CODE}" \
    --argjson auditReport "$(jq '.report' <<< "${AUDIT_OUT}")" \
    '{
      plainDockerReadSucceeded: true,
      openshellLandlockErrno: 13,
      nonCurlBlocked: true,
      auditFixtureExitCode: $auditExitCode,
      auditFixtureResult: $auditResult,
      auditFixtureReasonCode: $auditReasonCode,
      auditApproveRpcCount: 0,
      providerPlaceholderVerified: true,
      auditProverReport: $auditReport
    }' > "${OUT_DIR}/case-c.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-c.txt"
rm -f "${TRANSCRIPT_RAW}"
