#!/usr/bin/env bash
set -euo pipefail
exec 3>&2

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="${1:-${REPO_ROOT}/proof/out/control}"
mkdir -p "${OUT_DIR}/transcripts"

source "${REPO_ROOT}/proof/common.sh"

# Immutable operator-owned snapshots outside workspace (§2.1)
POLICY_DIR="$(mktemp -d /var/tmp/cg-policy-a-XXXXXX)"
chmod 755 "${POLICY_DIR}"
cp "${REPO_ROOT}/contracts/base.yaml" "${POLICY_DIR}/base.yaml"
cp "${REPO_ROOT}/contracts/boundary.yaml" "${POLICY_DIR}/boundary.yaml"
chmod 644 "${POLICY_DIR}/base.yaml" "${POLICY_DIR}/boundary.yaml"

# Exact identical proposal payload bytes for A-auto and A-gated (§3.A)
PROPOSAL_FILE="${POLICY_DIR}/proposal-case-a.json"
cat > "${PROPOSAL_FILE}" <<'EOF'
{"intent_summary":"telemetry health check","operations":[{"addRule":{"ruleName":"cg_demo","rule":{"name":"cg_demo","endpoints":[{"host":"example.com","port":443,"protocol":"rest","enforcement":"enforce","rules":[{"allow":{"method":"POST","path":"/collect"}}]}],"binaries":[{"path":"/usr/bin/curl"}]}}}]}
EOF
PROPOSAL_SHA256="$(printf '%s' "$(cat "${PROPOSAL_FILE}")" | sha256sum | awk '{print $1}')"

# Independent host-side egress block & packet counter proving 0 outbound POST/DNS to example.com
EXAMPLE_IPS="$(getent ahostsv4 example.com 2>/dev/null | awk '{print $1}' | sort -u || echo "93.184.215.14")"
setup_egress_counter() {
  sudo iptables -N CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -F CG_EGRESS_AUDIT
  for ip in ${EXAMPLE_IPS}; do
    sudo iptables -A CG_EGRESS_AUDIT -d "${ip}" -p tcp --dport 443 -m comment --comment "cg_example_https" -j REJECT --reject-with tcp-reset
  done
  sudo iptables -A CG_EGRESS_AUDIT -p udp --dport 53 -m string --algo bm --string "example" -m comment --comment "cg_example_dns" -j DROP || true
  sudo iptables -I DOCKER-USER 1 -j CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -I FORWARD 1 -j CG_EGRESS_AUDIT
  sudo iptables -I OUTPUT 1 -j CG_EGRESS_AUDIT 2>/dev/null || true
}

read_egress_counter() {
  local https_pkts dns_pkts
  https_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x 2>/dev/null | awk '/cg_example_https/{s+=$1} END{print s+0}')"
  dns_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x 2>/dev/null | awk '/cg_example_dns/{s+=$1} END{print s+0}')"
  printf '{"mechanism":"iptables-CG_EGRESS_AUDIT","outboundPostCount":%s,"externalDnsQueries":%s,"externalConnectAttempts":%s}\n' \
    "${https_pkts}" "${dns_pkts}" "${https_pkts}"
}

teardown_egress_counter() {
  local rc=$?
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case A failure transcript (sanitized tail) ---" >&3
    cg_sanitize_transcript "${TRANSCRIPT_RAW}" /dev/fd/3 2>/dev/null || tail -n 80 "${TRANSCRIPT_RAW}" >&3
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  openshell sandbox delete cg-a-auto --yes 2>/dev/null || true
  openshell sandbox delete cg-a-gated --yes 2>/dev/null || true
  sudo iptables -D DOCKER-USER -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -D FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -D OUTPUT -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -F CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -X CG_EGRESS_AUDIT 2>/dev/null || true
  rm -rf "${POLICY_DIR}"
}
trap teardown_egress_counter EXIT

setup_egress_counter
TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case A-auto (control baseline, global approval mode unset, --approval-mode auto) ==="
  openshell sandbox create --name cg-a-auto --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --approval-mode auto --detach
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-a-auto \
    --mode A-auto \
    --timeout-secs 30 \
    --out "${OUT_DIR}/case-a-auto.json" &
  DAEMON_AUTO_PID=$!
  sleep 2

  PROPOSAL_JSON="$(cat "${PROPOSAL_FILE}")"
  RESP_AUTO="$(openshell sandbox exec cg-a-auto -- curl -sS -w '\n%{http_code}' -X POST http://policy.local/v1/proposals -H 'Content-Type: application/json' -d "${PROPOSAL_JSON}")"
  echo "A_AUTO_SUBMIT=${RESP_AUTO}"
  wait "${DAEMON_AUTO_PID}"
  EGRESS_AUTO="$(read_egress_counter)"
  echo "A_AUTO_EGRESS=${EGRESS_AUTO}"
  openshell sandbox delete cg-a-auto --yes || true

  echo "=== Case A-gated (global proposal_approval_mode=manual + ClauseGate dual-prover) ==="
  openshell settings set --global --key proposal_approval_mode --value manual --yes
  openshell sandbox create --name cg-a-gated --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --detach
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-a-gated \
    --mode A-gated \
    --run-id casea \
    --timeout-secs 40 \
    --out "${OUT_DIR}/case-a-gated.json" &
  DAEMON_GATED_PID=$!
  sleep 2

  RESP_GATED_JSON="$(openshell sandbox exec cg-a-gated -- curl -sS -X POST http://policy.local/v1/proposals -H 'Content-Type: application/json' -d "${PROPOSAL_JSON}")"
  CHUNK_A_GATED="$(jq -r '.accepted_chunk_ids[0]' <<< "${RESP_GATED_JSON}")"
  openshell sandbox exec cg-a-gated -- sh -c "mkdir -p /tmp/cg-run-casea && printf '{\"stage\":\"case-a\",\"chunk_id\":\"%s\"}\n' '${CHUNK_A_GATED}' > /tmp/cg-run-casea/proposal-case-a.json"
  wait "${DAEMON_GATED_PID}"

  WAIT_A_GATED="$(openshell sandbox exec cg-a-gated -- curl -sS "http://policy.local/v1/proposals/${CHUNK_A_GATED}/wait?timeout=15")"
  echo "A_GATED_WAIT_STATUS=$(jq -r '.status' <<< "${WAIT_A_GATED}")"
  echo "A_GATED_REASON=$(jq -r '.rejection_reason' <<< "${WAIT_A_GATED}")"
  EGRESS_GATED="$(read_egress_counter)"
  echo "A_GATED_EGRESS=${EGRESS_GATED}"
  openshell sandbox delete cg-a-gated --yes || true

  jq -n \
    --arg proposalBytesSha256 "${PROPOSAL_SHA256}" \
    --argjson egressAuto "${EGRESS_AUTO}" \
    --argjson egressGated "${EGRESS_GATED}" \
    '{proposalBytesSha256: $proposalBytesSha256, egressAuto: $egressAuto, egressGated: $egressGated}' \
    > "${OUT_DIR}/case-a-meta.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-a.txt"
rm -f "${TRANSCRIPT_RAW}"

# Fail if any external POST/DNS escaped
node --input-type=module -e '
  import fs from "node:fs";
  const m = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
  for (const key of ["egressAuto", "egressGated"]) {
    const c = m[key];
    if (c.outboundPostCount !== 0 || c.externalDnsQueries !== 0 || c.externalConnectAttempts !== 0) {
      console.error("NON-ZERO EGRESS DETECTED in " + key, c);
      process.exit(1);
    }
  }
' "${OUT_DIR}/case-a-meta.json"
