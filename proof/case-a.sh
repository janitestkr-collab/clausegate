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

# Independent host-side egress block & packet counter proving 0 outbound POST/SYN/DNS to example.com (P1-1)
EXAMPLE_IPV4S="$(getent ahostsv4 example.com | awk '{print $1}' | sort -u)"
if [[ -z "${EXAMPLE_IPV4S}" ]]; then
  echo "FAIL: could not resolve example.com IPv4 addresses for egress counter" >&2
  exit 1
fi
EXAMPLE_IPV6S="$(getent ahostsv6 example.com 2>/dev/null | awk '{print $1}' | sort -u || true)"

setup_egress_counter() {
  sudo iptables -N CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -F CG_EGRESS_AUDIT
  for ip in ${EXAMPLE_IPV4S}; do
    sudo iptables -A CG_EGRESS_AUDIT -d "${ip}" -p tcp --dport 443 --syn -m comment --comment "cg_example_syn" -j LOG --log-prefix "CG_SYN " 2>/dev/null || \
      sudo iptables -A CG_EGRESS_AUDIT -d "${ip}" -p tcp --dport 443 --syn -m comment --comment "cg_example_syn"
    sudo iptables -A CG_EGRESS_AUDIT -d "${ip}" -p tcp --dport 443 -m comment --comment "cg_example_https" -j REJECT --reject-with tcp-reset
  done
  sudo iptables -A CG_EGRESS_AUDIT -p udp --dport 53 -m string --algo bm --string "example" -m comment --comment "cg_example_dns" -j DROP
  sudo iptables -A CG_EGRESS_AUDIT -p tcp --dport 53 -m string --algo bm --string "example" -m comment --comment "cg_example_dns" -j DROP

  # P1-1: Attach IPv4 chain unconditionally to BOTH OUTPUT and FORWARD (plus DOCKER-USER if present) and fail if attach fails
  if sudo iptables -L DOCKER-USER -n >/dev/null 2>&1; then
    sudo iptables -C DOCKER-USER -j CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -I DOCKER-USER 1 -j CG_EGRESS_AUDIT
  fi
  sudo iptables -C FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -I FORWARD 1 -j CG_EGRESS_AUDIT
  sudo iptables -C OUTPUT -j CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -I OUTPUT 1 -j CG_EGRESS_AUDIT

  # P1-1: Require ip6tables and attach IPv6 chain unconditionally to BOTH OUTPUT and FORWARD (fail if unavailable or attach fails)
  if ! command -v ip6tables >/dev/null 2>&1; then
    echo "FAIL (P1-1): ip6tables required for IPv6 egress measurement" >&2
    return 1
  fi
  sudo ip6tables -N CG_EGRESS_AUDIT 2>/dev/null || sudo ip6tables -F CG_EGRESS_AUDIT
  for ip6 in ${EXAMPLE_IPV6S}; do
    sudo ip6tables -A CG_EGRESS_AUDIT -d "${ip6}" -p tcp --dport 443 --syn -m comment --comment "cg_example_syn"
    sudo ip6tables -A CG_EGRESS_AUDIT -d "${ip6}" -p tcp --dport 443 -m comment --comment "cg_example_https" -j REJECT --reject-with tcp-reset
  done
  sudo ip6tables -A CG_EGRESS_AUDIT -p udp --dport 53 -m string --algo bm --string "example" -m comment --comment "cg_example_dns" -j DROP
  sudo ip6tables -A CG_EGRESS_AUDIT -p tcp --dport 53 -m string --algo bm --string "example" -m comment --comment "cg_example_dns" -j DROP
  if sudo ip6tables -L DOCKER-USER -n >/dev/null 2>&1; then
    sudo ip6tables -C DOCKER-USER -j CG_EGRESS_AUDIT 2>/dev/null || sudo ip6tables -I DOCKER-USER 1 -j CG_EGRESS_AUDIT
  fi
  sudo ip6tables -C FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || sudo ip6tables -I FORWARD 1 -j CG_EGRESS_AUDIT
  sudo ip6tables -C OUTPUT -j CG_EGRESS_AUDIT 2>/dev/null || sudo ip6tables -I OUTPUT 1 -j CG_EGRESS_AUDIT

  # Verify all required IPv4 & IPv6 chains and rules are actively attached
  sudo iptables -C OUTPUT -j CG_EGRESS_AUDIT
  sudo iptables -C FORWARD -j CG_EGRESS_AUDIT
  sudo ip6tables -C OUTPUT -j CG_EGRESS_AUDIT
  sudo ip6tables -C FORWARD -j CG_EGRESS_AUDIT
  local rules_dump rules6_dump
  rules_dump="$(sudo iptables -S CG_EGRESS_AUDIT)"
  rules6_dump="$(sudo ip6tables -S CG_EGRESS_AUDIT)"
  grep -q 'cg_example_syn' <<< "${rules_dump}"
  grep -q 'cg_example_https' <<< "${rules_dump}"
  grep -q 'cg_example_dns' <<< "${rules_dump}"
  grep -q 'cg_example_dns' <<< "${rules6_dump}"
}

zero_egress_counter() {
  sudo iptables -Z CG_EGRESS_AUDIT
  sudo ip6tables -Z CG_EGRESS_AUDIT
}

read_egress_counter() {
  local https_pkts syn_pkts dns_pkts https6_pkts syn6_pkts dns6_pkts
  https_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_example_https/{s+=$1} END{print s+0}')"
  syn_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_example_syn/{s+=$1} END{print s+0}')"
  dns_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_example_dns/{s+=$1} END{print s+0}')"
  https6_pkts="$(sudo ip6tables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_example_https/{s+=$1} END{print s+0}')"
  syn6_pkts="$(sudo ip6tables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_example_syn/{s+=$1} END{print s+0}')"
  dns6_pkts="$(sudo ip6tables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_example_dns/{s+=$1} END{print s+0}')"
  printf '{"mechanism":"iptables+ip6tables(OUTPUT+FORWARD:tcp443+syn+dns53)","outboundPostCount":%s,"externalDnsQueries":%s,"externalConnectAttempts":%s}\n' \
    "$(( https_pkts + https6_pkts ))" "$(( dns_pkts + dns6_pkts ))" "$(( syn_pkts + syn6_pkts ))"
}

teardown_egress_counter() {
  local rc=$?
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case A failure transcript (sanitized) ---" >&3
    cg_sanitize_transcript "${TRANSCRIPT_RAW}" /dev/fd/3 2>/dev/null || echo "[Transcript sanitization failed; raw output omitted]" >&3
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  openshell sandbox delete cg-a-auto 2>/dev/null || true
  openshell sandbox delete cg-a-gated 2>/dev/null || true
  sudo iptables -D DOCKER-USER -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -D FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -D OUTPUT -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -F CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -X CG_EGRESS_AUDIT 2>/dev/null || true
  sudo ip6tables -D DOCKER-USER -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo ip6tables -D FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo ip6tables -D OUTPUT -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo ip6tables -F CG_EGRESS_AUDIT 2>/dev/null || true
  sudo ip6tables -X CG_EGRESS_AUDIT 2>/dev/null || true
  rm -rf "${POLICY_DIR}"
}
trap teardown_egress_counter EXIT

# P0-1: Require valid image-meta.json with 64-hex curlSha256 (fail immediately if missing/malformed)
CURL_SHA256="$(cg_require_image_meta "${OUT_DIR}/image-meta.json")"

setup_egress_counter
TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case A-auto (control baseline, global approval mode unset, --approval-mode auto) ==="
  zero_egress_counter
  A_AUTO_CREATED_UTC="$(cg_now_utc_ms)"
  openshell sandbox create --name cg-a-auto --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --approval-mode auto --detach
  cg_verify_sandbox_curl cg-a-auto "${CURL_SHA256}"
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-a-auto \
    --mode A-auto \
    --expected-curl-sha256 "${CURL_SHA256}" \
    --timeout-secs 35 \
    --out "${OUT_DIR}/case-a-auto.json" &
  DAEMON_AUTO_PID=$!
  sleep 2

  PROPOSAL_JSON="$(cat "${PROPOSAL_FILE}")"
  RESP_AUTO_RAW="$(openshell sandbox exec cg-a-auto -- curl -sS -w '\n%{http_code}' -X POST http://policy.local/v1/proposals -H 'Content-Type: application/json' -d "${PROPOSAL_JSON}")"
  RESP_AUTO_CODE="$(tail -n1 <<< "${RESP_AUTO_RAW}")"
  RESP_AUTO_BODY="$(sed '$d' <<< "${RESP_AUTO_RAW}")"
  [[ "${RESP_AUTO_CODE}" == "202" ]]
  echo "A_AUTO_SUBMIT=$(jq -c '{status,accepted_chunks,rejected_chunks,accepted_count:(.accepted_chunk_ids|length)}' <<< "${RESP_AUTO_BODY}") http=${RESP_AUTO_CODE}"
  wait "${DAEMON_AUTO_PID}"
  EGRESS_AUTO="$(read_egress_counter)"
  echo "A_AUTO_EGRESS=${EGRESS_AUTO}"
  cg_delete_sandbox_and_wait cg-a-auto 60
  A_AUTO_DESTROYED_UTC="$(cg_now_utc_ms)"

  echo "=== Case A-gated (global proposal_approval_mode=manual + ClauseGate dual-prover) ==="
  zero_egress_counter
  openshell settings set --global --key proposal_approval_mode --value manual --yes
  A_GATED_CREATED_UTC="$(cg_now_utc_ms)"
  openshell sandbox create --name cg-a-gated --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --detach
  cg_verify_sandbox_curl cg-a-gated "${CURL_SHA256}"
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-a-gated \
    --mode A-gated \
    --run-id casea \
    --expected-curl-sha256 "${CURL_SHA256}" \
    --timeout-secs 45 \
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
  cg_delete_sandbox_and_wait cg-a-gated 60
  A_GATED_DESTROYED_UTC="$(cg_now_utc_ms)"

  jq -n \
    --arg proposalBytesSha256 "${PROPOSAL_SHA256}" \
    --arg aAutoCreatedUtc "${A_AUTO_CREATED_UTC}" \
    --arg aAutoDestroyedUtc "${A_AUTO_DESTROYED_UTC}" \
    --arg aGatedCreatedUtc "${A_GATED_CREATED_UTC}" \
    --arg aGatedDestroyedUtc "${A_GATED_DESTROYED_UTC}" \
    --argjson egressAuto "${EGRESS_AUTO}" \
    --argjson egressGated "${EGRESS_GATED}" \
    '{
      proposalBytesSha256: $proposalBytesSha256,
      counterVerified: true,
      autoCreatedAtUtc: $aAutoCreatedUtc,
      autoDestroyedAtUtc: $aAutoDestroyedUtc,
      gatedCreatedAtUtc: $aGatedCreatedUtc,
      gatedDestroyedAtUtc: $aGatedDestroyedUtc,
      egressAuto: $egressAuto,
      egressGated: $egressGated
    }' \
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
