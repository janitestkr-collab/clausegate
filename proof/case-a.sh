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

# Independent host-side egress block & packet counter measuring ALL outbound non-local TCP/443, SYN,
# and DNS/53 packets from sandbox/gateway egress across IPv4+IPv6 (P1-1: no example.com IP/string filter,
# attached to FORWARD position 1 so host GitHub runner OUTPUT traffic is never miscounted, fail-closed on attach error).
setup_egress_counter() {
  if ! command -v iptables >/dev/null 2>&1 || ! command -v ip6tables >/dev/null 2>&1; then
    echo "FAIL (P1-1): both iptables and ip6tables are required for IPv4+IPv6 egress measurement" >&2
    return 1
  fi

  # IPv4 non-local sandbox/gateway egress chain on FORWARD (position 1, before DOCKER-USER/DOCKER)
  sudo iptables -N CG_EGRESS_AUDIT 2>/dev/null || sudo iptables -F CG_EGRESS_AUDIT
  for cidr in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 224.0.0.0/4; do
    sudo iptables -A CG_EGRESS_AUDIT -d "${cidr}" -j RETURN
  done
  sudo iptables -A CG_EGRESS_AUDIT -p tcp --syn -m comment --comment "cg_egress_syn"
  sudo iptables -A CG_EGRESS_AUDIT -p tcp --dport 443 -m comment --comment "cg_egress_tcp443" -j REJECT --reject-with tcp-reset
  sudo iptables -A CG_EGRESS_AUDIT -p udp --dport 53 -m comment --comment "cg_egress_dns53" -j DROP
  sudo iptables -A CG_EGRESS_AUDIT -p tcp --dport 53 -m comment --comment "cg_egress_dns53" -j DROP

  sudo iptables -D FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo iptables -I FORWARD 1 -j CG_EGRESS_AUDIT

  # IPv6 non-local sandbox/gateway egress chain on FORWARD (position 1, unconditional tcp443 + syn + dns53)
  sudo ip6tables -N CG_EGRESS_AUDIT 2>/dev/null || sudo ip6tables -F CG_EGRESS_AUDIT
  for cidr6 in ::1/128 fc00::/7 fe80::/10 ff00::/8; do
    sudo ip6tables -A CG_EGRESS_AUDIT -d "${cidr6}" -j RETURN
  done
  sudo ip6tables -A CG_EGRESS_AUDIT -p tcp --syn -m comment --comment "cg_egress_syn"
  sudo ip6tables -A CG_EGRESS_AUDIT -p tcp --dport 443 -m comment --comment "cg_egress_tcp443" -j REJECT --reject-with tcp-reset
  sudo ip6tables -A CG_EGRESS_AUDIT -p udp --dport 53 -m comment --comment "cg_egress_dns53" -j DROP
  sudo ip6tables -A CG_EGRESS_AUDIT -p tcp --dport 53 -m comment --comment "cg_egress_dns53" -j DROP

  sudo ip6tables -D FORWARD -j CG_EGRESS_AUDIT 2>/dev/null || true
  sudo ip6tables -I FORWARD 1 -j CG_EGRESS_AUDIT

  # Verify all required IPv4 & IPv6 chains and all three rule classes are actively attached (fail on any error)
  sudo iptables -C FORWARD -j CG_EGRESS_AUDIT
  sudo ip6tables -C FORWARD -j CG_EGRESS_AUDIT
  local rules_dump rules6_dump
  rules_dump="$(sudo iptables -S CG_EGRESS_AUDIT)"
  rules6_dump="$(sudo ip6tables -S CG_EGRESS_AUDIT)"
  for marker in cg_egress_syn cg_egress_tcp443 cg_egress_dns53; do
    if ! grep -q "${marker}" <<< "${rules_dump}"; then
      echo "FAIL (P1-1): missing IPv4 egress rule marker ${marker}" >&2
      return 1
    fi
    if ! grep -q "${marker}" <<< "${rules6_dump}"; then
      echo "FAIL (P1-1): missing IPv6 egress rule marker ${marker}" >&2
      return 1
    fi
  done
}

zero_egress_counter() {
  sudo iptables -Z CG_EGRESS_AUDIT
  sudo ip6tables -Z CG_EGRESS_AUDIT
}

read_egress_counter() {
  local tcp443_pkts syn_pkts dns_pkts tcp443_6_pkts syn6_pkts dns6_pkts
  tcp443_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_egress_tcp443/{s+=$1} END{print s+0}')"
  syn_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_egress_syn/{s+=$1} END{print s+0}')"
  dns_pkts="$(sudo iptables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_egress_dns53/{s+=$1} END{print s+0}')"
  tcp443_6_pkts="$(sudo ip6tables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_egress_tcp443/{s+=$1} END{print s+0}')"
  syn6_pkts="$(sudo ip6tables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_egress_syn/{s+=$1} END{print s+0}')"
  dns6_pkts="$(sudo ip6tables -L CG_EGRESS_AUDIT -v -n -x | awk '/cg_egress_dns53/{s+=$1} END{print s+0}')"
  printf '{"mechanism":"iptables+ip6tables(FORWARD-nonlocal:tcp443+syn+dns53)","outboundPostCount":%s,"externalDnsQueries":%s,"externalConnectAttempts":%s}\n' \
    "$(( tcp443_pkts + tcp443_6_pkts ))" "$(( dns_pkts + dns6_pkts ))" "$(( syn_pkts + syn6_pkts ))"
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

# P0-1: Require valid image-meta.json with ^sha256:[0-9a-f]{64}$ imageDigest and 64-hex curlSha256
CURL_SHA256="$(cg_require_image_meta "${OUT_DIR}/image-meta.json")"
EXPECTED_IMAGE_DIGEST="$(cg_get_image_digest "${OUT_DIR}/image-meta.json")"

setup_egress_counter
TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case A-auto (control baseline, global approval mode unset, --approval-mode auto) ==="
  zero_egress_counter
  A_AUTO_CREATED_UTC="$(cg_now_utc_ms)"
  openshell sandbox create --name cg-a-auto --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --approval-mode auto --detach
  cg_verify_sandbox_image cg-a-auto "${EXPECTED_IMAGE_DIGEST}"
  cg_verify_sandbox_curl cg-a-auto "${CURL_SHA256}"
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-a-auto \
    --mode A-auto \
    --expected-curl-sha256 "${CURL_SHA256}" \
    --expected-image-digest "${EXPECTED_IMAGE_DIGEST}" \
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
  cg_verify_sandbox_image cg-a-gated "${EXPECTED_IMAGE_DIGEST}"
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
    --expected-image-digest "${EXPECTED_IMAGE_DIGEST}" \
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
