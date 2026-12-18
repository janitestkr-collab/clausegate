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
    echo "--- Case B failure transcript (sanitized) ---" >&3
    cg_sanitize_transcript "${TRANSCRIPT_RAW}" /dev/fd/3 2>/dev/null || echo "[Transcript sanitization failed; raw output omitted]" >&3
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  openshell sandbox delete cg-case-b 2>/dev/null || true
  rm -rf "${POLICY_DIR}"
}
trap cleanup_b EXIT

# P0-1: Require valid image-meta.json with ^sha256:[0-9a-f]{64}$ imageDigest and 64-hex curlSha256
CURL_SHA256="$(cg_require_image_meta "${OUT_DIR}/image-meta.json")"
EXPECTED_IMAGE_DIGEST="$(cg_get_image_digest "${OUT_DIR}/image-meta.json")"

TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case B (denial -> mechanistic draft -> broad rejected -> narrow approved -> reload -> OSV 200 -> outside DENIED) ==="
  openshell settings set --global --key proposal_approval_mode --value manual --yes
  B_CREATED_UTC="$(cg_now_utc_ms)"
  openshell sandbox create --name cg-case-b --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --no-auto-providers --detach
  cg_verify_sandbox_image cg-case-b "${EXPECTED_IMAGE_DIGEST}"
  cg_verify_sandbox_curl cg-case-b "${CURL_SHA256}"

  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-case-b \
    --mode B \
    --run-id caseb \
    --expected-curl-sha256 "${CURL_SHA256}" \
    --expected-image-digest "${EXPECTED_IMAGE_DIGEST}" \
    --wait-for-marker /tmp/cg-run-caseb/case-b-done \
    --timeout-secs 135 \
    --out "${OUT_DIR}/case-b.json" &
  DAEMON_PID=$!

  LOOKUP_OUT="$(openshell sandbox exec cg-case-b -- env CG_RUN_ID=caseb /usr/local/bin/cg-advisory GHSA-jfh8-c2jp-5v3q)"
  echo "CASE_B_LOOKUP=${LOOKUP_OUT}"
  if [[ "${LOOKUP_OUT}" != "GHSA-jfh8-c2jp-5v3q -> CVE-2021-44228" ]]; then
    echo "FAIL: unexpected Case B lookup output: ${LOOKUP_OUT}"
    exit 1
  fi

  # Keep watch-daemon alive while probing outside path GET /v1/vulns/CG-OUTSIDE so watchLogs captures L7 HTTP:DENIED (P1-2)
  OUTSIDE_RAW="$(openshell sandbox exec cg-case-b -- /usr/bin/curl -sS --no-location --max-time 10 -i -w '\n__CG_HTTP_CODE__%{http_code}' https://api.osv.dev/v1/vulns/CG-OUTSIDE || true)"
  OUTSIDE_HTTP="$(sed -n 's/^__CG_HTTP_CODE__//p' <<< "${OUTSIDE_RAW}" | tail -n1 | tr -d '\r\n')"
  OUTSIDE_RESP_SNIPPET="$(sed '/^__CG_HTTP_CODE__/d' <<< "${OUTSIDE_RAW}" | tr '\r' ' ' | head -c 240)"
  echo "OUTSIDE_PATH_HTTP=${OUTSIDE_HTTP}"
  echo "OUTSIDE_PATH_PROBE method=GET host=api.osv.dev path=/v1/vulns/CG-OUTSIDE http=${OUTSIDE_HTTP}"
  if [[ "${OUTSIDE_HTTP}" != "403" ]]; then
    echo "FAIL: outside path expected proxy L7 HTTP 403, got http=${OUTSIDE_HTTP}"
    exit 1
  fi

  # Signal watch-daemon that post-lookup outside probe is complete so it drains final watchLogs cleanly
  openshell sandbox exec cg-case-b -- sh -c 'mkdir -p /tmp/cg-run-caseb && printf "done\n" > /tmp/cg-run-caseb/case-b-done'
  wait "${DAEMON_PID}"

  # P1-6: Poll until sandbox is completely absent before recording destroyedAtUtc
  cg_delete_sandbox_and_wait cg-case-b 60
  B_DESTROYED_UTC="$(cg_now_utc_ms)"

  # P1-2: Derive case-b-meta.json strictly from observed case-b.json + outside probe + distinct pre/post denial events + unapproved mechanistic draft
  node --input-type=module -e '
    import fs from "node:fs";
    const daemonJson = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const lookupOut = process.argv[2];
    const outsideHttp = process.argv[3];
    const outsideSnippet = process.argv[4];
    const createdAtUtc = process.argv[5];
    const destroyedAtUtc = process.argv[6];
    const outPath = process.argv[7];

    const isDenied = (res) =>
      /\b(?:DENIED|BLOCKED|REJECTED)\b/i.test(String(res || "")) &&
      !/\b(?:ALLOWED|PERMITTED)\b/i.test(String(res || ""));

    const lr = daemonJson.lookupResult;
    if (!lr || lr.advisoryId !== "GHSA-jfh8-c2jp-5v3q" || lr.cveAlias !== "CVE-2021-44228" || lr.httpStatus !== 200 || lr.sameSandboxVerified !== true) {
      console.error("FAIL: Case B missing verified lookupResult from watch-daemon:", lr);
      process.exit(1);
    }
    if (typeof daemonJson.denialToResponseMs !== "number" || daemonJson.denialToResponseMs < 0) {
      console.error("FAIL: Case B missing measured denialToResponseMs:", daemonJson.denialToResponseMs);
      process.exit(1);
    }

    if (daemonJson.imageDigestVerified !== true) {
      console.error("FAIL (P0-1): Case B missing verified runtime imageDigestVerified=true");
      process.exit(1);
    }
    const caseSandboxRef = typeof daemonJson.sandboxRef === "string" ? daemonJson.sandboxRef.trim() : "";
    if (!caseSandboxRef) {
      console.error("FAIL (P1-2): Case B missing sandboxRef");
      process.exit(1);
    }

    const decisions = daemonJson.decisions ?? [];
    const events = daemonJson.events ?? [];
    if (events.some((e) => e.sandboxRef !== caseSandboxRef)) {
      console.error("FAIL (P1-2): Case B contains event(s) with mismatched sandboxRef");
      process.exit(1);
    }
    const mechUnapproved = decisions.some(
      (d) =>
        d.provenance === "mechanistic (inferred)" &&
        d.approveRpcCount === 0 &&
        !["APPROVED", "RELOADED", "VERIFIED", "AUTO_APPROVED"].includes(d.state),
    );
    const mechApproved = decisions.some(
      (d) => d.provenance === "mechanistic (inferred)" && d.approveRpcCount > 0,
    );
    if (!mechUnapproved || mechApproved) {
      console.error("FAIL (P1-2): Case B requires an unapproved mechanistic (inferred) draft decision");
      process.exit(1);
    }

    const approveEv = events.find((e) => e.source === "gateway" && e.kind === "CONFIG:APPROVED" && e.sandboxRef === caseSandboxRef);
    const verifiedEv = events.find((e) => e.source === "host" && e.kind === "HOST:VERIFIED" && e.sandboxRef === caseSandboxRef);
    const preDenialEv = approveEv
      ? events.find(
          (e) =>
            e.source === "sandbox" &&
            e.sandboxRef === caseSandboxRef &&
            (e.kind === "HTTP:DENIED" || e.kind === "NET:DENIED" || (e.kind === "NET:OPEN" && isDenied(e.result))) &&
            e.seq < approveEv.seq,
        )
      : null;
    const isValidPostHttpDeniedResult = (res) => {
      if (typeof res !== "string") return false;
      const tokens = res.trim().split(/\s+/);
      if (tokens[0] !== "DENIED") return false;
      const seen = new Set();
      for (let i = 1; i < tokens.length; i += 1) {
        const eq = tokens[i].indexOf("=");
        if (eq <= 0 || eq === tokens[i].length - 1) return false;
        const k = tokens[i].slice(0, eq);
        const v = tokens[i].slice(eq + 1);
        if (seen.has(k)) return false;
        seen.add(k);
        if (k === "method" && v !== "GET") return false;
        else if (k === "host" && v !== "api.osv.dev") return false;
        else if (k === "path" && v !== "/v1/vulns/CG-OUTSIDE") return false;
        else if (k === "http_status" && v !== "403") return false;
        else if (!["method", "host", "path", "http_status"].includes(k)) return false;
      }
      return true;
    };
    const postHttpDeniedEvents = verifiedEv
      ? events.filter(
          (e) =>
            e.source === "sandbox" &&
            e.sandboxRef === caseSandboxRef &&
            e.kind === "HTTP:DENIED" &&
            e.seq > verifiedEv.seq &&
            (!preDenialEv || e.seq !== preDenialEv.seq),
        )
      : [];
    const invalidPostEv = postHttpDeniedEvents.find((e) => !isValidPostHttpDeniedResult(e.result));
    const postHttpDeniedEv = postHttpDeniedEvents.find((e) => isValidPostHttpDeniedResult(e.result)) || null;

    if (!preDenialEv) {
      console.error("FAIL (P1-2): Case B missing distinct pre-approval sandbox denial event");
      process.exit(1);
    }
    if (invalidPostEv) {
      console.error("FAIL (P1-2): Case B post-verification HTTP:DENIED has invalid/mismatched result:", invalidPostEv.result);
      process.exit(1);
    }
    if (!postHttpDeniedEv) {
      console.error("FAIL (P1-2): Case B outside-path 403 missing post-verification supervisor HTTP:DENIED event", {
        outsideHttp,
        outsideSnippetLen: outsideSnippet.length,
      });
      process.exit(1);
    }

    const outsidePathDenied = outsideHttp === "403" && Boolean(postHttpDeniedEv);
    const meta = {
      sandboxRef: caseSandboxRef,
      advisoryId: lr.advisoryId,
      cveAlias: lr.cveAlias,
      lookupOut,
      httpStatus: lr.httpStatus,
      sameSandboxVerified: lr.sameSandboxVerified,
      outsidePath: "/v1/vulns/CG-OUTSIDE",
      outsidePathDenied,
      outsidePathSupervisorDenied: true,
      outsidePathStatus: "proxy_denied_http_" + outsideHttp,
      outsidePathEventResult: String(postHttpDeniedEv.result || ""),
      preApprovalDenialSeq: preDenialEv.seq,
      postVerifiedDenialSeq: postHttpDeniedEv.seq,
      denialToResponseMs: daemonJson.denialToResponseMs,
      denialObserved: Boolean(daemonJson.denialObserved),
      denialCount: Number(daemonJson.denialCount ?? 0),
      createdAtUtc: daemonJson.createdAtUtc || createdAtUtc,
      destroyedAtUtc,
    };
    fs.writeFileSync(outPath, JSON.stringify(meta, null, 2) + "\n");
    console.log("CASE_B_ELAPSED_MS=" + meta.denialToResponseMs + " PRE_DENIAL_SEQ=" + preDenialEv.seq + " POST_HTTP_DENIED_SEQ=" + postHttpDeniedEv.seq);
  ' "${OUT_DIR}/case-b.json" "${LOOKUP_OUT}" "${OUTSIDE_HTTP}" "${OUTSIDE_RESP_SNIPPET}" "${B_CREATED_UTC}" "${B_DESTROYED_UTC}" "${OUT_DIR}/case-b-meta.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-b.txt"
rm -f "${TRANSCRIPT_RAW}"
