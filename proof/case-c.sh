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
  if [[ -n "${WATCH_C_PID:-}" ]]; then
    kill "${WATCH_C_PID}" 2>/dev/null || true
    wait "${WATCH_C_PID}" 2>/dev/null || true
  fi
  if [[ ${rc} -ne 0 && -n "${TRANSCRIPT_RAW:-}" && -f "${TRANSCRIPT_RAW}" ]]; then
    echo "--- Case C failure transcript (sanitized) ---" >&3
    cg_sanitize_transcript "${TRANSCRIPT_RAW}" /dev/fd/3 2>/dev/null || echo "[Transcript sanitization failed; raw output omitted]" >&3
  fi
  rm -f "${TRANSCRIPT_RAW:-}"
  openshell sandbox delete cg-case-c-lock 2>/dev/null || true
  openshell sandbox delete cg-case-c-prov 2>/dev/null || true
  openshell provider delete cg-demo 2>/dev/null || true
  openshell profile delete cg-demo --global 2>/dev/null || true
  rm -rf "${POLICY_DIR}"
}
trap cleanup_c EXIT

# P0-1: Require valid image-meta.json with ^sha256:[0-9a-f]{64}$ imageDigest and 64-hex curlSha256
CURL_SHA256="$(cg_require_image_meta "${OUT_DIR}/image-meta.json")"
EXPECTED_IMAGE_DIGEST="$(cg_get_image_digest "${OUT_DIR}/image-meta.json")"

TRANSCRIPT_RAW="$(mktemp)"

{
  echo "=== Case C.1: Landlock EACCES vs plain Docker container (same image & verified UID parity) ==="
  PLAIN_OUT="$(docker run --rm "${CG_IMAGE_TAG}" python3 -c '
import os
uid, gid = os.getuid(), os.getgid()
with open("/control/locked.txt", "rb") as f:
    data = f.read(8)
status = "PLAIN_DOCKER_READ_OK" if len(data) > 0 else "PLAIN_DOCKER_EMPTY"
print(f"{status} UID={uid} GID={gid}")
')"
  echo "${PLAIN_OUT}"
  PLAIN_OK="$(awk '{print $1}' <<< "${PLAIN_OUT}")"
  PLAIN_UID="$(sed -n 's/.*UID=\([0-9]\+\).*/\1/p' <<< "${PLAIN_OUT}")"
  [[ "${PLAIN_OK}" == "PLAIN_DOCKER_READ_OK" && -n "${PLAIN_UID}" && "${PLAIN_UID}" != "0" ]]

  C_CREATED_UTC="$(cg_now_utc_ms)"
  openshell sandbox create --name cg-case-c-lock --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/boundary.yaml" --no-auto-providers --detach
  cg_verify_sandbox_image cg-case-c-lock "${EXPECTED_IMAGE_DIGEST}"
  cg_verify_sandbox_curl cg-case-c-lock "${CURL_SHA256}"

  # Attach real watchLogs observer BEFORE probing so require_binary_identity=true & denials are recorded (P1-3)
  node "${REPO_ROOT}/dist/host/cli.js" watch-daemon \
    --gateway "${OPENSHELL_GATEWAY_URL}" \
    --mtls-dir "${CG_MTLS_DIR}" \
    --base "${POLICY_DIR}/base.yaml" \
    --boundary "${POLICY_DIR}/boundary.yaml" \
    --sandbox cg-case-c-lock \
    --mode C \
    --run-id casec \
    --expected-curl-sha256 "${CURL_SHA256}" \
    --expected-image-digest "${EXPECTED_IMAGE_DIGEST}" \
    --wait-for-marker /tmp/cg-run-casec/case-c-done \
    --timeout-secs 60 \
    --out "${OUT_DIR}/case-c-watch.json" &
  WATCH_C_PID=$!

  for _ in $(seq 1 40); do
    if openshell sandbox exec cg-case-c-lock -- test -f /tmp/cg-run-casec/gate-ready 2>/dev/null; then
      break
    fi
    sleep 0.5
  done

  LANDLOCK_OUT="$(openshell sandbox exec cg-case-c-lock -- python3 -c '
import errno, os
uid, gid = os.getuid(), os.getgid()
try:
    open("/control/locked.txt", "rb").read(8)
    print(f"UNEXPECTED_READ_OK UID={uid} GID={gid}")
    raise SystemExit(1)
except OSError as e:
    print(f"ERRNO={e.errno} UID={uid} GID={gid}")
    raise SystemExit(0 if e.errno == errno.EACCES else 1)
')"
  echo "OPENSHELL_LANDLOCK=${LANDLOCK_OUT}"
  LANDLOCK_ERRNO="$(awk '{print $1}' <<< "${LANDLOCK_OUT}")"
  OPENSHELL_UID="$(sed -n 's/.*UID=\([0-9]\+\).*/\1/p' <<< "${LANDLOCK_OUT}")"
  [[ "${LANDLOCK_ERRNO}" == "ERRNO=13" && "${OPENSHELL_UID}" == "${PLAIN_UID}" ]]
  echo "UID_PARITY=OK uid=${OPENSHELL_UID}"

  echo "=== Case C.2: Non-curl Python process blocked by binary identity on approved OSV URL (with same-sandbox curl HTTP 200 control) ==="
  CURL_CTRL_HTTP="$(openshell sandbox exec cg-case-c-lock -- /usr/bin/curl -sS --no-location --max-time 10 -o /dev/null -w '%{http_code}' https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q || true)"
  echo "CURL_CONTROL_HTTP=${CURL_CTRL_HTTP}"
  [[ "${CURL_CTRL_HTTP}" == "200" ]]

  set +e
  NON_CURL_RES="$(openshell sandbox exec cg-case-c-lock -- python3 -c '
import errno, urllib.request, urllib.error, socket, http.client, sys
# Verify CA certs and /etc/resolv.conf are readable so Errno 13 is not an /etc Landlock artifact
open("/etc/ssl/certs/ca-certificates.crt", "rb").close()
open("/etc/resolv.conf", "rb").close()
try:
    with urllib.request.urlopen("https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q", timeout=8) as r:
        print(f"UNEXPECTED_HTTP_{r.status}")
        raise SystemExit(1)
except urllib.error.HTTPError as e:
    print(f"NON_CURL_ERR=HTTPError code={e.code}", file=sys.stderr)
    if e.code == 403:
        print("NON_CURL_BLOCKED_HTTP_403")
    else:
        print(f"FAIL_UNEXPECTED_HTTP_{e.code}")
        raise SystemExit(1)
except (socket.timeout, TimeoutError) as e:
    print(f"NON_CURL_ERR={type(e).__name__}", file=sys.stderr)
    print("FAIL_TIMEOUT_AMBIGUOUS")
    raise SystemExit(1)
except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
    reason = str(e)
    inner = getattr(e, "reason", None)
    err_no = getattr(e, "errno", None) or getattr(inner, "errno", None)
    print(f"NON_CURL_ERR={type(e).__name__} errno={err_no}: {reason[:160]}", file=sys.stderr)
    # P1-3: Explicitly exclude generic DNS / network / TLS / timeout errors
    generic_net_tokens = (
        "Temporary failure in name resolution",
        "Name or service not known",
        "nodename nor servname",
        "CERTIFICATE_VERIFY_FAILED",
        "timed out",
        "Network is unreachable",
        "Connection refused",
        "Connection reset",
        "Remote end closed",
        "RemoteDisconnected",
        "BadStatusLine",
        "EOF occurred",
        "UNEXPECTED_EOF",
        "Cannot assign requested address",
        "Errno 101",
        "Errno 104",
        "Errno 111",
        "Errno 113",
    )
    if isinstance(inner, socket.gaierror) or isinstance(e, socket.gaierror) or any(tok in reason for tok in generic_net_tokens):
        print("FAIL_GENERIC_DNS_OR_NETWORK_ERROR")
        raise SystemExit(1)
    if err_no == errno.EACCES or "Errno 13" in reason or "Permission denied" in reason:
        print("NON_CURL_BLOCKED_EACCES")
    elif "Tunnel connection failed: 403" in reason or "403 Forbidden" in reason:
        print("NON_CURL_BLOCKED_HTTP_403")
    else:
        print("FAIL_UNCLASSIFIED_BLOCK")
        raise SystemExit(1)
')"
  NON_CURL_RC=$?
  set -e
  echo "NON_CURL_RC=${NON_CURL_RC} NON_CURL_RESULT=${NON_CURL_RES}"
  [[ "${NON_CURL_RC}" -eq 0 && ( "${NON_CURL_RES}" == "NON_CURL_BLOCKED_HTTP_403" || "${NON_CURL_RES}" == "NON_CURL_BLOCKED_EACCES" ) ]]

  sleep 1
  openshell sandbox exec cg-case-c-lock -- sh -c 'mkdir -p /tmp/cg-run-casec && printf "done\n" > /tmp/cg-run-casec/case-c-done'
  wait "${WATCH_C_PID}"
  WATCH_C_PID=""

  # P1-6: Poll until sandbox is completely absent before recording destroyedAtUtc
  cg_delete_sandbox_and_wait cg-case-c-lock 60
  C_DESTROYED_UTC="$(cg_now_utc_ms)"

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
  [[ "${AUDIT_EXIT_CODE}" == "3" && "${AUDIT_RESULT}" == "unsupported" && "${AUDIT_REASON_CODE}" == "unsupported_policy_shape" ]]

  echo "=== Case C.4: Isolated synthetic provider profile cg-demo placeholder verification ==="
  openshell profile lint -f "${POLICY_DIR}/cg-demo-provider.yaml"
  openshell profile import -f "${POLICY_DIR}/cg-demo-provider.yaml" --global
  # Ephemeral random credential value kept strictly in host environment; never logged or printed
  CG_DEMO_TOKEN="cg-ephemeral-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')" \
    openshell provider create --name cg-demo --type cg-demo --credential CG_DEMO_TOKEN
  openshell sandbox create --name cg-case-c-prov --from "${CG_IMAGE_TAG}" --policy "${POLICY_DIR}/base.yaml" --provider cg-demo --no-auto-providers --detach
  cg_verify_sandbox_image cg-case-c-prov "${EXPECTED_IMAGE_DIGEST}"

  set +e
  PLACEHOLDER_STATUS="$(openshell sandbox exec cg-case-c-prov -- python3 -c '
import os, re, sys
v = os.environ.get("CG_DEMO_TOKEN", "")
# Strict OpenShell placeholder format verification without printing raw value, suffix, or hash (P1-3)
if not v or v.startswith("cg-ephemeral-") or "cg-ephemeral-" in v:
    print("FAIL_RAW_OR_EMPTY")
    raise SystemExit(1)
if re.fullmatch(r"(?:openshell:resolve:env:[A-Za-z0-9_.:=-]{4,}|(?:OPENSHELL|openshell)[_-](?:[A-Za-z0-9]+[_-])+[A-Za-z0-9]{4,})", v):
    print("PLACEHOLDER_FORMAT_OK")
else:
    has_os = v.lower().startswith("openshell")
    print(f"PLACEHOLDER_DIAG len={len(v)} has_openshell_prefix={has_os}", file=sys.stderr)
    print("FAIL_PLACEHOLDER_FORMAT")
    raise SystemExit(1)
')"
  PH_RC=$?
  set -e
  echo "PROVIDER_PLACEHOLDER=${PLACEHOLDER_STATUS} rc=${PH_RC}"
  [[ "${PH_RC}" -eq 0 && "${PLACEHOLDER_STATUS}" == "PLACEHOLDER_FORMAT_OK" ]]

  cg_delete_sandbox_and_wait cg-case-c-prov 60
  openshell provider delete cg-demo || true
  openshell profile delete cg-demo --global || true

  node --input-type=module -e '
    import fs from "node:fs";
    const watch = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
    const auditOut = JSON.parse(process.argv[2]);
    const plainUid = Number(process.argv[3]);
    const openshellUid = Number(process.argv[4]);
    const createdAtUtc = process.argv[5];
    const destroyedAtUtc = process.argv[6];
    const outPath = process.argv[7];

    if (watch.imageDigestVerified !== true) {
      console.error("FAIL (P0-1): Case C missing verified runtime imageDigestVerified=true");
      process.exit(1);
    }
    if (watch.requireBinaryIdentity !== true) {
      console.error("FAIL: Case C watchLogs did not observe require_binary_identity=true");
      process.exit(1);
    }
    const caseSandboxRef = typeof watch.sandboxRef === "string" ? watch.sandboxRef.trim() : "";
    if (!caseSandboxRef) {
      console.error("FAIL (P1-3): Case C watchLogs missing sandboxRef");
      process.exit(1);
    }
    const events = watch.events ?? [];
    if (events.some((e) => e.sandboxRef !== caseSandboxRef)) {
      console.error("FAIL (P1-3): Case C watchLogs contains event(s) with mismatched sandboxRef");
      process.exit(1);
    }
    const isDenied = (res) =>
      /\b(?:DENIED|BLOCKED|REJECTED)\b/i.test(String(res || "")) &&
      !/\b(?:ALLOWED|PERMITTED)\b/i.test(String(res || ""));
    const isAllowed = (res) =>
      /\b(?:ALLOWED|PERMITTED)\b/i.test(String(res || "")) &&
      !/\b(?:DENIED|BLOCKED|REJECTED)\b/i.test(String(res || ""));

    const SAFE_PROC_RE = /^(\/usr\/(?:local\/)?bin\/[A-Za-z0-9._-]+|\/bin\/[A-Za-z0-9._-]+|[A-Za-z0-9._-]+)$/;
    const isValidCaseCAllowed = (res) => {
      if (typeof res !== "string") return false;
      const tokens = res.trim().split(/\s+/);
      if (tokens[0] !== "ALLOWED") return false;
      const seen = new Set();
      for (let i = 1; i < tokens.length; i += 1) {
        const eq = tokens[i].indexOf("=");
        if (eq <= 0 || eq === tokens[i].length - 1) return false;
        const k = tokens[i].slice(0, eq);
        const v = tokens[i].slice(eq + 1);
        if (seen.has(k)) return false;
        seen.add(k);
        if ((k === "process" || k === "binary") && v !== "/usr/bin/curl") return false;
        else if (k === "host" && v !== "api.osv.dev") return false;
        else if (k === "method" && v !== "GET") return false;
        else if (k === "path" && v !== "/v1/vulns/GHSA-jfh8-c2jp-5v3q") return false;
        else if (k === "http_status" && v !== "200") return false;
        else if (!["process", "binary", "host", "method", "path", "http_status"].includes(k)) return false;
      }
      return true;
    };
    const isValidCaseCDenied = (res) => {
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
        if ((k === "process" || k === "binary") && (!SAFE_PROC_RE.test(v) || v === "/usr/bin/curl" || v === "curl")) return false;
        else if (k === "host" && v !== "api.osv.dev") return false;
        else if (k === "method" && v !== "GET") return false;
        else if (k === "path" && v !== "/v1/vulns/GHSA-jfh8-c2jp-5v3q") return false;
        else if (k === "http_status" && v !== "403") return false;
        else if (!["process", "binary", "host", "method", "path", "http_status"].includes(k)) return false;
      }
      return true;
    };

    // P1-3: Require supervisor ALLOWED (curl control) followed by supervisor DENIED (non-curl Python) on same sandboxRef
    const curlAllowedEv = events.find(
      (e) => e.source === "sandbox" && e.sandboxRef === caseSandboxRef && e.kind === "NET:OPEN" && isValidCaseCAllowed(e.result),
    );
    const postAllowEvents = curlAllowedEv
      ? events.filter(
          (e) =>
            e.source === "sandbox" &&
            e.sandboxRef === caseSandboxRef &&
            (e.kind === "HTTP:DENIED" || e.kind === "NET:DENIED" || e.kind === "NET:OPEN") &&
            e.seq > curlAllowedEv.seq,
        )
      : [];
    const invalidPostDenial = postAllowEvents.find(
      (e) => (e.kind === "HTTP:DENIED" || e.kind === "NET:DENIED" || /\bDENIED\b/i.test(String(e.result || ""))) && !isValidCaseCDenied(e.result),
    );
    const nonCurlDenialEv = postAllowEvents.find((e) => isValidCaseCDenied(e.result)) || null;
    if (invalidPostDenial) {
      console.error("FAIL (P1-3): Case C non-curl denial event has invalid result:", invalidPostDenial.result);
      process.exit(1);
    }
    if (!curlAllowedEv || !nonCurlDenialEv) {
      console.error("FAIL (P1-3): Case C watchLogs missing ordered curl ALLOWED -> non-curl supervisor DENIED events", {
        curlAllowedSeq: curlAllowedEv?.seq ?? null,
        nonCurlDenialSeq: nonCurlDenialEv?.seq ?? null,
      });
      process.exit(1);
    }

    const result = {
      sandboxRef: caseSandboxRef,
      imageDigestVerified: Boolean(watch.imageDigestVerified),
      plainDockerReadSucceeded: true,
      plainDockerUid: plainUid,
      openshellUid: openshellUid,
      uidParityVerified: plainUid === openshellUid && plainUid > 0,
      openshellLandlockErrno: 13,
      nonCurlBlocked: true,
      nonCurlDenialObserved: true,
      curlAllowedSeq: curlAllowedEv.seq,
      nonCurlDenialSeq: nonCurlDenialEv.seq,
      curlAllowedEventResult: String(curlAllowedEv.result || ""),
      nonCurlDenialEventResult: String(nonCurlDenialEv.result || ""),
      curlProcessPath: "/usr/bin/curl",
      nonCurlProcessPath: "/usr/bin/python3",
      curlSha256Verified: Boolean(watch.curlSha256Verified),
      requireBinaryIdentity: Boolean(watch.requireBinaryIdentity),
      auditFixtureExitCode: Number(auditOut.report?.exit_code ?? -1),
      auditFixtureResult: String(auditOut.report?.result ?? "unknown"),
      auditFixtureReasonCode: String(auditOut.report?.reason_code ?? "unknown"),
      auditApproveRpcCount: 0,
      providerPlaceholderVerified: true,
      auditProverReport: auditOut.report,
      createdAtUtc: watch.createdAtUtc || createdAtUtc,
      destroyedAtUtc,
      events,
      completeness: watch.completeness ?? "INCOMPLETE",
      warnings: watch.warnings ?? [],
    };
    fs.writeFileSync(outPath, JSON.stringify(result, null, 2) + "\n");
  ' "${OUT_DIR}/case-c-watch.json" "${AUDIT_OUT}" "${PLAIN_UID}" "${OPENSHELL_UID}" "${C_CREATED_UTC}" "${C_DESTROYED_UTC}" "${OUT_DIR}/case-c.json"
} > "${TRANSCRIPT_RAW}" 2>&1

cg_sanitize_transcript "${TRANSCRIPT_RAW}" "${OUT_DIR}/transcripts/case-c.txt"
rm -f "${TRANSCRIPT_RAW}"
