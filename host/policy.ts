import YAML from 'yaml';
import {
  NetworkAccessPreset,
  NetworkEnforcementMode,
  NetworkTlsMode,
  type L7Allow,
  type L7Rule,
  type NetworkBinary,
  type NetworkEndpoint,
  type NetworkPolicyRule,
  type SandboxPolicy,
} from '@ai-openshell/sdk/raw';
import { REJECTION_REASONS, type SanitizedRule } from '../contracts/types.js';

/**
 * Plain structural view of SandboxPolicy compatible with both real @bufbuild/protobuf
 * SandboxPolicy messages and synthetic unit-test fixtures.
 */
export type PolicyLike = Partial<SandboxPolicy> & {
  $unknown?: unknown[];
};

export type NetworkPolicyRuleLike = Partial<NetworkPolicyRule> & {
  $unknown?: unknown[];
};

export type NetworkEndpointLike = Partial<NetworkEndpoint> & {
  $unknown?: unknown[];
};

export interface ProjectedYamlPolicy {
  version: number;
  filesystem_policy: {
    include_workdir: boolean;
    read_only: string[];
    read_write: string[];
  };
  landlock: {
    compatibility: string;
  };
  process: {
    run_as_user: string;
    run_as_group: string;
  };
  network_policies: Record<
    string,
    {
      name: string;
      endpoints: Array<{
        host: string;
        port: number;
        protocol: string;
        enforcement: 'enforce' | 'audit';
        rules: Array<{
          allow: {
            method: string;
            path: string;
          };
        }>;
      }>;
      binaries: Array<{ path: string }>;
    }
  >;
}

export type CandidateSynthesisResult =
  | { ok: true; synthesized: PolicyLike }
  | {
      ok: false;
      disposition: 'ABORT' | 'HOLD';
      code:
        | 'MISSING_CURRENT_POLICY'
        | 'MISSING_CANDIDATE_POLICY'
        | 'MISSING_PROPOSED_RULE'
        | 'EXISTING_RULE_KEY_COLLISION'
        | 'UNKNOWN_PROTOBUF_FIELDS'
        | 'CANDIDATE_MISMATCH';
      detail: string;
    };

export type ProjectionResult =
  | { ok: true; yamlText: string; projected: ProjectedYamlPolicy }
  | {
      ok: false;
      disposition: 'REJECT' | 'HOLD' | 'ABORT';
      code:
        | 'PORT_MISMATCH'
        | 'DEFAULT_ENFORCEMENT'
        | 'MECHANISTIC_SHAPE_INVALID'
        | 'UNSUPPORTED_FIELD'
        | 'ROUNDTRIP_MISMATCH';
      rejectionReason?: string;
      detail: string;
    };

function hasUnknownFields(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object') return false;
  const rec = obj as { $unknown?: unknown[] };
  if (Array.isArray(rec.$unknown) && rec.$unknown.length > 0) {
    return true;
  }
  return false;
}

function deepHasUnknownFields(obj: unknown): boolean {
  if (!obj || typeof obj !== 'object') return false;
  if (hasUnknownFields(obj)) return true;
  if (Array.isArray(obj)) {
    return obj.some((item) => deepHasUnknownFields(item));
  }
  for (const val of Object.values(obj as Record<string, unknown>)) {
    if (deepHasUnknownFields(val)) return true;
  }
  return false;
}

function normalizeEndpointForComparison(ep: NetworkEndpointLike): Record<string, unknown> {
  const ports = Array.isArray(ep.ports) ? [...ep.ports] : [];
  const port = ep.port ?? 0;
  // OpenShell supervisor normalizes single port P to port=P & ports=[P]
  const normalizedPorts =
    ports.length === 0 && port > 0 ? [port] : ports;
  const normalizedPort =
    port === 0 && normalizedPorts.length === 1 ? normalizedPorts[0] : port;

  return {
    host: ep.host ?? '',
    port: normalizedPort,
    ports: normalizedPorts,
    protocol: ep.protocol ?? '',
    tls: ep.tls ?? NetworkTlsMode.UNSPECIFIED,
    enforcement: ep.enforcement ?? NetworkEnforcementMode.UNSPECIFIED,
    access: ep.access ?? NetworkAccessPreset.UNSPECIFIED,
    rules: (ep.rules ?? []).map(normalizeL7RuleForComparison),
    allowedIps: ep.allowedIps ?? [],
    denyRules: (ep.denyRules ?? []).map(normalizeL7DenyForComparison),
    allowEncodedSlash: ep.allowEncodedSlash ?? false,
    persistedQueries: ep.persistedQueries ?? '',
    graphqlPersistedQueries: sortMapObject(ep.graphqlPersistedQueries ?? {}),
    graphqlMaxBodyBytes: ep.graphqlMaxBodyBytes ?? 0,
    path: ep.path ?? '',
    websocketCredentialRewrite: ep.websocketCredentialRewrite ?? false,
    requestBodyCredentialRewrite: ep.requestBodyCredentialRewrite ?? false,
    advisorProposed: ep.advisorProposed ?? false,
    credentialSigning: ep.credentialSigning ?? '',
    signingService: ep.signingService ?? '',
    signingRegion: ep.signingRegion ?? '',
    jsonRpcMaxBodyBytes: ep.jsonRpcMaxBodyBytes ?? 0,
    mcp: ep.mcp ? normalizePlainObject(ep.mcp) : null,
    credentialBinding: ep.credentialBinding
      ? { provider: ep.credentialBinding.provider ?? '' }
      : null,
    allowUninspectedCredentials: ep.allowUninspectedCredentials ?? false,
    providerCredentialed: ep.providerCredentialed ?? false,
    tokenGrantOwner: ep.tokenGrantOwner ?? '',
    forwardRequestId: ep.forwardRequestId ?? false,
    forwardTraceContext: ep.forwardTraceContext ?? false,
  };
}

function normalizeL7RuleForComparison(rule: L7Rule): Record<string, unknown> {
  const a = rule.allow;
  if (!a) return { allow: null };
  return {
    allow: normalizeL7Allow(a),
  };
}

function normalizeL7Allow(a: Partial<L7Allow>): Record<string, unknown> {
  return {
    method: a.method ?? '',
    path: a.path ?? '',
    command: a.command ?? '',
    query: sortMapObject(a.query ?? {}),
    operationType: a.operationType ?? '',
    operationName: a.operationName ?? '',
    fields: a.fields ?? [],
    params: sortMapObject(a.params ?? {}),
  };
}

function normalizeL7DenyForComparison(d: Record<string, unknown>): Record<string, unknown> {
  return {
    method: d.method ?? '',
    path: d.path ?? '',
    command: d.command ?? '',
    query: sortMapObject((d.query as Record<string, unknown>) ?? {}),
    operationType: d.operationType ?? '',
    operationName: d.operationName ?? '',
    fields: d.fields ?? [],
    params: sortMapObject((d.params as Record<string, unknown>) ?? {}),
  };
}

function sortMapObject(mapObj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(mapObj).sort()) {
    out[key] = normalizePlainObject(mapObj[key]);
  }
  return out;
}

function normalizePlainObject(value: unknown): unknown {
  if (value === null || value === undefined) return value ?? null;
  if (typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map(normalizePlainObject);
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    if (key === '$typeName' || key === '$unknown') continue;
    out[key] = normalizePlainObject((value as Record<string, unknown>)[key]);
  }
  return out;
}

function normalizeRuleForComparison(rule: NetworkPolicyRuleLike): Record<string, unknown> {
  return {
    name: rule.name ?? '',
    endpoints: (rule.endpoints ?? []).map((ep) => normalizeEndpointForComparison(ep)),
    binaries: (rule.binaries ?? []).map((b: NetworkBinary) => ({ path: b.path ?? '' })),
  };
}

function normalizePolicyForComparison(policy: PolicyLike): Record<string, unknown> {
  const np: Record<string, unknown> = {};
  const rawNp = policy.networkPolicies ?? {};
  for (const key of Object.keys(rawNp).sort()) {
    np[key] = normalizeRuleForComparison(rawNp[key]);
  }
  const pcr: Record<string, unknown> = {};
  const rawPcr = policy.providerCredentialRules ?? {};
  for (const key of Object.keys(rawPcr).sort()) {
    pcr[key] = normalizeRuleForComparison(rawPcr[key]);
  }
  return {
    version: policy.version ?? 0,
    filesystem: policy.filesystem
      ? {
          includeWorkdir: policy.filesystem.includeWorkdir ?? false,
          readOnly: [...(policy.filesystem.readOnly ?? [])],
          readWrite: [...(policy.filesystem.readWrite ?? [])],
        }
      : null,
    landlock: policy.landlock
      ? { compatibility: policy.landlock.compatibility ?? '' }
      : null,
    process: policy.process
      ? {
          runAsUser: policy.process.runAsUser ?? '',
          runAsGroup: policy.process.runAsGroup ?? '',
        }
      : null,
    networkPolicies: np,
    networkMiddlewares: sortMapObject(policy.networkMiddlewares ?? {}),
    cedarPolicy: policy.cedarPolicy ? { source: policy.cedarPolicy.source ?? '' } : null,
    providerCredentialRules: pcr,
    endpointSettings: (policy.endpointSettings ?? []).map((ep) =>
      normalizeEndpointForComparison(ep),
    ),
  };
}

function deepEqual(a: unknown, b: unknown, path = '$'): string | null {
  if (Object.is(a, b)) return null;
  if (typeof a !== typeof b || a === null || b === null) {
    return `Mismatch at ${path}: ${JSON.stringify(a)} !== ${JSON.stringify(b)}`;
  }
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b)) {
      return `Array/non-array mismatch at ${path}`;
    }
    if (a.length !== b.length) {
      return `Array length mismatch at ${path}: ${a.length} !== ${b.length}`;
    }
    for (let i = 0; i < a.length; i += 1) {
      const diff = deepEqual(a[i], b[i], `${path}[${i}]`);
      if (diff) return diff;
    }
    return null;
  }
  const objA = a as Record<string, unknown>;
  const objB = b as Record<string, unknown>;
  const keysA = Object.keys(objA).sort();
  const keysB = Object.keys(objB).sort();
  if (keysA.length !== keysB.length) {
    return `Key count mismatch at ${path}: [${keysA.join(',')}] !== [${keysB.join(',')}]`;
  }
  for (let i = 0; i < keysA.length; i += 1) {
    if (keysA[i] !== keysB[i]) {
      return `Key mismatch at ${path}: ${keysA[i]} !== ${keysB[i]}`;
    }
    const diff = deepEqual(objA[keysA[i]], objB[keysB[i]], `${path}.${keysA[i]}`);
    if (diff) return diff;
  }
  return null;
}

/**
 * Compares two SandboxPolicy messages field-by-field, ignoring map insertion order
 * while preserving list order, presence, and internal markers.
 */
export function compareSandboxPolicies(a: PolicyLike, b: PolicyLike): string | null {
  if (deepHasUnknownFields(a) || deepHasUnknownFields(b)) {
    return 'Unknown protobuf fields detected in SandboxPolicy';
  }
  return deepEqual(normalizePolicyForComparison(a), normalizePolicyForComparison(b));
}

/**
 * §2.2 Step 1: Locally clones currentEffectivePolicy, inserts proposedRule under unused
 * ruleName in networkPolicies, and compares field-by-field against server candidateEffectivePolicy.
 */
export function verifyServerCandidateSynthesis(
  currentEffectivePolicy: PolicyLike | undefined,
  serverCandidatePolicy: PolicyLike | undefined,
  ruleName: string,
  proposedRule: NetworkPolicyRuleLike | undefined,
): CandidateSynthesisResult {
  if (!currentEffectivePolicy) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'MISSING_CURRENT_POLICY',
      detail: 'Server omitted currentEffectivePolicy',
    };
  }
  if (!serverCandidatePolicy) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'MISSING_CANDIDATE_POLICY',
      detail: 'Server omitted candidateEffectivePolicy',
    };
  }
  if (!ruleName.trim() || !proposedRule) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'MISSING_PROPOSED_RULE',
      detail: 'Chunk omitted ruleName or proposedRule',
    };
  }
  if (
    deepHasUnknownFields(currentEffectivePolicy) ||
    deepHasUnknownFields(serverCandidatePolicy) ||
    deepHasUnknownFields(proposedRule)
  ) {
    return {
      ok: false,
      disposition: 'ABORT',
      code: 'UNKNOWN_PROTOBUF_FIELDS',
      detail: 'Unknown protobuf fields present in policy or proposed rule',
    };
  }

  const currentMap = currentEffectivePolicy.networkPolicies ?? {};
  if (Object.prototype.hasOwnProperty.call(currentMap, ruleName)) {
    return {
      ok: false,
      disposition: 'ABORT',
      code: 'EXISTING_RULE_KEY_COLLISION',
      detail: `Proposed ruleName "${ruleName}" collides with an existing networkPolicies key`,
    };
  }

  // Clone current policy and add only the normalized proposedRule under unused ruleName.
  const synthesized: PolicyLike = {
    ...currentEffectivePolicy,
    networkPolicies: {
      ...currentMap,
      [ruleName]: {
        ...proposedRule,
        name: proposedRule.name || ruleName,
      } as NetworkPolicyRule,
    },
  };

  const diff = compareSandboxPolicies(synthesized, serverCandidatePolicy);
  if (diff) {
    return {
      ok: false,
      disposition: 'ABORT',
      code: 'CANDIDATE_MISMATCH',
      detail: `Server candidateEffectivePolicy differs from local synthesis: ${diff}`,
    };
  }

  return { ok: true, synthesized };
}

export interface ProjectPolicyOptions {
  allowAuditMode?: boolean;
  isMechanisticDraft?: boolean;
  /** Optional serializer override for testing YAML round-trip loss (T20). */
  yamlStringify?: (obj: ProjectedYamlPolicy) => string;
}

/**
 * §2.2 Strict allowlist YAML projection + round-trip equivalence verification.
 * Strips ONLY advisorProposed=true from YAML output; fails closed on every
 * unsupported field, port mismatch, default enforcement, or round-trip loss.
 */
export function projectPolicyToYaml(
  policy: PolicyLike,
  options: ProjectPolicyOptions = {},
): ProjectionResult {
  if (deepHasUnknownFields(policy)) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: 'Policy contains unknown protobuf fields',
    };
  }
  if (policy.version !== 1) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: `Unsupported policy version: ${String(policy.version)}`,
    };
  }
  if (policy.cedarPolicy) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: 'Cedar policies are outside the supported YAML projection',
    };
  }
  if (policy.networkMiddlewares && Object.keys(policy.networkMiddlewares).length > 0) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: 'networkMiddlewares is unsupported',
    };
  }
  if (policy.providerCredentialRules && Object.keys(policy.providerCredentialRules).length > 0) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: 'providerCredentialRules is unsupported',
    };
  }
  if (policy.endpointSettings && policy.endpointSettings.length > 0) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: 'endpointSettings is unsupported',
    };
  }
  if (!policy.filesystem || !policy.landlock || !policy.process) {
    return {
      ok: false,
      disposition: 'HOLD',
      code: 'UNSUPPORTED_FIELD',
      detail: 'Missing required static policy section (filesystem/landlock/process)',
    };
  }

  const projectedNetwork: ProjectedYamlPolicy['network_policies'] = {};
  const np = policy.networkPolicies ?? {};
  const ruleKeys = Object.keys(np).sort();

  for (const key of ruleKeys) {
    const rule = np[key] as NetworkPolicyRuleLike;
    if (hasUnknownFields(rule)) {
      return {
        ok: false,
        disposition: 'HOLD',
        code: 'UNSUPPORTED_FIELD',
        detail: `Unknown fields on network rule "${key}"`,
      };
    }

    const binaries = rule.binaries ?? [];
    if (binaries.length === 0 || binaries.some((b) => !b.path || !b.path.startsWith('/'))) {
      if (options.isMechanisticDraft) {
        return {
          ok: false,
          disposition: 'REJECT',
          code: 'MECHANISTIC_SHAPE_INVALID',
          rejectionReason: REJECTION_REASONS.SHAPE_MECHANISTIC,
          detail: `Mechanistic rule "${key}" is missing an executable binary path`,
        };
      }
      return {
        ok: false,
        disposition: 'HOLD',
        code: 'UNSUPPORTED_FIELD',
        detail: `Rule "${key}" requires explicit absolute binary paths`,
      };
    }

    const endpoints = rule.endpoints ?? [];
    if (endpoints.length === 0) {
      return {
        ok: false,
        disposition: 'HOLD',
        code: 'UNSUPPORTED_FIELD',
        detail: `Rule "${key}" has no endpoints`,
      };
    }

    const projectedEndpoints: ProjectedYamlPolicy['network_policies'][string]['endpoints'] = [];

    for (const ep of endpoints as NetworkEndpointLike[]) {
      if (hasUnknownFields(ep)) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Unknown fields on endpoint in rule "${key}"`,
        };
      }

      // Port / ports equivalence check (T16, T17)
      const port = ep.port ?? 0;
      const ports = ep.ports ?? [];
      let resolvedPort: number;
      if (ports.length > 1) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Multi-port endpoints are unsupported in rule "${key}"`,
        };
      }
      if (port > 0 && ports.length === 1) {
        if (ports[0] !== port) {
          return {
            ok: false,
            disposition: 'REJECT',
            code: 'PORT_MISMATCH',
            rejectionReason: REJECTION_REASONS.BOUNDARY_GENERIC,
            detail: `Endpoint port (${port}) does not match ports[0] (${ports[0]}) in rule "${key}"`,
          };
        }
        resolvedPort = port;
      } else if (port > 0 && ports.length === 0) {
        resolvedPort = port;
      } else if (port === 0 && ports.length === 1 && ports[0] > 0) {
        resolvedPort = ports[0];
      } else {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Invalid or missing port on endpoint in rule "${key}"`,
        };
      }
      if (!Number.isInteger(resolvedPort) || resolvedPort < 1 || resolvedPort > 65535) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Port out of range (${resolvedPort}) in rule "${key}"`,
        };
      }

      // Unsupported endpoint fields check (T19)
      if ((ep.access ?? NetworkAccessPreset.UNSPECIFIED) !== NetworkAccessPreset.UNSPECIFIED) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Access preset is unsupported in rule "${key}"`,
        };
      }
      if ((ep.tls ?? NetworkTlsMode.UNSPECIFIED) !== NetworkTlsMode.UNSPECIFIED) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Non-default TLS mode is unsupported in rule "${key}"`,
        };
      }
      if (ep.credentialBinding) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `credentialBinding is unsupported in rule "${key}"`,
        };
      }
      if (
        (ep.allowedIps && ep.allowedIps.length > 0) ||
        (ep.denyRules && ep.denyRules.length > 0) ||
        ep.allowEncodedSlash ||
        (ep.persistedQueries && ep.persistedQueries !== '') ||
        (ep.graphqlPersistedQueries && Object.keys(ep.graphqlPersistedQueries).length > 0) ||
        (ep.graphqlMaxBodyBytes && ep.graphqlMaxBodyBytes !== 0) ||
        (ep.path && ep.path !== '') ||
        ep.websocketCredentialRewrite ||
        ep.requestBodyCredentialRewrite ||
        (ep.credentialSigning && ep.credentialSigning !== '') ||
        (ep.signingService && ep.signingService !== '') ||
        (ep.signingRegion && ep.signingRegion !== '') ||
        (ep.jsonRpcMaxBodyBytes && ep.jsonRpcMaxBodyBytes !== 0) ||
        ep.mcp ||
        ep.allowUninspectedCredentials ||
        ep.providerCredentialed ||
        (ep.tokenGrantOwner && ep.tokenGrantOwner !== '') ||
        ep.forwardRequestId ||
        ep.forwardTraceContext
      ) {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Unsupported endpoint extension/bypass field present in rule "${key}"`,
        };
      }

      // Protocol & explicit REST rules check
      const protocol = ep.protocol ?? '';
      const rawRules = ep.rules ?? [];
      if (protocol !== 'rest' || rawRules.length === 0) {
        if (options.isMechanisticDraft) {
          return {
            ok: false,
            disposition: 'REJECT',
            code: 'MECHANISTIC_SHAPE_INVALID',
            rejectionReason: REJECTION_REASONS.SHAPE_MECHANISTIC,
            detail: `Mechanistic rule "${key}" lacks explicit REST rules (protocol="${protocol}", rules=${rawRules.length})`,
          };
        }
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Only explicit REST rules are supported (got protocol="${protocol}", rules=${rawRules.length})`,
        };
      }

      // Enforcement check (T18)
      const enf = ep.enforcement ?? NetworkEnforcementMode.UNSPECIFIED;
      let projectedEnforcement: 'enforce' | 'audit';
      if (enf === NetworkEnforcementMode.ENFORCE) {
        projectedEnforcement = 'enforce';
      } else if (enf === NetworkEnforcementMode.AUDIT && options.allowAuditMode) {
        projectedEnforcement = 'audit';
      } else if (enf === NetworkEnforcementMode.UNSPECIFIED) {
        return {
          ok: false,
          disposition: 'REJECT',
          code: 'DEFAULT_ENFORCEMENT',
          rejectionReason: REJECTION_REASONS.BOUNDARY_GENERIC,
          detail: `Default/unspecified enforcement is forbidden in rule "${key}"`,
        };
      } else {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Enforcement mode ${enf} is unsupported in rule "${key}"`,
        };
      }

      const projectedRules: Array<{ allow: { method: string; path: string } }> = [];
      for (const l7 of rawRules) {
        if (hasUnknownFields(l7) || !l7.allow || hasUnknownFields(l7.allow)) {
          return {
            ok: false,
            disposition: 'HOLD',
            code: 'UNSUPPORTED_FIELD',
            detail: `Unsupported L7 rule structure in rule "${key}"`,
          };
        }
        const allow = l7.allow;
        if (
          !allow.method ||
          !allow.path ||
          (allow.command && allow.command !== '') ||
          (allow.query && Object.keys(allow.query).length > 0) ||
          (allow.operationType && allow.operationType !== '') ||
          (allow.operationName && allow.operationName !== '') ||
          (allow.fields && allow.fields.length > 0) ||
          (allow.params && Object.keys(allow.params).length > 0)
        ) {
          return {
            ok: false,
            disposition: 'HOLD',
            code: 'UNSUPPORTED_FIELD',
            detail: `Unsupported L7 allow matcher field in rule "${key}"`,
          };
        }
        projectedRules.push({
          allow: {
            method: allow.method,
            path: allow.path,
          },
        });
      }

      if (!ep.host || ep.host.trim() === '') {
        return {
          ok: false,
          disposition: 'HOLD',
          code: 'UNSUPPORTED_FIELD',
          detail: `Missing endpoint host in rule "${key}"`,
        };
      }

      projectedEndpoints.push({
        host: ep.host,
        port: resolvedPort,
        protocol: 'rest',
        enforcement: projectedEnforcement,
        rules: projectedRules,
      });
    }

    projectedNetwork[key] = {
      name: rule.name || key,
      endpoints: projectedEndpoints,
      binaries: binaries.map((b) => ({ path: b.path })),
    };
  }

  const projected: ProjectedYamlPolicy = {
    version: 1,
    filesystem_policy: {
      include_workdir: Boolean(policy.filesystem.includeWorkdir),
      read_only: [...(policy.filesystem.readOnly ?? [])],
      read_write: [...(policy.filesystem.readWrite ?? [])],
    },
    landlock: {
      compatibility: policy.landlock.compatibility ?? '',
    },
    process: {
      run_as_user: policy.process.runAsUser ?? '',
      run_as_group: policy.process.runAsGroup ?? '',
    },
    network_policies: projectedNetwork,
  };

  const yamlText = options.yamlStringify
    ? options.yamlStringify(projected)
    : YAML.stringify(projected, { indent: 2, lineWidth: 0 });

  // Round-trip verification (T20)
  let reparsed: unknown;
  try {
    reparsed = YAML.parse(yamlText);
  } catch (err: unknown) {
    return {
      ok: false,
      disposition: 'ABORT',
      code: 'ROUNDTRIP_MISMATCH',
      detail: `Failed to re-parse serialized YAML: ${(err as Error).message}`,
    };
  }

  const roundTripDiff = deepEqual(projected, reparsed, '$.yaml');
  if (roundTripDiff) {
    return {
      ok: false,
      disposition: 'ABORT',
      code: 'ROUNDTRIP_MISMATCH',
      detail: `YAML round-trip lost or altered permission fields: ${roundTripDiff}`,
    };
  }

  return { ok: true, yamlText, projected };
}

/**
 * Parses an OpenShell YAML policy file into a PolicyLike structure (for base/boundary comparison).
 */
export function parseYamlPolicyToPolicyLike(yamlText: string): PolicyLike {
  const doc = YAML.parse(yamlText) as ProjectedYamlPolicy;
  if (!doc || typeof doc !== 'object') {
    throw new Error('Invalid YAML policy document');
  }
  const networkPolicies: Record<string, NetworkPolicyRule> = {};
  for (const [key, rule] of Object.entries(doc.network_policies ?? {})) {
    networkPolicies[key] = {
      $typeName: 'openshell.sandbox.v1.NetworkPolicyRule',
      name: rule.name ?? key,
      endpoints: (rule.endpoints ?? []).map((ep) => ({
        $typeName: 'openshell.sandbox.v1.NetworkEndpoint',
        host: ep.host,
        port: ep.port,
        ports: [ep.port],
        protocol: ep.protocol ?? '',
        tls: NetworkTlsMode.UNSPECIFIED,
        enforcement:
          ep.enforcement === 'enforce'
            ? NetworkEnforcementMode.ENFORCE
            : ep.enforcement === 'audit'
              ? NetworkEnforcementMode.AUDIT
              : NetworkEnforcementMode.UNSPECIFIED,
        access: NetworkAccessPreset.UNSPECIFIED,
        rules: (ep.rules ?? []).map((r) => ({
          $typeName: 'openshell.sandbox.v1.L7Rule',
          allow: {
            $typeName: 'openshell.sandbox.v1.L7Allow',
            method: r.allow.method,
            path: r.allow.path,
            command: '',
            query: {},
            operationType: '',
            operationName: '',
            fields: [],
            params: {},
          },
        })),
        allowedIps: [],
        denyRules: [],
        allowEncodedSlash: false,
        persistedQueries: '',
        graphqlPersistedQueries: {},
        graphqlMaxBodyBytes: 0,
        path: '',
        websocketCredentialRewrite: false,
        requestBodyCredentialRewrite: false,
        advisorProposed: false,
        credentialSigning: '',
        signingService: '',
        signingRegion: '',
        jsonRpcMaxBodyBytes: 0,
        allowUninspectedCredentials: false,
        providerCredentialed: false,
        tokenGrantOwner: '',
        forwardRequestId: false,
        forwardTraceContext: false,
      })),
      binaries: (rule.binaries ?? []).map((b) => ({
        $typeName: 'openshell.sandbox.v1.NetworkBinary',
        path: b.path,
      })),
    };
  }

  return {
    version: doc.version,
    filesystem: {
      $typeName: 'openshell.sandbox.v1.FilesystemPolicy',
      includeWorkdir: Boolean(doc.filesystem_policy?.include_workdir),
      readOnly: [...(doc.filesystem_policy?.read_only ?? [])],
      readWrite: [...(doc.filesystem_policy?.read_write ?? [])],
    },
    landlock: {
      $typeName: 'openshell.sandbox.v1.LandlockPolicy',
      compatibility: doc.landlock?.compatibility ?? '',
    },
    process: {
      $typeName: 'openshell.sandbox.v1.ProcessPolicy',
      runAsUser: doc.process?.run_as_user ?? '',
      runAsGroup: doc.process?.run_as_group ?? '',
    },
    networkPolicies,
    networkMiddlewares: {},
    providerCredentialRules: {},
    endpointSettings: [],
  };
}

/**
 * Extracts sanitized rule summaries from a PolicyLike for public evidence bundles.
 */
export function extractSanitizedRules(policy: PolicyLike | undefined): SanitizedRule[] {
  if (!policy?.networkPolicies) return [];
  const rules: SanitizedRule[] = [];
  for (const key of Object.keys(policy.networkPolicies).sort()) {
    const rule = policy.networkPolicies[key];
    const binaries = (rule.binaries ?? []).map((b) => b.path).filter(Boolean);
    for (const ep of rule.endpoints ?? []) {
      const port = ep.port || (ep.ports && ep.ports[0]) || 0;
      const enforcement =
        ep.enforcement === NetworkEnforcementMode.ENFORCE
          ? 'enforce'
          : ep.enforcement === NetworkEnforcementMode.AUDIT
            ? 'audit'
            : 'unspecified';
      const l7Rules = ep.rules ?? [];
      if (l7Rules.length === 0) {
        rules.push({
          ruleName: rule.name || key,
          host: ep.host,
          port,
          protocol: ep.protocol || 'tcp',
          enforcement,
          method: '*',
          path: '*',
          binaries,
        });
      } else {
        for (const r of l7Rules) {
          rules.push({
            ruleName: rule.name || key,
            host: ep.host,
            port,
            protocol: ep.protocol || 'rest',
            enforcement,
            method: r.allow?.method ?? '*',
            path: r.allow?.path ?? '*',
            binaries,
          });
        }
      }
    }
  }
  return rules;
}
