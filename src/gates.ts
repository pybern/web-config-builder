import type { Severity } from "./verify/findings.js";

/**
 * Declarative gate catalog — the single source of truth for the baseline
 * configuration of every gate that protects the architecture artefacts.
 *
 * The enforcement code (verify/policy.ts, verify/diff.ts, generate/posture.ts)
 * imports its severities, penalties and score weights from here, and the
 * `gates.yaml` artefact (generate/gates.ts) is rendered from here — so the
 * declared baseline and the enforced baseline cannot drift apart. Changing a
 * severity in this file changes both the behaviour of `verify` and the
 * committed `gates.yaml`, which makes the change reviewable like any other
 * artefact diff.
 */

export interface RuleSpec {
  id: string;
  title: string;
  /** What the rule checks, phrased as the invariant/deviation it detects. */
  checks: string;
  /** Baseline severity assigned to a finding from this rule. */
  severity: Severity;
  /** Severity used instead when `escalatesWhen` holds. */
  escalatedSeverity?: Severity;
  escalatesWhen?: string;
  /** Manifest/model knobs that tune the rule's behaviour. */
  configuredBy?: string[];
}

/** POL-* — design invariants evaluated against the current model on every run. */
export const POLICY_RULES: Record<string, RuleSpec> = indexById([
  {
    id: "POL-01",
    title: "Untrusted zone reaches restricted data zone directly",
    checks:
      "No connection from an untrusted/dmz zone may terminate in a restricted-trust zone; data access must route through the application zone.",
    severity: "critical",
    configuredBy: ["network.zones[].trust", "network.placements"],
  },
  {
    id: "POL-02",
    title: "Unencrypted connection crosses a trust boundary",
    checks: "Every connection that crosses a trust boundary must be encrypted.",
    severity: "critical",
    configuredBy: ["network.zones[].trust"],
  },
  {
    id: "POL-03",
    title: "Persistent store outside a restricted zone",
    checks:
      "Every persistent store (database, storage) must be placed in a restricted-trust zone.",
    severity: "high",
    configuredBy: ["network.placements", "network.zones[].trust"],
  },
  {
    id: "POL-04",
    title: "Route without auth guard not in the anonymous allowlist",
    checks:
      "Every API route without a detectable auth guard must be explicitly declared in security.anonymousRoutes.",
    severity: "high",
    configuredBy: ["security.anonymousRoutes"],
  },
  {
    id: "POL-05",
    title: "Stale anonymous-route exemption",
    checks: "Every security.anonymousRoutes entry must correspond to a real route.",
    severity: "low",
    configuredBy: ["security.anonymousRoutes"],
  },
  {
    id: "POL-06",
    title: "Anonymous route accepts mutations",
    checks:
      "Allowlisted anonymous routes accepting state-changing methods (POST/PUT/PATCH/DELETE) are surfaced for in-handler verification review.",
    severity: "info",
    configuredBy: ["security.anonymousRoutes"],
  },
  {
    id: "POL-07",
    title: "PII-suspect entities but security.pii is false",
    checks:
      "If the ORM schema contains PII-suspect entities, the manifest must declare security.pii: true.",
    severity: "medium",
    configuredBy: ["security.pii"],
  },
  {
    id: "POL-08",
    title: "MFA not required despite sensitive data classification",
    checks:
      "Systems classified confidential or restricted must declare security.mfa: true.",
    severity: "high",
    configuredBy: ["system.dataClassification", "security.mfa"],
  },
]);

/** DEV-* — severity-classified deviations from the approved baseline model. */
export const DEVIATION_RULES: Record<string, RuleSpec> = indexById([
  {
    id: "DEV-ZONE-TRUST",
    title: "Zone trust level changed",
    checks: "A zone's trust level differs from the approved baseline.",
    severity: "high",
  },
  {
    id: "DEV-COMP-ADDED",
    title: "Component not in approved design",
    checks: "A component appears that is not in the approved baseline.",
    severity: "low",
    escalatedSeverity: "medium",
    escalatesWhen: "the component is a persistent store or an external service",
  },
  {
    id: "DEV-COMP-MOVED",
    title: "Component moved between zones",
    checks: "A component's zone placement differs from the approved baseline.",
    severity: "high",
  },
  {
    id: "DEV-COMP-REMOVED",
    title: "Component removed from design",
    checks: "A component in the approved baseline no longer appears.",
    severity: "info",
  },
  {
    id: "DEV-CONN-ADDED",
    title: "New connection not in approved design",
    checks: "A connection appears that is not in the approved baseline.",
    severity: "medium",
    escalatedSeverity: "high",
    escalatesWhen: "the new connection crosses a trust boundary",
  },
  {
    id: "DEV-CONN-ENCRYPTION",
    title: "Connection lost encryption",
    checks: "A connection that was encrypted in the approved baseline no longer is.",
    severity: "critical",
  },
  {
    id: "DEV-CONN-PORT",
    title: "Connection port/protocol changed",
    checks: "A connection's port or protocol differs from the approved baseline.",
    severity: "medium",
  },
  {
    id: "DEV-CONN-REMOVED",
    title: "Connection removed from design",
    checks: "A connection in the approved baseline no longer appears.",
    severity: "info",
  },
  {
    id: "DEV-ROUTE-ADDED",
    title: "API route not in approved design",
    checks: "An API route appears that is not in the approved baseline.",
    severity: "medium",
    escalatedSeverity: "low",
    escalatesWhen: "the new route has a detectable auth guard (lowered, not raised)",
  },
  {
    id: "DEV-ROUTE-AUTH",
    title: "Route authentication weakened",
    checks:
      "A route that had a detectable auth guard in the approved baseline no longer does.",
    severity: "high",
  },
  {
    id: "DEV-ROUTE-METHODS",
    title: "Route accepts new HTTP methods",
    checks: "A route accepts HTTP methods beyond those in the approved baseline.",
    severity: "low",
  },
  {
    id: "DEV-ROUTE-REMOVED",
    title: "API route removed",
    checks: "A route in the approved baseline no longer exists.",
    severity: "info",
  },
  {
    id: "DEV-DATA-PII",
    title: "New or newly PII-suspect entity",
    checks:
      "A data entity appeared, or an existing one gained fields, that look like personal information.",
    severity: "medium",
  },
  {
    id: "DEV-SEC-WEAKENED",
    title: "Declared security requirement disabled",
    checks:
      "A declared security requirement (mfa, sso, encryptionAtRest, auditLogging, pii) was true in the approved baseline and is now false.",
    severity: "high",
    configuredBy: ["security.mfa", "security.sso", "security.encryptionAtRest", "security.auditLogging", "security.pii"],
  },
  {
    id: "DEV-SEC-CLASSIFICATION",
    title: "Data classification changed",
    checks: "system.dataClassification differs from the approved baseline.",
    severity: "high",
    configuredBy: ["system.dataClassification"],
  },
  {
    id: "DEV-SEC-BASELINE",
    title: "Control baseline changed",
    checks: "security.baseline differs from the approved baseline.",
    severity: "medium",
    configuredBy: ["security.baseline"],
  },
]);

/** Default `--fail-on` threshold for `verify`: exit non-zero at or above it. */
export const DEFAULT_FAIL_ON: Severity = "high";

/** Posture scoring: severity-weighted penalty per policy finding (policy score = 100 - sum, floor 0). */
export const POSTURE_PENALTY: Record<Severity, number> = {
  critical: 40,
  high: 15,
  medium: 7,
  low: 3,
  info: 0,
};

/** Posture scoring: weights of the overall 0-100 score. Must sum to 1. */
export const POSTURE_WEIGHTS = {
  policy: 0.5,
  apiAuth: 0.3,
  encryption: 0.2,
} as const;

export interface GateSpec {
  id: string;
  name: string;
  command: string;
  /** Whether a failure blocks the merge (vs. measurement only). */
  blocking: boolean;
  failsWhen: string;
  /** Which generated artefacts this gate protects or produces. */
  covers: string[];
  rules?: RuleSpec[];
}

/** All generated artefacts, in emission order (gates.yaml itself included). */
export const ARTEFACT_FILES = [
  "logical.md",
  "network.md",
  "physical.md",
  "dataflow.md",
  "security-controls.md",
  "security-controls.json",
  "posture.md",
  "posture.json",
  "gates.yaml",
  "architecture.model.json",
];

export const GATES: GateSpec[] = [
  {
    id: "artefact-staleness",
    name: "Artefact staleness gate",
    command: "web-config-builder generate --check",
    blocking: true,
    failsWhen:
      "Any committed artefact under docs/architecture/ differs from what regeneration produces from the current code + manifest.",
    covers: ARTEFACT_FILES,
  },
  {
    id: "policy-invariants",
    name: "Policy invariant gate (POL-*)",
    command: "web-config-builder verify --fail-on <severity>",
    blocking: true,
    failsWhen: `Any policy finding at or above the --fail-on threshold (default: ${DEFAULT_FAIL_ON}). Evaluated on every run, independent of any baseline.`,
    covers: ["architecture.model.json", "posture.md", "posture.json"],
    rules: Object.values(POLICY_RULES),
  },
  {
    id: "baseline-deviation",
    name: "Baseline deviation gate (DEV-*)",
    command: "web-config-builder verify --fail-on <severity>",
    blocking: true,
    failsWhen: `Any deviation from the approved baseline model at or above the --fail-on threshold (default: ${DEFAULT_FAIL_ON}). Skipped when baseline and current model digests are equal.`,
    covers: ["architecture.model.json"],
    rules: Object.values(DEVIATION_RULES),
  },
  {
    id: "posture-measurement",
    name: "Posture measurement (non-blocking)",
    command: "web-config-builder generate",
    blocking: false,
    failsWhen:
      "Never — posture is a measure, not a gate. Scores trend per commit via posture.json (keyed by model digest + git commit).",
    covers: ["posture.md", "posture.json"],
  },
];

function indexById(rules: RuleSpec[]): Record<string, RuleSpec> {
  return Object.fromEntries(rules.map((r) => [r.id, r]));
}
