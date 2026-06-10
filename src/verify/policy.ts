import type { ArchitectureModel } from "../model.js";
import { zoneOf } from "../model.js";
import type { Finding } from "./findings.js";

/**
 * Built-in security invariants evaluated against the current model on
 * every run — independent of any baseline. These encode the design rules
 * the architecture must never violate (conftest/OPA-style, but over the
 * architecture graph instead of raw config files). Violations are
 * deterministic findings: same model, same findings.
 */

type PolicyRule = (model: ArchitectureModel) => Finding[];

const RULES: PolicyRule[] = [
  // POL-01: nothing in an untrusted zone may talk directly to the data zone.
  (model) =>
    model.connections
      .filter((c) => {
        const from = model.components.find((x) => x.id === c.from);
        const to = model.components.find((x) => x.id === c.to);
        if (!from || !to) return false;
        return (
          zoneOf(model, to.zone).trust === "restricted" &&
          ["untrusted", "dmz"].includes(zoneOf(model, from.zone).trust)
        );
      })
      .map((c) => ({
        id: "POL-01",
        severity: "critical" as const,
        title: "Untrusted zone reaches restricted data zone directly",
        detail: `Connection ${c.from} → ${c.to} (${c.protocol}${c.port ? `:${c.port}` : ""}) bypasses the application zone.`,
        subject: `${c.from} → ${c.to}`,
        remediation: "Route the access through the application zone or remove the connection; update network.placements/zones if a component is misplaced.",
      })),

  // POL-02: no unencrypted connection may cross a trust boundary.
  (model) =>
    model.connections
      .filter((c) => c.crossesBoundary && !c.encrypted)
      .map((c) => ({
        id: "POL-02",
        severity: "critical" as const,
        title: "Unencrypted connection crosses a trust boundary",
        detail: `${c.from} → ${c.to} uses ${c.protocol}${c.port ? `:${c.port}` : ""} without encryption across zones.`,
        subject: `${c.from} → ${c.to}`,
        remediation: "Enable TLS on the channel (e.g. sslmode=require for Postgres, https for APIs).",
      })),

  // POL-03: every persistent store must live in a restricted-trust zone.
  (model) =>
    model.components
      .filter(
        (c) =>
          (c.kind === "database" || c.kind === "storage") &&
          c.zone !== "external" &&
          zoneOf(model, c.zone).trust !== "restricted",
      )
      .map((c) => ({
        id: "POL-03",
        severity: "high" as const,
        title: "Persistent store outside a restricted zone",
        detail: `${c.name} is placed in zone "${c.zone}" (trust: ${zoneOf(model, c.zone).trust}).`,
        subject: c.id,
        remediation: "Move the store to the data zone via network.placements, or raise the zone's trust level if that is the actual design.",
      })),

  // POL-04: routes without a detectable auth guard must be explicitly allowlisted.
  (model) => {
    const allow = new Set(model.manifest.security.anonymousRoutes);
    return model.routes
      .filter((r) => r.authenticated !== true && !allow.has(r.path))
      .map((r) => ({
        id: "POL-04",
        severity: "high" as const,
        title: "Route without auth guard not in the anonymous allowlist",
        detail: `${r.methods.join("/")} ${r.path} (${r.file}) has no detectable authentication and is not declared in security.anonymousRoutes.`,
        subject: r.path,
        remediation: "Add an auth guard to the handler, or — if intentionally public (health check, signature-verified webhook) — declare it in security.anonymousRoutes.",
      }));
  },

  // POL-05: allowlist entries must correspond to real routes (no stale exemptions).
  (model) => {
    const routePaths = new Set(model.routes.map((r) => r.path));
    return model.manifest.security.anonymousRoutes
      .filter((path) => !routePaths.has(path))
      .map((path) => ({
        id: "POL-05",
        severity: "low" as const,
        title: "Stale anonymous-route exemption",
        detail: `security.anonymousRoutes contains "${path}" but no such route exists.`,
        subject: path,
        remediation: "Remove the stale entry so the allowlist stays a faithful register of accepted exposure.",
      }));
  },

  // POL-06: mutating anonymous routes are a wider exposure than read-only ones.
  (model) => {
    const allow = new Set(model.manifest.security.anonymousRoutes);
    return model.routes
      .filter(
        (r) =>
          r.authenticated !== true &&
          allow.has(r.path) &&
          r.methods.some((m) => ["POST", "PUT", "PATCH", "DELETE"].includes(m)),
      )
      .map((r) => ({
        id: "POL-06",
        severity: "info" as const,
        title: "Anonymous route accepts mutations",
        detail: `${r.methods.join("/")} ${r.path} is allowlisted as anonymous and accepts state-changing methods. Acceptable for signature-verified webhooks; confirm verification exists.`,
        subject: r.path,
        remediation: "Ensure request authenticity is verified in-handler (e.g. webhook signatures) and rate limiting applies.",
      }));
  },

  // POL-07: PII present but manifest does not declare it.
  (model) =>
    !model.manifest.security.pii && model.entities.some((e) => e.piiSuspect)
      ? [
          {
            id: "POL-07",
            severity: "medium" as const,
            title: "PII-suspect entities but security.pii is false",
            detail: `ORM schema contains PII-suspect entities (${model.entities.filter((e) => e.piiSuspect).map((e) => e.name).join(", ")}) while the manifest declares security.pii: false.`,
            subject: "security.pii",
            remediation: "Set security.pii: true in architecture.yaml (enabling PII controls), or rename/justify the flagged fields.",
          },
        ]
      : [],

  // POL-08: confidential/restricted systems must require MFA.
  (model) =>
    ["confidential", "restricted"].includes(model.manifest.system.dataClassification) &&
    !model.manifest.security.mfa
      ? [
          {
            id: "POL-08",
            severity: "high" as const,
            title: "MFA not required despite sensitive data classification",
            detail: `Data classification is "${model.manifest.system.dataClassification}" but security.mfa is false.`,
            subject: "security.mfa",
            remediation: "Enable MFA for all users, or justify and lower the data classification.",
          },
        ]
      : [],
];

export function evaluatePolicies(model: ArchitectureModel): Finding[] {
  return RULES.flatMap((rule) => rule(model)).sort(
    (a, b) => a.id.localeCompare(b.id) || a.subject.localeCompare(b.subject),
  );
}
