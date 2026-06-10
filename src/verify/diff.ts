import type { ArchitectureModel } from "../model.js";
import type { Finding, Severity } from "./findings.js";

/**
 * Deviation detection: structural diff between the approved baseline model
 * (the committed, reviewed `architecture.model.json`) and the model freshly
 * built from the current code + manifest. Every deviation is classified by
 * security impact, so the report separates "new feature surface to review"
 * from "the design's security properties were weakened".
 */

const connKey = (c: { from: string; to: string }) => `${c.from} → ${c.to}`;

export function diffModels(
  baseline: ArchitectureModel,
  current: ArchitectureModel,
): Finding[] {
  const findings: Finding[] = [];
  const add = (
    id: string,
    severity: Severity,
    title: string,
    detail: string,
    subject: string,
    remediation: string,
  ) => findings.push({ id, severity, title, detail, subject, remediation });

  // --- Zones: trust level changes rewrite every boundary computation.
  for (const zone of current.zones) {
    const base = baseline.zones.find((z) => z.id === zone.id);
    if (base && base.trust !== zone.trust) {
      add(
        "DEV-ZONE-TRUST",
        "high",
        "Zone trust level changed",
        `Zone "${zone.id}" trust changed ${base.trust} → ${zone.trust}; all boundary crossings involving it were re-evaluated.`,
        zone.id,
        "Confirm the zoning decision with security; regenerate and re-approve the artefacts.",
      );
    }
  }

  // --- Components.
  for (const comp of current.components) {
    const base = baseline.components.find((c) => c.id === comp.id);
    if (!base) {
      const sensitive = comp.kind === "database" || comp.kind === "storage" || comp.zone === "external";
      add(
        "DEV-COMP-ADDED",
        sensitive ? "medium" : "low",
        "Component not in approved design",
        `${comp.name} (${comp.kind}, zone ${comp.zone}, origin ${comp.origin}) appeared since the baseline.`,
        comp.id,
        "Review the new component, then regenerate artefacts to update the approved baseline.",
      );
    } else if (base.zone !== comp.zone) {
      add(
        "DEV-COMP-MOVED",
        "high",
        "Component moved between zones",
        `${comp.name} moved from zone "${base.zone}" to "${comp.zone}".`,
        comp.id,
        "Zone moves change the segmentation model — requires security sign-off.",
      );
    }
  }
  for (const base of baseline.components) {
    if (!current.components.some((c) => c.id === base.id)) {
      add(
        "DEV-COMP-REMOVED",
        "info",
        "Component removed from design",
        `${base.name} (${base.kind}) no longer appears in the model.`,
        base.id,
        "Confirm decommissioning; remove related firewall rules, credentials and vendor register entries.",
      );
    }
  }

  // --- Connections.
  for (const conn of current.connections) {
    const base = baseline.connections.find((c) => connKey(c) === connKey(conn));
    if (!base) {
      add(
        "DEV-CONN-ADDED",
        conn.crossesBoundary ? "high" : "medium",
        conn.crossesBoundary
          ? "New connection crosses a trust boundary"
          : "New connection not in approved design",
        `${connKey(conn)} (${conn.protocol}${conn.port ? `:${conn.port}` : ""}, encrypted: ${conn.encrypted}) is not in the baseline.`,
        connKey(conn),
        "New network paths require a firewall/SG change request and baseline re-approval.",
      );
      continue;
    }
    if (base.encrypted && !conn.encrypted) {
      add(
        "DEV-CONN-ENCRYPTION",
        "critical",
        "Connection lost encryption",
        `${connKey(conn)} was encrypted in the approved design and is now ${conn.protocol} without encryption.`,
        connKey(conn),
        "Restore TLS on the channel before merging.",
      );
    }
    if (base.port !== conn.port || base.protocol !== conn.protocol) {
      add(
        "DEV-CONN-PORT",
        "medium",
        "Connection port/protocol changed",
        `${connKey(conn)} changed ${base.protocol}${base.port ? `:${base.port}` : ""} → ${conn.protocol}${conn.port ? `:${conn.port}` : ""}.`,
        connKey(conn),
        "Update firewall rules/security groups to match, then re-approve the baseline.",
      );
    }
  }
  for (const base of baseline.connections) {
    if (!current.connections.some((c) => connKey(c) === connKey(base))) {
      add(
        "DEV-CONN-REMOVED",
        "info",
        "Connection removed from design",
        `${connKey(base)} no longer appears in the model.`,
        connKey(base),
        "Tighten the corresponding firewall rule to keep the implemented network at least-privilege.",
      );
    }
  }

  // --- Routes (API surface).
  for (const route of current.routes) {
    const base = baseline.routes.find((r) => r.path === route.path);
    if (!base) {
      add(
        "DEV-ROUTE-ADDED",
        route.authenticated === true ? "low" : "medium",
        "API route not in approved design",
        `${route.methods.join("/")} ${route.path} (auth: ${route.authenticated}) appeared since the baseline.`,
        route.path,
        "Review exposure; if anonymous by design, add to security.anonymousRoutes.",
      );
      continue;
    }
    if (base.authenticated === true && route.authenticated !== true) {
      add(
        "DEV-ROUTE-AUTH",
        "high",
        "Route authentication weakened",
        `${route.path} had a detectable auth guard in the baseline; now: ${route.authenticated}.`,
        route.path,
        "Restore the auth guard or justify the change with security review.",
      );
    }
    const newMethods = route.methods.filter((m) => !base.methods.includes(m));
    if (newMethods.length) {
      add(
        "DEV-ROUTE-METHODS",
        "low",
        "Route accepts new HTTP methods",
        `${route.path} now also accepts ${newMethods.join(", ")}.`,
        route.path,
        "Confirm the new methods are intended and covered by authZ.",
      );
    }
  }
  for (const base of baseline.routes) {
    if (!current.routes.some((r) => r.path === base.path)) {
      add(
        "DEV-ROUTE-REMOVED",
        "info",
        "API route removed",
        `${base.path} no longer exists.`,
        base.path,
        "Remove any stale allowlist entries and external documentation.",
      );
    }
  }

  // --- Data entities.
  for (const entity of current.entities) {
    const base = baseline.entities.find((e) => e.name === entity.name);
    if (!base && entity.piiSuspect) {
      add(
        "DEV-DATA-PII",
        "medium",
        "New PII-suspect entity",
        `Entity ${entity.name} (fields: ${entity.fields.slice(0, 6).join(", ")}) appeared and looks like it holds personal information.`,
        entity.name,
        "Classify the entity, update the PII inventory and confirm retention rules.",
      );
    } else if (base && !base.piiSuspect && entity.piiSuspect) {
      add(
        "DEV-DATA-PII",
        "medium",
        "Entity became PII-suspect",
        `Entity ${entity.name} gained fields that look like personal information.`,
        entity.name,
        "Re-classify the entity and confirm the privacy controls still cover it.",
      );
    }
  }

  // --- Declared security posture (manifest) weakening.
  const baseSec = baseline.manifest.security;
  const curSec = current.manifest.security;
  for (const key of ["mfa", "sso", "encryptionAtRest", "auditLogging", "pii"] as const) {
    if (baseSec[key] === true && curSec[key] === false) {
      add(
        "DEV-SEC-WEAKENED",
        "high",
        "Declared security requirement disabled",
        `security.${key} was true in the approved design and is now false.`,
        `security.${key}`,
        "Security requirement downgrades need explicit governance sign-off.",
      );
    }
  }
  if (baseline.manifest.system.dataClassification !== current.manifest.system.dataClassification) {
    add(
      "DEV-SEC-CLASSIFICATION",
      "high",
      "Data classification changed",
      `system.dataClassification changed ${baseline.manifest.system.dataClassification} → ${current.manifest.system.dataClassification}.`,
      "system.dataClassification",
      "Classification drives control severity — requires governance sign-off.",
    );
  }
  if (baseSec.baseline !== curSec.baseline) {
    add(
      "DEV-SEC-BASELINE",
      "medium",
      "Control baseline changed",
      `security.baseline changed ${baseSec.baseline} → ${curSec.baseline}.`,
      "security.baseline",
      "Re-map controls against the new framework and re-approve.",
    );
  }

  return findings.sort((a, b) => a.id.localeCompare(b.id) || a.subject.localeCompare(b.subject));
}
