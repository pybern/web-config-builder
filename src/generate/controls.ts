import type { ArchitectureModel } from "../model.js";

/**
 * Rule-driven controls engine. Each rule inspects the merged architecture
 * model and, when its condition matches, contributes a control with a
 * rationale tracing back to the triggering fact. The output is both a
 * human-readable matrix (markdown) and a machine-readable JSON document
 * loosely shaped after an OSCAL component definition, so it can later be
 * exported to a GRC tool or full OSCAL without changing the engine.
 */

export interface Control {
  id: string;
  domain:
    | "network"
    | "identity"
    | "data-protection"
    | "application"
    | "logging-monitoring"
    | "resilience"
    | "governance"
    | "supply-chain";
  name: string;
  requirement: string;
  rationale: string;
  frameworkRefs: string[];
  severity: "mandatory" | "recommended";
}

interface ControlRule {
  applies(model: ArchitectureModel): boolean;
  controls(model: ArchitectureModel): Control[];
}

const RULES: ControlRule[] = [
  {
    applies: (m) => m.connections.some((c) => c.from === "user"),
    controls: (m) => [
      {
        id: "NET-01",
        domain: "network",
        name: "TLS on all ingress",
        requirement: "All internet-facing endpoints terminate TLS 1.2+ with valid certificates; HTTP redirects to HTTPS; HSTS enabled.",
        rationale: `Internet ingress detected: ${m.connections.filter((c) => c.from === "user").map((c) => `${c.to}:${c.port}`).join(", ")}.`,
        frameworkRefs: ["NIST SC-8", "OWASP ASVS 9.1", "CIS 3.10"],
        severity: "mandatory",
      },
      {
        id: "NET-02",
        domain: "network",
        name: "Edge protection (WAF / rate limiting)",
        requirement: "Internet-facing entry points are protected by a WAF or platform-level rate limiting and DDoS protection.",
        rationale: m.manifest.hosting.waf
          ? "WAF declared in manifest — verify rule set coverage."
          : "Public ingress exists but no WAF declared in architecture.yaml — review.",
        frameworkRefs: ["NIST SC-5", "OWASP ASVS 13.x"],
        severity: m.manifest.hosting.waf ? "mandatory" : "recommended",
      },
    ],
  },
  {
    applies: (m) => m.connections.some((c) => c.crossesBoundary),
    controls: (m) => [
      {
        id: "NET-03",
        domain: "network",
        name: "Network segmentation enforced",
        requirement: "Traffic crossing trust boundaries is restricted to the connections in the port matrix (network.md); default-deny between zones; the data zone accepts connections only from the application zone.",
        rationale: `${m.connections.filter((c) => c.crossesBoundary).length} connection(s) cross trust boundaries (see network.md port matrix).`,
        frameworkRefs: ["NIST SC-7", "Essential Eight (network segmentation)", "CIS 12"],
        severity: "mandatory",
      },
    ],
  },
  {
    applies: (m) => m.connections.some((c) => !c.encrypted),
    controls: (m) => [
      {
        id: "NET-04",
        domain: "network",
        name: "Encrypt all unencrypted channels",
        requirement: "Replace or wrap unencrypted connections with TLS.",
        rationale: `Unencrypted connections detected: ${m.connections.filter((c) => !c.encrypted).map((c) => `${c.from}→${c.to} (${c.protocol})`).join(", ")}.`,
        frameworkRefs: ["NIST SC-8"],
        severity: "mandatory",
      },
    ],
  },
  {
    applies: (m) => m.components.some((c) => c.kind === "database"),
    controls: (m) => {
      const cls = m.manifest.system.dataClassification;
      const sensitive = cls === "confidential" || cls === "restricted";
      return [
        {
          id: "DAT-01",
          domain: "data-protection",
          name: "Encryption at rest",
          requirement: "Database storage and backups are encrypted at rest (provider-managed keys minimum; customer-managed keys for restricted data).",
          rationale: `Persistent database present; data classification is "${cls}".`,
          frameworkRefs: ["NIST SC-28", "CIS 3.11"],
          severity: sensitive || m.manifest.security.encryptionAtRest ? "mandatory" : "recommended",
        },
        {
          id: "DAT-02",
          domain: "data-protection",
          name: "Database network isolation",
          requirement: "Database is not internet-reachable; access is restricted to the application zone via private networking and credentials are stored in a secrets manager.",
          rationale: "Database component placed in restricted data zone.",
          frameworkRefs: ["NIST AC-3/SC-7", "CIS 12"],
          severity: "mandatory",
        },
        {
          id: "RES-01",
          domain: "resilience",
          name: "Backups and restore testing",
          requirement: "Automated daily backups with tested restores; retention aligned to data classification and residency requirements.",
          rationale: "Persistent data store present.",
          frameworkRefs: ["NIST CP-9", "Essential Eight (regular backups)"],
          severity: "mandatory",
        },
      ];
    },
  },
  {
    applies: (m) => m.routes.length > 0,
    controls: (m) => {
      const unknownAuth = m.routes.filter((r) => r.authenticated === "unknown");
      return [
        {
          id: "APP-01",
          domain: "application",
          name: "AuthN/AuthZ on API routes",
          requirement: "Every API route enforces authentication and authorization or is explicitly registered as anonymous.",
          rationale: unknownAuth.length
            ? `${unknownAuth.length}/${m.routes.length} discovered route(s) have no detectable auth guard: ${unknownAuth.slice(0, 5).map((r) => r.path).join(", ")}${unknownAuth.length > 5 ? ", …" : ""}.`
            : "All discovered routes show an auth guard.",
          frameworkRefs: ["NIST AC-3", "OWASP ASVS 4.x"],
          severity: "mandatory",
        },
        {
          id: "APP-02",
          domain: "application",
          name: "Input validation at the boundary",
          requirement: "All API route inputs are schema-validated (e.g. zod) before use; ORM parameterization is the only DB access path.",
          rationale: `${m.routes.length} API route(s) accept external input.`,
          frameworkRefs: ["OWASP ASVS 5.x", "NIST SI-10"],
          severity: "mandatory",
        },
      ];
    },
  },
  {
    applies: (m) => m.manifest.security.pii || m.entities.some((e) => e.piiSuspect),
    controls: (m) => [
      {
        id: "DAT-03",
        domain: "data-protection",
        name: "PII handling",
        requirement: "PII inventory maintained; collection minimized; retention/deletion schedule defined; PII excluded from logs and telemetry.",
        rationale: m.manifest.security.pii
          ? "PII declared in architecture.yaml."
          : `PII-suspect entities discovered in ORM schema: ${m.entities.filter((e) => e.piiSuspect).map((e) => e.name).join(", ")}.`,
        frameworkRefs: ["NIST PT-2/PT-3", "GDPR Art. 5", "APP 11"],
        severity: "mandatory",
      },
    ],
  },
  {
    applies: (m) => m.manifest.security.sso || m.manifest.security.mfa || m.components.some((c) => c.id === "idp"),
    controls: (m) => [
      {
        id: "IDM-01",
        domain: "identity",
        name: "Federated identity & MFA",
        requirement: `Authentication delegated to the identity provider${m.manifest.security.mfa ? "; MFA enforced for all users" : ""}; no local password store.`,
        rationale: "Identity provider integration present and/or SSO/MFA declared in manifest.",
        frameworkRefs: ["NIST IA-2", "Essential Eight (MFA)"],
        severity: "mandatory",
      },
    ],
  },
  {
    applies: (m) => m.manifest.security.auditLogging,
    controls: () => [
      {
        id: "LOG-01",
        domain: "logging-monitoring",
        name: "Audit logging",
        requirement: "Authentication events, privileged actions and data-mutating API calls are logged with actor, action, timestamp; logs shipped to centralized, tamper-evident storage.",
        rationale: "Audit logging required by manifest.",
        frameworkRefs: ["NIST AU-2/AU-9", "Essential Eight"],
        severity: "mandatory",
      },
    ],
  },
  {
    applies: (m) => m.components.some((c) => c.zone === "external"),
    controls: (m) => [
      {
        id: "SUP-01",
        domain: "supply-chain",
        name: "Third-party service register",
        requirement: "Each external integration has an owner, a data-sharing assessment and credentials scoped to least privilege, rotated on schedule.",
        rationale: `External services in use: ${m.components.filter((c) => c.zone === "external").map((c) => c.name).join(", ")}.`,
        frameworkRefs: ["NIST SA-9", "SOC 2 vendor mgmt"],
        severity: "mandatory",
      },
      {
        id: "SUP-02",
        domain: "supply-chain",
        name: "Dependency and secret hygiene",
        requirement: "Lockfile-pinned dependencies with automated vulnerability scanning; secret scanning in CI; secrets only via the platform secret store (never in the repo).",
        rationale: "Standard for all Next.js builds with third-party SDKs.",
        frameworkRefs: ["Essential Eight (patching)", "NIST SI-2", "SLSA"],
        severity: "mandatory",
      },
    ],
  },
  {
    applies: () => true,
    controls: (m) => [
      {
        id: "GOV-01",
        domain: "governance",
        name: "Architecture review gate",
        requirement: "Changes to architecture.yaml, prisma schema, or route surface regenerate these artefacts in CI; a diff in generated artefacts requires architecture sign-off in the PR.",
        rationale: "Artefacts are generated at build time — the diff IS the review trigger.",
        frameworkRefs: ["NIST CM-3/CM-4"],
        severity: "mandatory",
      },
      {
        id: "GOV-02",
        domain: "governance",
        name: "Baseline alignment",
        requirement: `Controls assessed against the declared baseline: ${m.manifest.security.baseline}.`,
        rationale: `Baseline "${m.manifest.security.baseline}" declared in architecture.yaml.`,
        frameworkRefs: [m.manifest.security.baseline],
        severity: "mandatory",
      },
      ...(m.manifest.security.penTestRequired
        ? [{
            id: "GOV-03",
            domain: "governance" as const,
            name: "Penetration testing",
            requirement: "Independent penetration test before production go-live and after material architecture changes.",
            rationale: "Declared in architecture.yaml (security.penTestRequired).",
            frameworkRefs: ["NIST CA-8"],
            severity: "mandatory" as const,
          }]
        : []),
      ...(m.manifest.security.dataResidency
        ? [{
            id: "GOV-04",
            domain: "governance" as const,
            name: "Data residency",
            requirement: `All persistent data and backups remain in: ${m.manifest.security.dataResidency}. Hosting regions (${m.manifest.hosting.regions.join(", ") || "unset"}) must comply.`,
            rationale: "Residency requirement declared in architecture.yaml.",
            frameworkRefs: ["NIST SA-9(5)"],
            severity: "mandatory" as const,
          }]
        : []),
      ...m.manifest.security.additionalControls.map((text, i) => ({
        id: `CUS-${String(i + 1).padStart(2, "0")}`,
        domain: "governance" as const,
        name: "Custom control",
        requirement: text,
        rationale: "Declared in architecture.yaml (security.additionalControls).",
        frameworkRefs: [],
        severity: "mandatory" as const,
      })),
    ],
  },
];

export function deriveControls(model: ArchitectureModel): Control[] {
  const controls = RULES.filter((r) => r.applies(model)).flatMap((r) => r.controls(model));
  return controls.sort((a, b) => a.id.localeCompare(b.id));
}

export function generateControlsMarkdown(model: ArchitectureModel, controls: Control[]): string {
  const byDomain = new Map<string, Control[]>();
  for (const c of controls) {
    byDomain.set(c.domain, [...(byDomain.get(c.domain) ?? []), c]);
  }

  const sections = [...byDomain.entries()].map(([domain, list]) => {
    const rows = list
      .map(
        (c) =>
          `| ${c.id} | ${c.name} | ${c.severity} | ${c.requirement} | ${c.rationale} | ${c.frameworkRefs.join("; ")} |`,
      )
      .join("\n");
    return `## ${domain}\n\n| ID | Control | Severity | Requirement | Why it applies here | Framework refs |\n|---|---|---|---|---|---|\n${rows}\n`;
  });

  return [
    `# Security & Governance Controls — ${model.manifest.system.name}`,
    "",
    `> Generated by \`web-config-builder\` on ${model.generatedAt}. Baseline: **${model.manifest.security.baseline}**, data classification: **${model.manifest.system.dataClassification}**.`,
    "> Each control includes the architecture fact that triggered it, so the matrix stays explainable and auditable.",
    `> Model digest: \`sha256:${model.evidence.modelDigest}\``,
    "",
    `${controls.length} controls derived (${controls.filter((c) => c.severity === "mandatory").length} mandatory, ${controls.filter((c) => c.severity === "recommended").length} recommended).`,
    "",
    ...sections,
  ].join("\n");
}

/** OSCAL-inspired machine-readable export for GRC tooling. */
export function generateControlsJson(model: ArchitectureModel, controls: Control[]): string {
  return JSON.stringify(
    {
      "component-definition": {
        metadata: {
          title: `${model.manifest.system.name} — derived security controls`,
          version: "1",
          "generated-at": model.generatedAt,
          "model-digest": `sha256:${model.evidence.modelDigest}`,
          baseline: model.manifest.security.baseline,
          "data-classification": model.manifest.system.dataClassification,
        },
        components: [
          {
            uuid: "generated-web-app",
            type: "software",
            title: model.manifest.system.name,
            "control-implementations": controls.map((c) => ({
              "control-id": c.id,
              domain: c.domain,
              name: c.name,
              severity: c.severity,
              description: c.requirement,
              rationale: c.rationale,
              "framework-references": c.frameworkRefs,
            })),
          },
        ],
      },
    },
    null,
    2,
  );
}
