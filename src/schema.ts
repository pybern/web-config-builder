import { z } from "zod";

/**
 * The architecture manifest (`architecture.yaml`) is the declarative,
 * reviewable source of truth for everything that CANNOT be derived from
 * code: hosting, zoning, data classification and security requirements.
 *
 * Everything that CAN be derived from code (API routes, DB models,
 * integrations, ports) is discovered by the scanners and merged in at
 * generation time, so the manifest stays small and rarely changes.
 */

export const DataClassification = z.enum([
  "public",
  "internal",
  "confidential",
  "restricted",
]);
export type DataClassification = z.infer<typeof DataClassification>;

export const TrustLevel = z.enum(["untrusted", "dmz", "trusted", "restricted"]);
export type TrustLevel = z.infer<typeof TrustLevel>;

export const HostingProvider = z.enum([
  "vercel",
  "aws",
  "azure",
  "gcp",
  "docker",
  "kubernetes",
  "onprem",
]);
export type HostingProvider = z.infer<typeof HostingProvider>;

export const ControlBaseline = z.enum([
  "essential-eight",
  "nist-800-53-low",
  "nist-800-53-moderate",
  "nist-800-53-high",
  "cis",
  "custom",
]);
export type ControlBaseline = z.infer<typeof ControlBaseline>;

export const ZoneSchema = z.object({
  id: z.string(),
  name: z.string(),
  trust: TrustLevel,
  description: z.string().optional(),
  cidr: z.string().optional(),
});
export type Zone = z.infer<typeof ZoneSchema>;

export const IngressRuleSchema = z.object({
  name: z.string(),
  port: z.number().int(),
  protocol: z.enum(["https", "http", "tcp", "udp", "wss"]).default("https"),
  source: z.string().default("internet"),
  target: z.string().describe("component id receiving the traffic"),
});
export type IngressRule = z.infer<typeof IngressRuleSchema>;

export const IntegrationSchema = z.object({
  id: z.string(),
  name: z.string(),
  kind: z.enum([
    "database",
    "cache",
    "queue",
    "storage",
    "email",
    "auth",
    "payments",
    "analytics",
    "api",
    "other",
  ]),
  direction: z.enum(["outbound", "inbound", "both"]).default("outbound"),
  protocol: z.string().default("https"),
  port: z.number().int().optional(),
  zone: z.string().default("external"),
  dataExchanged: z.string().optional(),
  notes: z.string().optional(),
});
export type Integration = z.infer<typeof IntegrationSchema>;

export const SecurityRequirementsSchema = z.object({
  baseline: ControlBaseline.default("essential-eight"),
  sso: z.boolean().default(false),
  mfa: z.boolean().default(false),
  pii: z.boolean().default(false),
  phi: z.boolean().default(false),
  pci: z.boolean().default(false),
  encryptionAtRest: z.boolean().default(true),
  auditLogging: z.boolean().default(true),
  penTestRequired: z.boolean().default(false),
  dataResidency: z.string().optional(),
  additionalControls: z.array(z.string()).default([]),
  /**
   * Routes that are intentionally unauthenticated (health checks,
   * signature-verified webhooks, public content). Anything else without a
   * detectable auth guard is a policy finding.
   */
  anonymousRoutes: z.array(z.string()).default([]),
});
export type SecurityRequirements = z.infer<typeof SecurityRequirementsSchema>;

export const ManifestSchema = z.object({
  version: z.literal(1),
  system: z.object({
    name: z.string(),
    description: z.string().default(""),
    owner: z.string().default("unassigned"),
    repository: z.string().optional(),
    dataClassification: DataClassification.default("internal"),
  }),
  hosting: z.object({
    provider: HostingProvider,
    regions: z.array(z.string()).default([]),
    cdn: z.boolean().default(false),
    waf: z.boolean().default(false),
    environments: z.array(z.string()).default(["dev", "staging", "prod"]),
  }),
  network: z.object({
    zones: z.array(ZoneSchema),
    /** component id -> zone id. Discovered components default to sensible zones. */
    placements: z.record(z.string(), z.string()).default({}),
    ingress: z.array(IngressRuleSchema).default([]),
  }),
  integrations: z.array(IntegrationSchema).default([]),
  security: SecurityRequirementsSchema.prefault({}),
});
export type Manifest = z.infer<typeof ManifestSchema>;

/** Default zoning for a typical web app: edge -> app -> data. */
export const DEFAULT_ZONES: Zone[] = [
  {
    id: "edge",
    name: "Public Edge",
    trust: "dmz",
    description: "CDN / load balancer / WAF. Terminates TLS from the internet.",
  },
  {
    id: "app",
    name: "Application Zone",
    trust: "trusted",
    description: "Application runtime (SSR, API routes). No direct internet exposure.",
  },
  {
    id: "data",
    name: "Data Zone",
    trust: "restricted",
    description: "Persistent stores. Only reachable from the application zone.",
  },
];
