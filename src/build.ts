import type { ArchitectureModel, Component, Connection, DataFlow } from "./model.js";
import { crossesTrustBoundary } from "./model.js";
import { computeModelDigest, gitState, hashInputs } from "./evidence.js";
import type { Integration, Manifest } from "./schema.js";
import { DEFAULT_ZONES } from "./schema.js";
import { scanEnv } from "./scan/env.js";
import { scanNextRoutes } from "./scan/nextRoutes.js";
import { scanPrisma } from "./scan/prisma.js";
import { scanPorts } from "./scan/ports.js";

const KIND_FOR_INTEGRATION: Record<Integration["kind"], Component["kind"]> = {
  database: "database",
  cache: "cache",
  queue: "queue",
  storage: "storage",
  email: "external",
  auth: "external",
  payments: "external",
  analytics: "external",
  api: "external",
  other: "external",
};

export async function buildModel(
  projectDir: string,
  manifest: Manifest,
  manifestFile = "architecture.yaml",
): Promise<ArchitectureModel> {
  const [routes, prisma, envScan, portScan] = await Promise.all([
    scanNextRoutes(projectDir),
    scanPrisma(projectDir),
    scanEnv(projectDir),
    scanPorts(projectDir),
  ]);
  const envIntegrations = envScan.integrations;
  const ports = portScan.bindings;

  const zones = manifest.network.zones.length ? manifest.network.zones : DEFAULT_ZONES;
  if (!zones.some((z) => z.id === "external")) {
    zones.push({
      id: "external",
      name: "External / Third Party",
      trust: "untrusted",
      description: "SaaS and third-party services outside our network perimeter.",
    });
  }
  if (!zones.some((z) => z.id === "internet")) {
    zones.unshift({ id: "internet", name: "Internet", trust: "untrusted" });
  }

  const placements = manifest.network.placements;
  const appPort = ports.find((p) => p.service === "app")?.port ?? 3000;

  const components: Component[] = [
    {
      id: "user",
      name: "End User (Browser)",
      kind: "browser",
      technology: "Web browser",
      zone: "internet",
      origin: "synthetic",
    },
  ];

  if (manifest.hosting.cdn || manifest.hosting.provider === "vercel") {
    components.push({
      id: "edge",
      name: manifest.hosting.waf ? "CDN + WAF" : "CDN / Edge",
      kind: manifest.hosting.waf ? "waf" : "cdn",
      technology: edgeTechnology(manifest),
      zone: placements["edge"] ?? "edge",
      origin: "manifest",
    });
  }

  components.push({
    id: "app",
    name: `${manifest.system.name} (Next.js)`,
    kind: "app",
    technology: "Next.js — SSR, RSC and API routes",
    zone: placements["app"] ?? "app",
    description: `${routes.length} API route(s) discovered`,
    origin: "discovered",
  });

  // Merge integrations: manifest-declared wins over env-discovered with same id.
  const declaredIds = new Set(manifest.integrations.map((i) => i.id));
  const integrations = [
    ...manifest.integrations,
    ...envIntegrations.filter((i) => !declaredIds.has(i.id)),
  ];

  // Ensure a database exists if prisma found one but env scan didn't.
  if (prisma.datasourceProvider && !integrations.some((i) => i.kind === "database")) {
    integrations.push({
      id: "db",
      name: prisma.datasourceProvider,
      kind: "database",
      direction: "outbound",
      protocol: "tcp",
      port: prisma.datasourceProvider === "postgresql" ? 5432 : undefined,
      zone: "data",
    });
  }

  for (const integration of integrations) {
    components.push({
      id: integration.id,
      name: prettyIntegrationName(integration, prisma.datasourceProvider),
      kind: KIND_FOR_INTEGRATION[integration.kind],
      technology: integration.kind,
      zone: placements[integration.id] ?? integration.zone,
      description: integration.notes,
      origin: declaredIds.has(integration.id) ? "manifest" : "discovered",
    });
  }

  const connections: Connection[] = [];
  const entry = components.some((c) => c.id === "edge") ? "edge" : "app";
  connections.push({
    from: "user",
    to: entry,
    protocol: "https",
    port: 443,
    description: "Page loads + API calls (TLS 1.2+)",
    encrypted: true,
  });
  if (entry === "edge") {
    connections.push({
      from: "edge",
      to: "app",
      protocol: "https",
      port: appPort,
      description: "Proxied origin traffic",
      encrypted: true,
    });
  }
  for (const integration of integrations) {
    const encrypted = ["https", "wss", "tls"].includes(integration.protocol) ||
      integration.kind === "database"; // assume TLS-enforced DB conn; controls engine asserts it
    if (integration.direction === "outbound" || integration.direction === "both") {
      connections.push({
        from: "app",
        to: integration.id,
        protocol: integration.protocol,
        port: integration.port,
        description: integration.dataExchanged ?? defaultExchange(integration),
        encrypted,
      });
    }
    if (integration.direction === "inbound" || integration.direction === "both") {
      connections.push({
        from: integration.id,
        to: entry,
        protocol: "https",
        port: 443,
        description: "Webhooks / callbacks",
        encrypted: true,
      });
    }
  }
  for (const rule of manifest.network.ingress) {
    if (!connections.some((c) => c.from === "user" && c.to === rule.target && c.port === rule.port)) {
      connections.push({
        from: "user",
        to: rule.target,
        protocol: rule.protocol,
        port: rule.port,
        description: rule.name,
        encrypted: ["https", "wss"].includes(rule.protocol),
      });
    }
  }

  const partialModel = { zones, components };
  for (const conn of connections) {
    conn.crossesBoundary = crossesTrustBoundary(partialModel, conn.from, conn.to);
  }

  const entities = prisma.entities;
  const dataFlows: DataFlow[] = [];
  let flowSeq = 1;
  dataFlows.push({
    id: `DF-${flowSeq++}`,
    from: "user",
    to: "app",
    description: "User requests: page loads, form submissions, API calls",
    data: routes.some((r) => r.authenticated === true)
      ? "Credentials/session tokens, user-submitted content"
      : "User-submitted content",
    crossesBoundary: true,
  });
  if (integrations.some((i) => i.kind === "database")) {
    const pii = entities.filter((e) => e.piiSuspect).map((e) => e.name);
    dataFlows.push({
      id: `DF-${flowSeq++}`,
      from: "app",
      to: "db",
      description: "Reads/writes of application data via ORM",
      data: pii.length
        ? `Application records incl. PII-suspect entities: ${pii.join(", ")}`
        : "Application records",
      crossesBoundary: crossesTrustBoundary(partialModel, "app", "db"),
    });
  }
  for (const integration of integrations.filter((i) => i.kind !== "database")) {
    dataFlows.push({
      id: `DF-${flowSeq++}`,
      from: integration.direction === "inbound" ? integration.id : "app",
      to: integration.direction === "inbound" ? "app" : integration.id,
      description: integration.dataExchanged ?? defaultExchange(integration),
      data: integration.dataExchanged ?? defaultExchange(integration),
      crossesBoundary: crossesTrustBoundary(
        partialModel,
        integration.direction === "inbound" ? integration.id : "app",
        integration.direction === "inbound" ? "app" : integration.id,
      ),
    });
  }

  // Evidence: content-address every input the graph was derived from and
  // digest the canonical graph. generatedAt is deliberately excluded so
  // two runs over identical inputs yield an identical digest.
  const inputs = hashInputs(projectDir, [
    { path: manifestFile, role: "manifest" as const },
    ...routes.map((r) => ({ path: r.file, role: "route" as const })),
    ...prisma.files.map((f) => ({ path: f, role: "schema" as const })),
    ...envScan.files.map((f) => ({ path: f, role: "env" as const })),
    ...portScan.files.map((f) => ({ path: f, role: "ports" as const })),
  ]);
  const { commit, dirty } = gitState(projectDir);
  const modelDigest = computeModelDigest(
    { manifest, zones, components, connections, routes, entities, dataFlows },
    inputs,
  );

  return {
    generatedAt: new Date().toISOString(),
    manifest,
    zones,
    components,
    connections,
    routes,
    entities,
    dataFlows,
    evidence: { inputs, gitCommit: commit, gitDirty: dirty, modelDigest },
  };
}

function edgeTechnology(manifest: Manifest): string {
  switch (manifest.hosting.provider) {
    case "vercel":
      return "Vercel Edge Network";
    case "aws":
      return manifest.hosting.waf ? "CloudFront + AWS WAF" : "CloudFront";
    case "azure":
      return "Azure Front Door";
    case "gcp":
      return "Cloud CDN + Cloud Armor";
    default:
      return "Reverse proxy / CDN";
  }
}

function prettyIntegrationName(
  integration: Integration,
  dbProvider: string | null,
): string {
  if (integration.kind === "database" && dbProvider === "postgresql") return "PostgreSQL";
  return integration.name;
}

function defaultExchange(integration: Integration): string {
  switch (integration.kind) {
    case "database":
      return "SQL over TLS via ORM (parameterized queries)";
    case "cache":
      return "Session/cache data";
    case "email":
      return "Transactional email (recipient addresses, content)";
    case "auth":
      return "OIDC/OAuth flows, identity claims";
    case "payments":
      return "Payment intents, webhook events (no raw card data)";
    case "analytics":
      return "Telemetry, error traces";
    case "storage":
      return "User-uploaded files";
    case "queue":
      return "Background job payloads";
    default:
      return "API requests/responses";
  }
}
