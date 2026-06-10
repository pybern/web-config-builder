import type { Evidence } from "./evidence.js";
import type { Manifest, TrustLevel, Zone } from "./schema.js";

/**
 * The normalized architecture model: the single merged view of
 * manifest-declared facts and code-discovered facts. Every generator
 * (diagrams, dataflow, controls) consumes ONLY this model, which is also
 * emitted as `architecture.model.json` so future tooling (Backstage,
 * Structurizr, Threagile, OSCAL exporters, CMDB sync, ...) can integrate
 * without re-scanning the codebase.
 */

export interface Component {
  id: string;
  name: string;
  kind:
    | "browser"
    | "cdn"
    | "waf"
    | "loadbalancer"
    | "app"
    | "database"
    | "cache"
    | "queue"
    | "storage"
    | "external";
  technology: string;
  zone: string;
  description?: string;
  /** Source of the fact: declared in manifest or discovered from code. */
  origin: "manifest" | "discovered" | "synthetic";
}

export interface Connection {
  from: string;
  to: string;
  protocol: string;
  port?: number;
  description?: string;
  /** Whether the connection crosses a trust boundary (computed). */
  crossesBoundary?: boolean;
  encrypted: boolean;
}

export interface ApiRoute {
  path: string;
  methods: string[];
  file: string;
  authenticated: boolean | "unknown";
  description?: string;
}

export interface DataEntity {
  name: string;
  store: string;
  fields: string[];
  piiSuspect: boolean;
}

export interface DataFlow {
  id: string;
  from: string;
  to: string;
  description: string;
  data: string;
  crossesBoundary: boolean;
}

export interface ArchitectureModel {
  /** Volatile metadata — excluded from the evidence digest. */
  generatedAt: string;
  manifest: Manifest;
  zones: Zone[];
  components: Component[];
  connections: Connection[];
  routes: ApiRoute[];
  entities: DataEntity[];
  dataFlows: DataFlow[];
  /**
   * Reproducibility evidence: content-addressed inputs, git binding and
   * the canonical digest of the graph. Same inputs => same digest.
   */
  evidence: Evidence;
}

const TRUST_RANK: Record<TrustLevel, number> = {
  untrusted: 0,
  dmz: 1,
  trusted: 2,
  restricted: 3,
};

export function zoneOf(model: Pick<ArchitectureModel, "zones">, zoneId: string): Zone {
  const zone = model.zones.find((z) => z.id === zoneId);
  if (zone) return zone;
  return { id: zoneId, name: zoneId, trust: "untrusted" };
}

export function crossesTrustBoundary(
  model: Pick<ArchitectureModel, "zones" | "components">,
  fromId: string,
  toId: string,
): boolean {
  const from = model.components.find((c) => c.id === fromId);
  const to = model.components.find((c) => c.id === toId);
  if (!from || !to) return false;
  if (from.zone === to.zone) return false;
  return (
    TRUST_RANK[zoneOf(model, from.zone).trust] !==
    TRUST_RANK[zoneOf(model, to.zone).trust]
  );
}
