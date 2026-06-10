import fg from "fast-glob";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { Integration } from "../schema.js";

/**
 * Infer integrations from environment variable declarations
 * (`.env.example` and friends). Env keys are a surprisingly reliable,
 * code-declared inventory of external connections: every SaaS/database/
 * queue integration needs credentials, and credentials live in env vars.
 */

interface EnvRule {
  pattern: RegExp;
  integration: Omit<Integration, "id"> & { id?: string };
}

const RULES: EnvRule[] = [
  {
    pattern: /^(DATABASE_URL|POSTGRES_|PG)/,
    integration: { id: "db", name: "PostgreSQL", kind: "database", direction: "outbound", protocol: "tcp", port: 5432, zone: "data" },
  },
  {
    pattern: /^(REDIS_|UPSTASH_REDIS)/,
    integration: { id: "redis", name: "Redis", kind: "cache", direction: "outbound", protocol: "tcp", port: 6379, zone: "data" },
  },
  {
    pattern: /^(SMTP_|RESEND_|SENDGRID_|POSTMARK_|SES_)/,
    integration: { id: "email", name: "Email provider", kind: "email", direction: "outbound", protocol: "https", port: 443, zone: "external" },
  },
  {
    pattern: /^(S3_|AWS_S3|R2_|BLOB_|STORAGE_)/,
    integration: { id: "objectstore", name: "Object storage", kind: "storage", direction: "outbound", protocol: "https", port: 443, zone: "external" },
  },
  {
    pattern: /^(STRIPE_|PAYPAL_|SQUARE_)/,
    integration: { id: "payments", name: "Payments provider", kind: "payments", direction: "both", protocol: "https", port: 443, zone: "external", notes: "Inbound webhooks + outbound API calls" },
  },
  {
    pattern: /^(NEXTAUTH_|AUTH0_|CLERK_|SUPABASE_AUTH|OKTA_)/,
    integration: { id: "idp", name: "Identity provider", kind: "auth", direction: "both", protocol: "https", port: 443, zone: "external" },
  },
  {
    pattern: /^(SENTRY_|DATADOG_|NEW_RELIC_|POSTHOG_|AMPLITUDE_|GA_|ANALYTICS_)/,
    integration: { id: "telemetry", name: "Telemetry / analytics", kind: "analytics", direction: "outbound", protocol: "https", port: 443, zone: "external" },
  },
  {
    pattern: /^(KAFKA_|SQS_|RABBITMQ_|AMQP_|NATS_|QSTASH_)/,
    integration: { id: "queue", name: "Message queue", kind: "queue", direction: "both", protocol: "tcp", zone: "data" },
  },
  {
    pattern: /^(OPENAI_|ANTHROPIC_)/,
    integration: { id: "llm", name: "LLM API", kind: "api", direction: "outbound", protocol: "https", port: 443, zone: "external" },
  },
];

export interface EnvScanResult {
  integrations: Integration[];
  /** Files read, for the evidence layer. */
  files: string[];
}

export async function scanEnv(projectDir: string): Promise<EnvScanResult> {
  const files = await fg([".env.example", ".env.sample", ".env.template", ".env.local.example"], {
    cwd: projectDir,
    dot: true,
  });
  files.sort();

  const keys = new Set<string>();
  for (const file of files) {
    const lines = readFileSync(path.join(projectDir, file), "utf8").split("\n");
    for (const line of lines) {
      const m = line.match(/^\s*([A-Z][A-Z0-9_]*)\s*=/);
      if (m) keys.add(m[1]);
    }
  }

  const found = new Map<string, Integration>();
  for (const key of [...keys].sort()) {
    for (const rule of RULES) {
      if (rule.pattern.test(key)) {
        const id = rule.integration.id ?? key.toLowerCase();
        if (!found.has(id)) {
          found.set(id, { ...rule.integration, id } as Integration);
        }
      }
    }
  }
  return {
    integrations: [...found.values()].sort((a, b) => a.id.localeCompare(b.id)),
    files,
  };
}
