import fg from "fast-glob";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { DataEntity } from "../model.js";

export interface PrismaScanResult {
  datasourceProvider: string | null;
  entities: DataEntity[];
  /** Files read, for the evidence layer. */
  files: string[];
}

const PII_FIELD_HINTS = [
  "email",
  "phone",
  "address",
  "firstname",
  "lastname",
  "fullname",
  "dateofbirth",
  "ssn",
  "taxid",
  "passport",
  "licence",
  "license",
];

/** Hints that only count as PII when they are the whole field name. */
const PII_FIELD_EXACT = ["ip", "dob"];

function isPiiSuspect(field: string): boolean {
  const lower = field.toLowerCase();
  return (
    PII_FIELD_HINTS.some((hint) => lower.includes(hint)) ||
    PII_FIELD_EXACT.includes(lower)
  );
}

/**
 * Parse `schema.prisma` (no Prisma dependency needed — the schema is a
 * plain declarative file). Yields the datasource provider (postgresql,
 * mysql, ...) and the data entities with a PII heuristic per model, which
 * feeds both the dataflow diagram and the controls engine.
 */
export async function scanPrisma(projectDir: string): Promise<PrismaScanResult> {
  const files = await fg(["prisma/schema.prisma", "**/schema.prisma"], {
    cwd: projectDir,
    ignore: ["**/node_modules/**"],
  });
  if (files.length === 0) return { datasourceProvider: null, entities: [], files: [] };

  const source = readFileSync(path.join(projectDir, files[0]), "utf8");

  const providerMatch = source.match(
    /datasource\s+\w+\s*\{[^}]*provider\s*=\s*"([^"]+)"/s,
  );
  const datasourceProvider = providerMatch?.[1] ?? null;

  const entities: DataEntity[] = [];
  const modelRegex = /model\s+(\w+)\s*\{([^}]*)\}/gs;
  let match: RegExpExecArray | null;
  while ((match = modelRegex.exec(source)) !== null) {
    const [, name, body] = match;
    const fields = body
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith("//") && !l.startsWith("@@"))
      .map((l) => l.split(/\s+/)[0])
      .filter(Boolean);
    const piiSuspect = fields.some(isPiiSuspect);
    entities.push({ name, store: "db", fields, piiSuspect });
  }

  return { datasourceProvider, entities, files: [files[0]] };
}
