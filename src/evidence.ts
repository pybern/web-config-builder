import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

/**
 * Evidence layer: makes the generated graph reproducible and attestable.
 *
 * Determinism contract: the model digest is computed over a canonical
 * serialization (sorted keys, sorted inputs, volatile fields excluded) of
 * the graph plus the SHA-256 of every input file the scanners read. Same
 * inputs => same digest, regardless of when or where generation runs.
 * This is the same discipline Turborepo/Nx use for cache keys, applied to
 * an architecture graph instead of a task graph — and it is what lets the
 * artefacts serve as evidence: "this topology was derived from exactly
 * these file contents at this commit", which a CI job can attest/sign
 * (e.g. with an in-toto/SLSA provenance statement referencing the digest).
 */

export type InputRole = "manifest" | "route" | "schema" | "env" | "ports";

export interface EvidenceInput {
  /** Path relative to the project directory. */
  path: string;
  role: InputRole;
  sha256: string;
}

export interface Evidence {
  /** Every file whose contents influenced the graph, content-addressed. */
  inputs: EvidenceInput[];
  /** Git commit of the scanned project, when available. */
  gitCommit: string | null;
  /** Whether the working tree had uncommitted changes to the input files. */
  gitDirty: boolean | null;
  /** SHA-256 over the canonical graph + input hashes. */
  modelDigest: string;
}

export function hashInputs(
  projectDir: string,
  files: { path: string; role: InputRole }[],
): EvidenceInput[] {
  const seen = new Map<string, EvidenceInput>();
  for (const f of files) {
    const rel = f.path.split(path.sep).join("/");
    if (seen.has(rel)) continue;
    const sha256 = createHash("sha256")
      .update(readFileSync(path.join(projectDir, f.path)))
      .digest("hex");
    seen.set(rel, { path: rel, role: f.role, sha256 });
  }
  return [...seen.values()].sort((a, b) => a.path.localeCompare(b.path));
}

export function gitState(projectDir: string): { commit: string | null; dirty: boolean | null } {
  try {
    const commit = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: projectDir,
      stdio: ["ignore", "pipe", "ignore"],
    })
      .toString()
      .trim();
    const status = execFileSync("git", ["status", "--porcelain"], {
      cwd: projectDir,
      stdio: ["ignore", "pipe", "ignore"],
    })
      .toString()
      .trim();
    return { commit, dirty: status.length > 0 };
  } catch {
    return { commit: null, dirty: null };
  }
}

/**
 * Canonical JSON: object keys sorted recursively so serialization is
 * stable across engines and insertion orders (JCS-style, sufficient for
 * our all-JSON-primitive model).
 */
export function canonicalJson(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeys);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([k, v]) => [k, sortKeys(v)]),
    );
  }
  return value;
}

export function computeModelDigest(
  graph: Record<string, unknown>,
  inputs: EvidenceInput[],
): string {
  return createHash("sha256")
    .update(canonicalJson({ graph, inputs }))
    .digest("hex");
}
