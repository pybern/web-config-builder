import fg from "fast-glob";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { parse as parseYaml } from "yaml";

export interface PortBinding {
  service: string;
  port: number;
  source: "package.json" | "docker-compose" | "dockerfile" | "default";
}

export interface PortScanResult {
  bindings: PortBinding[];
  /** Files read, for the evidence layer. */
  files: string[];
}

/**
 * Discover port bindings from the places they are declared in code:
 * package.json scripts (`next dev -p`, `PORT=`), docker-compose `ports`,
 * and Dockerfile `EXPOSE`. Falls back to the Next.js default (3000).
 */
export async function scanPorts(projectDir: string): Promise<PortScanResult> {
  const bindings: PortBinding[] = [];
  const readFiles: string[] = [];

  const pkgPath = path.join(projectDir, "package.json");
  if (existsSync(pkgPath)) {
    readFiles.push("package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
    const scripts: Record<string, string> = pkg.scripts ?? {};
    for (const script of Object.values(scripts)) {
      const portFlag = script.match(/(?:-p|--port)[ =](\d{2,5})/);
      const portEnv = script.match(/\bPORT=(\d{2,5})/);
      const port = portFlag?.[1] ?? portEnv?.[1];
      if (port) bindings.push({ service: "app", port: Number(port), source: "package.json" });
    }
  }

  const composeFiles = await fg(["docker-compose.{yml,yaml}", "compose.{yml,yaml}"], {
    cwd: projectDir,
  });
  composeFiles.sort();
  for (const file of composeFiles) {
    readFiles.push(file);
    const doc = parseYaml(readFileSync(path.join(projectDir, file), "utf8"));
    for (const [name, svc] of Object.entries<any>(doc?.services ?? {})) {
      for (const mapping of svc?.ports ?? []) {
        const str = String(mapping);
        const containerPort = str.includes(":") ? str.split(":").pop()! : str;
        const port = Number(containerPort.replace(/\/\w+$/, ""));
        if (!Number.isNaN(port)) bindings.push({ service: name, port, source: "docker-compose" });
      }
    }
  }

  const dockerfiles = await fg(["Dockerfile", "Dockerfile.*"], { cwd: projectDir });
  dockerfiles.sort();
  for (const file of dockerfiles) {
    readFiles.push(file);
    const lines = readFileSync(path.join(projectDir, file), "utf8").split("\n");
    for (const line of lines) {
      const m = line.match(/^\s*EXPOSE\s+(\d{2,5})/i);
      if (m) bindings.push({ service: "app", port: Number(m[1]), source: "dockerfile" });
    }
  }

  if (!bindings.some((b) => b.service === "app")) {
    bindings.push({ service: "app", port: 3000, source: "default" });
  }
  return { bindings, files: readFiles };
}
