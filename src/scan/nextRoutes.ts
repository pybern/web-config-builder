import fg from "fast-glob";
import { readFileSync } from "node:fs";
import path from "node:path";
import type { ApiRoute } from "../model.js";

const HTTP_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

const AUTH_HINTS = [
  "next-auth",
  "@clerk/",
  "@auth0/",
  "getServerSession",
  "auth()",
  "verifyToken",
  "requireAuth",
  "withAuth",
  "getToken",
  "supabase.auth",
];

/**
 * Discover API routes from the Next.js filesystem router (both the App
 * Router `app/**`/`route.ts` convention and the Pages Router `pages/api`).
 * The route tree IS the API surface declaration — no annotations needed.
 */
export async function scanNextRoutes(projectDir: string): Promise<ApiRoute[]> {
  const routes: ApiRoute[] = [];

  const appRouteFiles = await fg(
    ["app/**/route.{ts,tsx,js,mjs}", "src/app/**/route.{ts,tsx,js,mjs}"],
    { cwd: projectDir, dot: false },
  );
  for (const file of appRouteFiles) {
    const source = readFileSync(path.join(projectDir, file), "utf8");
    const methods = HTTP_METHODS.filter((m) =>
      new RegExp(
        `export\\s+(async\\s+)?(function\\s+${m}\\b|const\\s+${m}\\s*=)`,
      ).test(source),
    );
    routes.push({
      path: appFileToRoutePath(file),
      methods: methods.length ? methods : ["GET"],
      file,
      authenticated: detectAuth(source),
    });
  }

  const pagesApiFiles = await fg(
    ["pages/api/**/*.{ts,tsx,js,mjs}", "src/pages/api/**/*.{ts,tsx,js,mjs}"],
    { cwd: projectDir, dot: false },
  );
  for (const file of pagesApiFiles) {
    const source = readFileSync(path.join(projectDir, file), "utf8");
    routes.push({
      path: pagesFileToRoutePath(file),
      methods: inferPagesMethods(source),
      file,
      authenticated: detectAuth(source),
    });
  }

  return routes.sort((a, b) => a.path.localeCompare(b.path));
}

function detectAuth(source: string): boolean | "unknown" {
  if (AUTH_HINTS.some((h) => source.includes(h))) return true;
  return "unknown";
}

function appFileToRoutePath(file: string): string {
  let p = file.replace(/^src\//, "").replace(/^app/, "").replace(/\/route\.(ts|tsx|js|mjs)$/, "");
  p = p
    .split("/")
    .filter((seg) => !(seg.startsWith("(") && seg.endsWith(")"))) // route groups
    .join("/");
  p = p.replace(/\[\.\.\.(\w+)\]/g, "*$1").replace(/\[(\w+)\]/g, ":$1");
  return p === "" ? "/" : p;
}

function pagesFileToRoutePath(file: string): string {
  let p = file
    .replace(/^src\//, "")
    .replace(/^pages/, "")
    .replace(/\.(ts|tsx|js|mjs)$/, "")
    .replace(/\/index$/, "");
  p = p.replace(/\[\.\.\.(\w+)\]/g, "*$1").replace(/\[(\w+)\]/g, ":$1");
  return p === "" ? "/" : p;
}

function inferPagesMethods(source: string): string[] {
  const found = HTTP_METHODS.filter((m) =>
    new RegExp(`req\\.method\\s*===?\\s*["'\`]${m}["'\`]`).test(source),
  );
  return found.length ? found : ["GET", "POST"];
}
