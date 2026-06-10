#!/usr/bin/env node
import { Command } from "commander";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parse as parseYaml, stringify as stringifyYaml } from "yaml";
import pc from "picocolors";
import * as p from "@clack/prompts";
import { ManifestSchema, DEFAULT_ZONES, type Manifest } from "./schema.js";
import { buildModel } from "./build.js";
import {
  generateLogicalDiagram,
  generateNetworkDiagram,
  generatePhysicalDiagram,
} from "./generate/diagrams.js";
import { generateDataflow } from "./generate/dataflow.js";
import {
  deriveControls,
  generateControlsJson,
  generateControlsMarkdown,
} from "./generate/controls.js";

const program = new Command();
program
  .name("web-config-builder")
  .description(
    "Generate architecture artefacts (logical/network/physical diagrams, dataflow, security controls) from code + architecture.yaml",
  )
  .version("0.1.0");

program
  .command("init")
  .description("Onboarding wizard: capture hosting, zoning and security requirements that cannot be derived from code")
  .option("-d, --dir <dir>", "project directory", ".")
  .action(async (opts) => {
    const projectDir = path.resolve(opts.dir);
    const manifestPath = path.join(projectDir, "architecture.yaml");

    p.intro(pc.bgCyan(pc.black(" web-config-builder — architecture onboarding ")));

    if (existsSync(manifestPath)) {
      const overwrite = await p.confirm({
        message: `architecture.yaml already exists in ${projectDir}. Overwrite?`,
        initialValue: false,
      });
      if (p.isCancel(overwrite) || !overwrite) {
        p.cancel("Keeping existing manifest.");
        return;
      }
    }

    const answers = await p.group(
      {
        name: () =>
          p.text({
            message: "System name",
            placeholder: path.basename(projectDir),
            defaultValue: path.basename(projectDir),
          }),
        description: () =>
          p.text({ message: "One-line description", defaultValue: "" }),
        owner: () =>
          p.text({ message: "Owning team", defaultValue: "unassigned" }),
        dataClassification: () =>
          p.select({
            message: "Highest data classification handled",
            options: [
              { value: "public", label: "Public" },
              { value: "internal", label: "Internal" },
              { value: "confidential", label: "Confidential" },
              { value: "restricted", label: "Restricted" },
            ],
            initialValue: "internal",
          }),
        provider: () =>
          p.select({
            message: "Hosting provider",
            options: [
              { value: "vercel", label: "Vercel" },
              { value: "aws", label: "AWS" },
              { value: "azure", label: "Azure" },
              { value: "gcp", label: "Google Cloud" },
              { value: "kubernetes", label: "Kubernetes" },
              { value: "docker", label: "Docker host" },
              { value: "onprem", label: "On-premises" },
            ],
          }),
        regions: () =>
          p.text({
            message: "Region(s), comma-separated",
            placeholder: "e.g. ap-southeast-2",
            defaultValue: "",
          }),
        cdn: () => p.confirm({ message: "Fronted by a CDN / edge network?", initialValue: true }),
        waf: () => p.confirm({ message: "WAF in front of public ingress?", initialValue: false }),
        zoning: () =>
          p.select({
            message: "Network zoning model",
            options: [
              {
                value: "standard",
                label: "Standard 3-zone (edge → app → data)",
                hint: "recommended default",
              },
              { value: "flat", label: "Flat (single zone — e.g. fully managed PaaS)" },
            ],
            initialValue: "standard",
          }),
        baseline: () =>
          p.select({
            message: "Security control baseline",
            options: [
              { value: "essential-eight", label: "ACSC Essential Eight" },
              { value: "nist-800-53-low", label: "NIST 800-53 (Low)" },
              { value: "nist-800-53-moderate", label: "NIST 800-53 (Moderate)" },
              { value: "nist-800-53-high", label: "NIST 800-53 (High)" },
              { value: "cis", label: "CIS Controls" },
              { value: "custom", label: "Custom / organisation-specific" },
            ],
            initialValue: "essential-eight",
          }),
        pii: () => p.confirm({ message: "Stores or processes PII?", initialValue: false }),
        sso: () => p.confirm({ message: "SSO / federated identity required?", initialValue: false }),
        mfa: () => p.confirm({ message: "MFA required for users?", initialValue: false }),
        penTestRequired: () =>
          p.confirm({ message: "Penetration test required before go-live?", initialValue: false }),
        dataResidency: () =>
          p.text({
            message: "Data residency constraint (blank if none)",
            placeholder: "e.g. Australia only",
            defaultValue: "",
          }),
      },
      {
        onCancel: () => {
          p.cancel("Onboarding cancelled.");
          process.exit(1);
        },
      },
    );

    const manifest: Manifest = ManifestSchema.parse({
      version: 1,
      system: {
        name: answers.name,
        description: answers.description,
        owner: answers.owner,
        dataClassification: answers.dataClassification,
      },
      hosting: {
        provider: answers.provider,
        regions: answers.regions
          ? answers.regions.split(",").map((r: string) => r.trim()).filter(Boolean)
          : [],
        cdn: answers.cdn,
        waf: answers.waf,
      },
      network: {
        zones:
          answers.zoning === "standard"
            ? DEFAULT_ZONES
            : [{ id: "app", name: "Application (managed PaaS)", trust: "trusted" }],
        placements: {},
        ingress: [],
      },
      integrations: [],
      security: {
        baseline: answers.baseline,
        pii: answers.pii,
        sso: answers.sso,
        mfa: answers.mfa,
        penTestRequired: answers.penTestRequired,
        ...(answers.dataResidency ? { dataResidency: answers.dataResidency } : {}),
      },
    } as unknown as Manifest);

    writeFileSync(manifestPath, manifestHeader() + stringifyYaml(manifest));
    p.note(manifestPath, "Manifest written");
    p.outro(
      `Next: add ${pc.cyan('"prebuild": "web-config-builder generate"')} to package.json scripts, then run ${pc.cyan("web-config-builder generate")}.`,
    );
  });

program
  .command("generate")
  .description("Scan the codebase, merge with architecture.yaml and write artefacts to docs/architecture/")
  .option("-d, --dir <dir>", "project directory", ".")
  .option("-o, --out <out>", "output directory (relative to project dir)", "docs/architecture")
  .option("--check", "fail (exit 1) if generated artefacts differ from what is on disk — for CI gates")
  .action(async (opts) => {
    const projectDir = path.resolve(opts.dir);
    const manifestPath = path.join(projectDir, "architecture.yaml");
    if (!existsSync(manifestPath)) {
      console.error(
        pc.red(`No architecture.yaml found in ${projectDir}. Run \`web-config-builder init\` first.`),
      );
      process.exit(1);
    }

    const parsed = ManifestSchema.safeParse(parseYaml(readFileSync(manifestPath, "utf8")));
    if (!parsed.success) {
      console.error(pc.red("architecture.yaml failed validation:"));
      for (const issue of parsed.error.issues) {
        console.error(pc.red(`  - ${issue.path.join(".")}: ${issue.message}`));
      }
      process.exit(1);
    }

    const model = await buildModel(projectDir, parsed.data);
    const controls = deriveControls(model);

    const artefacts: Record<string, string> = {
      "logical.md": generateLogicalDiagram(model),
      "network.md": generateNetworkDiagram(model),
      "physical.md": generatePhysicalDiagram(model),
      "dataflow.md": generateDataflow(model),
      "security-controls.md": generateControlsMarkdown(model, controls),
      "security-controls.json": generateControlsJson(model, controls),
      "architecture.model.json": JSON.stringify(model, null, 2),
    };

    const outDir = path.join(projectDir, opts.out);

    if (opts.check) {
      const stale = Object.entries(artefacts).filter(([file, content]) => {
        const target = path.join(outDir, file);
        if (!existsSync(target)) return true;
        return normalize(readFileSync(target, "utf8")) !== normalize(content);
      });
      if (stale.length) {
        console.error(
          pc.red(
            `Architecture artefacts are stale: ${stale.map(([f]) => f).join(", ")}. Run \`web-config-builder generate\` and commit the diff.`,
          ),
        );
        process.exit(1);
      }
      console.log(pc.green("Architecture artefacts are up to date."));
      return;
    }

    mkdirSync(outDir, { recursive: true });
    for (const [file, content] of Object.entries(artefacts)) {
      writeFileSync(path.join(outDir, file), content.endsWith("\n") ? content : content + "\n");
      console.log(pc.green(`  wrote ${path.relative(projectDir, path.join(outDir, file))}`));
    }
    console.log(
      pc.cyan(
        `\nGenerated ${Object.keys(artefacts).length} artefacts: ${model.components.length} components, ${model.connections.length} connections, ${model.routes.length} API routes, ${controls.length} controls.`,
      ),
    );
    console.log(
      pc.dim(
        `Model digest sha256:${model.evidence.modelDigest} over ${model.evidence.inputs.length} content-addressed input file(s)${model.evidence.gitCommit ? ` @ ${model.evidence.gitCommit.slice(0, 12)}${model.evidence.gitDirty ? " (dirty)" : ""}` : ""}.`,
      ),
    );
  });

/**
 * Strip volatile metadata before comparing in --check mode: timestamps and
 * the git binding (the committed artefacts were necessarily generated at an
 * earlier commit than the one CI checks out). The model digest is NOT
 * stripped — it only changes when the graph or its inputs change, which is
 * exactly what --check exists to catch.
 */
function normalize(content: string): string {
  return content
    .replace(/\d{4}-\d{2}-\d{2}T[\d:.]+Z/g, "<timestamp>")
    .replace(/"gitCommit": "[0-9a-f]{40}"/g, '"gitCommit": "<commit>"')
    .replace(/"gitDirty": (true|false|null)/g, '"gitDirty": "<dirty>"')
    .trimEnd();
}

function manifestHeader(): string {
  return [
    "# Architecture manifest — the declarative source for facts that cannot be",
    "# derived from code (hosting, zoning, classification, security requirements).",
    "# Everything else (routes, DB models, integrations, ports) is discovered by",
    "# `web-config-builder generate` at build time. Schema: src/schema.ts",
    "",
    "",
  ].join("\n");
}

program.parseAsync(process.argv);
