# web-config-builder

Generate architecture artefacts for web apps with persistent data — **logical, network and physical diagrams, a dataflow register and a security/governance controls matrix** — from what the code already declares, plus a small reviewable manifest for everything code cannot know.

Built for Next.js + Postgres today; designed around a neutral intermediate model so other frameworks, databases and integrations can be added without rewriting generators.

## The approach in one diagram

```mermaid
flowchart LR
    subgraph inputs["Inputs"]
        code["Code-declared facts<br/>(scanned, zero annotation)"]
        manifest["architecture.yaml<br/>(declared once via onboarding CLI)"]
    end
    subgraph engine["web-config-builder (prebuild)"]
        model["Normalized architecture model<br/>architecture.model.json"]
        rules["Controls rule engine"]
    end
    subgraph outputs["Generated artefacts (docs/architecture/)"]
        diagrams["logical.md / network.md / physical.md<br/>(Mermaid — renders in PRs)"]
        dfd["dataflow.md<br/>(DFD + trust boundaries + PII flags)"]
        controls["security-controls.md + .json<br/>(OSCAL-inspired, framework-mapped)"]
    end
    code --> model
    manifest --> model
    model --> diagrams
    model --> dfd
    model --> rules --> controls
```

Two principles drive the design:

1. **Scan what code already declares; ask only for what it can't.** Next.js's filesystem router *is* the API surface declaration. `schema.prisma` *is* the data model and datasource declaration. `.env.example` *is* the integration inventory (every external service needs credentials). `docker-compose.yml` / `Dockerfile` / package scripts *are* the port configs. None of this should be re-typed into a diagram tool.
2. **Generated artefacts are build outputs, gated like code.** `generate` runs as a `prebuild` step; `generate --check` runs in CI and fails when committed artefacts are stale. A diff under `docs/architecture/**` in a PR is the architecture-review trigger (pair with CODEOWNERS).

## Quick start

```bash
npm install
npm run build

# 1. Onboard a project: capture hosting, zoning, classification and security
#    requirements that cannot be derived from code (writes architecture.yaml)
npx web-config-builder init -d path/to/your-app

# 2. Generate artefacts (also wire this as "prebuild" in the app's package.json)
npx web-config-builder generate -d path/to/your-app

# 3. CI gate: fail if artefacts are stale
npx web-config-builder generate -d path/to/your-app --check
```

In the target app:

```json
{
  "scripts": {
    "prebuild": "web-config-builder generate",
    "build": "next build"
  }
}
```

## What gets generated

| Artefact | Contents | Audience |
|---|---|---|
| `logical.md` | C4-style container diagram, component inventory with provenance (manifest vs discovered), full API route table with auth status | Engineers, architects |
| `network.md` | Zone diagram with trust levels, **port/connection matrix** (protocol, port, encrypted, crosses-boundary) | Network/security teams — direct input for firewall rules and security groups |
| `physical.md` | Deployment view mapped to the declared hosting provider (e.g. CloudFront → ECS/Fargate → RDS for AWS) | Ops, infrastructure |
| `dataflow.md` | DFD with trust boundaries, flow register, ORM-derived entity list with PII flagging | Security, privacy, threat modelling |
| `security-controls.md` | Controls matrix derived by rules from architecture facts, each with a *why-it-applies* rationale and framework refs (NIST 800-53, Essential Eight, OWASP ASVS, CIS) | Governance, risk, audit |
| `security-controls.json` | The same controls in machine-readable, OSCAL-inspired shape | GRC tooling |
| `posture.md` / `posture.json` | Measured security posture: coverage metrics, policy findings, explainable 0–100 scores, keyed by model digest + commit | Security, leadership trend tracking |
| `gates.yaml` | **Declared gate baselines**: every gate (staleness, `POL-*` invariants, `DEV-*` deviations, posture), each rule's severity + escalation condition, the manifest knobs that tune it, and this system's effective values | Reviewers, auditors, new team members — read this first to know what the gates enforce |
| `architecture.model.json` | The full normalized model — also the **approved baseline** that `verify` diffs against | Future integrations (Backstage, Structurizr, CMDB, …) |

See [`examples/nextjs-postgres/docs/architecture/`](examples/nextjs-postgres/docs/architecture/) for real output generated from the example app.

Starting from scratch? [`docs/templates/physical-diagram.template.md`](docs/templates/physical-diagram.template.md) is an annotated template for the physical/deployment view — it makes the information a physical diagram requires explicit (mapped to `architecture.yaml` and discovered facts) so you can confirm you are collecting the right inputs before generating.

## What is scanned vs what is asked

| Fact | Source | How |
|---|---|---|
| API routes + methods + auth heuristic | `app/**/route.ts`, `pages/api/**` | Filesystem router conventions; export parsing |
| Data entities, datasource, PII suspects | `prisma/schema.prisma` | Declarative schema parsing (no Prisma dependency) |
| External integrations (db, cache, email, payments, idp, telemetry, queues, LLM APIs) | `.env.example` | Well-known credential key patterns |
| Port bindings | package scripts, `docker-compose.yml`, `Dockerfile EXPOSE` | Declaration parsing |
| Hosting provider, regions, CDN/WAF | `architecture.yaml` | Onboarding CLI (`init`) |
| Network zones, trust levels, placements, extra ingress | `architecture.yaml` | Onboarding CLI / hand-edit |
| Data classification, baseline, PII/SSO/MFA, residency, pen-test, custom controls | `architecture.yaml` | Onboarding CLI / hand-edit |

The manifest is validated with zod ([`src/schema.ts`](src/schema.ts)) so a typo in a trust level or baseline fails the build with a precise error, not a wrong diagram.

## Deterministic graph as evidence

The model is built to be **reproducible and attestable**, not just readable:

- **Content-addressed inputs.** Every file a scanner reads (manifest, route files, `schema.prisma`, env templates, compose/Dockerfile/package.json) is recorded with its SHA-256 in `architecture.model.json` under `evidence.inputs`.
- **Canonical digest.** The graph (zones, components, connections, routes, entities, dataflows) plus the input hashes are serialized canonically (sorted keys, sorted inputs, volatile fields like timestamps excluded) and hashed: `evidence.modelDigest`. Same inputs ⇒ same digest, on any machine, at any time.
- **Git binding.** The scanned project's commit (and dirty state) is recorded, so an artefact can assert "this topology was derived from exactly these file contents at commit X".
- **Digest stamped on every artefact.** Each generated document carries the digest in its header, tying diagrams, dataflow register and controls matrix back to one verifiable model.

This is the same content-hashing discipline build systems like Turborepo and Nx use for cache keys — applied to an architecture graph instead of a task graph. To upgrade it to formal evidence, have CI sign the digest as an [in-toto/SLSA provenance attestation](https://slsa.dev/spec/v1.0/provenance) (e.g. `cosign attest` on the model JSON) — the digest is already the subject you would attest.

> Note: Turborepo/Nx project graphs model *build-time package and task dependencies* (who depends on whom inside the monorepo). This model captures *runtime topology* (zones, ports, dataflows, external services). They are complementary: in a monorepo, the Turborepo/Nx graph is a useful additional scanner input for decomposing the app component into internal modules — see `docs/DESIGN.md`.

## Deviation detection and measurement

Design-time artefacts only stay trustworthy if deviation from them is caught and posture is measured. Two mechanisms:

**`verify` — the security gate.** Compares the freshly scanned graph against the *approved baseline* (the committed `architecture.model.json`, identified by digest) and evaluates built-in policy invariants:

```bash
web-config-builder verify -d path/to/app --fail-on high   # CI gate (default)
```

- **Policy invariants** (`POL-*`, evaluated on every run): untrusted zone must never reach the data zone directly (critical); no unencrypted connection across a trust boundary (critical); persistent stores must sit in a restricted zone (high); every route without an auth guard must be explicitly declared in `security.anonymousRoutes` (high); stale allowlist entries (low); PII present but undeclared (medium); sensitive classification without MFA (high).
- **Baseline deviations** (`DEV-*`, severity-classified diff): new/moved components, new connections (high when crossing a trust boundary), lost encryption (critical), port/protocol changes, new or auth-weakened routes, new PII entities, and downgrades of declared security requirements (MFA off, classification change — high).

Every finding carries subject, detail and remediation. Exit code is non-zero at or above `--fail-on`, so it works as a merge gate; re-approval is explicit: regenerate, review the artefact diff, commit — that updates the baseline digest. Example of a caught deviation (a developer adds an unauthenticated `/api/admin/export` route): `POL-04 high` + `DEV-ROUTE-ADDED medium` → PR fails.

**`gates.yaml` — the declared gate baselines.** A single declarative file, generated into `docs/architecture/`, that answers "what exactly do the gates enforce for this system?" without reading the verifier source. Per gate (artefact staleness, `POL-*` policy invariants, `DEV-*` baseline deviations, posture measurement) it declares: the command, whether it blocks the merge, the artefacts it covers, every rule with its baseline severity and escalation condition, the manifest knobs that tune the rule (`security.anonymousRoutes`, `system.dataClassification`, zone trust levels, …), this system's effective values for those knobs, the default `--fail-on` threshold, and the baseline re-approval procedure. Two properties make it trustworthy rather than merely descriptive:

- It is rendered from the **same rule catalog ([`src/gates.ts`](src/gates.ts)) the verifier executes** — `policy.ts`, `diff.ts` and `posture.ts` import their severities, escalations, penalties and score weights from it, so changing a severity changes the enforcement and the declaration in one reviewable diff.
- It is **itself a generated artefact**, so the staleness gate (`generate --check`) fails CI whenever the committed declaration no longer matches the enforced behaviour. A hand-maintained "what our gates do" page cannot make either guarantee.

**`posture.md` / `posture.json` — the measure.** Generated with every build: API auth coverage (authenticated + allowlisted vs unaccounted routes), connection encryption coverage, trust-boundary crossing count, PII entity count, external dependency count, and policy findings — rolled into explainable 0–100 scores (policy 50%, API auth 30%, encryption 20%). `posture.json` is keyed by model digest and git commit, so it can be collected per commit for trend dashboards.

## Governance model

- `security-controls.md` is the **baseline**: every control carries the architecture fact that triggered it, so the matrix is explainable to auditors and self-updates when the architecture changes (add a queue → queue controls appear).
- The CI workflow ([`.github/workflows/architecture.yml`](.github/workflows/architecture.yml)) runs two gates: `generate --check` (artefacts must match the code) and `verify` (policy invariants + deviation from the approved baseline).
- Add a CODEOWNERS rule for `docs/architecture/**` so any artefact diff requires architecture/security sign-off — the diff *is* the review request, and committing it is the explicit act of baseline re-approval.

## Future-proofing / extension points

Everything funnels through `architecture.model.json`. To extend:

- **New scanner** (e.g. Drizzle, Express routes, Terraform): add a module in `src/scan/` that contributes components/connections/entities to the model. Generators are untouched.
- **New artefact/renderer** (e.g. Structurizr DSL, LikeC4, D2, OpenAPI, full OSCAL): add an emitter in `src/generate/` that consumes the model. Scanners are untouched.
- **New controls**: add a rule in `src/generate/controls.ts` — a predicate over the model plus the controls it implies.
- **New gate rules / severity changes**: edit the declarative catalog in `src/gates.ts` — the verifier behaviour and the `gates.yaml` declaration update together.
- **Gate declaration upgrade paths**: per-repo severity overrides (a schema-validated `gates` section in `architecture.yaml` merged over the catalog defaults, mirroring how `security.anonymousRoutes` already declares accepted exposure); exporting the catalog as an [OSCAL profile](https://pages.nist.gov/OSCAL/) so GRC tooling consumes the gate baseline directly; or compiling the rules to [OPA/Rego bundles](https://www.openpolicyagent.org/) for organisations standardised on conftest-style policy engines.

## Prior art and patterns this adopts

| Pattern | Source | What we took |
|---|---|---|
| Diagrams-as-code, model-first (one model → many views) | [C4 model](https://c4model.com) / [Structurizr DSL](https://docs.structurizr.com/dsl), [LikeC4](https://likec4.dev) | Single normalized model; logical/network/physical are projections of it |
| Threat-model-as-code: YAML in → DFD + risk rules out | [Threagile](https://threagile.io), [OWASP pytm](https://owasp.org/www-project-pytm/) | Manifest + rule engine that derives risks/controls from declared architecture |
| Machine-readable controls for GRC | [NIST OSCAL](https://pages.nist.gov/OSCAL/) component definitions | Shape of `security-controls.json`; upgrade path to full OSCAL |
| Workload spec declaring runtime requirements | [Score](https://score.dev), [Open Application Model](https://oam.dev) | `architecture.yaml` scope: declare intent, not implementation |
| System metadata + docs-as-code portal | [Backstage](https://backstage.io) `catalog-info.yaml` + TechDocs | Owner/system metadata; artefacts as markdown that any portal can render |
| PR-native rendering | [Mermaid](https://mermaid.js.org) on GitHub/GitLab | Default output format — reviewable without a binary toolchain |
| API surface from code | [next-openapi-gen](https://github.com/tazo90/next-openapi-gen), zod-openapi | Route discovery from the filesystem router; OpenAPI emitter is a natural next artefact |
| ERD from ORM schema | [prisma-erd-generator](https://github.com/keonik/prisma-erd-generator) | Entity extraction from `schema.prisma` |
| Physical truth from IaC | `terraform graph`, [Inframap](https://github.com/cycloidio/inframap) | Planned scanner: reconcile declared physical view against IaC |

Design rationale and trade-offs: [`docs/DESIGN.md`](docs/DESIGN.md).

## Repository layout

```
src/
  cli.ts                 # init (onboarding wizard) + generate (+ --check)
  schema.ts              # architecture.yaml schema (zod)
  build.ts               # merges scans + manifest into the model
  model.ts               # normalized model types, trust-boundary computation
  evidence.ts            # input hashing, canonical digest, git binding
  gates.ts               # declarative gate/rule catalog — single source for severities,
                         #   thresholds, posture weights AND the gates.yaml artefact
  scan/                  # nextRoutes, prisma, env, ports
  generate/              # diagrams, dataflow, controls, posture, gates
  verify/                # policy invariants, baseline diff, findings
examples/nextjs-postgres # realistic example app + generated artefacts
.github/workflows        # CI staleness gate
```
