<!--
TEMPLATE — Physical / Deployment Architecture
=============================================
This is a starting example for the physical (deployment) view. It mirrors the
structure that `web-config-builder generate` emits for `physical.md`
(see `src/generate/diagrams.ts` → `generatePhysicalDiagram`), and exists to make
the *information a physical diagram requires* explicit, so a team can confirm
they are collecting the right inputs before (or instead of) generating one.

How to use:
  1. Fill in every `<placeholder>` below, or tick the Required information
     checklist to confirm each input has a home in `architecture.yaml`
     (manifest) or is discoverable from the code.
  2. Replace the skeleton Mermaid block with your real topology.
  3. In a generated project this file is produced automatically — treat this
     template as the contract for what that output must contain, not as a
     hand-maintained artefact.

Legend for the "Source" column:
  - manifest   → declared in architecture.yaml (cannot be derived from code)
  - discovered → scanned from the codebase at generate time
  - computed   → derived in the model from the above
-->

# Physical / Deployment Architecture — &lt;System Name&gt;

> Deployment view for **&lt;Hosting Provider&gt;** across environments: &lt;env-1&gt;, &lt;env-2&gt;, &lt;env-3&gt;.

## Required information

Everything the physical diagram is built from. If a row has no answer, the
diagram is incomplete — capture it in `architecture.yaml` or fix the scanner
input before relying on the output.

### 1. Hosting target (manifest — `hosting`)

| Input | Manifest field | Example | Collected? |
|---|---|---|---|
| Hosting provider | `hosting.provider` | `aws` (vercel \| aws \| azure \| gcp \| docker \| kubernetes \| onprem) | [ ] |
| Region(s) | `hosting.regions` | `ap-southeast-2` | [ ] |
| Environments | `hosting.environments` | `dev, staging, prod` | [ ] |
| Fronted by CDN / edge | `hosting.cdn` | `true` | [ ] |
| WAF on public ingress | `hosting.waf` | `true` | [ ] |

### 2. Network zones (manifest — `network.zones`)

Each zone becomes a subgraph in the cloud boundary. Trust level is not drawn on
the physical view but is required by the model and the network/dataflow views.

| Input | Manifest field | Example | Collected? |
|---|---|---|---|
| Zone id | `network.zones[].id` | `app` | [ ] |
| Zone name | `network.zones[].name` | `Application Zone` | [ ] |
| Trust level | `network.zones[].trust` | `trusted` (untrusted \| dmz \| trusted \| restricted) | [ ] |
| CIDR (shown on subgraph) | `network.zones[].cidr` | `10.0.1.0/24` | [ ] |

### 3. Components & their placement (manifest + discovered)

Browsers and components in the `external` zone are split out (see sections 4–5);
everything else is an infrastructure node mapped to a concrete deployment unit.

| Input | Source | Example | Collected? |
|---|---|---|---|
| Component id / name | manifest or discovered | `app` / `Orders API (Next.js)` | [ ] |
| Component kind | manifest or discovered | `app`, `database`, `cache`, `queue`, `storage`, `cdn`, `waf`, `loadbalancer` | [ ] |
| Technology | manifest or discovered | `PostgreSQL` | [ ] |
| Zone placement | manifest (`network.placements`) / computed | `data` | [ ] |
| Deployment unit | computed (`kind` × `hosting.provider`) | `RDS / Aurora PostgreSQL (Multi-AZ)` | [ ] |

### 4. External / third-party SaaS (manifest — `integrations`)

| Input | Manifest field | Example | Collected? |
|---|---|---|---|
| Integration name | `integrations[].name` | `Stripe` | [ ] |
| Kind | `integrations[].kind` | `payments` | [ ] |
| Placed in external zone | `integrations[].zone` (default `external`) | `external` | [ ] |

### 5. Connections / deployment edges (manifest + discovered + computed)

| Input | Source | Example | Collected? |
|---|---|---|---|
| From → To | manifest + discovered | `app → db` | [ ] |
| Protocol | manifest + discovered | `tcp` | [ ] |
| Port | manifest + discovered | `5432` | [ ] |
| Entry point from end user | computed (`from == "user"`) | `user → edge (https:443)` | [ ] |

## Diagram skeleton

Replace the placeholders with the real topology. Structure (top-level cloud
boundary → one subgraph per zone → a separate third-party boundary → edges)
matches the generated output.

```mermaid
flowchart TB
    user(["End user"])
    subgraph cloud["<Provider> — <region>"]
        subgraph phys_edge["Public Edge"]
            edge["<CDN / WAF deployment unit>"]
        end
        subgraph phys_app["Application Zone (<app-cidr>)"]
            app["<App component> — <deployment unit>"]
        end
        subgraph phys_data["Data Zone (<data-cidr>)"]
            db["<Datastore> — <deployment unit>"]
        end
    end
    subgraph thirdparty["Third-party SaaS"]
        payments{{"<Payments provider>"}}
        idp{{"<Identity provider>"}}
    end
    user -->|"https:443"| edge
    edge -->|"https:<app-port>"| app
    app -->|"tcp:<db-port>"| db
    app -->|"https:443"| payments
    app -->|"https:443"| idp
```

## Deployment units

One row per infrastructure component (excludes the browser and third-party SaaS),
mapping the logical component to the concrete unit it runs as on the chosen
provider.

| Component | Deployment unit |
|---|---|
| &lt;CDN / WAF&gt; | &lt;e.g. CloudFront + AWS WAF&gt; |
| &lt;App component&gt; | &lt;e.g. ECS Fargate service / Lambda (OpenNext)&gt; |
| &lt;Datastore&gt; | &lt;e.g. RDS / Aurora PostgreSQL (Multi-AZ)&gt; |

## Completeness checklist

A physical diagram is considered complete when:

- [ ] The hosting provider, region(s) and environments are stated in the intro line.
- [ ] Every infrastructure component sits inside exactly one zone subgraph.
- [ ] Every zone with members is drawn (empty zones are omitted).
- [ ] Each non-browser, non-external component has a resolved deployment unit.
- [ ] All third-party integrations appear in the `Third-party SaaS` boundary.
- [ ] The end-user entry point and all inter-component connections (protocol + port) are drawn.
- [ ] The `Deployment units` table lists every infrastructure component.
