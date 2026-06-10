# Example: ACME Orders (Next.js + Postgres)

A realistic target app for `web-config-builder`: App Router API routes (incl. an
anonymous health check and a Stripe webhook), a Prisma/PostgreSQL schema with
PII, `.env.example`-declared integrations (next-auth, Stripe, Resend, Sentry)
and docker-compose/Dockerfile port declarations.

- Inputs the scanners read: `app/`, `prisma/schema.prisma`, `.env.example`,
  `docker-compose.yml`, `Dockerfile`, `package.json`
- Declared decisions: [`architecture.yaml`](architecture.yaml)
- Generated output (committed so you can read it without running anything):
  [`docs/architecture/`](docs/architecture/)

Regenerate from the repo root:

```bash
npm run example:generate   # write artefacts
npm run example:check      # CI staleness gate
```

Note: this example only contains the files the scanners read — it is not a
runnable Next.js app (no node_modules, no pages/components).
