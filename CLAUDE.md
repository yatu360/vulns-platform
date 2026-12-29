# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Vulnerability Intelligence Platform MVP, a monorepo:

- `backend/`: FastAPI (Python 3.12+), health endpoint, database schema, and scheduled import of CVEs (NVD), EPSS scores and CISA KEV flags so far
- `frontend/`: React (TypeScript) with Vite, app shell only so far
- Database: PostgreSQL via `DATABASE_URL`: Neon when hosted, `compose.yaml` locally
- CI: GitHub Actions (`.github/workflows/ci.yml`) lints, tests and builds both apps on every push and pull request

Work is tracked in Linear under the `VIP` prefix. Keep changes scoped to the ticket, and report missing prerequisites rather than expanding scope.

## Backend commands

Run from `backend/`:

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'   # install
.venv/bin/uvicorn app.main:app --reload                      # run on :8000
.venv/bin/ruff check                                         # lint
.venv/bin/pytest                                             # all tests
.venv/bin/pytest tests/test_health.py::test_health_returns_ok  # one test
docker compose up -d --wait                                  # local database
.venv/bin/alembic upgrade head                               # apply migrations
.venv/bin/alembic revision --autogenerate -m "message"       # new migration
TEST_DATABASE_URL=postgresql://vulns:vulns@localhost:5432/vulns .venv/bin/pytest  # include database tests
```

Without `TEST_DATABASE_URL` the database tests are skipped, so a plain `pytest` pass doesn't cover them. CI sets it. No formatter is configured.

## Backend architecture

- `app/main.py` builds the app through `create_app(settings)`. Tests pass their own `Settings(_env_file=None)` so a developer's `.env` can't affect them.
- `app/config.py` reads environment variables first, then `.env.local`, then `.env`, both at the repo root (not in `backend/`).
- Startup must not depend on external services such as the database, so `/health` works without them.
- `app/db.py` holds the declarative `Base` and `create_db_engine(settings)`, which switches plain `postgresql://` URLs to the psycopg 3 driver. No API route uses the database yet.
- `app/nvd.py` yields raw NVD `cve` objects and must stay free of mapping and database code. It splits ranges into NVD's 120-day maximum, spaces requests to the rate limit and retries temporary failures. Results can contain duplicates. Tests use `httpx2.MockTransport` and a fake clock, never the live API.
- `app/normalise.py` is a pure mapping from NVD records to `NormalisedCve`, whose fields must match the `Cve` columns (a test enforces this). Rejected CVEs are kept with `vuln_status` "Rejected", so queries that list vulnerabilities must exclude them. The mapping rules are in `backend/README.md`.
- `app/store.py` upserts `NormalisedCve` records inside the caller's transaction. It writes only the `NormalisedCve` fields, so columns filled from other sources (such as EPSS or KEV) must not be added to `NormalisedCve`, or NVD imports would overwrite them.
- `app/ingest.py` ties these together (`python -m app.ingest`). `ingestion_state.watermark` means everything up to that time is saved, so it must never move past a failed or skipped window. `.github/workflows/ingest.yml` runs it every 6 hours against the Neon `dev` branch, without applying migrations: migrate `dev` before pushing code that needs a new schema.
- EPSS and CISA KEV publish their whole dataset as one file. `app/feeds.py` holds what they share: download with retries, the import lock and date check, and the CLI wrapper. `app/epss.py` and `app/kev.py` parse strictly (one bad entry rejects the file), and `app/ingest_epss.py` and `app/ingest_kev.py` apply the result to every stored CVE in one transaction. They run after NVD in the same workflow.
- Null EPSS columns mean unknown, so never show or sort them as 0. `known_exploited` has three states: null means not checked yet, which must not be shown as "not exploited".
- `app/risk.py` is the pure 0–100 risk score and remediation priority (not the same as CVSS severity, so label them differently), specified in `docs/risk-scoring.md`. The tests read the examples table in that page. Changing the formula means updating `FORMULA_VERSION`, the page and its examples together. Nothing stores or serves the score yet.
- Database tests use the `engine` (empty) or `migrated_engine` fixture from `tests/conftest.py`.
- Alembic takes its URL from `Settings`, not `alembic.ini`. New model modules must be imported in `migrations/env.py` for autogenerate to see them. A test fails if models and migrations differ.

## Frontend commands

Run from `frontend/`:

```sh
npm ci                           # install
npm run dev                      # run on :5173
npm run lint                     # Oxlint (typescript-eslint doesn't support TypeScript 7)
npm test                         # all tests (Vitest)
npm test -- src/App.test.tsx     # one file; add -t "name" for one test
npm run build                    # type check and production build
```

## Frontend architecture

- `src/config.ts` is the only place that reads `import.meta.env`. It validates `VITE_API_BASE_URL` and exports `apiBaseUrl`; declare new variables in `src/vite-env.d.ts`.
- `vite.config.ts` sets `envDir: '..'`, so Vite uses the `.env` at the repo root, not `frontend/.env`. `VITE_*` values end up in the public bundle.
- The backend has no CORS configuration yet, so browser calls from :5173 to :8000 will be blocked until that is added.

## Gotchas

- `.env.local` is written by the Neon CLI and points at the Neon branch named in `.neon`. Work on `dev` (permanent); `neon link` selects **production**, where plain `alembic` commands would then act. Check `.neon` first, and prefix `DATABASE_URL=postgresql://vulns:vulns@localhost:5432/vulns` for local work. Never print the contents of `.env.local`.
- The root `package.json` exists only for `neon.ts` (Neon branch configuration); the web app's is `frontend/package.json`.
- The Python rules in `.gitignore` ignore directories named `lib/`, `build/`, `dist/`, `var/`, `parts/` or `downloads/` at any depth. Only `frontend/src/lib/` is exempted; source in any other such directory is silently left out of commits.
