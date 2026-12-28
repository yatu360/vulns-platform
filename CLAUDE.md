# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Status

Vulnerability Intelligence Platform MVP. This is a monorepo with a chosen stack but no application code yet:

- `backend/`: FastAPI (Python)
- `frontend/`: React (TypeScript)
- Database: PostgreSQL on Neon, configured through `DATABASE_URL` (see `.env.example`)
- CI: GitHub Actions in `.github/workflows/`

There are no build, lint or test commands yet. When code lands, replace this section with the real commands (including how to run a single test) and an architecture overview.

Work is tracked in Linear under the `VIP` prefix. Keep changes scoped to the ticket, and report missing prerequisites rather than expanding scope.

## Gotchas

- The Python rules in `.gitignore` ignore directories named `lib/`, `build/`, `dist/`, `var/`, `parts/` or `downloads/` at any depth. Only `frontend/src/lib/` is exempted; source in any other such directory is silently left out of commits.
