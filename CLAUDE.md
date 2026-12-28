# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Vulnerability Intelligence Platform MVP, a monorepo:

- `backend/`: FastAPI (Python 3.12+), health endpoint only so far
- `frontend/`: React (TypeScript), not implemented yet
- Database: PostgreSQL on Neon via `DATABASE_URL`, not used by any code yet
- CI: GitHub Actions in `.github/workflows/`, no workflows yet

Work is tracked in Linear under the `VIP` prefix. Keep changes scoped to the ticket, and report missing prerequisites rather than expanding scope.

## Backend commands

Run from `backend/`:

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'   # install
.venv/bin/uvicorn app.main:app --reload                      # run on :8000
.venv/bin/pytest                                             # all tests
.venv/bin/pytest tests/test_health.py::test_health_returns_ok  # one test
```

No linter or formatter is configured.

## Backend architecture

- `app/main.py` builds the app through `create_app(settings)`. Tests pass their own `Settings(_env_file=None)` so a developer's `.env` can't affect them.
- `app/config.py` reads environment variables first, then the `.env` at the repo root (not `backend/.env`).
- Startup must not depend on external services such as the database, so `/health` works without them.

## Gotchas

- The Python rules in `.gitignore` ignore directories named `lib/`, `build/`, `dist/`, `var/`, `parts/` or `downloads/` at any depth. Only `frontend/src/lib/` is exempted; source in any other such directory is silently left out of commits.
