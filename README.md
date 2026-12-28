# vulns-platform

Vulnerability Intelligence Platform MVP.

**Stack:** FastAPI (Python), React (TypeScript), PostgreSQL on Neon, GitHub Actions.

The repository currently contains the project structure only; the applications have not been added yet.

## Structure

| Path | Purpose |
|---|---|
| `backend/` | FastAPI service |
| `frontend/` | React/TypeScript app |
| `docs/` | Project documentation |
| `.github/workflows/` | GitHub Actions workflows |

## Local setup

```sh
git clone git@github.com:yatu360/vulns-platform.git
cd vulns-platform
cp .env.example .env
```

Fill in `.env` with your own values. It is ignored by git; only `.env.example`, which must never hold real credentials, is committed.

Install and run instructions will be added with each application.
