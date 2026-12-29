# vulns-platform

Vulnerability Intelligence Platform MVP.

**Stack:** FastAPI (Python), React (TypeScript), PostgreSQL on Neon, GitHub Actions.

The backend currently exposes a health endpoint only, and the frontend is an app shell that doesn't call the API yet.

## Structure

| Path | Purpose |
|---|---|
| `backend/` | FastAPI service |
| `frontend/` | React/TypeScript app |
| `docs/` | Project documentation |
| `.github/workflows/` | GitHub Actions workflows |

## CI

GitHub Actions (`.github/workflows/ci.yml`) lints, tests and builds both apps on every push and pull request. A second workflow (`ingest.yml`) imports CVEs from NVD, their EPSS scores and CISA's known-exploited list every 6 hours; see [`backend/README.md`](backend/README.md#importing-cves).

## Local setup

```sh
git clone git@github.com:yatu360/vulns-platform.git
cd vulns-platform
cp .env.example .env
```

Fill in `.env` with your own values. It is ignored by git; only `.env.example`, which must never hold real credentials, is committed.

Then follow [`backend/README.md`](backend/README.md) to run the API and [`frontend/README.md`](frontend/README.md) to run the web app.
