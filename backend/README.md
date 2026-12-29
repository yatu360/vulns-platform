# Backend

FastAPI service. Requires Python 3.12 or later. Run all commands from `backend/`.

## Install

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

## Run

```sh
uvicorn app.main:app --reload
```

- Health check: <http://localhost:8000/health> returns `{"status":"ok","environment":"development"}`
- API docs: <http://localhost:8000/docs>

No database or other external service is needed to start the app; only migrations and the database tests use one.

## Database

The schema is defined by the SQLAlchemy models in `app/models.py` and managed with Alembic migrations.

### Local

With Docker running, the root `.env` copied from `.env.example`, and no `.env.local`:

```sh
docker compose up -d --wait   # start PostgreSQL on localhost:5432
alembic upgrade head          # apply migrations
```

`docker compose down` stops the database and keeps its data; add `-v` to delete the data too.

### Neon

The app is linked to the Neon project `dawn-wave-53866474` (PostgreSQL 18). From the repository root, with the [Neon CLI](https://neon.com/docs/cli/install.md) installed:

```sh
npm ci                            # dependencies of neon.ts
neon login
neon link --org-id org-flat-brook-26963399 --project-id dawn-wave-53866474
neon checkout dev                 # use the permanent development branch
```

This writes the connection strings to `.env.local`, which git ignores and which overrides `.env`.

**`neon link` selects the `production` branch,** so run `neon checkout dev` straight after it. While `.env.local` points there, the API and every `alembic` command act on production. To use the local database instead, set `DATABASE_URL` for that command:

```sh
DATABASE_URL=postgresql://vulns:vulns@localhost:5432/vulns alembic upgrade head
```

### Migrations

```sh
alembic current                                  # show the applied revision
alembic revision --autogenerate -m "add thing"   # create one from model changes, then review it
alembic downgrade -1                             # roll back one (dropping a table deletes its data)
```

These act on whatever `DATABASE_URL` points to, so check it before rolling back.

## Importing CVEs

```sh
python -m app.ingest                      # new and modified CVEs since the last run
python -m app.ingest --since 2026-01-01   # also go back to this UTC date
```

This writes to whatever `DATABASE_URL` points to, which needs the migrations applied. The first run covers the last 30 days.

- Progress is saved in the `ingestion_state` table after every 7 days of data, so an interrupted import resumes where it stopped. Each run re-reads the last 2 hours before that point in case NVD published something late.
- If a record can't be converted, the others are still saved, but the command exits with an error and the next run starts again from that point.
- Only one import can run on a database at a time; a second one exits without doing anything.

### EPSS scores

```sh
python -m app.ingest_epss
```

This downloads the [daily EPSS file](https://www.first.org/epss/data_stats) (about 3 MB, no key needed) and updates every stored CVE it lists. Run it after the CVE import so that new CVEs are scored too.

| Column | Meaning |
|---|---|
| `epss_probability` | Estimated chance, from 0 to 1, that the CVE will be exploited in the next 30 days |
| `epss_percentile` | Share of all CVEs, from 0 to 1, with the same or a lower probability |
| `epss_date` | Day the score was calculated |

- All three are null when a CVE isn't in the latest file. That means unknown, not zero.
- If the download fails or any row is invalid, nothing is changed and the command exits with an error.
- A file older than the one already saved is ignored, and applying the same file again changes nothing.
- It doesn't run while a CVE import is running on the same database, or the other way round.

### Known exploited vulnerabilities

```sh
python -m app.ingest_kev
```

This downloads CISA's [KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) (about 2 MB, no key needed) of vulnerabilities used in real attacks, and compares every stored CVE with it. Run it after the CVE import.

| Column | Meaning |
|---|---|
| `known_exploited` | `true`: in the catalogue. `false`: checked, and not in it. Null: not checked yet |
| `kev_date_added` | Day CISA added it |
| `kev_due_date` | Day by which US federal agencies must fix it, if given |
| `kev_catalog_version` | Catalogue release these values come from |

It follows the same rules as EPSS for failed downloads, invalid files, older files and simultaneous imports. Catalogue entries for CVEs that aren't stored are ignored; they are flagged if the CVE is imported later.

### Schedule

GitHub Actions runs all three every 6 hours (`.github/workflows/ingest.yml`), and it can be started by hand from the Actions tab or with `gh workflow run ingest.yml`. It uses these repository secrets:

| Secret | Purpose |
|---|---|
| `INGEST_DATABASE_URL` | Direct (unpooled) connection string of the database to fill, currently the Neon `dev` branch |
| `NVD_API_KEY` | Optional |

The sources are independent: if one fails, the others still run, its saved data is kept and the run is marked as failed. The reason is in the run's log.

The `ingestion_state` table shows how fresh each source (`nvd`, `epss`, `kev`) is. A source with no row has never been imported.

| Column | Meaning |
|---|---|
| `watermark` | How recent the data is: the time NVD is imported up to, or when the saved EPSS or KEV file was published |
| `updated_at` | When an import last succeeded, even if there was nothing new |

The workflow doesn't apply migrations. Apply them to that database before pushing code that needs them.

## NVD client

`app/nvd.py` downloads CVE records from the [NVD API](https://nvd.nist.gov/developers/vulnerabilities). It returns them as NVD sends them, without saving them. A date range is always required:

```python
from datetime import UTC, datetime, timedelta

from app.config import Settings
from app.nvd import NvdClient

end = datetime.now(UTC)
with NvdClient.from_settings(Settings()) as client:
    for cve in client.iter_cves(end - timedelta(days=1), end):  # or date_field="published"
        print(cve["id"])
```

`normalise_cve(record)` in `app/normalise.py` converts one of these records to the fields of the `cves` table:

| Field | Rule |
|---|---|
| Description | English only; empty if there isn't one |
| CVSS | Newest version available (4.0, 3.1, 3.0, then 2.0), preferring NVD's "Primary" score within it. The version is stored, as scores of different versions aren't comparable |
| CWE | Every distinct CWE; placeholders such as `NVD-CWE-noinfo` are dropped |
| Status | NVD's own value. Rejected CVEs are kept with the status `Rejected`, so filter them out when listing vulnerabilities |
| Dates | UTC |
| References | All of them, with source and tags |

A record without a valid CVE ID or dates raises `NormalisationError`.

`upsert_cves(connection, cves)` in `app/store.py` saves the converted records, matched on CVE ID:

```python
with engine.begin() as connection:  # commits, or rolls everything back on an error
    result = upsert_cves(connection, (normalise_cve(record) for record in records))
```

New CVEs are inserted. Existing ones are updated only if the incoming version is at least as recent and actually differs, and only in the columns that come from NVD. The result counts inserted, updated and skipped records.

The client works without an API key at 5 requests per 30 seconds. A free [API key](https://nvd.nist.gov/developers/request-an-api-key) in `NVD_API_KEY` raises that to 50.

## Lint

```sh
ruff check         # add --fix to apply safe fixes
```

## Test

```sh
pytest
```

The database tests are skipped unless `TEST_DATABASE_URL` is set. They create a randomly named database on that server and drop it afterwards, so existing databases are left alone:

```sh
TEST_DATABASE_URL=postgresql://vulns:vulns@localhost:5432/vulns pytest
```

## Configuration

Settings come from environment variables, then `.env.local`, then `.env`, both at the repository root. The API starts without any of them.

| Variable | Default |
|---|---|
| `APP_ENV` | `development` |
| `APP_NAME` | `Vulnerability Intelligence Platform API` |
| `DATABASE_URL` | None; required for migrations |
| `NVD_API_KEY` | None; optional, raises the NVD rate limit |
