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

With Docker running and the root `.env` copied from `.env.example`:

```sh
docker compose up -d --wait   # start PostgreSQL on localhost:5432
alembic upgrade head          # apply migrations
```

`docker compose down` stops the database and keeps its data; add `-v` to delete the data too.

### Neon

Set `DATABASE_URL` in the root `.env` to the connection string from the Neon console, keeping `sslmode=require`. For migrations, use the direct connection string (the host without `-pooler`). Then run `alembic upgrade head`.

### Migrations

```sh
alembic current                                  # show the applied revision
alembic revision --autogenerate -m "add thing"   # create one from model changes, then review it
alembic downgrade -1                             # roll back one (dropping a table deletes its data)
```

These act on whatever `DATABASE_URL` points to, so check it before rolling back.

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

Settings come from environment variables, then the `.env` file at the repository root. The API starts without any of them.

| Variable | Default |
|---|---|
| `APP_ENV` | `development` |
| `APP_NAME` | `Vulnerability Intelligence Platform API` |
| `DATABASE_URL` | None; required for migrations |
