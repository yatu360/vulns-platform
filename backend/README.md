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

No database or other external service is needed to start the app.

## Test

```sh
pytest
```

## Configuration

Settings come from environment variables, then the `.env` file at the repository root. All are optional.

| Variable | Default |
|---|---|
| `APP_ENV` | `development` |
| `APP_NAME` | `Vulnerability Intelligence Platform API` |
