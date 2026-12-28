# Frontend

React and TypeScript app built with Vite. Requires Node 22.22.2+, 24.15+ or 26+. Run all commands from `frontend/`.

## Install and run

```sh
npm ci
npm run dev
```

The app runs at <http://localhost:5173>. The backend isn't needed, as the app doesn't call the API yet.

## Checks

```sh
npm run lint        # lint with Oxlint
npm test            # run the tests once
npm run typecheck   # type check only
npm run build       # type check and build to dist/
npm run preview     # serve the production build
```

## Configuration

Vite reads the `.env` file at the repository root, shared with the backend. Variables starting with `VITE_` are built into the public JavaScript, so never put secrets in them.

| Variable | Default |
|---|---|
| `VITE_API_BASE_URL` | `http://localhost:8000` |
