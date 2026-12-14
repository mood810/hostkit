# HostKit API (Node.js / Express)

Node.js (JavaScript + Express) control-plane API and background worker for HostKit, matching the schema, authentication, agent protocol, and routes of `server/go/`.

## Development

```bash
cd server/node-jd
cp .env.example .env
npm install
npm run migrate
npm run dev
```

To run the standalone maintenance worker separately (and optionally set `RUN_MAINTENANCE=false` on API instances):

```bash
npm run worker
```

To run the test suite:

```bash
npm test
```

## Configuration

The API listens on `:8080` by default (configurable via `HTTP_ADDR` or `PORT`). Configure PostgreSQL with `DATABASE_URL` and provide a long random `AGENT_TOKEN_PEPPER`.

- **Authentication**: Standalone email and password authentication backed by PostgreSQL (`users` and `user_sessions` tables):
  - Check setup status with `GET /api/v1/auth/setup` and create the initial `super_admin` with `POST /api/v1/auth/setup` (or set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD` before first boot).
  - Sign in with `POST /api/v1/auth/login` (`email` + `password`) to receive a session bearer token and `HttpOnly` cookie (`hostkit_token`).
  - Manage users via `/api/v1/users` (`super_admin` / `admin`).
- **Migrations**: Reuses the shared `0001`–`0018` SQL schema in `migrations/` protected by `pg_advisory_lock(7420011)` and tracked in `schema_migrations`.
