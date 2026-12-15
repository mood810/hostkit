# HostKit API

Go API and worker processes for HostKit. The module uses Go and PostgreSQL.

## Development

```bash
cd server/go
cp .env.example .env
go mod download
go test ./...
go vet ./...
go run ./cmd/api migrate
go run ./cmd/api
```

The API listens on `:8080` by default. Configure PostgreSQL with `DATABASE_URL`. Use unique random values for `APP_SECRET` and `AGENT_TOKEN_PEPPER`; never reuse development placeholders in production.

The API and worker load `.env` from their current working directory at startup. Existing process environment variables take precedence, and startup logs the number of variables loaded.

## Authentication

HostKit uses standalone email and password authentication backed by PostgreSQL (`users` and `user_sessions` tables):

- Check setup status with `GET /api/v1/auth/setup` and create the initial `super_admin` with `POST /api/v1/auth/setup` (or set `INITIAL_ADMIN_EMAIL` and `INITIAL_ADMIN_PASSWORD` before first boot).
- Sign in with `POST /api/v1/auth/login` (`email` + `password`) to receive a session bearer token and `HttpOnly` cookie (`hostkit_token`).
- Manage additional users via `/api/v1/users` (`super_admin` / `admin`).

## Build

```bash
go build ./cmd/api
go build ./cmd/worker
```

## Version

The backend release is recorded in `VERSION`. Keep the default `Version` in `internal/version/version.go` synchronized; the package test checks this relationship. Container builds can inject commit and build-time metadata through linker flags.
