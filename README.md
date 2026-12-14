# HostKit Agent

Go daemon installed on each managed Linux server (`Version 0.7.0`, `VersionCode 3`). The agent initiates outbound API requests for telemetry and explicitly allowlisted operations; it does not require an inbound listening port.

## Repository Layout

- `agent/` — Go server daemon (`hostkit-agent`) installed on managed Linux hosts.
- `server/go/` — Go control-plane API and worker backed by PostgreSQL with standalone email/password authentication.
- `server/node-jd/` — Node.js (JavaScript + Express) control-plane API and worker backed by PostgreSQL.
- `scripts/` — One-line installer (`install-agent.sh`) and updater (`update-agent.sh`) pulling releases from GitHub.
- `LICENSE` — MIT License.

## Agent Build & Test

```bash
cd agent
go test -v -race -p 2 ./...
go vet ./...
go build -o hostkit-agent ./cmd/agent
```

The agent version (`Version` and `VersionCode`) is declared in `agent/cmd/agent/main.go`. `Version` may be injected with linker flags during release builds.

## One-Time Token Enrollment

Provision a new server using a short-lived single-use enrollment token issued by `POST /api/v1/servers/{id}/one-time-tokens` (15-minute TTL):

```bash
sudo SERVER_API_URL=https://api.your-domain.com hostkit-agent -enroll <one-time-token>
```

During enrollment the agent:
- Collects host metadata (hostname, OS, architecture, machine-id, MAC addresses) and calls `POST /api/v1/agent/enroll`.
- Stores the returned `{server_id, agent_token}` credentials in `/var/lib/hostkit/identity.json` (overridable via `-identity-file` or `IDENTITY_FILE`) enforced with `0600` permissions and `O_NOFOLLOW`.

On normal startup without `-enroll`, the agent loads credentials from the identity file first and falls back to `AGENT_TOKEN` and `SERVER_ID` environment variables for backwards compatibility.

## Crash-Resilient Disk Spill Buffer

Telemetry samples and undelivered operational progress/final reports are queued in a dual-tier FIFO buffer (`agent/internal/buffer`):
- Bounded in-memory ring overflows automatically to `/var/lib/hostkit/telemetry.spill` (overridable via `-spill-file` or `SPILL_FILE`).
- Opens the spill file with `0600` and `O_NOFOLLOW`, enforcing a strict disk cap (`SPILL_MAX_BYTES`, default 64 MiB) via FIFO rotation.
- On startup, unconsumed records are recovered and replayed in FIFO order before fresh telemetry.
- On `SIGINT` / `SIGTERM`, active in-memory queue items are flushed cleanly to disk before exit.

## Cryptographically Verified Self-Update

`agent.update` (`agent/internal/updater`) requires an Ed25519-signed JSON manifest (`version`, `binary_url`, `sha256`, `size`, `signature`) verified against `UPDATE_PUBLIC_KEY` (or embedded `DefaultPublicKeyBase64`) before trusting metadata:
- Downloads the binary strictly over HTTPS using `io.LimitReader` bounded to `manifest.size`.
- Verifies SHA-256 digest and ELF executable format on Linux before replacement.
- Atomically writes a `0755` staged file (`fsync` + `os.Rename`) and cleanly restarts the `hostkit-agent` systemd unit.

## Configuration

- `IDENTITY_FILE`: credential JSON path (default `/var/lib/hostkit/identity.json`).
- `AGENT_TOKEN` / `SERVER_ID`: static credential fallback if `IDENTITY_FILE` is absent.
- `SERVER_API_URL`: API origin; defaults to `https://api.your-domain.com`.
- `SPILL_FILE` / `SPILL_MAX_BYTES`: offline spill file path (default `/var/lib/hostkit/telemetry.spill`) and cap (default 64 MiB).
- `UPDATE_PUBLIC_KEY`: base64-encoded Ed25519 public key for signed manifest updates.
- `REPORT_INTERVAL`: heartbeat interval; minimum 5s.
- `BACKLOG_SIZE`: bounded in-memory queue capacity before spilling (1–10000).
- `HOST_PROC` and `HOST_ROOT`: host filesystem roots for metrics collection.

Use HTTPS outside localhost.

## Operations safety

The agent validates operation types and parameters and supports only capabilities it advertises. Do not add arbitrary command strings or bypass the privileged helper's fixed-argument boundary. Disable privileged operations when not required. Run only on hosts for which you have explicit authorization.
