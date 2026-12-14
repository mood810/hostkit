package main

import (
	"context"
	"log"
	"time"

	"github.com/jackc/pgx/v5"
)

// telemetryChannel is the PostgreSQL NOTIFY channel carrying server IDs that
// received new telemetry. Every API replica LISTENs and republishes into its
// in-process hub, so SSE clients get immediate updates regardless of which
// replica accepted the agent's heartbeat.
const telemetryChannel = "hostkit_telemetry"

// notifyReplicas broadcasts a new-telemetry event to all API replicas.
// Failures are logged only: the periodic SSE tick still covers delivery.
func (a *API) notifyReplicas(ctx context.Context, serverID string) {
	if !a.crossReplica || a.db == nil {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := a.db.ExecContext(ctx, `SELECT pg_notify($1, $2)`, telemetryChannel, serverID); err != nil {
		log.Printf("notify replicas %s: %v", serverID, err)
	}
}

// listenReplicas keeps a dedicated LISTEN connection open and reconnects with
// backoff. Duplicate notifications for locally ingested telemetry are harmless:
// the hub coalesces pending signals.
func (a *API) listenReplicas(ctx context.Context, dsn string) {
	backoff := time.Second
	for ctx.Err() == nil {
		err := a.listenOnce(ctx, dsn, func() { backoff = time.Second })
		if ctx.Err() != nil {
			return
		}
		log.Printf("telemetry listener: %v; reconnecting in %s", err, backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (a *API) listenOnce(ctx context.Context, dsn string, connected func()) error {
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, "LISTEN "+pgx.Identifier{telemetryChannel}.Sanitize()); err != nil {
		return err
	}
	connected()
	for {
		n, err := conn.WaitForNotification(ctx)
		if err != nil {
			return err
		}
		if n.Payload != "" {
			a.events().publish(n.Payload)
		}
	}
}
