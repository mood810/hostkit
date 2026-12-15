// Command worker runs telemetry maintenance (5-minute rollups, retention and
// status refresh) outside the API process. It is safe to run alongside the
// API's in-process loop: maintenance takes a database advisory lock.
package main

import (
	"context"
	"database/sql"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/mood810/hostkit/server/go/internal/config"
	"github.com/mood810/hostkit/server/go/internal/store"
	"github.com/mood810/hostkit/server/go/internal/version"
)

func main() {
	loaded, found, err := config.LoadDotEnv()
	if err != nil {
		log.Fatalf("load .env: %v", err)
	}
	if found {
		log.Printf("loaded %d variables from .env", loaded)
	} else {
		log.Printf(".env not found; loaded 0 variables")
	}

	dsn := os.Getenv("DATABASE_URL")
	if dsn == "" {
		log.Fatal("DATABASE_URL is required")
	}
	cfg, err := config.FromEnv(nil)
	if err != nil {
		log.Fatal(err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := &store.Store{DB: db}
	log.Printf("hostkit worker %s started (interval %v)", version.String(), cfg.MaintenanceInterval)
	t := time.NewTicker(cfg.MaintenanceInterval)
	defer t.Stop()
	for {
		c, cancel := context.WithTimeout(ctx, 5*time.Minute)
		res, err := s.RunMaintenance(c, cfg, time.Now())
		if n, xerr := s.ExpireOperations(c, time.Now().UTC()); xerr != nil {
			log.Printf("expire operations: %v", xerr)
		} else if n > 0 {
			log.Printf("expired %d operations", n)
		}
		cancel()
		switch {
		case err != nil:
			log.Printf("maintenance failed: %v", err)
		case res.Skipped:
			log.Printf("maintenance skipped: another instance holds the lock")
		default:
			log.Printf("maintenance: rollup_rows=%d status_updates=%d deleted=%v", res.RollupBuckets, res.StatusUpdated, res.Deleted)
		}
		select {
		case <-ctx.Done():
			log.Printf("worker stopping")
			return
		case <-t.C:
		}
	}
}
