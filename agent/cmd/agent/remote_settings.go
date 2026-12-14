package main

// Settings pushed by the API in heartbeat responses (Server settings ->
// Monitoring & agent). REPORT_INTERVAL / LOG_LEVEL only set the start-up
// values; the dashboard wins once the first heartbeat is accepted.

import (
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

var (
	remoteIntervalNs atomic.Int64
	logLevel         atomic.Value // string
)

var levelRank = map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}

func init() {
	lv := strings.ToLower(strings.TrimSpace(os.Getenv("LOG_LEVEL")))
	if _, ok := levelRank[lv]; !ok {
		lv = "info"
	}
	logLevel.Store(lv)
}

// logAt reports whether messages of level lv should be logged.
func logAt(lv string) bool {
	cur, _ := logLevel.Load().(string)
	return levelRank[lv] >= levelRank[cur]
}

func remoteInterval() time.Duration { return time.Duration(remoteIntervalNs.Load()) }

func applyRemoteSettings(body io.Reader) {
	var out struct {
		AgentSettings *struct {
			Interval int    `json:"telemetry_interval_seconds"`
			LogLevel string `json:"log_level"`
		} `json:"agent_settings"`
	}
	if err := json.NewDecoder(io.LimitReader(body, 16<<10)).Decode(&out); err != nil || out.AgentSettings == nil {
		return
	}
	s := out.AgentSettings
	if s.Interval >= 5 && s.Interval <= 3600 {
		remoteIntervalNs.Store(int64(time.Duration(s.Interval) * time.Second))
	}
	if _, ok := levelRank[s.LogLevel]; ok {
		if old, _ := logLevel.Load().(string); old != s.LogLevel {
			logLevel.Store(s.LogLevel)
			log.Printf("log level changed to %s by the API", s.LogLevel)
		}
	}
}
