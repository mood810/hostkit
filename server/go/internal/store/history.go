package store

import (
	"fmt"
	"time"
)

// Named history ranges offered by the dashboard.
var Ranges = map[string]time.Duration{
	"15m": 15 * time.Minute,
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
	"30d": 30 * 24 * time.Hour,
}

// MaxSpan bounds custom from/to queries.
const MaxSpan = 90 * 24 * time.Hour

// TargetPoints is roughly how many points a history response contains.
const TargetPoints = 300

// RollupStep is the resolution of metrics_rollup_5m.
const RollupStep = 5 * time.Minute

// MinRawStep is the smallest bucket for raw queries (agent minimum interval).
const MinRawStep = 5 * time.Second

// Plan describes how a history query is served.
type Plan struct {
	From, To  time.Time
	Step      time.Duration
	UseRollup bool
}

// PlanHistory resolves a range name or explicit from/to into a query plan.
// Ranges that start before the raw-retention horizon read from rollups.
func PlanHistory(rangeName string, from, to *time.Time, now time.Time, rawRetention time.Duration) (Plan, error) {
	var p Plan
	switch {
	case from != nil:
		p.From = from.UTC()
		p.To = now.UTC()
		if to != nil {
			p.To = to.UTC()
		}
	default:
		if rangeName == "" {
			rangeName = "1h"
		}
		d, ok := Ranges[rangeName]
		if !ok {
			return p, fmt.Errorf("unknown range %q (use 15m, 1h, 6h, 24h, 7d or 30d)", rangeName)
		}
		p.To = now.UTC()
		p.From = p.To.Add(-d)
	}
	span := p.To.Sub(p.From)
	if span <= 0 {
		return p, fmt.Errorf("from must be before to")
	}
	if span > MaxSpan {
		return p, fmt.Errorf("range longer than %v", MaxSpan)
	}
	p.UseRollup = p.From.Before(now.Add(-rawRetention))
	step := span / TargetPoints
	min := MinRawStep
	if p.UseRollup {
		min = RollupStep
	}
	if step < min {
		step = min
	}
	// Round to whole seconds (whole rollup buckets when using rollups).
	unit := time.Second
	if p.UseRollup {
		unit = RollupStep
	}
	p.Step = ((step + unit - 1) / unit) * unit
	return p, nil
}
