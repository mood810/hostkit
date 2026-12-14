package main

// Phase 6: disk cleanup used by scheduled maintenance. Fixed argument lists
// only; parameters are re-validated here.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

func init() { handlers["system.disk_cleanup"] = runDiskCleanup }

type diskCleanupParams struct {
	JournalDays  int  `json:"journal_days"`
	PackageCache bool `json:"package_cache"`
	DockerPrune  bool `json:"docker_prune"`
}

func runDiskCleanup(ctx context.Context, cfg Config, params json.RawMessage, pr progressFn) (opResult, error) {
	var p diskCleanupParams
	dec := json.NewDecoder(bytes.NewReader(params))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return opResult{}, errors.New("invalid parameters")
	}
	if p.JournalDays == 0 {
		p.JournalDays = 14
	}
	if p.JournalDays < 1 || p.JournalDays > 365 {
		return opResult{}, errors.New("journal_days must be between 1 and 365")
	}
	var out []string
	steps := map[string]string{}
	run := func(label string, name string, args ...string) {
		b, err := runPriv(ctx, name, args...)
		if err != nil {
			steps[label] = "failed: " + err.Error()
		} else {
			steps[label] = "ok"
		}
		out = append(out, fmt.Sprintf("== %s ==\n%s", label, strings.TrimSpace(string(b))))
	}
	pr(10, "vacuuming journal")
	if _, err := exec.LookPath("journalctl"); err == nil {
		run("journal", "journalctl", fmt.Sprintf("--vacuum-time=%dd", p.JournalDays))
	}
	if p.PackageCache {
		pr(40, "cleaning package cache")
		switch {
		case lookPath("apt-get"):
			run("package_cache", "apt-get", "clean")
		case lookPath("dnf"):
			run("package_cache", "dnf", "clean", "all")
		case lookPath("yum"):
			run("package_cache", "yum", "clean", "all")
		case lookPath("zypper"):
			run("package_cache", "zypper", "--non-interactive", "clean", "--all")
		}
	}
	if p.DockerPrune && lookPath("docker") {
		pr(70, "pruning unused docker data")
		run("docker_prune", "docker", "system", "prune", "--force")
	}
	pr(100, "done")
	failed := 0
	for _, v := range steps {
		if v != "ok" {
			failed++
		}
	}
	res := opResult{Output: strings.Join(out, "\n\n"), Result: map[string]any{"steps": steps}}
	if failed > 0 && failed == len(steps) {
		return res, errors.New("every cleanup step failed")
	}
	return res, nil
}

func lookPath(n string) bool { _, err := exec.LookPath(n); return err == nil }
