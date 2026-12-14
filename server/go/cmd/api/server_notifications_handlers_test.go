package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mood810/hostkit/server/go/internal/store"
)

func TestValidateAlertRulesOrdering(t *testing.T) {
	r := store.DefaultServerAlertRules([16]byte{})
	if err := ValidateAlertRules(r); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	r.CPUWarningPct = 99
	if ValidateAlertRules(r) == nil {
		t.Fatal("warning above critical must fail")
	}
	r = store.DefaultServerAlertRules([16]byte{})
	r.DiskCriticalPct = 101
	if ValidateAlertRules(r) == nil {
		t.Fatal("threshold above 100 must fail")
	}
}

func TestValidateChannel(t *testing.T) {
	ok := store.ServerChannel{Type: "slack", Config: map[string]string{"webhook_url": "https://hooks.slack.com/x"}}
	if err := ValidateChannel(&ok); err != nil {
		t.Fatal(err)
	}
	bad := store.ServerChannel{Type: "email", Config: map[string]string{"emails": "a@b.com, nope"}}
	if ValidateChannel(&bad) == nil {
		t.Fatal("invalid email must fail")
	}
	tg := store.ServerChannel{Type: "telegram", Config: map[string]string{"bot_token": "bad", "chat_id": "123"}}
	if ValidateChannel(&tg) == nil {
		t.Fatal("invalid telegram token must fail")
	}
}

func TestRedactNotificationsMasksSecrets(t *testing.T) {
	n := &store.ServerNotifications{Channels: []store.ServerChannel{
		{Type: "telegram", Config: map[string]string{"bot_token": "123:abc", "chat_id": "42"}},
		{Type: "slack", Config: map[string]string{"webhook_url": ""}},
	}}
	out := RedactNotifications(n)
	if out.Channels[0].Config["bot_token"] != SecretMask || !out.Channels[0].SecretsSet["bot_token"] {
		t.Fatal("telegram token must be masked and flagged as set")
	}
	if out.Channels[0].Config["chat_id"] != "42" {
		t.Fatal("non-secret fields stay visible")
	}
	if out.Channels[1].SecretsSet["webhook_url"] {
		t.Fatal("empty webhook must report not set")
	}
	if n.Channels[0].Config["bot_token"] != "123:abc" {
		t.Fatal("redaction must not mutate stored data")
	}
}

func TestMergeChannelSecretsPreservesStored(t *testing.T) {
	stored := []store.ServerChannel{
		{Type: "slack", Config: map[string]string{"webhook_url": "https://hooks.slack.com/one"}},
		{Type: "slack", Config: map[string]string{"webhook_url": "https://hooks.slack.com/two"}},
		{Type: "telegram", Config: map[string]string{"bot_token": "123:abc", "chat_id": "1"}},
	}
	in := []store.ServerChannel{
		{Type: "slack", Config: map[string]string{"webhook_url": SecretMask}},
		{Type: "slack", Config: map[string]string{"webhook_url": ""}},
		{Type: "telegram", Config: map[string]string{"bot_token": "999:new", "chat_id": "2"}},
	}
	MergeChannelSecrets(in, stored)
	if in[0].Config["webhook_url"] != "https://hooks.slack.com/one" || in[1].Config["webhook_url"] != "https://hooks.slack.com/two" {
		t.Fatalf("masked/empty secrets must keep their own stored values, got %v %v", in[0].Config, in[1].Config)
	}
	if in[2].Config["bot_token"] != "999:new" {
		t.Fatal("a new secret value must replace the stored one")
	}
}

func TestSeverityAndSilence(t *testing.T) {
	if s, th := severityFor(96, 80, 95); s != "critical" || th != 95 {
		t.Fatalf("got %s %v", s, th)
	}
	if s, _ := severityFor(85, 80, 95); s != "warning" {
		t.Fatal("expected warning")
	}
	if s, _ := severityFor(50, 80, 95); s != "" {
		t.Fatal("expected no breach")
	}
	now := time.Now()
	later := now.Add(time.Hour)
	if !isSilenced(&store.ServerAlertRules{SilencedUntil: &later}, now) {
		t.Fatal("future silenced_until must mute")
	}
	past := now.Add(-time.Hour)
	if isSilenced(&store.ServerAlertRules{SilencedUntil: &past}, now) {
		t.Fatal("expired silence must not mute")
	}
}

func TestHasEnabledChannelFallback(t *testing.T) {
	if hasEnabledChannel(nil) {
		t.Fatal("no channels should fall back to global")
	}
	if hasEnabledChannel([]store.ServerChannel{{Type: "slack", Enabled: false}}) {
		t.Fatal("only disabled channels should fall back to global")
	}
	if !hasEnabledChannel([]store.ServerChannel{{Type: "email", Enabled: true}}) {
		t.Fatal("an enabled channel should be used")
	}
}

func TestEmailTestPingRequiresSMTP(t *testing.T) {
	t.Setenv("SMTP_HOST", "")
	t.Setenv("SMTP_USERNAME", "")
	t.Setenv("SMTP_PASSWORD", "")
	err := SendTestPing(context.Background(), store.ServerChannel{Type: "email", Config: map[string]string{"emails": "a@b.co"}}, "h")
	if err == nil || !strings.Contains(err.Error(), "SMTP") {
		t.Fatalf("want SMTP config error, got %v", err)
	}
}
