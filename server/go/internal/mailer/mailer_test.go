package mailer

import (
	"strings"
	"testing"
	"time"
)

func TestFromEnvZohoSSL(t *testing.T) {
	t.Setenv("SMTP_HOST", "smtp.zoho.com")
	t.Setenv("SMTP_PORT", "465")
	t.Setenv("SMTP_USERNAME", "alerts@example.com")
	t.Setenv("SMTP_PASSWORD", "x")
	t.Setenv("SMTP_SECURE", "true")
	t.Setenv("SMTP_FROM", "")
	c := FromEnv()
	if !c.Secure || c.Port != 465 || c.From != "alerts@example.com" || !c.Configured() {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestFromEnvStartTLSDefaultPort(t *testing.T) {
	t.Setenv("SMTP_HOST", "smtp.zoho.com")
	t.Setenv("SMTP_PORT", "")
	t.Setenv("SMTP_USERNAME", "a@b.com")
	t.Setenv("SMTP_SECURE", "false")
	c := FromEnv()
	if c.Secure || c.Port != 587 {
		t.Fatalf("unexpected config: %+v", c)
	}
}

func TestBuildStripsHeaderInjection(t *testing.T) {
	msg := string(Build("a@b.com", []string{"c@d.com"}, "hi\r\nBcc: x@y.com", "line1\nline2", time.Unix(0, 0)))
	if strings.Contains(msg, "\r\nBcc:") {
		t.Fatal("header injection not stripped")
	}
	if !strings.Contains(msg, "line1\r\nline2") {
		t.Fatal("body line endings not normalised")
	}
}

func TestParseRecipients(t *testing.T) {
	got := ParseRecipients("a@b.com, c@d.com;bad")
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}
