// Package mailer sends plain-text email over SMTP (e.g. Zoho Mail).
//
// Server-wide defaults come from the environment:
//
//	SMTP_HOST      smtp.zoho.com (or smtppro.zoho.com for paid/custom domains)
//	SMTP_PORT      465 (implicit TLS) or 587 (STARTTLS)
//	SMTP_USERNAME  full mailbox address, e.g. alerts@example.com
//	SMTP_PASSWORD  mailbox password or Zoho app-specific password
//	SMTP_SECURE    true = implicit TLS (port 465), false = STARTTLS (port 587)
//	SMTP_FROM      optional; defaults to SMTP_USERNAME (Zoho rejects other senders)
package mailer

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds SMTP connection settings.
type Config struct {
	Host     string
	Port     int
	Username string
	Password string
	Secure   bool // implicit TLS; otherwise STARTTLS is required
	From     string
}

// FromEnv reads the SMTP_* environment variables.
func FromEnv() Config {
	c := Config{
		Host:     strings.TrimSpace(os.Getenv("SMTP_HOST")),
		Username: strings.TrimSpace(os.Getenv("SMTP_USERNAME")),
		Password: os.Getenv("SMTP_PASSWORD"),
		From:     strings.TrimSpace(os.Getenv("SMTP_FROM")),
	}
	c.Port, _ = strconv.Atoi(strings.TrimSpace(os.Getenv("SMTP_PORT")))
	c.Secure = parseBool(os.Getenv("SMTP_SECURE"), c.Port == 465)
	return c.withDefaults()
}

func parseBool(s string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on", "ssl", "tls":
		return true
	case "0", "false", "no", "off", "starttls":
		return false
	}
	return def
}

func (c Config) withDefaults() Config {
	if c.Port == 0 {
		if c.Secure {
			c.Port = 465
		} else {
			c.Port = 587
		}
	}
	if c.From == "" {
		c.From = c.Username
	}
	return c
}

// Configured reports whether enough settings exist to send mail.
func (c Config) Configured() bool { return c.Host != "" && c.From != "" }

// Merge returns c with any non-empty fields from o applied on top.
func (c Config) Merge(o Config) Config {
	if o.Host != "" {
		c.Host = o.Host
		c.Port = o.Port
		c.Secure = o.Secure
		c.Username, c.Password = o.Username, o.Password
	}
	if o.From != "" {
		c.From = o.From
	}
	return c.withDefaults()
}

func sanitizeHeader(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ").Replace(s)
}

// Build renders an RFC 5322 message.
func Build(from string, to []string, subject, body string, now time.Time) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", sanitizeHeader(from))
	fmt.Fprintf(&b, "To: %s\r\n", sanitizeHeader(strings.Join(to, ", ")))
	fmt.Fprintf(&b, "Subject: %s\r\n", sanitizeHeader(subject))
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return []byte(b.String())
}

// ParseRecipients splits a comma/semicolon separated address list.
func ParseRecipients(s string) []string {
	var out []string
	for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if strings.Contains(p, "@") {
			out = append(out, p)
		}
	}
	return out
}

// Send delivers one message.
func Send(ctx context.Context, c Config, to []string, subject, body string) error {
	if !c.Configured() {
		return errors.New("SMTP is not configured (set SMTP_HOST and SMTP_USERNAME)")
	}
	if len(to) == 0 {
		return errors.New("no recipients")
	}
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	tlsCfg := &tls.Config{ServerName: c.Host, MinVersion: tls.VersionTLS12}

	d := &net.Dialer{}
	var conn net.Conn
	var err error
	if c.Secure {
		conn, err = (&tls.Dialer{NetDialer: d, Config: tlsCfg}).DialContext(ctx, "tcp", addr)
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp connect %s: %w", addr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("smtp handshake: %w", err)
	}
	defer cl.Close()
	if !c.Secure {
		if ok, _ := cl.Extension("STARTTLS"); !ok {
			return errors.New("smtp server does not offer STARTTLS; set SMTP_SECURE=true and SMTP_PORT=465")
		}
		if err := cl.StartTLS(tlsCfg); err != nil {
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	if c.Username != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.Username, c.Password, c.Host)); err != nil {
			return fmt.Errorf("smtp auth failed: %w", err)
		}
	}
	if err := cl.Mail(c.From); err != nil {
		return fmt.Errorf("smtp sender rejected: %w", err)
	}
	for _, r := range to {
		if err := cl.Rcpt(r); err != nil {
			return fmt.Errorf("smtp recipient %s rejected: %w", r, err)
		}
	}
	w, err := cl.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write(Build(c.From, to, subject, body, time.Now())); err != nil {
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp send: %w", err)
	}
	return cl.Quit()
}
