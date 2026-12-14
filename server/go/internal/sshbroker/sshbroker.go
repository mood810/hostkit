// Package sshbroker seals SSH credentials, verifies pinned host keys and
// opens interactive PTY sessions on managed servers.
package sshbroker

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Sealer encrypts secrets with AES-256-GCM. Output is nonce||ciphertext.
type Sealer struct{ aead cipher.AEAD }

// ErrNoKey means SSH_CREDENTIAL_KEY is not configured.
var ErrNoKey = errors.New("SSH_CREDENTIAL_KEY is not configured")

// NewSealer parses a 32-byte key given as base64 or hex.
func NewSealer(key string) (*Sealer, error) {
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, ErrNoKey
	}
	raw, err := hex.DecodeString(key)
	if err != nil || len(raw) != 32 {
		raw, err = base64.StdEncoding.DecodeString(key)
		if err != nil || len(raw) != 32 {
			return nil, errors.New("SSH_CREDENTIAL_KEY must be 32 bytes (64 hex chars or base64)")
		}
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Sealer{aead: aead}, nil
}

// Seal encrypts plaintext bound to additional data (the server id).
func (s *Sealer) Seal(plaintext []byte, ad string) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, []byte(ad)), nil
}

// Open decrypts a value produced by Seal.
func (s *Sealer) Open(sealed []byte, ad string) ([]byte, error) {
	n := s.aead.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("sealed value too short")
	}
	return s.aead.Open(nil, sealed[:n], sealed[n:], []byte(ad))
}

// Target describes where and how to connect.
type Target struct {
	Host       string
	Port       int
	Username   string
	AuthMethod string // "password" | "private_key"
	Secret     []byte
	// Pinned SHA256 fingerprint ("SHA256:..."). Empty means untrusted: Dial refuses.
	Fingerprint string
}

func (t Target) addr() string { return net.JoinHostPort(t.Host, strconv.Itoa(t.Port)) }

// ErrHostKeyNotTrusted is returned when no host key has been pinned.
var ErrHostKeyNotTrusted = errors.New("host key not trusted: scan and pin it first")

// HostKeyMismatchError reports a changed host key (possible MITM).
type HostKeyMismatchError struct{ Want, Got string }

func (e *HostKeyMismatchError) Error() string {
	return fmt.Sprintf("host key mismatch: pinned %s, server presented %s", e.Want, e.Got)
}

// PinnedCallback accepts only the exact pinned fingerprint.
func PinnedCallback(fingerprint string) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, key ssh.PublicKey) error {
		if fingerprint == "" {
			return ErrHostKeyNotTrusted
		}
		got := ssh.FingerprintSHA256(key)
		if got != fingerprint {
			return &HostKeyMismatchError{Want: fingerprint, Got: got}
		}
		return nil
	}
}

// HostKey is a scanned server key.
type HostKey struct {
	Algorithm   string `json:"algorithm"`
	Fingerprint string `json:"fingerprint"`
}

var errScanDone = errors.New("scan complete")

// Scan connects only far enough to read the server's host key. No credentials
// are sent.
func Scan(ctx context.Context, host string, port int, timeout time.Duration) (HostKey, error) {
	var hk HostKey
	cfg := &ssh.ClientConfig{
		User: "scan",
		Auth: []ssh.AuthMethod{},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			hk = HostKey{Algorithm: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}
			return errScanDone
		},
		Timeout: timeout,
	}
	conn, err := dialTCP(ctx, net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return hk, err
	}
	defer conn.Close()
	_, _, _, err = ssh.NewClientConn(conn, host, cfg)
	if hk.Fingerprint != "" {
		return hk, nil
	}
	if err == nil {
		err = errors.New("no host key received")
	}
	return hk, err
}

func dialTCP(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return conn, nil
}

func authMethods(t Target) ([]ssh.AuthMethod, error) {
	switch t.AuthMethod {
	case "password":
		pw := string(t.Secret)
		return []ssh.AuthMethod{
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				out := make([]string, len(qs))
				for i := range qs {
					out[i] = pw
				}
				return out, nil
			}),
		}, nil
	case "private_key":
		signer, err := ParsePrivateKey(t.Secret)
		if err != nil {
			return nil, err
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, nil
	}
	return nil, errors.New("unsupported auth method")
}

// pemBlock matches one armored private key block. The body may contain any
// whitespace (blank lines, CRLF, indentation, or be pasted on a single line).
var pemBlock = regexp.MustCompile(`(?s)-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY)-----(.*?)-----END ((?:[A-Z0-9]+ )*PRIVATE KEY)-----`)

// NormalizePrivateKey rewrites a pasted private key into canonical PEM so
// both the OpenSSH format ("BEGIN OPENSSH PRIVATE KEY") and PEM formats
// ("BEGIN PRIVATE KEY" PKCS#8, "BEGIN RSA/EC PRIVATE KEY") parse reliably even
// when the paste added blank lines, CRLF line endings, indentation or joined
// the lines with spaces. Input that does not look like an armored key is
// returned trimmed and unchanged so the parser can report the error.
func NormalizePrivateKey(secret []byte) []byte {
	s := strings.TrimSpace(strings.ReplaceAll(string(secret), "\r\n", "\n"))
	m := pemBlock.FindStringSubmatch(s)
	if m == nil || m[1] != m[3] {
		return []byte(s)
	}
	label, body := m[1], m[2]
	// Legacy encrypted PEM carries "Proc-Type:" headers; leave it untouched.
	if strings.Contains(body, ":") {
		return []byte(m[0])
	}
	body = strings.Join(strings.Fields(body), "")
	var b strings.Builder
	b.WriteString("-----BEGIN " + label + "-----\n")
	width := 64
	if label == "OPENSSH PRIVATE KEY" {
		width = 70
	}
	for len(body) > width {
		b.WriteString(body[:width] + "\n")
		body = body[width:]
	}
	if body != "" {
		b.WriteString(body + "\n")
	}
	b.WriteString("-----END " + label + "-----\n")
	return []byte(b.String())
}

// ParsePrivateKey accepts unencrypted OpenSSH and PEM (PKCS#8, PKCS#1, SEC1)
// private keys, after normalising whitespace.
func ParsePrivateKey(secret []byte) (ssh.Signer, error) {
	signer, err := ssh.ParsePrivateKey(NormalizePrivateKey(secret))
	if err != nil {
		var pm *ssh.PassphraseMissingError
		if errors.As(err, &pm) || strings.Contains(err.Error(), "encrypted") {
			return nil, errors.New("encrypted private keys are not supported; remove the passphrase first")
		}
		return nil, errors.New("invalid private key: paste an unencrypted OpenSSH (BEGIN OPENSSH PRIVATE KEY) or PEM (BEGIN PRIVATE KEY / BEGIN RSA PRIVATE KEY) key")
	}
	return signer, nil
}

// ValidateSecret checks a credential is usable before it is stored.
func ValidateSecret(method string, secret []byte) error {
	if len(secret) == 0 {
		return errors.New("credential is required")
	}
	if len(secret) > 16<<10 {
		return errors.New("credential too large")
	}
	_, err := authMethods(Target{AuthMethod: method, Secret: secret})
	return err
}

// Dial authenticates against a pinned host key.
func Dial(ctx context.Context, t Target, timeout time.Duration) (*ssh.Client, error) {
	if t.Fingerprint == "" {
		return nil, ErrHostKeyNotTrusted
	}
	auth, err := authMethods(t)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: t.Username, Auth: auth, HostKeyCallback: PinnedCallback(t.Fingerprint), Timeout: timeout}
	conn, err := dialTCP(ctx, t.addr(), timeout)
	if err != nil {
		return nil, err
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, t.addr(), cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

// Shell is an interactive PTY session.
type Shell struct {
	client  *ssh.Client
	session *ssh.Session
	Stdin   io.WriteCloser
	Stdout  io.Reader
}

// OpenShell starts a login shell with a PTY of the given size.
func OpenShell(client *ssh.Client, cols, rows int) (*Shell, error) {
	sess, err := client.NewSession()
	if err != nil {
		return nil, err
	}
	modes := ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 14400, ssh.TTY_OP_OSPEED: 14400}
	if err := sess.RequestPty("xterm-256color", ClampDim(rows, 24), ClampDim(cols, 80), modes); err != nil {
		sess.Close()
		return nil, err
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		sess.Close()
		return nil, err
	}
	sess.Stderr = nil // PTY merges stderr into stdout
	if err := sess.Shell(); err != nil {
		sess.Close()
		return nil, err
	}
	return &Shell{client: client, session: sess, Stdin: stdin, Stdout: stdout}, nil
}

// Resize changes the PTY window size.
func (s *Shell) Resize(cols, rows int) error {
	return s.session.WindowChange(ClampDim(rows, 24), ClampDim(cols, 80))
}

// Wait blocks until the remote shell exits.
func (s *Shell) Wait() error { return s.session.Wait() }

// Close tears down the session and connection.
func (s *Shell) Close() {
	s.session.Close()
	s.client.Close()
}

// ClampDim bounds a terminal dimension to a sane range.
func ClampDim(v, def int) int {
	if v <= 0 {
		return def
	}
	if v > 500 {
		return 500
	}
	return v
}
