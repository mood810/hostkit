// Package updater implements cryptographically verified agent self-updates
// using Ed25519-signed manifests, bounded HTTPS downloads, SHA-256 digests,
// ELF verification on Linux, and atomic binary replacement.
package updater

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"debug/elf"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// MaxManifestBytes caps signed manifest JSON downloads.
	MaxManifestBytes = 64 << 10
	// MaxBinaryBytes caps verified agent binary downloads at 128 MiB.
	MaxBinaryBytes int64 = 128 << 20
	// DefaultSystemdService is restarted when running under systemd.
	DefaultSystemdService = "edgicode-agent"
)

// DefaultPublicKeyBase64 may be overridden at build time via -ldflags
// "-X github.com/edgicode/edge-dhibix/agent/internal/updater.DefaultPublicKeyBase64=..."
// or at runtime via UPDATE_PUBLIC_KEY.
var DefaultPublicKeyBase64 = ""

var (
	ErrMissingPublicKey = errors.New("ed25519 update public key not configured")
	ErrInvalidSignature = errors.New("manifest ed25519 signature verification failed")
	ErrChecksumMismatch = errors.New("downloaded binary sha256 mismatch")
	ErrSizeMismatch     = errors.New("downloaded binary size mismatch")
	ErrInvalidBinary    = errors.New("downloaded payload is not a valid executable")
)

var (
	semverRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]{1,32})?$`)
	sha256Re = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// Manifest describes a signed agent release payload.
type Manifest struct {
	Version   string `json:"version"`
	BinaryURL string `json:"binary_url"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"`
}

// Config controls how manifests are verified and installed.
type Config struct {
	PublicKey         ed25519.PublicKey
	HTTPClient        *http.Client
	AllowLoopbackHTTP bool
	TargetPath        string
	SystemdService    string
}

// ParsePublicKey decodes a base64- or hex-encoded 32-byte Ed25519 public key.
func ParsePublicKey(raw string) (ed25519.PublicKey, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, ErrMissingPublicKey
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if b, err := hex.DecodeString(trimmed); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	return nil, errors.New("invalid ed25519 public key encoding or length")
}

// PublicKeyFromEnv loads UPDATE_PUBLIC_KEY or falls back to DefaultPublicKeyBase64.
func PublicKeyFromEnv() (ed25519.PublicKey, error) {
	if raw := strings.TrimSpace(os.Getenv("UPDATE_PUBLIC_KEY")); raw != "" {
		return ParsePublicKey(raw)
	}
	return ParsePublicKey(DefaultPublicKeyBase64)
}

// CanonicalManifestBytes constructs the deterministic message covered by Manifest.Signature.
func CanonicalManifestBytes(m Manifest) []byte {
	return []byte(fmt.Sprintf(
		"edgicode-agent-manifest-v1\nversion:%s\nbinary_url:%s\nsha256:%s\nsize:%d\n",
		m.Version,
		m.BinaryURL,
		strings.ToLower(m.SHA256),
		m.Size,
	))
}

// VerifyManifest parses rawJSON and verifies the Ed25519 signature BEFORE
// trusting or validating metadata such as BinaryURL, Version, SHA256, or Size.
func VerifyManifest(rawJSON []byte, pub ed25519.PublicKey) (Manifest, error) {
	if len(pub) != ed25519.PublicKeySize {
		return Manifest{}, ErrMissingPublicKey
	}

	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("malformed manifest json: %w", err)
	}

	sigBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return Manifest{}, ErrInvalidSignature
	}

	if !ed25519.Verify(pub, CanonicalManifestBytes(m), sigBytes) {
		return Manifest{}, ErrInvalidSignature
	}

	// Only parse and validate metadata fields after signature verification succeeds.
	m.Version = strings.TrimSpace(m.Version)
	m.BinaryURL = strings.TrimSpace(m.BinaryURL)
	m.SHA256 = strings.ToLower(strings.TrimSpace(m.SHA256))

	if !semverRe.MatchString(m.Version) {
		return Manifest{}, errors.New("manifest version is invalid")
	}
	if m.Size <= 0 || m.Size > MaxBinaryBytes {
		return Manifest{}, fmt.Errorf("manifest size %d out of bounds (1..%d)", m.Size, MaxBinaryBytes)
	}
	if !sha256Re.MatchString(m.SHA256) {
		return Manifest{}, errors.New("manifest sha256 must be 64 hex characters")
	}
	return m, nil
}

func validateDownloadURL(rawURL string, allowLoopbackHTTP bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return errors.New("invalid binary download URL")
	}
	if u.Scheme == "https" {
		return nil
	}
	if allowLoopbackHTTP && u.Scheme == "http" {
		h := strings.ToLower(u.Hostname())
		if h == "127.0.0.1" || h == "localhost" || h == "::1" {
			return nil
		}
	}
	return errors.New("update downloads require HTTPS")
}

// DownloadAndVerify fetches the signed manifest's binary over HTTPS using a strict
// io.LimitReader matching Manifest.Size, validates SHA-256, and verifies ELF on Linux.
func DownloadAndVerify(ctx context.Context, m Manifest, cfg Config) ([]byte, error) {
	if err := validateDownloadURL(m.BinaryURL, cfg.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Minute}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.BinaryURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("binary download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("binary download failed: status %d", resp.StatusCode)
	}

	// Read at most m.Size+1 bytes to enforce strict upper bound regardless of headers.
	limited := io.LimitReader(resp.Body, m.Size+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("reading binary payload: %w", err)
	}
	if int64(len(payload)) != m.Size {
		return nil, fmt.Errorf("%w: expected %d bytes, got %d", ErrSizeMismatch, m.Size, len(payload))
	}

	sum := sha256.Sum256(payload)
	gotHex := hex.EncodeToString(sum[:])
	wantHex := strings.ToLower(strings.TrimSpace(m.SHA256))
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return nil, fmt.Errorf("%w: expected %s, got %s", ErrChecksumMismatch, wantHex, gotHex)
	}

	if err := verifyPlatformBinary(payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// VerifyELF checks that data is a valid ELF executable or PIE shared binary.
func VerifyELF(data []byte) error {
	if len(data) < 64 {
		return fmt.Errorf("%w: payload shorter than ELF header", ErrInvalidBinary)
	}
	f, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidBinary, err)
	}
	defer f.Close()

	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return fmt.Errorf("%w: unexpected ELF type %v", ErrInvalidBinary, f.Type)
	}
	if runtime.GOOS == "linux" {
		switch runtime.GOARCH {
		case "amd64":
			if f.Machine != elf.EM_X86_64 {
				return fmt.Errorf("%w: ELF machine %v does not match amd64", ErrInvalidBinary, f.Machine)
			}
		case "arm64":
			if f.Machine != elf.EM_AARCH64 {
				return fmt.Errorf("%w: ELF machine %v does not match arm64", ErrInvalidBinary, f.Machine)
			}
		}
	}
	return nil
}

// AtomicReplace writes payload to a temporary file inside targetDir (mode 0755,
// fsynced) and atomically replaces targetPath via os.Rename.
func AtomicReplace(targetPath string, payload []byte) error {
	cleanTarget := filepath.Clean(strings.TrimSpace(targetPath))
	if cleanTarget == "" || cleanTarget == "." {
		return errors.New("target binary path is required")
	}
	dir := filepath.Dir(cleanTarget)
	base := filepath.Base(cleanTarget)
	tmpPath := filepath.Join(dir, "."+base+".tmp")

	f, err := openTempExec(tmpPath)
	if err != nil {
		return fmt.Errorf("create staging binary: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return fmt.Errorf("write staging binary: %w", err)
	}
	if err := f.Chmod(0o755); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod staging binary: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync staging binary: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close staging binary: %w", err)
	}

	if err := os.Rename(tmpPath, cleanTarget); err != nil {
		return fmt.Errorf("atomic replace failed: %w", err)
	}
	cleanup = false
	return nil
}

// FetchManifest downloads raw signed manifest JSON from an HTTPS URL.
func FetchManifest(ctx context.Context, manifestURL string, cfg Config) ([]byte, error) {
	if err := validateDownloadURL(manifestURL, cfg.AllowLoopbackHTTP); err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("manifest request returned status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxManifestBytes))
}

// RestartService triggers a clean systemd restart if running under systemd and
// systemctl is present. Returns whether a restart was triggered.
func RestartService(ctx context.Context, serviceName string) (bool, error) {
	if strings.TrimSpace(serviceName) == "" {
		serviceName = DefaultSystemdService
	}
	if os.Getenv("INVOCATION_ID") == "" {
		if _, err := exec.LookPath("systemctl"); err != nil {
			return false, nil
		}
		check := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", serviceName)
		if check.Run() != nil {
			return false, nil
		}
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return false, nil
	}
	cmd := exec.CommandContext(ctx, "systemctl", "restart", serviceName)
	if out, err := cmd.CombinedOutput(); err != nil {
		return false, fmt.Errorf("systemctl restart %s: %v (%s)", serviceName, err, strings.TrimSpace(string(out)))
	}
	return true, nil
}

// ApplyRawManifest executes the full verified update workflow:
// verify Ed25519 manifest -> bounded HTTPS download -> SHA-256 & ELF check -> atomic replace.
func ApplyRawManifest(ctx context.Context, rawManifest []byte, cfg Config) (Manifest, error) {
	pub := cfg.PublicKey
	if len(pub) == 0 {
		var err error
		pub, err = PublicKeyFromEnv()
		if err != nil {
			return Manifest{}, err
		}
	}
	m, err := VerifyManifest(rawManifest, pub)
	if err != nil {
		return Manifest{}, err
	}
	payload, err := DownloadAndVerify(ctx, m, cfg)
	if err != nil {
		return Manifest{}, err
	}
	target := strings.TrimSpace(cfg.TargetPath)
	if target == "" {
		target, err = os.Executable()
		if err != nil {
			return Manifest{}, fmt.Errorf("locate executable: %w", err)
		}
		if resolved, rerr := filepath.EvalSymlinks(target); rerr == nil {
			target = resolved
		}
	}
	if err := AtomicReplace(target, payload); err != nil {
		return Manifest{}, err
	}
	return m, nil
}
