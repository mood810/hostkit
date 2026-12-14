// Package identity manages persistent device credentials stored on disk with
// strict permissions (0600) and symlink protection, plus environment fallbacks.
package identity

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultPath is the standard persistent location for enrolled agent credentials.
const (
	DefaultPath       = "/var/lib/edge-dhibix/identity.json"
	legacyIdentityPath = "/var/lib/server-admin/identity.json"
)

var (
	ErrSymlink          = errors.New("refusing to follow symlink at identity path")
	ErrLoosePermissions = errors.New("identity file permissions must be 0600 or stricter")
	ErrIncomplete       = errors.New("identity credentials incomplete")
)

// Credentials holds the persistent server identity and authentication token.
type Credentials struct {
	ServerID   string    `json:"server_id"`
	AgentToken string    `json:"agent_token"`
	APIURL     string    `json:"api_url,omitempty"`
	EnrolledAt time.Time `json:"enrolled_at,omitempty"`
}

// String redacts the secret AgentToken so logging Credentials never leaks secrets.
func (c Credentials) String() string {
	return fmt.Sprintf("Credentials{ServerID:%q, APIURL:%q, Token:[REDACTED]}", c.ServerID, c.APIURL)
}

// GoString redacts the secret AgentToken for %#v formatting.
func (c Credentials) GoString() string {
	return c.String()
}

// DefaultIdentityPath returns IDENTITY_FILE when set, otherwise DefaultPath.
func DefaultIdentityPath() string {
	if v := strings.TrimSpace(os.Getenv("IDENTITY_FILE")); v != "" {
		return v
	}
	return DefaultPath
}

// Load reads and validates stored credentials from path without following symlinks.
func Load(path string) (Credentials, error) {
	var creds Credentials
	if strings.TrimSpace(path) == "" {
		path = DefaultIdentityPath()
	}
	info, err := os.Lstat(path)
	if err != nil {
		return creds, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return creds, ErrSymlink
	}
	if !info.Mode().IsRegular() {
		return creds, errors.New("identity path is not a regular file")
	}
	if err := checkPermissions(info.Mode()); err != nil {
		return creds, err
	}

	f, err := openReadNoFollow(path)
	if err != nil {
		return creds, err
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil {
		return creds, err
	}
	if err := checkPermissions(finfo.Mode()); err != nil {
		return creds, err
	}

	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return creds, err
	}
	if err := json.Unmarshal(data, &creds); err != nil {
		return creds, fmt.Errorf("invalid identity file format: %w", err)
	}
	creds.ServerID = strings.TrimSpace(creds.ServerID)
	creds.AgentToken = strings.TrimSpace(creds.AgentToken)
	creds.APIURL = strings.TrimRight(strings.TrimSpace(creds.APIURL), "/")
	if creds.ServerID == "" || creds.AgentToken == "" {
		return Credentials{}, ErrIncomplete
	}
	return creds, nil
}

// Save atomically persists creds to path with mode 0600 and O_NOFOLLOW protection.
func Save(path string, creds Credentials) error {
	creds.ServerID = strings.TrimSpace(creds.ServerID)
	creds.AgentToken = strings.TrimSpace(creds.AgentToken)
	creds.APIURL = strings.TrimRight(strings.TrimSpace(creds.APIURL), "/")
	if creds.ServerID == "" || creds.AgentToken == "" {
		return ErrIncomplete
	}
	if creds.EnrolledAt.IsZero() {
		creds.EnrolledAt = time.Now().UTC()
	}
	if strings.TrimSpace(path) == "" {
		path = DefaultIdentityPath()
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if dirInfo, err := os.Lstat(dir); err == nil && dirInfo.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}

	payload, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return err
	}
	payload = append(payload, '\n')

	randBuf := make([]byte, 8)
	if _, err := rand.Read(randBuf); err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, "."+filepath.Base(path)+".tmp."+hex.EncodeToString(randBuf))
	f, err := openCreateNoFollow0600(tmpPath)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	// Re-check destination for a symlink race immediately prior to rename.
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return ErrSymlink
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// Resolve loads credentials from path first, falling back to environment variables
// when no identity file exists. Tampered or malformed existing identity files fail closed.
func Resolve(path, envServerID, envToken, envAPI string) (Credentials, error) {
	if strings.TrimSpace(path) == "" {
		path = DefaultIdentityPath()
	}
	creds, err := Load(path)
	if errors.Is(err, os.ErrNotExist) && path == DefaultPath {
		if legacyCreds, lErr := Load(legacyIdentityPath); lErr == nil {
			creds, err = legacyCreds, nil
		} else if !errors.Is(lErr, os.ErrNotExist) {
			return Credentials{}, lErr
		}
	}
	if err == nil {
		if creds.APIURL == "" {
			creds.APIURL = strings.TrimRight(strings.TrimSpace(envAPI), "/")
		}
		return creds, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Credentials{}, err
	}

	sid := strings.TrimSpace(envServerID)
	tok := strings.TrimSpace(envToken)
	if sid == "" || tok == "" {
		return Credentials{}, ErrIncomplete
	}
	return Credentials{
		ServerID:   sid,
		AgentToken: tok,
		APIURL:     strings.TrimRight(strings.TrimSpace(envAPI), "/"),
	}, nil
}
