package main

// agent.update: cryptographically verified self-update.
//
// Preferred workflow accepts an Ed25519-signed manifest (inline JSON or HTTPS
// manifest_url), verifies the signature against the embedded/configured public
// key before trusting metadata, downloads the binary via HTTPS with io.LimitReader
// bounded to manifest.size, verifies SHA-256 and ELF format on Linux, and
// atomically replaces the running executable (0755, fsync, os.Rename).

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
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

	"github.com/edgicode/edge-dhibix/agent/internal/updater"
)

const maxAgentBinary = 128 << 20

var (
	agentReleaseAssets = map[string]bool{"edgicode-agent-linux-amd64": true, "edgicode-agent-linux-arm64": true}
	agentTagRe         = regexp.MustCompile(`^(agent-)?v?\d+\.\d+\.\d+(-[0-9A-Za-z.-]{1,32})?$`)
	agentSHARe         = regexp.MustCompile(`^[0-9a-f]{64}$`)
	agentSafePath      = regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`)
)

type agentUpdateParams struct {
	Version     string          `json:"version"`
	Asset       string          `json:"asset"`
	SHA256      string          `json:"sha256"`
	Manifest    json.RawMessage `json:"manifest,omitempty"`
	ManifestURL string          `json:"manifest_url,omitempty"`
	BinaryURL   string          `json:"binary_url,omitempty"`
	Size        int64           `json:"size,omitempty"`
	Signature   string          `json:"signature,omitempty"`
}

func init() { handlers["agent.update"] = runAgentUpdate }

func validateAgentUpdateParams(p agentUpdateParams) (agentUpdateParams, error) {
	p.SHA256 = strings.ToLower(strings.TrimSpace(p.SHA256))
	if !agentTagRe.MatchString(p.Version) {
		return p, errors.New("version must be a release tag such as v0.5.2")
	}
	if !agentReleaseAssets[p.Asset] {
		return p, errors.New("asset must be an agent release binary")
	}
	if !agentSHARe.MatchString(p.SHA256) {
		return p, errors.New("sha256 must be a 64-character hex digest")
	}
	return p, nil
}

// downloadRelease fetches the asset from the API and verifies its digest.
func downloadRelease(ctx context.Context, cfg Config, p agentUpdateParams, progress progressFn) ([]byte, error) {
	u := strings.TrimRight(cfg.API, "/") + "/api/v1/agents/releases/" + url.PathEscape(p.Version) + "/" + url.PathEscape(p.Asset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Agent-Token", cfg.Token)
	req.Header.Set("X-Server-ID", cfg.ServerID)
	resp, err := (&http.Client{Timeout: 8 * time.Minute}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("download failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("download failed (%d): %s", resp.StatusCode, limit(strings.TrimSpace(string(b)), 300))
	}
	total := resp.ContentLength
	h := sha256.New()
	buf := make([]byte, 0, max(total, 1<<20))
	chunk := make([]byte, 256<<10)
	lastPct := -1
	for {
		n, rerr := resp.Body.Read(chunk)
		if n > 0 {
			if len(buf)+n > maxAgentBinary {
				return nil, errors.New("release binary is larger than allowed")
			}
			buf = append(buf, chunk[:n]...)
			h.Write(chunk[:n])
			if total > 0 {
				if pct := int(int64(len(buf)) * 50 / total); pct != lastPct && pct%5 == 0 {
					lastPct = pct
					progress(5+pct, fmt.Sprintf("downloading %s (%d%%)", p.Asset, pct*2))
				}
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, fmt.Errorf("download interrupted: %v", rerr)
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != p.SHA256 {
		return nil, fmt.Errorf("checksum mismatch: expected %s, got %s", p.SHA256, got)
	}
	if runtime.GOOS == "linux" {
		if err := updater.VerifyELF(buf); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func resolveRawManifest(ctx context.Context, p agentUpdateParams, ucfg updater.Config) ([]byte, bool, error) {
	if urlStr := strings.TrimSpace(p.ManifestURL); urlStr != "" {
		raw, err := updater.FetchManifest(ctx, urlStr, ucfg)
		return raw, true, err
	}
	if trimmed := strings.TrimSpace(string(p.Manifest)); trimmed != "" && trimmed != "null" {
		return p.Manifest, true, nil
	}
	if strings.TrimSpace(p.Signature) != "" || strings.TrimSpace(p.BinaryURL) != "" {
		raw, err := json.Marshal(updater.Manifest{
			Version:   strings.TrimSpace(p.Version),
			BinaryURL: strings.TrimSpace(p.BinaryURL),
			SHA256:    strings.ToLower(strings.TrimSpace(p.SHA256)),
			Size:      p.Size,
			Signature: strings.TrimSpace(p.Signature),
		})
		return raw, true, err
	}
	return nil, false, nil
}

func runSignedUpdate(
	ctx context.Context,
	p agentUpdateParams,
	pub ed25519.PublicKey,
	targetBin string,
	ucfg updater.Config,
	progress progressFn,
) (updater.Manifest, bool, error) {
	rawManifest, _, err := resolveRawManifest(ctx, p, ucfg)
	if err != nil {
		return updater.Manifest{}, false, err
	}
	if len(pub) == 0 {
		pub, err = updater.PublicKeyFromEnv()
		if err != nil {
			return updater.Manifest{}, false, err
		}
	}
	progress(10, "verifying Ed25519 manifest signature")
	m, err := updater.VerifyManifest(rawManifest, pub)
	if err != nil {
		return updater.Manifest{}, false, err
	}
	progress(25, "downloading verified release "+m.Version)
	payload, err := updater.DownloadAndVerify(ctx, m, ucfg)
	if err != nil {
		return updater.Manifest{}, false, err
	}
	progress(75, "atomically replacing binary")
	if err := updater.AtomicReplace(targetBin, payload); err != nil {
		if errors.Is(err, os.ErrPermission) && privilegedAvailable() {
			if pErr := installViaPrivilegedHelper(ctx, targetBin, payload); pErr != nil {
				return updater.Manifest{}, false, pErr
			}
			return m, true, nil
		}
		return updater.Manifest{}, false, err
	}
	return m, false, nil
}

func installViaPrivilegedHelper(ctx context.Context, bin string, data []byte) error {
	staged, backup := bin+".new", bin+".bak"
	if err := privWriteFile(ctx, staged, data); err != nil {
		return fmt.Errorf("staging binary failed: %v", err)
	}
	if _, err := runPriv(ctx, "chmod", "0755", staged); err != nil {
		_, _ = runPriv(ctx, "rm", "-f", staged)
		return fmt.Errorf("chmod failed: %v", err)
	}
	if _, err := runPriv(ctx, "cp", "-f", "--preserve=mode", bin, backup); err != nil {
		_, _ = runPriv(ctx, "rm", "-f", staged)
		return fmt.Errorf("backup failed: %v", err)
	}
	if _, err := runPriv(ctx, "mv", "-f", staged, bin); err != nil {
		_, _ = runPriv(ctx, "rm", "-f", staged)
		return fmt.Errorf("install failed: %v", err)
	}
	return nil
}

func scheduleRestart(bin string, usedPrivHelper bool) {
	go func() {
		time.Sleep(3 * time.Second)
		bctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		if usedPrivHelper && privilegedAvailable() {
			backup := bin + ".bak"
			script := fmt.Sprintf(`systemctl restart edgicode-agent; sleep 15; `+
				`if systemctl is-active --quiet edgicode-agent; then rm -f '%[2]s'; `+
				`else cp -f '%[2]s' '%[1]s'; systemctl restart edgicode-agent; fi`, bin, backup)
			_, _ = runPriv(bctx, "sh", "-c", script)
			return
		}
		_, _ = updater.RestartService(bctx, updater.DefaultSystemdService)
	}()
}

func runAgentUpdate(ctx context.Context, cfg Config, params json.RawMessage, progress progressFn) (opResult, error) {
	var p agentUpdateParams
	if err := decodeAdmin(params, &p); err != nil {
		return opResult{}, err
	}

	bin, err := os.Executable()
	if err != nil {
		return opResult{}, fmt.Errorf("cannot locate the agent binary: %v", err)
	}
	if r, err := filepath.EvalSymlinks(bin); err == nil {
		bin = r
	}
	if !agentSafePath.MatchString(bin) {
		return opResult{}, fmt.Errorf("refusing to update unusual binary path %q", bin)
	}

	if _, hasManifest, mErr := resolveRawManifest(ctx, p, updater.Config{}); mErr != nil {
		return opResult{}, mErr
	} else if hasManifest {
		m, usedPriv, err := runSignedUpdate(ctx, p, nil, bin, updater.Config{TargetPath: bin}, progress)
		if err != nil {
			return opResult{}, err
		}
		scheduleRestart(bin, usedPriv)
		progress(95, "restart scheduled")
		return opResult{
			Output: fmt.Sprintf("agent %s verified and installed (sha256 %s…); restarting from %s", m.Version, m.SHA256[:12], Version),
			Result: map[string]any{
				"previous_version": Version,
				"version":          m.Version,
				"binary_url":       m.BinaryURL,
				"sha256":           m.SHA256,
				"size":             m.Size,
				"binary":           bin,
				"restarting":       true,
			},
		}, nil
	}

	p, err = validateAgentUpdateParams(p)
	if err != nil {
		return opResult{}, err
	}
	if _, err := exec.LookPath("systemctl"); err != nil && !privilegedAvailable() {
		return opResult{}, errors.New("systemctl is not available; update the agent with scripts/update-agent.sh")
	}

	progress(5, "downloading "+p.Version)
	data, err := downloadRelease(ctx, cfg, p, progress)
	if err != nil {
		return opResult{}, err
	}
	progress(60, "checksum and ELF verified; installing binary")
	usedPriv := false
	if err := updater.AtomicReplace(bin, data); err != nil {
		if errors.Is(err, os.ErrPermission) && privilegedAvailable() {
			if pErr := installViaPrivilegedHelper(ctx, bin, data); pErr != nil {
				return opResult{}, pErr
			}
			usedPriv = true
		} else {
			return opResult{}, fmt.Errorf("atomic install failed: %v", err)
		}
	}

	scheduleRestart(bin, usedPriv)
	progress(95, "restart scheduled")
	return opResult{
		Output: fmt.Sprintf("agent %s installed (sha256 %s…); restarting from %s", p.Version, p.SHA256[:12], Version),
		Result: map[string]any{"previous_version": Version, "version": p.Version, "asset": p.Asset, "sha256": p.SHA256, "binary": bin, "restarting": true},
	}, nil
}
