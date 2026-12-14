// Package enrollment implements one-time token device provisioning against
// the Edge Dhibix backend API.
package enrollment

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/edgicode/edge-dhibix/agent/internal/identity"
)

// HostFacts describes the hardware/system attributes sent during enrollment.
type HostFacts struct {
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	MachineID    string   `json:"machine_id,omitempty"`
	MACAddresses []string `json:"mac_addresses,omitempty"`
}

type enrollRequest struct {
	Token string `json:"token"`
	HostFacts
}

type enrollResponse struct {
	ServerID   string `json:"server_id"`
	AgentToken string `json:"agent_token"`
	Status     string `json:"status,omitempty"`
	Error      string `json:"error,omitempty"`
}

// CollectHostFacts gathers host identity attributes using OS-native interfaces.
func CollectHostFacts() HostFacts {
	host, _ := os.Hostname()
	osName := readOSPrettyName()
	if osName == "" {
		osName = runtime.GOOS + "/" + runtime.GOARCH
	}
	return HostFacts{
		Hostname:     strings.TrimSpace(host),
		OS:           osName,
		Arch:         runtime.GOARCH,
		MachineID:    readMachineID(),
		MACAddresses: readMACAddresses(),
	}
}

func readOSPrettyName() string {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			val := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func readMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		b, err := os.ReadFile(p)
		if err == nil {
			if id := strings.TrimSpace(string(b)); id != "" {
				return id
			}
		}
	}
	return ""
}

func readMACAddresses() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{})
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) == 0 {
			continue
		}
		mac := strings.ToLower(iface.HardwareAddr.String())
		if mac != "" {
			seen[mac] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for mac := range seen {
		out = append(out, mac)
	}
	sort.Strings(out)
	return out
}

func validateEnrollEndpoint(apiURL string) (string, error) {
	clean := strings.TrimRight(strings.TrimSpace(apiURL), "/")
	u, err := url.Parse(clean)
	if err != nil || u.Host == "" {
		return "", errors.New("invalid API URL")
	}
	switch u.Scheme {
	case "https":
		return clean, nil
	case "http":
		h := strings.ToLower(u.Hostname())
		if h == "localhost" || h == "127.0.0.1" || h == "::1" {
			return clean, nil
		}
		return "", errors.New("enrollment requires HTTPS for non-loopback API URLs")
	default:
		return "", fmt.Errorf("unsupported API scheme %q", u.Scheme)
	}
}

// Enroll exchanges a one-time enrollment token for persistent server_id and
// agent_token credentials at POST /api/v1/agent/enroll.
func Enroll(ctx context.Context, client *http.Client, apiURL, oneTimeToken string, facts HostFacts) (identity.Credentials, error) {
	base, err := validateEnrollEndpoint(apiURL)
	if err != nil {
		return identity.Credentials{}, err
	}
	tok := strings.TrimSpace(oneTimeToken)
	if tok == "" {
		return identity.Credentials{}, errors.New("enrollment token is required")
	}
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	reqBody, err := json.Marshal(enrollRequest{
		Token:     tok,
		HostFacts: facts,
	})
	if err != nil {
		return identity.Credentials{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/api/v1/agent/enroll", bytes.NewReader(reqBody))
	if err != nil {
		return identity.Credentials{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return identity.Credentials{}, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return identity.Credentials{}, fmt.Errorf("reading enrollment response: %w", err)
	}

	var parsed enrollResponse
	_ = json.Unmarshal(rawResp, &parsed)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(parsed.Error)
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		// Ensure secrets are never echoed in error text.
		msg = strings.ReplaceAll(msg, tok, "[REDACTED]")
		return identity.Credentials{}, fmt.Errorf("enrollment rejected (%d): %s", resp.StatusCode, msg)
	}

	serverID := strings.TrimSpace(parsed.ServerID)
	agentToken := strings.TrimSpace(parsed.AgentToken)
	if serverID == "" || agentToken == "" {
		return identity.Credentials{}, errors.New("enrollment response omitted server_id or agent_token")
	}

	return identity.Credentials{
		ServerID:   serverID,
		AgentToken: agentToken,
		APIURL:     base,
		EnrolledAt: time.Now().UTC(),
	}, nil
}
