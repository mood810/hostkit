#!/usr/bin/env bash
# ==============================================================================
# HostKit Agent One-Line Installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mood810/hostkit/main/scripts/install-agent.sh | sudo \
#     SERVER_ID="srv_..." \
#     AGENT_TOKEN="agt_..." \
#     [SERVER_API_URL="https://api.your-domain.com"] \
#     bash
# ==============================================================================
set -euo pipefail

# 1. Root check
if [ "$(id -u)" -ne 0 ]; then
  echo "[-] Error: This installation script must be run as root (use sudo)." >&2
  exit 1
fi

# 2. Required parameter validation
MISSING=0
[ -n "${SERVER_ID:-}" ]   || { echo "[-] Missing required variable: SERVER_ID" >&2; MISSING=1; }
[ -n "${AGENT_TOKEN:-}" ] || { echo "[-] Missing required variable: AGENT_TOKEN" >&2; MISSING=1; }

if [ "$MISSING" -ne 0 ]; then
  echo "" >&2
  echo "Usage:" >&2
  echo "  curl -fsSL https://raw.githubusercontent.com/mood810/hostkit/main/scripts/install-agent.sh | sudo SERVER_ID=\"...\" AGENT_TOKEN=\"...\" bash" >&2
  exit 1
fi

REPO_SLUG="${REPO_SLUG:-mood810/hostkit}"
SERVER_API_URL="${SERVER_API_URL:-https://api.your-domain.com}"
REPORT_INTERVAL="${REPORT_INTERVAL:-30s}"
VERSION="${VERSION:-latest}"

if [ -n "${DOWNLOAD_BASE_URL:-}" ]; then
  RELEASE_URL="${DOWNLOAD_BASE_URL%/}"
elif [ "${VERSION}" = "latest" ]; then
  RELEASE_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
else
  RELEASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
fi

echo "============================================================"
echo "               HOSTKIT AGENT INSTALLATION                   "
echo "============================================================"
echo "Target Server ID:   ${SERVER_ID}"
echo "Server API URL:     ${SERVER_API_URL}"
echo "Report Interval:    ${REPORT_INTERVAL}"
echo "Release Target:     ${VERSION}"
echo "Download Source:    ${RELEASE_URL}"
echo "============================================================"

# 3. Detect machine architecture
ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64)
    ARCH="amd64"
    ;;
  aarch64|arm64)
    ARCH="arm64"
    ;;
  *)
    echo "[-] Unsupported architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

BINARY_NAME="hostkit-agent-linux-${ARCH}"
echo "[+] Detected architecture: linux/${ARCH} (${BINARY_NAME})"

# 4. Resolve release location on GitHub Releases
TMP_DIR="$(mktemp -d -t hostkit-install-XXXXXX)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

TAG_NAME="${VERSION}"
if curl -fsSL "${RELEASE_URL}/VERSION" -o "${TMP_DIR}/VERSION" 2>/dev/null; then
  TAG_NAME="$(tr -d '[:space:]' < "${TMP_DIR}/VERSION")"
fi
echo "[+] Installing version: ${TAG_NAME}"

# 5. Download binary and checksums from public GitHub Releases
echo "[+] Downloading ${BINARY_NAME}..."
curl -fSL "${RELEASE_URL}/${BINARY_NAME}" -o "${TMP_DIR}/${BINARY_NAME}"

echo "[+] Verifying SHA256 checksum..."
curl -fSL "${RELEASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

EXPECTED_SUM="$(grep " ${BINARY_NAME}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
ACTUAL_SUM="$(sha256sum "${TMP_DIR}/${BINARY_NAME}" | awk '{print $1}')"

if [ -z "${EXPECTED_SUM}" ] || [ "${EXPECTED_SUM}" != "${ACTUAL_SUM}" ]; then
  echo "[-] Checksum verification failed! Mismatch detected." >&2
  echo "    Expected: ${EXPECTED_SUM:-<missing>}" >&2
  echo "    Actual:   ${ACTUAL_SUM}" >&2
  exit 1
fi
echo "[+] Checksum OK (${ACTUAL_SUM:0:16}...)"

# 6. Stop existing service if running
if systemctl is-active --quiet hostkit-agent 2>/dev/null; then
  echo "[+] Stopping currently running hostkit-agent..."
  systemctl stop hostkit-agent
fi

# 7. Install binary
echo "[+] Installing binary to /usr/local/bin/hostkit-agent..."
install -d -m 0700 /var/lib/hostkit
install -d -m 0755 /var/lib/hostkit-agent
install -m 0755 "${TMP_DIR}/${BINARY_NAME}" /usr/local/bin/hostkit-agent

# 8. Write configuration file (/etc/hostkit-agent/agent.env)
echo "[+] Configuring /etc/hostkit-agent/agent.env..."
install -d -m 0700 /etc/hostkit-agent
cat << EOF > /etc/hostkit-agent/agent.env
SERVER_ID=${SERVER_ID}
AGENT_TOKEN=${AGENT_TOKEN}
SERVER_API_URL=${SERVER_API_URL}
REPORT_INTERVAL=${REPORT_INTERVAL}
EOF
chmod 0600 /etc/hostkit-agent/agent.env

# 9. Install systemd unit
echo "[+] Writing systemd service /etc/systemd/system/hostkit-agent.service..."
cat << 'EOF' > /etc/systemd/system/hostkit-agent.service
[Unit]
Description=HostKit Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/hostkit-agent/agent.env
Environment=PRIVILEGED_HELPER=systemd-run
ExecStart=/usr/local/bin/hostkit-agent
Restart=always
RestartSec=5
User=root
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=false
PrivateTmp=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true
CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_ADMIN CAP_KILL
ReadWritePaths=/var/lib/hostkit /var/lib/hostkit-agent -/srv -/var/www -/opt -/home

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/hostkit-agent.service

# 10. Enable and start service
echo "[+] Reloading systemd and starting service..."
systemctl daemon-reload
systemctl enable hostkit-agent
systemctl start hostkit-agent

# 11. Verify service health
sleep 3
if systemctl is-active --quiet hostkit-agent; then
  echo "============================================================"
  echo "[✓] SUCCESS: hostkit-agent is active and running!"
  echo "============================================================"
  systemctl status hostkit-agent --no-pager | head -n 12
else
  echo "[-] Warning: hostkit-agent failed to start. Logs:" >&2
  journalctl -u hostkit-agent -n 25 --no-pager >&2
  exit 1
fi
