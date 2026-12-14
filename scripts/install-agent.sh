#!/usr/bin/env bash
# ==============================================================================
# Edge Dhibix Agent One-Line Installer
# Usage:
#   curl -fsSL https://cdn.edgicode.com/dhibix/downloads/agent/install.sh | sudo \
#     SERVER_ID="srv_..." \
#     AGENT_TOKEN="agt_..." \
#     [SERVER_API_URL="https://dhibix-api.edgicode.com"] \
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
  echo "  curl -fsSL https://cdn.edgicode.com/dhibix/downloads/agent/install.sh | sudo SERVER_ID=\"...\" AGENT_TOKEN=\"...\" bash" >&2
  exit 1
fi

CDN_BASE_URL="${CDN_BASE_URL:-https://cdn.edgicode.com/dhibix/downloads/agent}"
SERVER_API_URL="${SERVER_API_URL:-https://dhibix-api.edgicode.com}"
REPORT_INTERVAL="${REPORT_INTERVAL:-30s}"
VERSION="${VERSION:-latest}"

echo "============================================================"
echo "            EDGE DHIBIX AGENT INSTALLATION                  "
echo "============================================================"
echo "Target Server ID:   ${SERVER_ID}"
echo "Server API URL:     ${SERVER_API_URL}"
echo "Report Interval:    ${REPORT_INTERVAL}"
echo "Release Target:     ${VERSION}"
echo "Download Source:    ${CDN_BASE_URL}"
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
BINARY_NAME="edgicode-agent-linux-${ARCH}"
echo "[+] Detected architecture: linux/${ARCH} (${BINARY_NAME})"

# 4. Resolve release location on the CDN
TMP_DIR="$(mktemp -d -t edgicode-install-XXXXXX)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

RELEASE_URL="${CDN_BASE_URL}/releases/${VERSION}"
TAG_NAME="${VERSION}"
if curl -fsSL "${RELEASE_URL}/VERSION" -o "${TMP_DIR}/VERSION" 2>/dev/null; then
  TAG_NAME="$(tr -d '[:space:]' < "${TMP_DIR}/VERSION")"
fi
echo "[+] Installing version: ${TAG_NAME}"

# 5. Download binary and checksums (public CDN, no credentials)
echo "[+] Downloading ${BINARY_NAME}..."
curl -fSL "${RELEASE_URL}/${BINARY_NAME}" -o "${TMP_DIR}/${BINARY_NAME}"

echo "[+] Verifying SHA256 checksum..."
curl -fsSL "${RELEASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"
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
if systemctl is-active --quiet edgicode-agent 2>/dev/null; then
  echo "[+] Stopping currently running edgicode-agent..."
  systemctl stop edgicode-agent
fi

# 7. Install binary and data directories
echo "[+] Installing binary to /usr/local/bin/edgicode-agent..."
install -d -m 0700 /var/lib/edge-dhibix
install -d -m 0755 /var/lib/edgicode-agent
install -m 0755 "${TMP_DIR}/${BINARY_NAME}" /usr/local/bin/edgicode-agent

# 8. Write configuration file (/etc/edgicode-agent/agent.env)
echo "[+] Configuring /etc/edgicode-agent/agent.env..."
install -d -m 0700 /etc/edgicode-agent
cat << EOF > /etc/edgicode-agent/agent.env
SERVER_ID=${SERVER_ID}
AGENT_TOKEN=${AGENT_TOKEN}
SERVER_API_URL=${SERVER_API_URL}
REPORT_INTERVAL=${REPORT_INTERVAL}
EOF
chmod 0600 /etc/edgicode-agent/agent.env

# 9. Install systemd unit
echo "[+] Writing systemd service /etc/systemd/system/edgicode-agent.service..."
cat << 'EOF' > /etc/systemd/system/edgicode-agent.service
[Unit]
Description=Edge Dhibix Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/edgicode-agent/agent.env
Environment=PRIVILEGED_HELPER=systemd-run
ExecStart=/usr/local/bin/edgicode-agent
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
ReadWritePaths=/var/lib/edge-dhibix /var/lib/edgicode-agent -/srv -/var/www -/opt -/home

[Install]
WantedBy=multi-user.target
EOF

chmod 0644 /etc/systemd/system/edgicode-agent.service

# 10. Enable and start service
echo "[+] Reloading systemd and starting service..."
systemctl daemon-reload
systemctl enable edgicode-agent
systemctl start edgicode-agent

# 11. Verify service health
sleep 3
if systemctl is-active --quiet edgicode-agent; then
  echo "============================================================"
  echo "[✓] SUCCESS: edgicode-agent is active and running!"
  echo "============================================================"
  systemctl status edgicode-agent --no-pager | head -n 12
else
  echo "[-] Warning: edgicode-agent failed to start. Logs:" >&2
  journalctl -u edgicode-agent -n 25 --no-pager >&2
  exit 1
fi
