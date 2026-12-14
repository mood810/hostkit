#!/usr/bin/env bash
# ==============================================================================
# Edgicode Agent Safe In-Place Updater (with Automatic Rollback)
# Usage:
#   curl -fsSL https://cdn.edgicode.com/dhibix/downloads/agent/update.sh | sudo bash
# Or with a specific version:
#   curl -fsSL https://cdn.edgicode.com/dhibix/downloads/agent/update.sh | sudo VERSION="v0.7.0" bash
# ==============================================================================
set -euo pipefail

# 1. Root check
if [ "$(id -u)" -ne 0 ]; then
  echo "[-] Error: This update script must be run as root (use sudo)." >&2
  exit 1
fi

# 2. Verify agent is already installed
if [ ! -f /usr/local/bin/edgicode-agent ] || [ ! -f /etc/edgicode-agent/agent.env ]; then
  echo "[-] Error: edgicode-agent is not installed on this system." >&2
  echo "    Please run install-agent.sh first." >&2
  exit 1
fi

CDN_BASE_URL="${CDN_BASE_URL:-https://cdn.edgicode.com/dhibix/downloads/agent}"
VERSION="${VERSION:-latest}"
INSTALL_BIN="/usr/local/bin/edgicode-agent"
BACKUP_BIN="/usr/local/bin/edgicode-agent.bak"

echo "============================================================"
echo "          EDGICODE SERVER AGENT IN-PLACE UPDATE             "
echo "============================================================"
echo "Target Release: ${VERSION}"
echo "Current Binary: ${INSTALL_BIN}"
echo "============================================================"

# 4. Detect machine architecture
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
echo "[+] Architecture: linux/${ARCH} (${BINARY_NAME})"

# 5. Resolve release location on the CDN
TMP_DIR="$(mktemp -d -t edgicode-update-XXXXXX)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

RELEASE_URL="${CDN_BASE_URL}/releases/${VERSION}"
TAG_NAME="${VERSION}"
if curl -fsSL "${RELEASE_URL}/VERSION" -o "${TMP_DIR}/VERSION" 2>/dev/null; then
  TAG_NAME="$(tr -d '[:space:]' < "${TMP_DIR}/VERSION")"
fi
echo "[+] Target version: ${TAG_NAME}"

# 6. Download new binary to temporary directory (public CDN, no credentials)
echo "[+] Downloading new binary (${BINARY_NAME})..."
curl -fSL "${RELEASE_URL}/${BINARY_NAME}" -o "${TMP_DIR}/${BINARY_NAME}"
curl -fsSL "${RELEASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

UNIT_FILE="/etc/systemd/system/edgicode-agent.service"
UNIT_UPDATED=0
sync_systemd_unit() {
  [ -f "${UNIT_FILE}" ] || return 0
  local changed
  changed="$(python3 - "${UNIT_FILE}" << 'PY'
import pathlib, sys

path = pathlib.Path(sys.argv[1])
orig = path.read_text()
lines = orig.splitlines()
out = []
has_priv_env = any(l.strip().startswith("Environment=PRIVILEGED_HELPER=") for l in lines)

for l in lines:
    s = l.strip()
    if s == "ProtectHome=read-only":
        out.append("ProtectHome=false")
    elif s.startswith("ReadWritePaths=") and "/var/lib/edge-dhibix" not in s:
        rest = s.split("=", 1)[1].strip()
        if rest == "/var/lib/edgicode-agent":
            out.append("ReadWritePaths=/var/lib/edge-dhibix /var/lib/edgicode-agent -/srv -/var/www -/opt -/home")
        else:
            out.append(f"ReadWritePaths=/var/lib/edge-dhibix {rest}")
    elif s == "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_ADMIN":
        out.append("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_ADMIN CAP_KILL")
    else:
        out.append(l)
    if not has_priv_env and s == "EnvironmentFile=/etc/edgicode-agent/agent.env":
        out.append("Environment=PRIVILEGED_HELPER=systemd-run")
        has_priv_env = True

new = "\n".join(out) + ("\n" if orig.endswith("\n") else "")
if new != orig:
    path.write_text(new)
    print("1")
else:
    print("0")
PY
)"
  if [ "${changed}" = "1" ]; then
    echo "[+] Updated ${UNIT_FILE} (writable file manager roots and helper settings); reloading systemd..."
    systemctl daemon-reload
    UNIT_UPDATED=1
  fi
}

sync_systemd_unit

# 7. Verify Checksum (mandatory)
if true; then
  echo "[+] Verifying SHA256 checksum..."
  EXPECTED_SUM="$(grep " ${BINARY_NAME}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
  ACTUAL_SUM="$(sha256sum "${TMP_DIR}/${BINARY_NAME}" | awk '{print $1}')"

  if [ -z "${EXPECTED_SUM}" ] || [ "${EXPECTED_SUM}" != "${ACTUAL_SUM}" ]; then
    echo "[-] Checksum verification failed! Update aborted." >&2
    echo "    Expected: ${EXPECTED_SUM}" >&2
    echo "    Actual:   ${ACTUAL_SUM}" >&2
    exit 1
  fi
  echo "[+] Checksum OK (${ACTUAL_SUM:0:16}...)"

  # Check if current installed binary is already identical
  CURRENT_SUM="$(sha256sum "${INSTALL_BIN}" | awk '{print $1}')"
  if [ "${CURRENT_SUM}" = "${ACTUAL_SUM}" ]; then
    if [ "${UNIT_UPDATED}" -eq 1 ]; then
      echo "[+] Binary is already up to date (${TAG_NAME}); restarting edgicode-agent for systemd unit changes..."
      systemctl restart edgicode-agent
      sleep 3
      if systemctl is-active --quiet edgicode-agent; then
        echo "[✓] Systemd unit updated and edgicode-agent restarted (${TAG_NAME})."
        systemctl status edgicode-agent --no-pager | head -n 10
        exit 0
      fi
      echo "[-] Failed to restart edgicode-agent after unit update." >&2
      journalctl -u edgicode-agent -n 15 --no-pager >&2
      exit 1
    fi
    echo "[✓] Server is already running this exact binary version (${TAG_NAME}). No update needed."
    exit 0
  fi
fi

# 8. Create safety backup of existing binary
echo "[+] Creating rollback backup at ${BACKUP_BIN}..."
cp -f "${INSTALL_BIN}" "${BACKUP_BIN}"

# 9. In-place atomic replacement
echo "[+] Installing updated binary to ${INSTALL_BIN}..."
install -m 0755 "${TMP_DIR}/${BINARY_NAME}" "${INSTALL_BIN}"

# 10. Restart service and test health
install -d -m 0700 /var/lib/edge-dhibix
echo "[+] Restarting edgicode-agent service..."
systemctl restart edgicode-agent

# Wait 3 seconds to ensure no immediate crash
sleep 3

if systemctl is-active --quiet edgicode-agent; then
  echo "============================================================"
  echo "[✓] UPDATE SUCCESSFUL: edgicode-agent updated to ${TAG_NAME}!"
  echo "============================================================"
  rm -f "${BACKUP_BIN}"
  systemctl status edgicode-agent --no-pager | head -n 10
else
  echo "[-] CRITICAL: Updated agent failed to start! Rolling back..." >&2
  journalctl -u edgicode-agent -n 15 --no-pager >&2

  # Automatic Rollback
  cp -f "${BACKUP_BIN}" "${INSTALL_BIN}"
  systemctl restart edgicode-agent
  echo "[!] Rolled back to previous binary. Service status:" >&2
  systemctl status edgicode-agent --no-pager | head -n 10 >&2
  exit 1
fi
