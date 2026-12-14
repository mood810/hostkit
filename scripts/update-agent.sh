#!/usr/bin/env bash
# ==============================================================================
# HostKit Agent Safe In-Place Updater (with Automatic Rollback)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/mood810/hostkit/main/scripts/update-agent.sh | sudo bash
# Or with a specific version:
#   curl -fsSL https://raw.githubusercontent.com/mood810/hostkit/main/scripts/update-agent.sh | sudo VERSION="v0.7.0" bash
# ==============================================================================
set -euo pipefail

# 1. Root check
if [ "$(id -u)" -ne 0 ]; then
  echo "[-] Error: This update script must be run as root (use sudo)." >&2
  exit 1
fi

# 2. Verify agent is already installed
if [ ! -f /usr/local/bin/hostkit-agent ] || [ ! -f /etc/hostkit-agent/agent.env ]; then
  echo "[-] Error: hostkit-agent is not installed on this system." >&2
  echo "    Please run install-agent.sh first." >&2
  exit 1
fi

REPO_SLUG="${REPO_SLUG:-mood810/hostkit}"
VERSION="${VERSION:-latest}"
INSTALL_BIN="/usr/local/bin/hostkit-agent"
BACKUP_BIN="/usr/local/bin/hostkit-agent.bak"

if [ -n "${DOWNLOAD_BASE_URL:-}" ]; then
  RELEASE_URL="${DOWNLOAD_BASE_URL%/}"
elif [ "${VERSION}" = "latest" ]; then
  RELEASE_URL="https://github.com/${REPO_SLUG}/releases/latest/download"
else
  RELEASE_URL="https://github.com/${REPO_SLUG}/releases/download/${VERSION}"
fi

echo "============================================================"
echo "             HOSTKIT AGENT IN-PLACE UPDATE                  "
echo "============================================================"
echo "Target Release:  ${VERSION}"
echo "Download Source: ${RELEASE_URL}"
echo "Current Binary:  ${INSTALL_BIN}"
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

BINARY_NAME="hostkit-agent-linux-${ARCH}"
echo "[+] Architecture: linux/${ARCH} (${BINARY_NAME})"

# 5. Resolve release location on GitHub Releases
TMP_DIR="$(mktemp -d -t hostkit-update-XXXXXX)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

TAG_NAME="${VERSION}"
if curl -fsSL "${RELEASE_URL}/VERSION" -o "${TMP_DIR}/VERSION" 2>/dev/null; then
  TAG_NAME="$(tr -d '[:space:]' < "${TMP_DIR}/VERSION")"
fi
echo "[+] Target version: ${TAG_NAME}"

# 6. Download new binary to temporary directory
echo "[+] Downloading new binary (${BINARY_NAME})..."
curl -fSL "${RELEASE_URL}/${BINARY_NAME}" -o "${TMP_DIR}/${BINARY_NAME}"
curl -fsSL "${RELEASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

UNIT_FILE="/etc/systemd/system/hostkit-agent.service"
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
    elif s.startswith("ReadWritePaths=") and "/var/lib/hostkit" not in s:
        rest = s.split("=", 1)[1].strip()
        if rest == "/var/lib/hostkit-agent":
            out.append("ReadWritePaths=/var/lib/hostkit /var/lib/hostkit-agent -/srv -/var/www -/opt -/home")
        else:
            out.append(f"ReadWritePaths=/var/lib/hostkit {rest}")
    elif s == "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_ADMIN":
        out.append("CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_SYS_ADMIN CAP_KILL")
    else:
        out.append(l)
    if not has_priv_env and s == "EnvironmentFile=/etc/hostkit-agent/agent.env":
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
    echo "[+] Binary is already up to date (${TAG_NAME}); restarting hostkit-agent for systemd unit changes..."
    systemctl restart hostkit-agent
    sleep 3
    if systemctl is-active --quiet hostkit-agent; then
      echo "[✓] Systemd unit updated and hostkit-agent restarted (${TAG_NAME})."
      systemctl status hostkit-agent --no-pager | head -n 10
      exit 0
    fi
    echo "[-] Failed to restart hostkit-agent after unit update." >&2
    journalctl -u hostkit-agent -n 15 --no-pager >&2
    exit 1
  fi
  echo "[✓] Server is already running this exact binary version (${TAG_NAME}). No update needed."
  exit 0
fi

# 8. Create safety backup of existing binary
echo "[+] Creating rollback backup at ${BACKUP_BIN}..."
cp -f "${INSTALL_BIN}" "${BACKUP_BIN}"

# 9. In-place atomic replacement
echo "[+] Installing updated binary to ${INSTALL_BIN}..."
install -m 0755 "${TMP_DIR}/${BINARY_NAME}" "${INSTALL_BIN}"

# 10. Restart service and test health
install -d -m 0700 /var/lib/hostkit
echo "[+] Restarting hostkit-agent service..."
systemctl restart hostkit-agent

# Wait 3 seconds to ensure no immediate crash
sleep 3
if systemctl is-active --quiet hostkit-agent; then
  echo "============================================================"
  echo "[✓] UPDATE SUCCESSFUL: hostkit-agent updated to ${TAG_NAME}!"
  echo "============================================================"
  rm -f "${BACKUP_BIN}"
  systemctl status hostkit-agent --no-pager | head -n 10
else
  echo "[-] CRITICAL: Updated agent failed to start! Rolling back..." >&2
  journalctl -u hostkit-agent -n 15 --no-pager >&2
  cp -f "${BACKUP_BIN}" "${INSTALL_BIN}"
  systemctl restart hostkit-agent
  echo "[!] Rolled back to previous binary. Service status:" >&2
  systemctl status hostkit-agent --no-pager | head -n 10 >&2
  exit 1
fi
