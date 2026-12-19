#!/usr/bin/env bash
# ==============================================================================
# Kevbean Backup Agent — Linux & Headless Server CLI Installer (systemd)
#
# Examples:
#   # Interactive install
#   sudo bash install.sh
#
#   # Non-interactive Server install (binds 0.0.0.0:8080, 7-day retention)
#   sudo bash install.sh --server \
#     --repo /mnt/backup/restic-repo \
#     --password "STRONG_PASSWORD" \
#     --sources "/etc,/home,/var/www" \
#     --retention-days 7
# ==============================================================================
set -euo pipefail

MODE="desktop"
BIND_ADDR=""
REPO_PATH="/var/backups/kevbean-restic"
REPO_PASS="CHANGE_ME_STRONG_PASSWORD"
SOURCES="/etc,/home"
RETENTION_DAYS="7"
BINARY_SRC=""
INSTALL_BIN="/usr/local/bin/kevbean-backup"
CONFIG_DIR="/etc/kevbean-backup"
DATA_DIR="/var/lib/kevbean-backup"
SERVICE_FILE="/etc/systemd/system/kevbean-backup.service"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --server)
      MODE="server"
      shift
      ;;
    --bind)
      BIND_ADDR="$2"
      shift 2
      ;;
    --repo)
      REPO_PATH="$2"
      shift 2
      ;;
    --password)
      REPO_PASS="$2"
      shift 2
      ;;
    --sources)
      SOURCES="$2"
      shift 2
      ;;
    --retention-days)
      RETENTION_DAYS="$2"
      shift 2
      ;;
    --binary)
      BINARY_SRC="$2"
      shift 2
      ;;
    -h|--help)
      cat <<EOF
Kevbean Backup — Linux & Server CLI Installer

Usage:
  sudo bash install.sh [OPTIONS]

Options:
  --server                  Configure headless server mode (binds 0.0.0.0:8080)
  --bind <ADDR>             Override HTTP bind address (default: 127.0.0.1:8080 or 0.0.0.0:8080 in --server mode)
  --repo <PATH>             Restic repository path (default: /var/backups/kevbean-restic)
  --password <PASS>         Restic repository password
  --sources <CSV>           Comma-separated source directories (default: /etc,/home)
  --retention-days <N>      Daily snapshots to retain (default: 7)
  --binary <PATH>           Path to prebuilt kevbean-backup binary (otherwise builds via cargo)
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "ERROR: Please run this installer as root (sudo bash install.sh ...)." >&2
  exit 1
fi

if [[ -z "$BIND_ADDR" ]]; then
  if [[ "$MODE" == "server" ]]; then
    BIND_ADDR="0.0.0.0:8080"
  else
    BIND_ADDR="127.0.0.1:8080"
  fi
fi

echo "=== Kevbean Backup CLI Installer (mode=${MODE}, bind=${BIND_ADDR}) ==="

# 1. Ensure Restic CLI is installed
if ! command -v restic >/dev/null 2>&1; then
  echo "[1/5] Installing restic..."
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -y && apt-get install -y restic
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y restic
  elif command -v yum >/dev/null 2>&1; then
    yum install -y epel-release && yum install -y restic
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm restic
  else
    echo "WARNING: Could not auto-install restic. Please install restic manually and add it to PATH."
  fi
else
  echo "[1/5] Restic found: $(command -v restic)"
fi

# 2. Locate or build kevbean-backup binary
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ -n "$BINARY_SRC" && -f "$BINARY_SRC" ]]; then
  SRC_BIN="$BINARY_SRC"
elif [[ -f "${SCRIPT_DIR}/kevbean-backup" ]]; then
  SRC_BIN="${SCRIPT_DIR}/kevbean-backup"
elif [[ -f "${PROJECT_DIR}/target/release/kevbean-backup" ]]; then
  SRC_BIN="${PROJECT_DIR}/target/release/kevbean-backup"
else
  echo "[2/5] Building kevbean-backup from source via cargo..."
  if ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: Neither a prebuilt binary (--binary) nor cargo was found." >&2
    exit 1
  fi
  (cd "$PROJECT_DIR" && cargo build --release --bin kevbean-backup)
  SRC_BIN="${PROJECT_DIR}/target/release/kevbean-backup"
fi

echo "[2/5] Installing binary to ${INSTALL_BIN}..."
systemctl stop kevbean-backup.service >/dev/null 2>&1 || true
install -m 0755 "$SRC_BIN" "$INSTALL_BIN"

# 3. Create directories & generate config.toml if absent
echo "[3/5] Initializing configuration & data directories..."
mkdir -p "$CONFIG_DIR" "$DATA_DIR" "$CONFIG_DIR/rules" "$CONFIG_DIR/models"
if [[ -d "${PROJECT_DIR}/rules" ]]; then
  cp -n "${PROJECT_DIR}/rules/"* "$CONFIG_DIR/rules/" 2>/dev/null || true
fi

CONFIG_FILE="${CONFIG_DIR}/config.toml"
DB_FILE="${DATA_DIR}/backup_history.db"
if [[ ! -f "$CONFIG_FILE" ]]; then
  "$INSTALL_BIN" init-config \
    --config "$CONFIG_FILE" \
    --repo "$REPO_PATH" \
    --password "$REPO_PASS" \
    --sources "$SOURCES" \
    --retention-days "$RETENTION_DAYS" \
    --bind "$BIND_ADDR"
  chmod 0600 "$CONFIG_FILE"
else
  echo "      Existing config preserved: ${CONFIG_FILE}"
fi

# 4. Write & enable systemd service
echo "[4/5] Registering systemd service (${SERVICE_FILE})..."
cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=Kevbean Backup, Device Monitor, EDR & AI Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${DATA_DIR}
Environment="BACKUP_AGENT_BIND=${BIND_ADDR}"
ExecStart=${INSTALL_BIN} --config "${CONFIG_FILE}" --db-path "${DB_FILE}"
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable kevbean-backup.service
systemctl restart kevbean-backup.service

# 5. Summary
echo "[5/5] Installation complete!"
echo "------------------------------------------------------------"
echo "  Service : systemctl status kevbean-backup"
echo "  Config  : ${CONFIG_FILE}"
echo "  DB      : ${DB_FILE}"
echo "  URL     : http://${BIND_ADDR}"
echo "  CLI     : kevbean-backup status | backup | prune"
if [[ "$MODE" == "server" ]]; then
  echo "  Tip     : Open port 8080 on your private/VPN firewall if needed (e.g. ufw allow 8080/tcp)"
fi
echo "------------------------------------------------------------"
