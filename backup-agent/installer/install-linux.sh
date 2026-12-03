#!/usr/bin/env bash
# ==============================================================================
# Simple 1-Command Linux Installer for Kevbean Local Backup Agent
# Installs restic + backup-agent and automatically starts the systemd service.
# Usage: sudo bash install-linux.sh
# ==============================================================================
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "Please run with sudo: sudo bash $0" >&2
  exit 1
fi

INSTALL_DIR="/opt/kevbean-backup"
DATA_DIR="/etc/kevbean-backup"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "[1/3] Installing Restic (if needed)..."
if ! command -v restic >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq && apt-get install -y restic
  else
    echo "Please install restic using your distro package manager first." >&2
    exit 1
  fi
fi

echo "[2/3] Installing Kevbean Backup Agent to $INSTALL_DIR..."
mkdir -p "$INSTALL_DIR" "$DATA_DIR"
if [[ -f "$SCRIPT_DIR/../target/release/kevbean-backup" ]]; then
  cp "$SCRIPT_DIR/../target/release/kevbean-backup" "$INSTALL_DIR/kevbean-backup"
elif [[ -f "$SCRIPT_DIR/kevbean-backup" ]]; then
  cp "$SCRIPT_DIR/kevbean-backup" "$INSTALL_DIR/kevbean-backup"
else
  echo "kevbean-backup binary not found. Run 'cargo build --release' first." >&2
  exit 1
fi
chmod +x "$INSTALL_DIR/kevbean-backup"

if [[ ! -f "$DATA_DIR/config.toml" ]]; then
  if [[ -f "$SCRIPT_DIR/../config.toml" ]]; then
    cp "$SCRIPT_DIR/../config.toml" "$DATA_DIR/config.toml"
  elif [[ -f "$SCRIPT_DIR/../Config.toml" ]]; then
    cp "$SCRIPT_DIR/../Config.toml" "$DATA_DIR/config.toml"
  elif [[ -f "$SCRIPT_DIR/../config.example.toml" ]]; then
    cp "$SCRIPT_DIR/../config.example.toml" "$DATA_DIR/config.toml"
  fi
fi

echo "[3/3] Registering and starting background service..."
"$INSTALL_DIR/kevbean-backup" service install --config "$DATA_DIR/config.toml" --db-path "$DATA_DIR/backup_history.db"
"$INSTALL_DIR/kevbean-backup" service start

echo ""
echo "Done! Kevbean Backup Agent is running automatically."
echo "Open dashboard: http://localhost:8080"
