#!/bin/bash
set -e

echo "==============================================="
echo " Installing RansomGuard EDR Systemd Daemon"
echo "==============================================="

if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo ./install_service.sh)"
  exit 1
fi

PROJECT_DIR=$(pwd)
RUST_DIR="$PROJECT_DIR/ransomguard-rs"

# Build the Rust binary if not already built
echo "[1/4] Building Rust Backend..."
cd "$RUST_DIR"
make loader
cd "$PROJECT_DIR"

# Copy binary to /usr/local/bin
echo "[2/4] Deploying binary to /usr/local/bin/rg-loader..."
cp "$RUST_DIR/target/release/rg-loader" /usr/local/bin/rg-loader
chmod +x /usr/local/bin/rg-loader

# Copy service file and enable
echo "[3/4] Installing systemd service..."
cp ransomguard-edr.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable ransomguard-edr.service
systemctl restart ransomguard-edr.service

echo "[4/4] Installation Complete!"
echo "Check status with: sudo systemctl status ransomguard-edr"
