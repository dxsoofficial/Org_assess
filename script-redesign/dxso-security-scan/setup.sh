#!/bin/bash
# DXSO Enterprise Assessment - Linux Controller Setup (OpenVAS + Network + Endpoint Transports)
# Run with: sudo ./setup.sh

set -e
echo "[========= DXSO Framework Linux Controller Setup =========]"
apt-get update -y

echo "[*] Installing Phase 1 & SNMP Tools..."
apt-get install -y nmap arp-scan snmp

echo "[*] Installing Phase 2 Remote Transports (Impacket + SSH)..."
apt-get install -y impacket-scripts python3-impacket openssh-client

echo "[*] Installing Phase 3 & 4 Wireless/Traffic Tools..."
apt-get install -y kismet aircrack-ng tshark zeek iw

echo "[*] Installing Phase 6 & 7 Tools (OSINT, Web, OpenVAS/GVM)..."
apt-get install -y dnsutils urlcrazy dnsrecon theharvester whatweb nikto nuclei gvm python3-pip

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REQ_FILE="$SCRIPT_DIR/../requirements.txt"
if [[ -f "$REQ_FILE" ]]; then
    pip3 install -r "$REQ_FILE" --break-system-packages 2>/dev/null || pip3 install -r "$REQ_FILE"
fi

echo "[========= Setup Complete =========]"
echo "Run 'python3 wrapper.py' from dxso-security-scan/"
