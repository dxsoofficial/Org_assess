#!/bin/bash
# DXSO Enterprise Host Discovery (Linux)
# Supports Safe Mode (default: ARP + ICMP + rDNS + OUI, zero port touch) & Active Mode,
# full CIDR ranges, cat6/fiber pacing, and JSON + CSV + TXT reporting without write races.

set -u

cleanup() {
    echo ""
    echo "[!] Scan interrupted. Stopping background jobs..."
    pkill -P $$ 2>/dev/null || true
    exit 1
}
trap cleanup SIGINT

ORG_NAME=""
TARGET_INPUT=""
TARGETS_FILE=""
MODE="safe"
NET_TIER="cat6"
OUT_DIR=""
ROUTED_L3=false

while [[ $# -gt 0 ]]; do
    case "$1" in
        --org) ORG_NAME="$2"; shift 2 ;;
        --target|-t) TARGET_INPUT="$2"; shift 2 ;;
        --targets-file) TARGETS_FILE="$2"; shift 2 ;;
        --mode) MODE="$2"; shift 2 ;;
        --net-tier) NET_TIER="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        --l3-routed) ROUTED_L3=true; shift ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

if [[ -z "$ORG_NAME" ]]; then
    read -rp "Enter Organization Name: " ORG_NAME
fi
ORG_NAME=$(echo "${ORG_NAME:-Unknown_Org}" | tr ' ' '_')

if [[ -z "$TARGET_INPUT" && -z "$TARGETS_FILE" ]]; then
    read -rp "Enter Subnet/CIDR/Range (e.g., 192.168.1.0/24 or 10.0.0.0/22): " TARGET_INPUT
    echo "Select Mode: [1] Ultra-Safe (default)  [2] Active Service Probing"
    read -rp "Choice [1/2]: " mchoice
    [[ "$mchoice" == "2" ]] && MODE="active"
fi

if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="./$ORG_NAME"
fi
mkdir -p "$OUT_DIR"

CSV_FILE="$OUT_DIR/Host-Discovery.csv"
JSON_FILE="$OUT_DIR/Host-Discovery.json"
TXT_FILE="$OUT_DIR/Host-Discovery.txt"
LOG_FILE="$OUT_DIR/Scan.log"

MAX_CONCURRENT=12
PING_TIMEOUT=1
if [[ "$NET_TIER" == "fiber" ]]; then
    MAX_CONCURRENT=50
fi

# Expand targets using python3 ipaddress for full CIDR support (/16-/32)
expand_targets() {
    python3 - "$TARGET_INPUT" "$TARGETS_FILE" <<'PYEOF'
import ipaddress, re, sys

specs = []
if sys.argv[2]:
    with open(sys.argv[2], "r", encoding="utf-8") as fh:
        specs.extend([l.strip() for l in fh if l.strip() and not l.strip().startswith("#")])
if sys.argv[1]:
    specs.extend([s.strip() for s in sys.argv[1].split(",") if s.strip()])

seen = set()
for spec in specs:
    m_range = re.match(r"^(\d+\.\d+\.\d+)\.(\d+)-(\d+)$", spec)
    m_short = re.match(r"^(\d+\.\d+\.\d+)(?:\.0)?$", spec)
    if m_range:
        prefix, s, e = m_range.group(1), int(m_range.group(2)), int(m_range.group(3))
        for i in range(s, e + 1):
            ip = f"{prefix}.{i}"
            if ip not in seen:
                seen.add(ip); print(ip)
    elif m_short and "/" not in spec:
        prefix = m_short.group(1)
        for i in range(1, 255):
            ip = f"{prefix}.{i}"
            if ip not in seen:
                seen.add(ip); print(ip)
    else:
        net = ipaddress.ip_network(spec, strict=False)
        if net.prefixlen < 16:
            raise SystemExit(f"Prefix /{net.prefixlen} too large (min /16).")
        hosts = list(net.hosts()) if net.num_addresses > 2 else [net.network_address]
        for h in hosts:
            ip = str(h)
            if ip not in seen:
                seen.add(ip); print(ip)
PYEOF
}

TMP_DIR=$(mktemp -d)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUI_JSON="$SCRIPT_DIR/../config/oui_vendors.json"

echo "Starting DXSO Host Discovery ($MODE / $NET_TIER) for $ORG_NAME..." | tee -a "$LOG_FILE"
echo "Timestamp: $(date -Iseconds)" | tee -a "$LOG_FILE"

lookup_vendor() {
    local mac="$1"
    local prefix
    prefix=$(echo "$mac" | cut -d':' -f1-3 | tr '[:lower:]' '[:upper:]')
    if [[ -f "$OUI_JSON" ]]; then
        local res
        res=$(python3 -c "import json,sys; d=json.load(open('$OUI_JSON')); e=d.get('$prefix'); print(e['vendor']+'|'+e.get('role','') if e else '')" 2>/dev/null || true)
        if [[ -n "$res" ]]; then
            echo "$res"
            return
        fi
    fi
    if [[ -f "/usr/share/nmap/nmap-mac-prefixes" ]]; then
        local np
        np=$(echo "$prefix" | tr -d ':')
        local v
        v=$(grep -i "^$np" /usr/share/nmap/nmap-mac-prefixes 2>/dev/null | head -n1 | cut -d' ' -f2-)
        [[ -n "$v" ]] && echo "$v|" && return
    fi
    echo "Unknown|"
}

classify_safe() {
    local host="$1" vendor_role="$2" ttl="$3"
    local lh
    lh=$(echo "$host" | tr '[:upper:]' '[:lower:]')
    if [[ "$lh" =~ wyse|igel|thin|vdi|rds|citrix|horizon ]]; then echo "VDI / Thin Client"; return; fi
    if [[ "$lh" =~ nas|storage|san|synology|qnap|truenas ]]; then echo "NAS Storage"; return; fi
    if [[ "$lh" =~ esxi|proxmox|hyperv|vcenter ]]; then echo "Hypervisor Server"; return; fi
    if [[ "$lh" =~ idrac|ilo|ipmi|bmc ]]; then echo "Server Management (OOB)"; return; fi
    if [[ "$lh" =~ dc|domain|sql|db|exchange|mail|srv|server ]]; then echo "Server System"; return; fi
    if [[ "$lh" =~ sw|switch|router|gw|fw|firewall|ap|wifi ]]; then echo "Network Device"; return; fi
    if [[ "$lh" =~ print|prn|cups ]]; then echo "Printer"; return; fi
    if [[ "$lh" =~ cam|cctv|nvr|dvr ]]; then echo "Camera"; return; fi
    if [[ -n "$vendor_role" ]]; then echo "$vendor_role"; return; fi
    if [[ "$ttl" -gt 128 ]]; then echo "Network Switch / Router"; return; fi
    if [[ "$ttl" -ge 100 && "$ttl" -le 128 ]]; then echo "Windows Endpoint / Server"; return; fi
    if [[ "$ttl" -gt 0 && "$ttl" -le 64 ]]; then echo "Linux / Unix System"; return; fi
    echo "Active Device"
}

classify_active() {
    local ip="$1" host="$2" vendor_role="$3" ttl="$4"
    local type="Unknown"
    timeout 0.5 bash -c "</dev/tcp/$ip/22" &>/dev/null && type="Linux / Unix System"
    timeout 0.5 bash -c "</dev/tcp/$ip/3389" &>/dev/null && type="Windows Endpoint"
    timeout 0.5 bash -c "</dev/tcp/$ip/445" &>/dev/null && type="Windows Endpoint"
    timeout 0.5 bash -c "</dev/tcp/$ip/5985" &>/dev/null && type="Windows Endpoint / Server"
    timeout 0.5 bash -c "</dev/tcp/$ip/9100" &>/dev/null && type="Printer"
    timeout 0.5 bash -c "</dev/tcp/$ip/554" &>/dev/null && type="Camera"
    if [[ "$type" == "Unknown" ]]; then
        type=$(classify_safe "$host" "$vendor_role" "$ttl")
    fi
    echo "$type"
}

check_host() {
    local ip="$1"
    local is_up=false
    local method=""
    local ttl=0

    if [[ "$ROUTED_L3" == false ]] && command -v arping &>/dev/null; then
        if arping -c 1 -w 1 "$ip" &>/dev/null; then
            is_up=true
            method="L2-ARP"
        fi
    fi

    if [[ "$is_up" == false ]]; then
        local p_out
        p_out=$(ping -c 1 -W "$PING_TIMEOUT" "$ip" 2>/dev/null || true)
        if [[ -n "$p_out" ]] && echo "$p_out" | grep -q "ttl="; then
            is_up=true
            ttl=$(echo "$p_out" | sed -n 's/.*ttl=\([0-9]*\).*/\1/p' | head -n1)
            method="ICMP"
        fi
    fi

    local mac=""
    mac=$(ip neigh show "$ip" 2>/dev/null | grep -v "FAILED" | awk '{print $5}' | head -n1 || true)
    if [[ -n "$mac" && "$is_up" == false ]]; then
        is_up=true
        method="ARP-Cache"
    fi

    if [[ "$is_up" == false && "$MODE" == "active" ]]; then
        for p in 445 22 3389 80 443; do
            if timeout 0.4 bash -c "</dev/tcp/$ip/$p" &>/dev/null; then
                is_up=true
                method="L3-TCP:$p"
                break
            fi
        done
    fi

    if [[ "$is_up" == true ]]; then
        local hostname=""
        hostname=$(getent hosts "$ip" 2>/dev/null | awk '{print $2}' | head -n1 || true)
        [[ -z "$mac" ]] && mac="Unknown"

        local vinfo vendor vendor_role
        vinfo=$(lookup_vendor "$mac")
        vendor="${vinfo%%|*}"
        vendor_role="${vinfo#*|}"

        local dtype
        if [[ "$MODE" == "active" ]]; then
            dtype=$(classify_active "$ip" "$hostname" "$vendor_role" "${ttl:-0}")
        else
            dtype=$(classify_safe "$hostname" "$vendor_role" "${ttl:-0}")
        fi

        # Write isolated per-host file to prevent concurrent append race conditions
        printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$ip" "$hostname" "$mac" "$vendor" "$dtype" "$method" > "$TMP_DIR/$ip.row"
        echo "Discovered: $ip ($dtype) [$vendor] via $method" >> "$LOG_FILE"
    fi
}

while IFS= read -r ip; do
    [[ -z "$ip" ]] && continue
    check_host "$ip" &
    while (( $(jobs -r | wc -l) >= MAX_CONCURRENT )); do
        sleep 0.1
    done
done < <(expand_targets)

wait

echo "IPAddress,HostName,MAC,Vendor,DeviceType,DiscoveryMethod" > "$CSV_FILE"
for f in "$TMP_DIR"/*.row; do
    [[ -e "$f" ]] || continue
    IFS=$'\t' read -r ip host mac vendor dtype method < "$f"
    printf '%s,"%s",%s,"%s","%s",%s\n' "$ip" "${host//\"/\"\"}" "$mac" "${vendor//\"/\"\"}" "${dtype//\"/\"\"}" "$method" >> "$CSV_FILE"
done

# Export JSON alongside TXT
python3 - "$CSV_FILE" "$JSON_FILE" "$ORG_NAME" "$MODE" "$NET_TIER" <<'PYEOF'
import csv, json, sys
from datetime import datetime, timezone

csv_path, json_path, org, mode, tier = sys.argv[1:6]
assets = []
with open(csv_path, "r", encoding="utf-8") as fh:
    for row in csv.DictReader(fh):
        dt = row.get("DeviceType", "")
        assets.append({
            "ip": row.get("IPAddress", ""),
            "hostname": row.get("HostName", ""),
            "mac": row.get("MAC", "Unknown"),
            "vendor": row.get("Vendor", "Unknown"),
            "device_type": dt,
            "discovery_method": row.get("DiscoveryMethod", ""),
            "is_vdi_or_thinclient": any(k in dt.lower() for k in ("thin client", "vdi", "rds")),
            "is_infrastructure": any(k in dt.lower() for k in ("network", "firewall", "switch", "hypervisor", "nas", "oob", "printer", "camera", "server")),
        })

with open(json_path, "w", encoding="utf-8") as fh:
    json.dump({
        "organization": org,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_mode": mode,
        "net_tier": tier,
        "total": len(assets),
        "assets": assets,
    }, fh, indent=2)
PYEOF

TOTAL=$(wc -l < "$CSV_FILE")
TOTAL=$((TOTAL - 1))

{
    echo "========================================="
    echo "   DXSO ENTERPRISE HOST DISCOVERY REPORT "
    echo "========================================="
    echo "Organization : $ORG_NAME"
    echo "Date         : $(date)"
    echo "Scan Mode    : $MODE ($NET_TIER)"
    echo "Total Hosts  : $TOTAL"
    echo ""
    printf "%-15s %-25s %-18s %-24s %-24s %s\n" "IP Address" "HostName" "MAC" "Vendor" "Device Type" "Method"
    echo "--------------------------------------------------------------------------------------------------------------------"
    tail -n +2 "$CSV_FILE" | python3 -c "import csv,sys
for r in csv.reader(sys.stdin):
    print(f'{r[0]:<15} {r[1]:<25} {r[2]:<18} {r[3]:<24} {r[4]:<24} {r[5]}')"
} > "$TXT_FILE"

rm -rf "$TMP_DIR"
echo "[+] Scan complete. Total Devices: $TOTAL (CSV/JSON/TXT saved to $OUT_DIR)"
