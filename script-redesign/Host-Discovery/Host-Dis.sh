#!/bin/bash

# ===== Ctrl+C Handling =====
cleanup() {
    echo ""
    echo "[!] Scan interrupted. Stopping all processes..."
    pkill -P $$
    exit 1
}
trap cleanup SIGINT

read -p "Enter Organization Name: " ORG_NAME
ORG_NAME=$(echo "$ORG_NAME" | tr ' ' '_' )

while true; do
    read -p "Enter Subnet (e.g., 192.168.1.0/24, 192.168.1.1-254, or 192.168.1): " INPUT_SUBNET
    # Strip leading/trailing whitespaces
    INPUT_SUBNET=$(echo "$INPUT_SUBNET" | xargs)

    if [[ "$INPUT_SUBNET" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.([0-9]{1,3})-([0-9]{1,3})$ ]]; then
        SUBNET="${BASH_REMATCH[1]}"
        START_IP="${BASH_REMATCH[2]}"
        END_IP="${BASH_REMATCH[3]}"
        break
    elif [[ "$INPUT_SUBNET" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.[0-9]{1,3}/24$ ]]; then
        SUBNET="${BASH_REMATCH[1]}"
        START_IP=1
        END_IP=254
        break
    elif [[ "$INPUT_SUBNET" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\.0$ ]]; then
        SUBNET="${BASH_REMATCH[1]}"
        START_IP=1
        END_IP=254
        break
    elif [[ "$INPUT_SUBNET" =~ ^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})$ ]]; then
        SUBNET="${BASH_REMATCH[1]}"
        START_IP=1
        END_IP=254
        break
    else
        echo "[!] Invalid subnet format. Please enter a 3-octet prefix (192.168.1), standard IP (192.168.1.0), CIDR /24 (192.168.1.0/24), or a range (192.168.1.1-254)."
    fi
done

OUTPUT_DIR="./$ORG_NAME"
mkdir -p "$OUTPUT_DIR"

if [ ! -w "$OUTPUT_DIR" ]; then
    echo "[ERROR] No write permission for $OUTPUT_DIR"
    exit 1
fi

CSV_FILE="$OUTPUT_DIR/Host-Discovery.csv"
TXT_FILE="$OUTPUT_DIR/Host-Discovery.txt"
LOG_FILE="$OUTPUT_DIR/Scan.log"

MAX_CONCURRENT=50
PING_TIMEOUT=1
RETRIES=2

echo "Starting scan for $ORG_NAME..." | tee -a "$LOG_FILE"
echo "Timestamp: $(date)" | tee -a "$LOG_FILE"

echo "IPAddress,HostName,MAC,Vendor,DeviceType" > "$CSV_FILE"
TMP_FILE=$(mktemp)

classify_device() {
    ip=$1
    vendor=$2

    type="Unknown"

    timeout 1 bash -c "</dev/tcp/$ip/22" &>/dev/null && type="Linux Endpoint"
    timeout 1 bash -c "</dev/tcp/$ip/3389" &>/dev/null && type="Windows Endpoint"
    timeout 1 bash -c "</dev/tcp/$ip/445" &>/dev/null && type="Windows Endpoint"
    timeout 1 bash -c "</dev/tcp/$ip/9100" &>/dev/null && type="Printer"
    timeout 1 bash -c "</dev/tcp/$ip/554" &>/dev/null && type="Camera"
    timeout 1 bash -c "</dev/tcp/$ip/80" &>/dev/null && [[ "$type" == "Unknown" ]] && type="Web Device"
    timeout 1 bash -c "</dev/tcp/$ip/443" &>/dev/null && [[ "$type" == "Unknown" ]] && type="Web Device"

    if [[ "$vendor" =~ "Cisco" || "$vendor" =~ "Juniper" ]]; then
        type="Network Device"
    elif [[ "$vendor" =~ "HP" || "$vendor" =~ "Canon" || "$vendor" =~ "Epson" ]]; then
        type="Printer"
    elif [[ "$vendor" =~ "Hikvision" || "$vendor" =~ "Dahua" ]]; then
        type="Camera"
    elif [[ "$vendor" =~ "Dell" || "$vendor" =~ "Lenovo" || "$vendor" =~ "Apple" ]]; then
        [[ "$type" == "Unknown" ]] && type="Endpoint"
    fi

    echo "$type"
}

check_host() {
    ip=$1
    is_up=false

    # Ping to trigger ARP resolution (even if it drops ICMP echo)
    ping -c 1 -W $PING_TIMEOUT $ip > /dev/null 2>&1
    if [ $? -eq 0 ]; then
        is_up=true
    fi

    # Check ARP cache as fallback (finds hosts blocking ping)
    mac=$(ip neigh show $ip | grep -v "FAILED" | awk '{print $5}')

    if [[ "$is_up" == true || -n "$mac" ]]; then
        hostname=$(getent hosts $ip | awk '{print $2}')
        vendor="Unknown"

        if [[ -f "/usr/share/nmap/nmap-mac-prefixes" && -n "$mac" ]]; then
            prefix=$(echo $mac | cut -d':' -f1-3 | tr '[:lower:]' '[:upper:]')
            vendor=$(grep "^$prefix" /usr/share/nmap/nmap-mac-prefixes | cut -d' ' -f2-)
        fi
        
        # If MAC couldn't be resolved but ping worked (e.g., routed network)
        if [[ -z "$mac" ]]; then mac="Unknown"; fi

        device_type=$(classify_device "$ip" "$vendor")

        echo "$ip,$hostname,$mac,$vendor,$device_type" >> "$TMP_FILE"
        echo "Discovered: $ip ($device_type)" >> "$LOG_FILE"
    fi
}

for i in $(seq $START_IP $END_IP); do
    ip="$SUBNET.$i"

    check_host "$ip" &

    while (( $(jobs -r | wc -l) >= MAX_CONCURRENT )); do
        sleep 0.2
    done
done

wait

cat "$TMP_FILE" >> "$CSV_FILE"

TOTAL=$(wc -l < "$TMP_FILE")

# ===== TXT REPORT =====
{
echo "========================================="
echo "     NETWORK DISCOVERY REPORT"
echo "========================================="
echo "Organization : $ORG_NAME"
echo "Date         : $(date)"
echo "Subnet/Range : $SUBNET.$START_IP - $SUBNET.$END_IP"
echo ""

echo "Total Devices Discovered : $TOTAL"
echo ""

echo "========== DEVICE SUMMARY =========="
cut -d',' -f5 "$TMP_FILE" | sort | uniq -c | while read count type; do
    printf "%-20s : %s\n" "$type" "$count"
done

echo ""
echo "========== DEVICE DETAILS =========="
printf "%-15s %-25s %-20s %-25s %-20s\n" "IP Address" "HostName" "MAC" "Vendor" "Device Type"
echo "-----------------------------------------------------------------------------------------------------------"

while IFS=',' read -r ip host mac vendor type; do
    printf "%-15s %-25s %-20s %-25s %-20s\n" "$ip" "$host" "$mac" "$vendor" "$type"
done < "$TMP_FILE"

} > "$TXT_FILE"

rm "$TMP_FILE"

echo ""
echo "Scan complete."
echo "Total Devices: $TOTAL"
