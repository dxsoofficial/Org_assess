#!/bin/bash
# DXSO Enterprise Endpoint Audit (Linux / Unix / Hypervisor-Shell)
# Designed to run locally or over SSH from the Linux controller.

set -u

HOSTNAME_VAL=$(hostname 2>/dev/null || echo "unknown-linux")
OS_PRETTY=$(grep -m1 '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d '"')
KERNEL_VAL=$(uname -r 2>/dev/null || echo "")
ARCH_VAL=$(uname -m 2>/dev/null || echo "")

# Check SSH hardening
SSH_CFG="/etc/ssh/sshd_config"
PERMIT_ROOT="unknown"
PASS_AUTH="unknown"
if [[ -r "$SSH_CFG" ]]; then
    PERMIT_ROOT=$(grep -Ei '^\s*PermitRootLogin\s+' "$SSH_CFG" | tail -n1 | awk '{print $2}')
    PASS_AUTH=$(grep -Ei '^\s*PasswordAuthentication\s+' "$SSH_CFG" | tail -n1 | awk '{print $2}')
fi

# Check Firewall
FW_STATUS="inactive"
if command -v ufw &>/dev/null && ufw status 2>/dev/null | grep -qi "Status: active"; then
    FW_STATUS="ufw:active"
elif command -v firewall-cmd &>/dev/null && firewall-cmd --state 2>/dev/null | grep -qi "running"; then
    FW_STATUS="firewalld:running"
elif command -v nft &>/dev/null && [[ $(nft list ruleset 2>/dev/null | wc -l) -gt 5 ]]; then
    FW_STATUS="nftables:configured"
elif command -v iptables &>/dev/null && [[ $(iptables -S 2>/dev/null | grep -c '^-A ') -gt 0 ]]; then
    FW_STATUS="iptables:configured"
fi

# Check Docker socket / virtualization
DOCKER_SOCK="false"
[[ -S /var/run/docker.sock ]] && DOCKER_SOCK="true"

# Check sudo NOPASSWD entries
NOPASSWD_COUNT=0
if [[ -r /etc/sudoers ]]; then
    NOPASSWD_COUNT=$(grep -R "NOPASSWD" /etc/sudoers /etc/sudoers.d/ 2>/dev/null | grep -cv '^\s*#' || true)
fi

# Listening ports
LISTEN_PORTS=$(ss -tuln 2>/dev/null | awk 'NR>1 {print $5}' | sed 's/.*://' | sort -nu | tr '\n' ',' | sed 's/,$//')

# Pending security updates (Debian/Ubuntu or RHEL)
UPDATES_PENDING=-1
if command -v apt-get &>/dev/null; then
    UPDATES_PENDING=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst ' || echo -1)
elif command -v dnf &>/dev/null; then
    UPDATES_PENDING=$(dnf check-update -q 2>/dev/null | grep -cv '^$' || echo -1)
fi

echo "@@@ DXSO_JSON_START @@@"
python3 - "$HOSTNAME_VAL" "$OS_PRETTY" "$KERNEL_VAL" "$ARCH_VAL" "${PERMIT_ROOT:-unknown}" "${PASS_AUTH:-unknown}" "$FW_STATUS" "$DOCKER_SOCK" "$NOPASSWD_COUNT" "$LISTEN_PORTS" "$UPDATES_PENDING" <<'PYEOF'
import json, sys
from datetime import datetime, timezone

(hn, osp, kern, arch, root_ssh, pass_ssh, fw, docker_sock, nopass, ports, upd) = sys.argv[1:12]
payload = {
    "schema_version": "2.0",
    "platform": "linux",
    "hostname": hn,
    "collected_at": datetime.now(timezone.utc).isoformat(),
    "system": {"os": osp, "kernel": kern, "architecture": arch},
    "hardening": {
        "firewall": fw,
        "ssh_permit_root_login": root_ssh,
        "ssh_password_auth": pass_ssh,
        "docker_socket_present": docker_sock == "true",
        "sudo_nopasswd_rules": int(nopass or 0),
        "pending_updates": int(upd),
    },
    "network": {
        "listening_ports": [int(p) for p in ports.split(",") if p.isdigit()],
    },
}
print(json.dumps(payload, indent=2))
PYEOF
echo "@@@ DXSO_JSON_END @@@"
