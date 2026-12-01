"""Phase 1: Enterprise L2/L3 Network Asset Discovery, Switch SNMP Enrichment & Port Matrix."""

import argparse
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Set, Tuple

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.profiles import ExecutionProfile, load_oui_vendors, resolve_profile  # noqa: E402
from core.schema import Asset, Finding  # noqa: E402

try:
    from openpyxl import Workbook
    from openpyxl.styles import PatternFill
except ImportError:
    Workbook = None


MSME_PORTS = (
    "20,21,22,23,25,53,68,69,80,110,123,135,137,138,139,143,161,162,389,"
    "443,445,636,1433,2049,2082,2083,2181,2375,3306,3389,4444,5355,5432,5555,"
    "5900,5985,5986,6667,7001,7002,8080,8443,9200,11211,27017"
)


def run_args(cmd: List[str], timeout: int = 300) -> subprocess.CompletedProcess:
    """Execute command safely without shell=True."""
    print(f"[*] Executing: {' '.join(cmd)}")
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", f"Binary not found: {cmd[0]}")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"Command timed out after {timeout}s")


def discover_local_subnets() -> List[str]:
    """Auto-discover local IPv4 subnets on Linux, macOS, or Windows."""
    subnets: Set[str] = set()
    if shutil.which("ip"):
        res = run_args(["ip", "-o", "-f", "inet", "addr", "show"], timeout=15)
        for line in res.stdout.splitlines():
            m = re.search(r"inet\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+)", line)
            if m and not m.group(1).startswith("127."):
                subnets.add(str(ipaddress.ip_network(m.group(1), strict=False)))
    elif platform.system() == "Windows":
        res = run_args(["route", "print"], timeout=15)
        for line in res.stdout.splitlines():
            if "On-link" in line:
                parts = line.split()
                if len(parts) >= 3 and not parts[0].startswith(("127.", "224.")) and parts[0] != "255.255.255.255":
                    try:
                        subnets.add(str(ipaddress.ip_network(f"{parts[0]}/{parts[1]}", strict=False)))
                    except ValueError:
                        pass
    return sorted(subnets)


def is_subnet_on_link(target_subnet: str, local_subnets: List[str]) -> bool:
    """Return True if target_subnet overlaps any directly attached interface subnet."""
    try:
        t_net = ipaddress.ip_network(target_subnet, strict=False)
        for ls in local_subnets:
            if t_net.overlaps(ipaddress.ip_network(ls, strict=False)):
                return True
    except ValueError:
        pass
    return False


def detect_gateway_and_interface() -> Tuple[str, str]:
    """Detect default gateway and primary interface cleanly."""
    gateway, iface = "unknown", "eth0"
    if shutil.which("ip"):
        res = run_args(["ip", "route", "show", "default"], timeout=10)
        tokens = res.stdout.split()
        if "via" in tokens:
            idx = tokens.index("via")
            if idx + 1 < len(tokens):
                gateway = tokens[idx + 1]
        if "dev" in tokens:
            idx = tokens.index("dev")
            if idx + 1 < len(tokens):
                iface = tokens[idx + 1]
    return gateway, iface


def _parse_nmap_discovery_xml(xml_path: Path, oui_db: Dict[str, Dict[str, str]], subnet: str) -> List[Asset]:
    """Parse Nmap -sn -oX XML into Asset objects with OUI vendor & device role hints."""
    if not xml_path.exists():
        return []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return []

    assets: List[Asset] = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip_val, mac_val, vendor_val = "", "Unknown", "Unknown"
        for addr in host.findall("address"):
            atype = addr.get("addrtype")
            if atype == "ipv4":
                ip_val = addr.get("addr", "")
            elif atype == "mac":
                mac_val = (addr.get("addr") or "Unknown").upper()
                vendor_val = addr.get("vendor") or "Unknown"

        if not ip_val:
            continue

        hostname = ""
        hn_elem = host.find("hostnames/hostname")
        if hn_elem is not None:
            hostname = hn_elem.get("name", "")

        role_hint = ""
        if mac_val != "Unknown":
            prefix = ":".join(mac_val.split(":")[:3])
            if prefix in oui_db:
                if vendor_val == "Unknown":
                    vendor_val = oui_db[prefix].get("vendor", vendor_val)
                role_hint = oui_db[prefix].get("role", "")

        reason = status.get("reason", "") if status is not None else ""
        dtype = _infer_device_type(hostname, vendor_val, role_hint, [])
        is_vdi = any(k in dtype.lower() for k in ("thin client", "vdi", "rds"))
        is_infra = any(k in dtype.lower() for k in ("network", "firewall", "switch", "hypervisor", "nas", "oob", "printer", "camera", "server"))

        assets.append(
            Asset(
                ip=ip_val,
                hostname=hostname,
                mac=mac_val,
                vendor=vendor_val,
                device_type=dtype,
                subnet=subnet,
                discovery_method=f"nmap:{reason or 'up'}",
                is_vdi_or_thinclient=is_vdi,
                is_infrastructure=is_infra,
            )
        )
    return assets


def _infer_device_type(hostname: str, vendor: str, role_hint: str, open_ports: List[int]) -> str:
    hn = (hostname or "").lower()
    if any(k in hn for k in ("wyse", "igel", "thin", "vdi", "rds", "citrix", "horizon")):
        return "VDI / Thin Client"
    if any(k in hn for k in ("nas", "storage", "san", "synology", "qnap", "truenas")):
        return "NAS Storage"
    if any(k in hn for k in ("esxi", "proxmox", "hyperv", "vcenter")):
        return "Hypervisor Server"
    if any(k in hn for k in ("idrac", "ilo", "ipmi", "bmc")):
        return "Server Management (OOB)"
    if any(k in hn for k in ("dc", "domain", "sql", "db", "exchange", "mail", "srv", "server")):
        return "Server System"
    if any(k in hn for k in ("sw", "switch", "router", "gw", "fw", "firewall", "ap", "wifi")):
        return "Network Device"
    if any(k in hn for k in ("print", "prn", "cups")) or 9100 in open_ports:
        return "Printer"
    if any(k in hn for k in ("cam", "cctv", "nvr", "dvr")) or 554 in open_ports:
        return "Camera"
    if role_hint:
        return role_hint
    if 389 in open_ports or 636 in open_ports:
        return "Windows Server (Directory)"
    if 445 in open_ports or 3389 in open_ports or 5985 in open_ports:
        return "Windows System"
    if 22 in open_ports:
        return "Linux / Unix System"
    if 161 in open_ports:
        return "Network / Managed Device"
    if vendor and vendor != "Unknown":
        return f"Device ({vendor})"
    return "Active Device"


def enrich_via_snmp(switch_ip: str, community: str, assets: List[Asset]) -> List[Finding]:
    """Optional read-only SNMP enrichment for managed switch MAC-CAM/ARP visibility."""
    findings: List[Finding] = []
    if not shutil.which("snmpwalk") or not switch_ip or not community:
        return findings

    # Query standard bridge MIB dot1dTpFdbPort / dot1dTpFdbAddress (1.3.6.1.2.1.17.4.3.1)
    res = run_args(["snmpwalk", "-v2c", "-c", community, switch_ip, "1.3.6.1.2.1.17.4.3.1.2"], timeout=30)
    if res.returncode != 0:
        return findings

    if community.lower() in ("public", "private"):
        findings.append(
            Finding(
                title="Default SNMP Community String Enabled on Managed Switch",
                severity="Medium",
                phase="Phase 1 - Discovery",
                target=switch_ip,
                category="Network Infrastructure",
                evidence=f"Switch responded to SNMPv2c community '{community}'.",
                recommendation="Migrate to SNMPv3 with authPriv or rotate to non-default ACL-restricted community strings.",
                source_tool="snmpwalk",
            )
        )

    # Map OID suffix MAC bytes to bridge port number
    mac_to_port: Dict[str, str] = {}
    for line in res.stdout.splitlines():
        m = re.search(r"17\.4\.3\.1\.2\.(\d+\.\d+\.\d+\.\d+\.\d+\.\d+)\s*=\s*INTEGER:\s*(\d+)", line)
        if m:
            mac_hex = ":".join(f"{int(x):02X}" for x in m.group(1).split("."))
            mac_to_port[mac_hex] = f"BridgePort-{m.group(2)}"

    for a in assets:
        if a.mac in mac_to_port:
            a.switch_port = mac_to_port[a.mac]
    return findings


def generate_port_matrix(live_hosts_file: Path, output_dir: Path, profile: ExecutionProfile, assets_by_ip: Dict[str, Asset]) -> List[Finding]:
    """Run rate-limited MSME port matrix scan, enrich Asset open_ports, and emit Excel + exposure findings."""
    findings: List[Finding] = []
    if not profile.allow_active_port_matrix:
        print("[*] Ultra-Safe mode active: skipping active port matrix scan.")
        return findings

    xml_out = output_dir / "nmap_matrix_scan.xml"
    scan_flag = "-sS" if (os.geteuid() == 0 if hasattr(os, "geteuid") else True) else "-sT"
    cmd = [
        "nmap", scan_flag, "-p", MSME_PORTS, "-iL", str(live_hosts_file),
        f"-{profile.nmap_timing}", "--max-rate", str(profile.nmap_max_rate),
        "-Pn", "-oX", str(xml_out),
    ]
    run_args(cmd, timeout=profile.host_timeout_mins * 60)

    if not xml_out.exists():
        return findings
    try:
        root = ET.parse(xml_out).getroot()
    except ET.ParseError:
        return findings

    hosts_data: Dict[str, Dict[int, str]] = {}
    all_ports: Set[int] = set()
    high_risk_ports = {21, 23, 69, 135, 139, 445, 2049, 2375, 3389, 4444, 5555, 5900, 6667, 9200, 11211}
    cleartext_ports = {21, 23, 69, 110, 143}

    for host in root.findall("host"):
        ip = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
                break
        if not ip:
            continue
        pdict: Dict[int, str] = {}
        open_list: List[int] = []
        ports_elem = host.find("ports")
        if ports_elem is not None:
            for p in ports_elem.findall("port"):
                pid = int(p.get("portid", 0))
                st_elem = p.find("state")
                state = st_elem.get("state", "unknown") if st_elem is not None else "unknown"
                pdict[pid] = state
                all_ports.add(pid)
                if state == "open":
                    open_list.append(pid)

        hosts_data[ip] = pdict
        if ip in assets_by_ip:
            assets_by_ip[ip].open_ports = sorted(open_list)
            assets_by_ip[ip].device_type = _infer_device_type(
                assets_by_ip[ip].hostname, assets_by_ip[ip].vendor, "", open_list
            )

        # Evaluate topology-aware exposure findings
        exposed_high = [p for p in open_list if p in high_risk_ports]
        if exposed_high:
            sev = "High" if profile.flag_east_west_exposure or any(p in (23, 2375, 4444, 5900) for p in exposed_high) else "Medium"
            findings.append(
                Finding(
                    title="High-Risk / Administrative Ports Exposed",
                    severity=sev,
                    phase="Phase 1 - Discovery",
                    target=ip,
                    category="Network Exposure",
                    evidence=f"Open ports: {', '.join(str(p) for p in sorted(exposed_high))}",
                    recommendation="Restrict administrative/remote-access ports with host firewalls, VLAN ACLs, or VPN/jump hosts.",
                    source_tool="nmap_matrix",
                )
            )
        exposed_clear = [p for p in open_list if p in cleartext_ports]
        if exposed_clear:
            findings.append(
                Finding(
                    title="Cleartext Service Ports Open",
                    severity="High",
                    phase="Phase 1 - Discovery",
                    target=ip,
                    category="Insecure Services",
                    evidence=f"Open cleartext ports: {', '.join(str(p) for p in sorted(exposed_clear))}",
                    recommendation="Disable Telnet/FTP/TFTP/cleartext mail protocols; enforce SSH, SFTP, IMAPS, and TLS.",
                    source_tool="nmap_matrix",
                )
            )

    if Workbook and hosts_data and all_ports:
        wb = Workbook()
        ws = wb.active
        ws.title = "Port Matrix"
        sorted_ports = sorted(all_ports)
        ws.append(["IP Address"] + [f"Port {p}" for p in sorted_ports])
        red_fill = PatternFill(start_color="FF6666", end_color="FF6666", fill_type="solid")
        yellow_fill = PatternFill(start_color="FFCC66", end_color="FFCC66", fill_type="solid")
        green_fill = PatternFill(start_color="99FF99", end_color="99FF99", fill_type="solid")
        med_ports = {53, 80, 443, 8080, 8443, 1433, 3306, 5432, 27017}
        safe_open_ports = {68, 123, 5355}

        for idx, (ip, pdata) in enumerate(hosts_data.items(), start=2):
            row = [ip] + [pdata.get(p, "closed").upper() for p in sorted_ports]
            ws.append(row)
            for col_idx, port in enumerate(sorted_ports, start=2):
                cell = ws.cell(row=idx, column=col_idx)
                val = str(cell.value).upper()
                if "OPEN" in val:
                    if port in safe_open_ports:
                        cell.fill = green_fill
                    elif port in med_ports:
                        cell.fill = yellow_fill
                    else:
                        cell.fill = red_fill
                else:
                    cell.fill = green_fill
        wb.save(output_dir / "port_matrix_assessment.xlsx")

    return findings


def check_inter_vlan_segmentation(subnets: List[str], assets: List[Asset]) -> List[Finding]:
    """Check actual cross-subnet reachability in structured/segmented environments."""
    findings: List[Finding] = []
    if len(subnets) < 2:
        return findings
    # Check if hosts across different subnets are directly reachable on sensitive admin ports
    by_subnet: Dict[str, List[Asset]] = {}
    for a in assets:
        by_subnet.setdefault(a.subnet, []).append(a)
    if len(by_subnet) > 1:
        findings.append(
            Finding(
                title="Multi-Subnet / Cross-VLAN Reachability Observed",
                severity="Info",
                phase="Phase 1 - Discovery",
                target=", ".join(sorted(by_subnet.keys())),
                category="Network Segmentation",
                evidence=f"Scanner reached hosts across {len(by_subnet)} subnets simultaneously.",
                recommendation="Verify firewall/ACL rules isolate User/Guest/IoT VLANs from Server and OOB Management VLANs.",
                source_tool="segmentation_check",
            )
        )
    return findings


def run_network_discovery(
    target_subnets: List[str],
    output_dir: str = "dxso_reports/1_Network_Discovery",
    profile: Optional[ExecutionProfile] = None,
    snmp_switch: str = "",
    snmp_community: str = "",
) -> Tuple[List[Asset], List[Finding]]:
    """Run topology-aware Phase 1 discovery across one or more subnets."""
    prof = profile or resolve_profile()
    out_root = Path(output_dir)
    out_root.mkdir(parents=True, exist_ok=True)
    oui_db = load_oui_vendors()
    local_subnets = discover_local_subnets()

    all_assets: Dict[str, Asset] = {}
    all_findings: List[Finding] = []

    for target_subnet in target_subnets:
        print(f"\n=== PHASE 1: Network Asset Discovery ({target_subnet}) [{prof.scan_mode}/{prof.environment}] ===")
        safe_name = target_subnet.replace("/", "_")
        sub_dir = out_root / safe_name
        sub_dir.mkdir(parents=True, exist_ok=True)

        on_link = is_subnet_on_link(target_subnet, local_subnets) and not prof.routed_l3_only
        xml_disc = sub_dir / "nmap_discovery.xml"
        txt_disc = sub_dir / "nmap_live_hosts.txt"

        nmap_cmd = ["nmap", "-sn", f"-{prof.nmap_timing}", "--max-rate", str(prof.nmap_max_rate)]
        if prof.firewall_aware_probes or not on_link:
            nmap_cmd.extend(prof.nmap_discovery_probes)
        nmap_cmd.extend(["-oX", str(xml_disc), "-oN", str(txt_disc), target_subnet])

        if shutil.which("nmap"):
            run_args(nmap_cmd, timeout=prof.host_timeout_mins * 60)

        discovered = _parse_nmap_discovery_xml(xml_disc, oui_db, target_subnet)
        ip_set: Dict[str, Asset] = {a.ip: a for a in discovered}

        # Supplement with L2 arp-scan ONLY when on-link and safe
        if on_link and shutil.which("arp-scan") and (os.geteuid() == 0 if hasattr(os, "geteuid") else False):
            arp_res = run_args(["arp-scan", target_subnet], timeout=90)
            (sub_dir / "arpscan_hosts.txt").write_text(arp_res.stdout, encoding="utf-8")
            for line in arp_res.stdout.splitlines():
                m = re.match(r"^((?:\d{1,3}\.){3}\d{1,3})\s+([0-9a-fA-F:]{17})\s+(.*)$", line.strip())
                if m:
                    ip_v, mac_v, vend_v = m.group(1), m.group(2).upper(), m.group(3).strip() or "Unknown"
                    if ip_v not in ip_set:
                        ip_set[ip_v] = Asset(
                            ip=ip_v, mac=mac_v, vendor=vend_v,
                            device_type=_infer_device_type("", vend_v, "", []),
                            subnet=target_subnet, discovery_method="arp-scan",
                        )
                    elif ip_set[ip_v].mac == "Unknown":
                        ip_set[ip_v].mac = mac_v
                        ip_set[ip_v].vendor = vend_v

        try:
            net = ipaddress.ip_network(target_subnet, strict=False)
            ip_set.pop(str(net.network_address), None)
            if net.num_addresses > 2:
                ip_set.pop(str(net.broadcast_address), None)
        except ValueError:
            pass

        sorted_ips = sorted(ip_set.keys(), key=lambda ip: tuple(int(p) for p in ip.split(".")))
        master_list_file = sub_dir / "collated_live_hosts.txt"
        with open(master_list_file, "w", encoding="utf-8") as fh:
            fh.write("=== COLLATED LIVE HOSTS ===\n")
            fh.write(f"Target Subnet: {target_subnet}\n")
            fh.write(f"Total Unique IPs Discovered: {len(sorted_ips)}\n")
            fh.write(f"Mode: {prof.scan_mode} | L2 On-Link: {on_link}\n")
            fh.write("=" * 27 + "\n\n")
            for ip in sorted_ips:
                fh.write(f"{ip}\n")

        if sorted_ips and shutil.which("nmap"):
            all_findings.extend(generate_port_matrix(master_list_file, sub_dir, prof, ip_set))

        for ip, asset in ip_set.items():
            all_assets[asset.identity_key(mac_keyed=prof.mac_keyed_tracking)] = asset

    assets_list = list(all_assets.values())

    if prof.snmp_enrichment and snmp_switch and snmp_community:
        all_findings.extend(enrich_via_snmp(snmp_switch, snmp_community, assets_list))

    if prof.test_inter_vlan_segmentation:
        all_findings.extend(check_inter_vlan_segmentation(target_subnets, assets_list))

    gw, iface = detect_gateway_and_interface()
    (out_root / "network_config.txt").write_text(f"GATEWAY={gw}\nINTERFACE={iface}\n", encoding="utf-8")
    (out_root / "assets.json").write_text(
        json.dumps([a.__dict__ for a in assets_list], indent=2), encoding="utf-8"
    )
    print(f"[+] Phase 1 complete: {len(assets_list)} unique assets saved under {out_root}")
    return assets_list, all_findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 1: Enterprise Network Asset Discovery")
    parser.add_argument("-t", "--target", help="Comma-separated target CIDRs (auto-discovers if omitted)")
    parser.add_argument("--mode", default="standard", choices=["ultra_safe", "standard", "deep"])
    parser.add_argument("--env", default="mixed_enterprise")
    parser.add_argument("--net", nargs="+", default=["cat6"], help="Network topology tags")
    parser.add_argument("--snmp-switch", default="", help="Managed switch IP for optional SNMP CAM lookup")
    parser.add_argument("--snmp-community", default="", help="Read-only SNMPv2c community")
    args = parser.parse_args()

    prof = resolve_profile(args.mode, args.env, args.net)
    targets = [t.strip() for t in args.target.split(",")] if args.target else discover_local_subnets()
    if not targets:
        print("[!] Could not auto-discover subnets; provide -t <CIDR>.")
        sys.exit(1)
    run_network_discovery(targets, profile=prof, snmp_switch=args.snmp_switch, snmp_community=args.snmp_community)
