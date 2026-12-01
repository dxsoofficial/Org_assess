import argparse
from datetime import datetime
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET


def setup_output_dir(scan_type="out_scan"):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_out_dir = os.path.abspath(os.path.join(script_dir, "output", "Individual_Scan", scan_type))
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(base_out_dir, f"results_{timestamp}")
    os.makedirs(out_dir, exist_ok=True)
    return out_dir


def log(msg, level="INFO"):
    colors = {"INFO": "\033[94m", "SUCCESS": "\033[92m", "WARN": "\033[93m", "ERROR": "\033[91m", "RESET": "\033[0m"}
    print(f"{colors.get(level, colors['INFO'])}[{level}] {msg}{colors['RESET']}")


def parse_nmap_xml_findings(xml_path):
    """Parse Nmap XML into structured JSON findings (ports, NSE script hits, CVEs)."""
    if not os.path.exists(xml_path):
        return []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return []

    findings = []
    for host in root.findall("host"):
        ip = ""
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr", "")
                break
        if not ip:
            continue

        ports_elem = host.find("ports")
        if ports_elem is None:
            continue
        for port in ports_elem.findall("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port.get("portid", "")
            svc = port.find("service")
            svc_name = svc.get("name", "") if svc is not None else ""
            product = svc.get("product", "") if svc is not None else ""
            version = svc.get("version", "") if svc is not None else ""

            for script in port.findall("script"):
                sid = script.get("id", "")
                sout = script.get("output", "")
                cves = sorted(set(re.findall(r"CVE-\d{4}-\d{4,7}", sout)))
                if "VULNERABLE" in sout.upper() or cves:
                    findings.append({
                        "title": f"Nmap NSE Vulnerability ({sid}) on {svc_name or 'port ' + portid}",
                        "severity": "High",
                        "target": ip,
                        "category": "Network Vulnerability",
                        "cve": ", ".join(cves),
                        "evidence": sout.strip()[:400],
                        "recommendation": f"Patch/remediate {product} {version} on port {portid} or restrict access.",
                    })
    return findings


def run_nmap(out_dir, target, max_hours, exclude_ips=None, mode="standard", net_tier="cat6"):
    host_timeout = max(5, int(max_hours * 60))
    max_rate = 2000 if net_tier == "fiber" else 300
    timing = "T2" if mode == "ultra_safe" else ("T4" if net_tier == "fiber" else "T3")

    log(f"Starting Nmap ({mode}/{net_tier}, max-rate={max_rate}) against: {target}", "INFO")

    vuln_report = os.path.join(out_dir, "nmap_vulnerability_report.txt")
    json_path = os.path.join(out_dir, "nmap_findings.json")
    all_findings = []

    try:
        with open(vuln_report, "w", encoding="utf-8") as f_out:
            f_out.write("==========================================================\n")
            f_out.write("             DXSO NMAP ASSESSMENT OUTPUT                  \n")
            f_out.write("==========================================================\n\n")

            # Phase 1: Host discovery
            discover_cmd = ["nmap", "-sn", f"-{timing}", "--max-rate", str(max_rate), "-oG", "-", target]
            if exclude_ips:
                discover_cmd.extend(["--exclude", exclude_ips])
            proc = subprocess.run(discover_cmd, capture_output=True, text=True)
            live_hosts = [
                line.split()[1]
                for line in proc.stdout.splitlines()
                if "Status: Up" in line and len(line.split()) > 1
            ]
            f_out.write(f"Discovered {len(live_hosts)} live host(s).\n\n")
            if not live_hosts:
                log("No live hosts discovered.", "WARN")
                return []

            if mode == "ultra_safe":
                log("Ultra-Safe mode: skipping active service/vuln NSE probing.", "INFO")
                return []

            # Phase 2: Service & safe scripts
            svc_xml = os.path.join(out_dir, "nmap_services.xml")
            svc_cmd = [
                "nmap", f"-{timing}", "--max-rate", str(max_rate), "-sV", "-sC", "-Pn",
                f"--host-timeout={host_timeout}m", "-oX", svc_xml,
            ] + live_hosts
            res_svc = subprocess.run(svc_cmd, capture_output=True, text=True)
            f_out.write("--- SERVICE & SAFE SCAN ---\n" + res_svc.stdout + "\n")
            all_findings.extend(parse_nmap_xml_findings(svc_xml))

            # Phase 3: NSE vuln loop (deep mode only)
            if mode == "deep":
                for ip in live_hosts:
                    vxml = os.path.join(out_dir, f"nmap_vuln_{ip}.xml")
                    vcmd = [
                        "nmap", f"-{timing}", "--max-rate", str(max_rate),
                        "--script", "vuln", "-Pn", f"--host-timeout={host_timeout}m",
                        "-oX", vxml, ip,
                    ]
                    rv = subprocess.run(vcmd, capture_output=True, text=True)
                    f_out.write(f"\n>>>> VULN SCAN: {ip} <<<<\n" + rv.stdout)
                    all_findings.extend(parse_nmap_xml_findings(vxml))

        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(all_findings, jf, indent=2)
        log(f"Nmap completed. Reports saved to {vuln_report} and {json_path}", "SUCCESS")
    except FileNotFoundError:
        log("Nmap is not installed. Skipping step.", "ERROR")
    except Exception as exc:
        log(f"Error executing Nmap: {exc}", "ERROR")
    return all_findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run topology-aware Nmap vulnerability scan.")
    parser.add_argument("--out-dir", required=False)
    parser.add_argument("--target", required=False)
    parser.add_argument("--exclude", required=False)
    parser.add_argument("--max-hours", type=float, default=1.0)
    parser.add_argument("--mode", default="standard", choices=["ultra_safe", "standard", "deep"])
    parser.add_argument("--net-tier", default="cat6", choices=["cat6", "fiber"])
    args = parser.parse_args()

    if not args.target:
        args.target = input("Enter target IP or CIDR [default: 192.168.1.0/24]: ").strip() or "192.168.1.0/24"
    out = args.out_dir or setup_output_dir("out_wifi_nmap")
    os.makedirs(out, exist_ok=True)
    run_nmap(out, args.target, args.max_hours, args.exclude, mode=args.mode, net_tier=args.net_tier)
