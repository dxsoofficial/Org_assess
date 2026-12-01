import argparse
from datetime import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile

ASSESSMENT_FOCUS = [
    "Encryption Protocol Assessment",
    "Guest Network Configuration",
    "Firewall Integration",
    "Bandwidth and Traffic Monitoring",
    "Authentication Mechanisms",
]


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


def parse_tshark_pcap(out_dir, pcap_out):
    report_path = os.path.join(out_dir, "tshark_vulnerability_report.txt")
    json_path = os.path.join(out_dir, "tshark_findings.json")
    findings = []

    log("Analyzing PCAP for traffic vulnerabilities...", "INFO")

    # 1. Cleartext protocols
    try:
        res = subprocess.run(
            ["tshark", "-r", pcap_out, "-Y", "telnet or ftp or http", "-T", "fields", "-e", "_ws.col.Protocol"],
            capture_output=True, text=True,
        )
        protos = sorted({l.strip() for l in res.stdout.splitlines() if l.strip()})
        if protos:
            findings.append({
                "title": "Cleartext Application Protocol Traffic Observed",
                "severity": "High",
                "target": "Captured Segment",
                "category": "Transport Encryption",
                "evidence": f"Unencrypted protocols: {', '.join(protos)}",
                "recommendation": "Enforce HTTPS/TLS, SSH, and SFTP; disable Telnet and FTP.",
            })
    except Exception:
        pass

    # 2. WEP traffic
    try:
        res = subprocess.run(["tshark", "-r", pcap_out, "-Y", "wlan.wep.iv", "-T", "fields", "-e", "wlan.sa"], capture_output=True, text=True)
        macs = sorted({l.strip() for l in res.stdout.splitlines() if l.strip()})
        if macs:
            findings.append({
                "title": "Active WEP Traffic Detected",
                "severity": "Critical",
                "target": ", ".join(macs[:5]),
                "category": "Wireless Encryption",
                "evidence": f"WEP IV frames observed from {len(macs)} transmitter(s).",
                "recommendation": "Decommission WEP immediately and migrate to WPA2-AES or WPA3.",
            })
    except Exception:
        pass

    # 3. Deauth / Disassoc floods
    try:
        res = subprocess.run(
            ["tshark", "-r", pcap_out, "-Y", "wlan.fc.type_subtype == 12 or wlan.fc.type_subtype == 10", "-T", "fields", "-e", "wlan.sa"],
            capture_output=True, text=True,
        )
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip()]
        if len(lines) > 50:
            findings.append({
                "title": "Elevated Deauthentication / Disassociation Frame Volume",
                "severity": "Medium",
                "target": "Wireless Airspace",
                "category": "WIDS/WIPS",
                "evidence": f"Observed {len(lines)} deauth/disassoc management frames during capture.",
                "recommendation": "Enable 802.11w Protected Management Frames (PMF) and check WIPS alerts.",
            })
    except Exception:
        pass

    # 4. EAPOL without PMF / WPA3 note
    try:
        res = subprocess.run(["tshark", "-r", pcap_out, "-Y", "eapol", "-T", "fields", "-e", "wlan.bssid"], capture_output=True, text=True)
        bssids = sorted({l.strip() for l in res.stdout.splitlines() if l.strip()})
        if bssids:
            findings.append({
                "title": "WPA/WPA2 EAPOL Key Exchanges Observed",
                "severity": "Info",
                "target": ", ".join(bssids[:5]),
                "category": "Authentication Audit",
                "evidence": f"Observed EAPOL handshakes on {len(bssids)} BSSID(s).",
                "recommendation": "Ensure strong >=14-char passphrases or migrate to 802.1X / WPA3-SAE (resistant to offline dictionary attacks).",
            })
    except Exception:
        pass

    # 5. Internal L2/L3 protocol bleed
    try:
        res = subprocess.run(
            ["tshark", "-r", pcap_out, "-Y", "udp.port == 5355 or udp.port == 1900 or udp.port == 5353 or stp", "-T", "fields", "-e", "ip.src"],
            capture_output=True, text=True,
        )
        sources = sorted({l.strip() for l in res.stdout.splitlines() if l.strip()})
        if sources:
            findings.append({
                "title": "Broadcast Name-Resolution / Discovery Protocol Bleed (LLMNR/mDNS/SSDP/STP)",
                "severity": "Medium",
                "target": "LAN / Wireless Segment",
                "category": "Network Hardening",
                "evidence": f"Observed broadcast discovery traffic from {len(sources)} source(s).",
                "recommendation": "Disable LLMNR/NetBIOS where unused and enforce client isolation on Guest Wi-Fi.",
            })
    except Exception:
        pass

    sev_rank = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
    findings.sort(key=lambda x: sev_rank.get(x["severity"], 9))

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("==========================================================\n")
        f.write("             TSHARK VULNERABILITY MAPPING REPORT          \n")
        f.write("==========================================================\n\n")
        if not findings:
            f.write("No specific traffic vulnerabilities identified in PCAP.\n")
        else:
            for item in findings:
                f.write(f"[{item['severity'].upper()}] {item['title']} -> {item['target']}\n")
                f.write(f"    Evidence: {item['evidence']}\n")
                f.write(f"    Fix     : {item['recommendation']}\n\n")

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(findings, jf, indent=2)
    log(f"TShark reports saved to {report_path} and {json_path}", "SUCCESS")
    return findings


def run_tshark(out_dir, interface, duration_hours, buffer_mb=32):
    duration_secs = max(10, int(duration_hours * 3600))
    log(f"Starting TShark capture on {interface} for {duration_hours} hour(s) (buffer={buffer_mb}MB)...", "INFO")

    pcap_out = os.path.join(out_dir, "capture.pcap")
    tshark_out = os.path.join(out_dir, "tshark_out.txt")
    tmp_pcap = os.path.join(tempfile.gettempdir(), f"tshark_capture_{os.getpid()}.pcap")

    try:
        proc = subprocess.run(
            ["tshark", "-i", interface, "-B", str(buffer_mb), "-a", f"duration:{duration_secs}", "-w", tmp_pcap],
            capture_output=True, text=True,
        )
        if os.path.exists(tmp_pcap):
            shutil.move(tmp_pcap, pcap_out)

        if os.path.exists(pcap_out) and os.path.getsize(pcap_out) > 24:
            phs = subprocess.run(["tshark", "-r", pcap_out, "-q", "-z", "io,phs"], capture_output=True, text=True)
            stat = subprocess.run(["tshark", "-r", pcap_out, "-q", "-z", "io,stat,10"], capture_output=True, text=True)
            with open(tshark_out, "w", encoding="utf-8") as f:
                f.write("--- TSHARK PROTOCOL HIERARCHY ---\n" + phs.stdout)
                f.write("\n--- BANDWIDTH METRICS (10s) ---\n" + stat.stdout)
            return parse_tshark_pcap(out_dir, pcap_out)
        log("TShark captured no packets or failed: " + proc.stderr.strip(), "WARN")
    except FileNotFoundError:
        log("TShark is not installed. Skipping step.", "ERROR")
    except Exception as exc:
        log(f"Error executing TShark: {exc}", "ERROR")
    return []


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run TShark capture.")
    parser.add_argument("--out-dir", required=False)
    parser.add_argument("--interface", required=False)
    parser.add_argument("--duration-hours", type=float, default=0.1)
    parser.add_argument("--buffer-mb", type=int, default=32)
    args = parser.parse_args()

    if not args.interface:
        args.interface = input("Enter interface (e.g., wlan0mon or eth0): ").strip()
    if not args.interface:
        sys.exit(1)
    out = args.out_dir or setup_output_dir("out_wifi_tshark")
    os.makedirs(out, exist_ok=True)
    run_tshark(out, args.interface, args.duration_hours, buffer_mb=args.buffer_mb)
