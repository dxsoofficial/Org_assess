import argparse
from datetime import datetime
import json
import os
import sqlite3
import subprocess
import sys
import time

ASSESSMENT_FOCUS = [
    "SSID Review",
    "Encryption & 802.1X/WPA3 Check",
    "Guest Network Configuration",
    "Rogue / Evil-Twin AP Detection",
    "Access Point Placement",
    "WIDS/WIPS Detection",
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


def parse_kismetdb(out_dir, corp_ssid="", corp_oui_prefixes=None):
    kismet_dbs = [f for f in os.listdir(out_dir) if f.endswith(".kismet")]
    if not kismet_dbs:
        log("No .kismet database found to analyze.", "WARN")
        return []

    db_path = os.path.join(out_dir, kismet_dbs[0])
    log(f"Analyzing Kismet database: {db_path}", "INFO")

    report_path = os.path.join(out_dir, "kismet_vulnerability_report.txt")
    json_path = os.path.join(out_dir, "kismet_findings.json")
    findings = []

    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()

        try:
            cursor.execute("SELECT header, text FROM alerts")
            for h, t in cursor.fetchall():
                findings.append({
                    "title": f"WIDS Alert: {h}",
                    "severity": "High",
                    "target": "Wireless",
                    "category": "WIDS/WIPS",
                    "evidence": str(t),
                    "recommendation": "Investigate wireless IDS alert for rogue APs, spoofing, or deauth floods.",
                })
        except sqlite3.OperationalError:
            pass

        cursor.execute("SELECT device FROM devices WHERE type = 'Wi-Fi AP' OR type = 'Wi-Fi Client'")
        for (device_json,) in cursor.fetchall():
            if isinstance(device_json, bytes):
                device_json = device_json.decode("utf-8", errors="ignore")
            try:
                device = json.loads(device_json)
            except Exception:
                continue

            dot11 = device.get("dot11.device", {})
            bssid = device.get("kismet.device.base.mac", "Unknown")

            if device.get("kismet.device.base.type") == "Wi-Fi AP":
                for ssid_entry in dot11.get("dot11.device.advertised_ssid_map", []):
                    ssid = ssid_entry.get("dot11.advertisedssid.ssid", "") or "Hidden"
                    crypt_str = str(ssid_entry.get("dot11.advertisedssid.crypt", ""))
                    wps_state = ssid_entry.get("dot11.advertisedssid.wps_state", 0)

                    if ssid == "Hidden":
                        findings.append({
                            "title": "Hidden SSID Detected",
                            "severity": "Low",
                            "target": bssid,
                            "category": "SSID Hygiene",
                            "evidence": f"BSSID {bssid} suppresses SSID broadcast (does not provide security).",
                            "recommendation": "Rely on WPA2-Enterprise (802.1X) or WPA3 rather than SSID hiding.",
                        })

                    if "Open" in crypt_str or "None" in crypt_str or crypt_str == "":
                        findings.append({
                            "title": "Open Unencrypted Wi-Fi Network",
                            "severity": "Critical",
                            "target": f"{ssid} ({bssid})",
                            "category": "Wireless Encryption",
                            "evidence": f"Crypt={crypt_str or 'None'}",
                            "recommendation": "Enable WPA2/WPA3 encryption or isolate strictly as captive-portal guest VLAN.",
                        })
                    elif "WEP" in crypt_str:
                        findings.append({
                            "title": "Broken WEP Encryption in Use",
                            "severity": "Critical",
                            "target": f"{ssid} ({bssid})",
                            "category": "Wireless Encryption",
                            "evidence": f"Crypt={crypt_str}",
                            "recommendation": "Decommission WEP immediately; upgrade to WPA2-AES or WPA3.",
                        })
                    elif ("WPA1" in crypt_str or ("WPA" in crypt_str and "WPA2" not in crypt_str and "WPA3" not in crypt_str)) or "TKIP" in crypt_str:
                        findings.append({
                            "title": "Deprecated WPA1 / TKIP Cipher Suite",
                            "severity": "High",
                            "target": f"{ssid} ({bssid})",
                            "category": "Wireless Encryption",
                            "evidence": f"Crypt={crypt_str}",
                            "recommendation": "Disable WPA1 and TKIP; enforce WPA2-CCMP (AES) or WPA3-SAE.",
                        })
                    elif "PSK" in crypt_str and "EAP" not in crypt_str and "guest" not in ssid.lower():
                        findings.append({
                            "title": "Corporate/Internal SSID Using Shared PSK Instead of 802.1X",
                            "severity": "Medium",
                            "target": f"{ssid} ({bssid})",
                            "category": "Wireless Authentication",
                            "evidence": f"Crypt={crypt_str}",
                            "recommendation": "Migrate corporate SSIDs to WPA2/WPA3-Enterprise (802.1X/RADIUS) with per-user certs.",
                        })

                    if wps_state:
                        findings.append({
                            "title": "WPS (Wi-Fi Protected Setup) Enabled",
                            "severity": "Medium",
                            "target": f"{ssid} ({bssid})",
                            "category": "Wireless Configuration",
                            "evidence": f"wps_state={wps_state}",
                            "recommendation": "Disable WPS on all enterprise and SOHO access points.",
                        })

                    if "guest" in ssid.lower():
                        findings.append({
                            "title": "Guest Network Discovered",
                            "severity": "Info",
                            "target": f"{ssid} ({bssid})",
                            "category": "Guest Segmentation",
                            "evidence": "Guest SSID detected in airspace.",
                            "recommendation": "Verify AP client isolation and firewall rules blocking RFC1918 internal subnets.",
                        })

                    if corp_ssid and ssid == corp_ssid and corp_oui_prefixes:
                        prefix = ":".join(bssid.upper().split(":")[:3])
                        if prefix not in corp_oui_prefixes:
                            findings.append({
                                "title": "Potential Evil-Twin / Rogue AP Broadcasting Corporate SSID",
                                "severity": "Critical",
                                "target": f"{ssid} ({bssid})",
                                "category": "Rogue AP",
                                "evidence": f"BSSID OUI {prefix} does not match authorized AP vendor prefixes.",
                                "recommendation": "Locate and disconnect unauthorized AP; enable WIPS rogue containment.",
                            })

                signal_dict = device.get("kismet.device.base.signal", {})
                last_signal = signal_dict.get("kismet.common.signal.last_signal", -100) if isinstance(signal_dict, dict) else -100
                if -65 < last_signal < 0:
                    findings.append({
                        "title": "High AP Signal Strength / Potential Perimeter Bleed",
                        "severity": "Low",
                        "target": bssid,
                        "category": "AP Placement",
                        "evidence": f"Signal={last_signal} dBm",
                        "recommendation": "Audit transmit power and AP placement to minimize signal bleed outside facility.",
                    })
        conn.close()
    except Exception as exc:
        log(f"Error parsing Kismet DB: {exc}", "ERROR")

    # Deduplicate
    dedup = []
    seen = set()
    for item in findings:
        k = (item["title"], item["target"])
        if k not in seen:
            seen.add(k)
            dedup.append(item)

    sev_rank = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
    dedup.sort(key=lambda x: sev_rank.get(x["severity"], 9))

    with open(report_path, "w", encoding="utf-8") as f:
        f.write("==========================================================\n")
        f.write("             KISMET VULNERABILITY MAPPING REPORT          \n")
        f.write("==========================================================\n\n")
        if not dedup:
            f.write("No significant Wi-Fi vulnerabilities detected within captured window.\n")
        else:
            for item in dedup:
                f.write(f"[{item['severity'].upper()}] {item['title']} -> {item['target']}\n")
                f.write(f"    Evidence: {item['evidence']}\n")
                f.write(f"    Fix     : {item['recommendation']}\n\n")

    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(dedup, jf, indent=2)
    log(f"Kismet reports saved to {report_path} and {json_path}", "SUCCESS")
    return dedup


def run_kismet(out_dir, interface, duration_hours, corp_ssid="", corp_oui_prefixes=None):
    duration_secs = max(10, int(duration_hours * 3600))
    log(f"Starting Kismet scan on {interface} for {duration_hours} hour(s)...", "INFO")
    kismet_out = os.path.join(out_dir, "kismet_out.txt")
    try:
        with open(kismet_out, "w", encoding="utf-8") as f:
            process = subprocess.Popen(
                ["kismet", "-c", interface, "--no-ncurses"],
                stdout=f, stderr=subprocess.STDOUT, cwd=out_dir,
            )
            time.sleep(duration_secs)
            process.terminate()
            process.wait(timeout=10)
        return parse_kismetdb(out_dir, corp_ssid=corp_ssid, corp_oui_prefixes=corp_oui_prefixes)
    except FileNotFoundError:
        log("Kismet is not installed. Skipping step.", "ERROR")
    except Exception as exc:
        log(f"Error executing Kismet: {exc}", "ERROR")
    return []


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run Kismet passive Wi-Fi security scan.")
    parser.add_argument("--out-dir", required=False)
    parser.add_argument("--interface", required=False)
    parser.add_argument("--duration-hours", type=float, default=0.1)
    parser.add_argument("--corp-ssid", default="")
    args = parser.parse_args()

    if not args.interface:
        args.interface = input("Enter monitor mode interface (e.g., wlan0mon): ").strip()
    if not args.interface:
        sys.exit(1)
    out = args.out_dir or setup_output_dir("out_wifi_kismet")
    os.makedirs(out, exist_ok=True)
    run_kismet(out, args.interface, args.duration_hours, corp_ssid=args.corp_ssid)
