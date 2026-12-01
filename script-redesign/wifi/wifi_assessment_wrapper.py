from datetime import datetime
import json
import os
import subprocess
import sys


def log(msg, level="INFO"):
    colors = {"INFO": "\033[94m", "SUCCESS": "\033[92m", "WARN": "\033[93m", "ERROR": "\033[91m", "RESET": "\033[0m"}
    print(f"{colors.get(level, colors['INFO'])}[{level}] {msg}{colors['RESET']}")


def setup_output_dir(org_name):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_out_dir = os.path.abspath(os.path.join(script_dir, "output", org_name, "out_wifi"))
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(base_out_dir, f"assessment_results_{timestamp}")
    os.makedirs(out_dir, exist_ok=True)
    return out_dir


def check_monitor_interface():
    log("Checking for monitor mode interfaces...", "INFO")
    try:
        result = subprocess.run(["iw", "dev"], capture_output=True, text=True)
        current_iface = None
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("Interface"):
                current_iface = line.split()[1]
            elif "type monitor" in line and current_iface:
                log(f"Detected monitor mode interface: {current_iface}", "SUCCESS")
                return current_iface
        return None
    except FileNotFoundError:
        log("'iw' command not found (non-Linux or missing iw).", "WARN")
        return None


def aggregate_reports(out_dir):
    master_report = os.path.join(out_dir, "master_vulnerability_report.txt")
    master_json = os.path.join(out_dir, "master_wifi_findings.json")

    all_findings = []
    for jf in ("kismet_findings.json", "tshark_findings.json", "nmap_findings.json"):
        jpath = os.path.join(out_dir, jf)
        if os.path.exists(jpath):
            try:
                with open(jpath, "r", encoding="utf-8") as fh:
                    all_findings.extend(json.load(fh))
            except Exception:
                pass

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for item in all_findings:
        sev = item.get("severity", "Info")
        counts[sev] = counts.get(sev, 0) + 1

    with open(master_json, "w", encoding="utf-8") as mj:
        json.dump({"severity_summary": counts, "findings": all_findings}, mj, indent=2)

    with open(master_report, "w", encoding="utf-8") as master:
        master.write("==========================================================\n")
        master.write("           MASTER WI-FI VULNERABILITY ASSESSMENT          \n")
        master.write("==========================================================\n")
        master.write(f"Summary: Critical={counts['Critical']} High={counts['High']} Medium={counts['Medium']} Low={counts['Low']} Info={counts['Info']}\n\n")
        for rep_name in ("kismet_vulnerability_report.txt", "tshark_vulnerability_report.txt", "nmap_vulnerability_report.txt"):
            rep_path = os.path.join(out_dir, rep_name)
            if os.path.exists(rep_path):
                master.write(f"--- Included from: {rep_name} ---\n")
                with open(rep_path, "r", encoding="utf-8") as f:
                    master.write(f.read() + "\n\n")

    log(f"Master Wi-Fi reports generated: {master_report} & {master_json}", "SUCCESS")


def main():
    print("==========================================================")
    print("        Wi-Fi & Network Security Assessment Wrapper       ")
    print("==========================================================")
    org_name = input("\nEnter organization name: ").strip().replace(" ", "_") or "Unknown_Org"
    target = input("Enter target IP or CIDR for Nmap [192.168.1.0/24]: ").strip() or "192.168.1.0/24"
    exclude_ips = input("IPs to exclude from Nmap [blank for none]: ").strip()
    mode = input("Scan mode [ultra_safe / standard / deep] (default: standard): ").strip() or "standard"
    net_tier = input("Network tier [cat6 / fiber] (default: cat6): ").strip() or "cat6"
    kismet_hours = float(input("Kismet monitoring hours [0.1]: ").strip() or 0.1)
    tshark_hours = float(input("TShark monitoring hours [0.1]: ").strip() or 0.1)

    out_dir = setup_output_dir(org_name)
    script_dir = os.path.dirname(os.path.abspath(__file__))

    mon = check_monitor_interface()
    if mon:
        subprocess.run([sys.executable, os.path.join(script_dir, "kismet_scan.py"), "--out-dir", out_dir, "--interface", mon, "--duration-hours", str(kismet_hours)])
        subprocess.run([sys.executable, os.path.join(script_dir, "tshark_scan.py"), "--out-dir", out_dir, "--interface", mon, "--duration-hours", str(tshark_hours), "--buffer-mb", "256" if net_tier == "fiber" else "32"])
    else:
        log("Skipping Kismet/TShark monitor capture: no monitor mode interface detected.", "WARN")

    nmap_cmd = [sys.executable, os.path.join(script_dir, "nmap_scan.py"), "--out-dir", out_dir, "--target", target, "--mode", mode, "--net-tier", net_tier]
    if exclude_ips:
        nmap_cmd.extend(["--exclude", exclude_ips])
    subprocess.run(nmap_cmd)
    aggregate_reports(out_dir)


if __name__ == "__main__":
    main()
