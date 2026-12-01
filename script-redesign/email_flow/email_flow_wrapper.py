from datetime import datetime
import os
import shutil
import subprocess
import sys
import tempfile
import time


def log(msg, level="INFO"):
    colors = {"INFO": "\033[94m", "SUCCESS": "\033[92m", "WARN": "\033[93m", "ERROR": "\033[91m", "RESET": "\033[0m"}
    print(f"{colors.get(level, colors['INFO'])}[{level}] {msg}{colors['RESET']}")


def check_tshark():
    try:
        subprocess.run(["tshark", "--version"], capture_output=True, check=True)
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        return False


def setup_output_dir(org_name):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_out_dir = os.path.abspath(os.path.join(script_dir, "output", org_name))
    log_dir = os.path.join(base_out_dir, "log")
    report_dir = os.path.join(base_out_dir, "report")
    os.makedirs(log_dir, exist_ok=True)
    os.makedirs(report_dir, exist_ok=True)
    return log_dir, report_dir


def run_capture(interface, duration, log_dir):
    temp_pcap = os.path.join(tempfile.gettempdir(), f"email_capture_temp_{int(time.time())}.pcap")
    pcap_file = os.path.join(log_dir, "email_capture.pcap")
    mail_ports = "tcp port 25 or tcp port 465 or tcp port 587 or tcp port 143 or tcp port 993 or tcp port 110 or tcp port 995"
    log(f"Starting passive TShark Email Flow capture on '{interface}' for {duration}s...", "INFO")

    cmd = ["tshark", "-i", interface, "-a", f"duration:{duration}", "-f", mail_ports, "-w", temp_pcap, "-q"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            log(f"TShark error: {proc.stderr.strip()}", "ERROR")
            return ""
        if os.path.exists(temp_pcap) and os.path.getsize(temp_pcap) > 0:
            shutil.move(temp_pcap, pcap_file)
            log(f"Capture complete. Saved to {pcap_file}", "SUCCESS")
            return pcap_file
        log("Capture completed but PCAP file is empty.", "WARN")
    except Exception as exc:
        log(f"Error launching TShark: {exc}", "ERROR")
    return ""


def main():
    print("==========================================================")
    print("   Email Flow Monitoring & Content Analysis (SPAN/PCAP)   ")
    print("==========================================================")

    if not check_tshark():
        log("TShark is not installed or not in PATH.", "ERROR")
        sys.exit(1)

    try:
        org_name = input("\nEnter organization name [default: Unknown_Org]: ").strip().replace(" ", "_") or "Unknown_Org"
        mode = input("Select (1) Passive SPAN/TAP Live Capture or (2) Analyze existing PCAP [default: 2]: ").strip() or "2"
        log_dir, report_dir = setup_output_dir(org_name)

        pcap_file = ""
        if mode == "1":
            interface = input("Enter SPAN/TAP interface (e.g., eth0) [default: eth0]: ").strip() or "eth0"
            dur_str = input("Enter capture duration in seconds [default: 60]: ").strip()
            duration = int(dur_str) if dur_str.isdigit() else 60
            pcap_file = run_capture(interface, duration, log_dir)
        else:
            pcap_path = input("Enter full path to existing PCAP file [leave blank for DNS-only]: ").strip().strip('"').strip("'")
            if pcap_path:
                if os.path.isdir(pcap_path):
                    candidate = os.path.join(pcap_path, "email_capture.pcap")
                    if os.path.isfile(candidate):
                        pcap_file = candidate
                elif os.path.isfile(pcap_path):
                    pcap_file = pcap_path
                if not pcap_file:
                    log(f"PCAP file not found: {pcap_path}", "ERROR")
                    sys.exit(1)

        eml_file = input("\nPath to sample .eml file [leave blank to skip]: ").strip()
        target_domain = input("Target domain for SPF/DMARC posture check [leave blank to skip]: ").strip()

        script_dir = os.path.dirname(os.path.abspath(__file__))
        parser_script = os.path.join(script_dir, "email_flow_parser.py")
        if os.path.exists(parser_script):
            cmd = [sys.executable, parser_script, "--pcap", pcap_file, "--report-dir", report_dir, "--org-name", org_name]
            if eml_file:
                cmd.extend(["--eml", eml_file])
            if target_domain:
                cmd.extend(["--domain", target_domain])
            subprocess.run(cmd, check=True)
        else:
            log(f"Parser script not found at {parser_script}", "ERROR")
    except KeyboardInterrupt:
        log("Email Flow monitoring interrupted by user.", "WARN")


if __name__ == "__main__":
    main()
