from datetime import datetime
import os
import subprocess
import sys
import time


def log(msg, level="INFO"):
    colors = {"INFO": "\033[94m", "SUCCESS": "\033[92m", "WARN": "\033[93m", "ERROR": "\033[91m", "RESET": "\033[0m"}
    print(f"{colors.get(level, colors['INFO'])}[{level}] {msg}{colors['RESET']}")


def setup_output_dir(org_name):
    script_dir = os.path.dirname(os.path.abspath(__file__))
    base_out_dir = os.path.abspath(os.path.join(script_dir, "output", org_name, "out_data_transfer"))
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_dir = os.path.join(base_out_dir, f"data_transfer_logs_{timestamp}")
    os.makedirs(out_dir, exist_ok=True)
    log(f"Created output directory: {out_dir}", "SUCCESS")
    return out_dir


def main():
    print("==========================================================")
    print("   Data Transfer Monitoring Wrapper - Suricata (SPAN/TAP) ")
    print("==========================================================")

    if hasattr(os, "geteuid") and os.geteuid() != 0:
        log("WARNING: Raw interface capture typically requires root (sudo).", "WARN")
        time.sleep(1)

    try:
        org_name = input("\nEnter organization name: ").strip().replace(" ", "_") or "Unknown_Org"
        interface = input("Enter capture interface (SPAN mirror / TAP / host NIC) [default: eth0]: ").strip() or "eth0"
        duration_input = input("Enter duration to monitor in minutes [default: 5]: ").strip()
        duration_mins = int(duration_input) if duration_input.isdigit() else 5

        log("Capture mode: Passive SPAN/RSPAN/TAP/Host interface (non-disruptive).", "INFO")
        out_dir = setup_output_dir(org_name)
        script_dir = os.path.dirname(os.path.abspath(__file__))
        suricata_script = os.path.join(script_dir, "suricata_scan.py")

        if os.path.exists(suricata_script):
            subprocess.run([
                sys.executable, suricata_script,
                "--out-dir", out_dir,
                "--interface", interface,
                "--duration-mins", str(duration_mins),
            ])
        else:
            log("suricata_scan.py not found.", "ERROR")

        log(f"Monitoring complete! Results in '{os.path.abspath(out_dir)}'", "SUCCESS")
    except KeyboardInterrupt:
        log("Monitoring interrupted by user.", "WARN")
        sys.exit(0)


if __name__ == "__main__":
    main()
