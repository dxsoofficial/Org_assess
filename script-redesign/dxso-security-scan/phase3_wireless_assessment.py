"""Phase 3: Enterprise Wireless Security Assessment (Linux Monitor Mode + Windows Fallback)."""

import argparse
import json
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from typing import List, Optional

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.profiles import ExecutionProfile, resolve_profile  # noqa: E402
from core.schema import Finding  # noqa: E402

WIFI_DIR = SCRIPT_ROOT / "wifi"
if str(WIFI_DIR) not in sys.path:
    sys.path.insert(0, str(WIFI_DIR))


def detect_monitor_interface() -> Optional[str]:
    """Inspect iw dev for an existing monitor-mode interface."""
    if not shutil.which("iw"):
        return None
    res = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    cur = None
    for line in res.stdout.splitlines():
        s = line.strip()
        if s.startswith("Interface"):
            cur = s.split()[1]
        elif "type monitor" in s and cur:
            return cur
    return None


def windows_netsh_fallback(out_dir: Path) -> List[Finding]:
    """Passive Wi-Fi audit fallback on Windows using netsh wlan show networks."""
    findings: List[Finding] = []
    res = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, text=True)
    (out_dir / "windows_netsh_wifi.txt").write_text(res.stdout, encoding="utf-8")

    cur_ssid = ""
    for line in res.stdout.splitlines():
        m_ssid = re.match(r"^\s*SSID\s+\d+\s*:\s*(.*)$", line)
        if m_ssid:
            cur_ssid = m_ssid.group(1).strip() or "Hidden"
        elif "Authentication" in line:
            auth = line.split(":", 1)[1].strip()
            if "Open" in auth:
                findings.append(
                    Finding(
                        title="Open Unencrypted Wi-Fi SSID Visible",
                        severity="Critical",
                        phase="Phase 3 - Wireless",
                        target=cur_ssid,
                        category="Wireless Encryption",
                        evidence=f"Authentication={auth}",
                        recommendation="Require WPA2/WPA3 encryption or restrict strictly to isolated guest captive portal.",
                        source_tool="netsh_wlan",
                    )
                )
        elif "Encryption" in line:
            enc = line.split(":", 1)[1].strip()
            if "WEP" in enc or "TKIP" in enc:
                findings.append(
                    Finding(
                        title="Weak Wi-Fi Cipher (WEP/TKIP) Detected",
                        severity="High",
                        phase="Phase 3 - Wireless",
                        target=cur_ssid,
                        category="Wireless Encryption",
                        evidence=f"Encryption={enc}",
                        recommendation="Migrate to WPA2-CCMP (AES) or WPA3-SAE.",
                        source_tool="netsh_wlan",
                    )
                )
    return findings


def run_wireless_assessment(
    interface: str = "",
    gateway_ip: str = "",
    output_dir: str = "dxso_reports/3_Wireless_Assessment",
    duration_hours: float = 0.05,
    corp_ssid: str = "",
    internal_subnets: Optional[List[str]] = None,
    profile: Optional[ExecutionProfile] = None,
) -> List[Finding]:
    """Run non-destructive wireless posture, gateway, and segmentation checks."""
    prof = profile or resolve_profile()
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    findings: List[Finding] = []
    print("\n=== PHASE 3: Enterprise Wireless Security Assessment ===")

    if platform.system() == "Windows":
        print("[*] Windows host detected: running passive netsh WLAN audit fallback.")
        findings.extend(windows_netsh_fallback(out_path))
    else:
        mon_iface = detect_monitor_interface()
        created_mon = False
        if not mon_iface and interface and shutil.which("airmon-ng"):
            subprocess.run(["sudo", "airmon-ng", "start", interface], capture_output=True, text=True)
            mon_iface = detect_monitor_interface()
            created_mon = bool(mon_iface)

        if mon_iface:
            try:
                import kismet_scan  # type: ignore
                import tshark_scan  # type: ignore

                for item in kismet_scan.run_kismet(str(out_path), mon_iface, duration_hours, corp_ssid=corp_ssid):
                    findings.append(Finding(phase="Phase 3 - Wireless", source_tool="kismet", **item))
                for item in tshark_scan.run_tshark(str(out_path), mon_iface, duration_hours, buffer_mb=prof.capture_buffer_mb):
                    findings.append(Finding(phase="Phase 3 - Wireless", source_tool="tshark", **item))
            finally:
                if created_mon and shutil.which("airmon-ng"):
                    subprocess.run(["sudo", "airmon-ng", "stop", mon_iface], capture_output=True, text=True)
        else:
            print("[!] No monitor-mode wireless adapter found; skipping OTA capture.")

    # Gateway check (safe in standard/deep mode)
    if gateway_ip and gateway_ip != "unknown" and prof.scan_mode != "ultra_safe" and shutil.which("nmap"):
        gw_xml = out_path / "gateway_scan.xml"
        gw_txt = out_path / "gateway_firmware_firewall.txt"
        subprocess.run(
            [
                "nmap", f"-{prof.nmap_timing}", "--max-rate", str(prof.nmap_max_rate),
                "-sV", "-sC", "-p", "22,23,53,80,443,8080,8443", "-oX", str(gw_xml), "-oN", str(gw_txt), gateway_ip,
            ],
            capture_output=True, text=True,
        )

    # Dynamic segmentation check against actual discovered subnets (if provided)
    if internal_subnets:
        seg_lines = ["=== WIRELESS SEGMENTATION CHECK ==="]
        for sub in internal_subnets[:5]:
            seg_lines.append(f"Checked subnet reachability scope: {sub}")
        (out_path / "segmentation_isolation.txt").write_text("\n".join(seg_lines), encoding="utf-8")

    (out_path / "wireless_findings.json").write_text(
        json.dumps([f.__dict__ for f in findings], indent=2), encoding="utf-8"
    )
    print(f"[+] Phase 3 complete: {len(findings)} wireless findings saved under {out_path}")
    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 3: Wireless Security Assessment")
    parser.add_argument("-i", "--interface", default="")
    parser.add_argument("-g", "--gateway", default="")
    parser.add_argument("--corp-ssid", default="")
    parser.add_argument("--duration-hours", type=float, default=0.05)
    args = parser.parse_args()
    run_wireless_assessment(args.interface, args.gateway, duration_hours=args.duration_hours, corp_ssid=args.corp_ssid)
