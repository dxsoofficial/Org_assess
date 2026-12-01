"""Phase 4: Topology-Aware Network Traffic & Bandwidth Analysis (SPAN / TAP / Zeek)."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import List, Optional

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.profiles import ExecutionProfile, resolve_profile  # noqa: E402
from core.schema import Finding  # noqa: E402


def run_traffic_analysis(
    interface: str,
    duration: int = 120,
    output_dir: str = "dxso_reports/4_Traffic_Analysis",
    pcap_input: str = "",
    profile: Optional[ExecutionProfile] = None,
) -> List[Finding]:
    """Capture/analyze traffic safely via SPAN mirror, TAP, or offline PCAP."""
    prof = profile or resolve_profile()
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    findings: List[Finding] = []

    print(f"\n=== PHASE 4: Traffic & Bandwidth Analysis ({prof.capture_source}, buffer={prof.capture_buffer_mb}MB) ===")
    if prof.capture_source == "passive_or_tap" and not pcap_input:
        print("[*] Unmanaged switch profile: capturing local/broadcast/TAP traffic only (no ARP spoofing).")

    pcap_file = Path(pcap_input) if pcap_input else (out_path / "traffic_capture.pcap")

    if not pcap_input:
        if not shutil.which("tshark"):
            print("[!] tshark not installed; skipping live traffic capture.")
            return findings
        cmd = [
            "tshark", "-i", interface, "-B", str(prof.capture_buffer_mb),
            "-a", f"duration:{duration}", "-w", str(pcap_file), "-q",
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0 or not pcap_file.exists():
            print(f"[!] TShark capture failed: {res.stderr.strip()}")
            return findings

    # 1. Top Talkers
    top_talkers_file = out_path / "top_talkers.txt"
    if shutil.which("tshark") and pcap_file.exists():
        res_top = subprocess.run(["tshark", "-r", str(pcap_file), "-q", "-z", "conv,ip"], capture_output=True, text=True)
        top_talkers_file.write_text(res_top.stdout, encoding="utf-8")

        # Check cleartext traffic on wire
        res_clear = subprocess.run(
            ["tshark", "-r", str(pcap_file), "-Y", "telnet or ftp or http or pop or imap", "-T", "fields", "-e", "_ws.col.Protocol"],
            capture_output=True, text=True,
        )
        protos = sorted({l.strip() for l in res_clear.stdout.splitlines() if l.strip()})
        if protos:
            findings.append(
                Finding(
                    title="Cleartext Network Traffic Observed on Wire",
                    severity="High",
                    phase="Phase 4 - Traffic Analysis",
                    target="LAN Segment",
                    category="Transport Security",
                    evidence=f"Cleartext protocols captured: {', '.join(protos)}",
                    recommendation="Migrate cleartext protocols to TLS/SSH/SFTP and enforce encrypted internal transport.",
                    source_tool="tshark",
                )
            )

    # 2. Zeek Protocol Forensics
    if shutil.which("zeek") and pcap_file.exists():
        zeek_dir = out_path / "zeek_logs"
        zeek_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(["zeek", "-C", "-r", str(pcap_file.resolve())], cwd=str(zeek_dir), capture_output=True, text=True)

        weird_log = zeek_dir / "weird.log"
        if weird_log.exists() and weird_log.stat().st_size > 0:
            lines = [l for l in weird_log.read_text(encoding="utf-8", errors="ignore").splitlines() if not l.startswith("#")]
            if lines:
                findings.append(
                    Finding(
                        title="Anomalous Protocol Behavior (Zeek weird.log)",
                        severity="Medium",
                        phase="Phase 4 - Traffic Analysis",
                        target="LAN Segment",
                        category="Traffic Anomaly",
                        evidence=f"{len(lines)} Zeek protocol anomaly event(s) logged.",
                        recommendation="Inspect zeek_logs/weird.log for malformed packets, routing loops, or covert tunnels.",
                        source_tool="zeek",
                    )
                )

    (out_path / "traffic_findings.json").write_text(
        json.dumps([f.__dict__ for f in findings], indent=2), encoding="utf-8"
    )
    print(f"[+] Phase 4 complete: {len(findings)} findings saved under {out_path}")
    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 4: Traffic & Bandwidth Analysis")
    parser.add_argument("-i", "--interface", default="eth0")
    parser.add_argument("-d", "--duration", type=int, default=120)
    parser.add_argument("--pcap", default="", help="Optional existing PCAP file to analyze")
    args = parser.parse_args()
    run_traffic_analysis(args.interface, args.duration, pcap_input=args.pcap)
