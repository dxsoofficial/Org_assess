"""DXSO Enterprise Security Assessment Orchestrator (Linux-First Controller, Phases 1-7)."""

import argparse
from datetime import datetime
import getpass
import json
from pathlib import Path
import sys
from typing import List

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.openvas_gvm import GVMConfig  # noqa: E402
from core.profiles import load_profiles_catalog, resolve_profile  # noqa: E402
from core.schema import AssessmentReport, Asset, diff_assets  # noqa: E402

import phase1_network_discovery as p1  # noqa: E402
import phase2_endpoint_audit as p2  # noqa: E402
import phase3_wireless_assessment as p3  # noqa: E402
import phase4_traffic_analysis as p4  # noqa: E402
import phase5_browser_security as p5  # noqa: E402
import phase6_email_security as p6  # noqa: E402
import phase7_vulnerability_scan as p7  # noqa: E402


def _prompt_choices(title: str, options: List[str], default: str, multi: bool = False):
    print(f"\n{title}")
    for idx, opt in enumerate(options, 1):
        print(f"  [{idx}] {opt}")
    raw = input(f"Select ({'comma-separated, ' if multi else ''}default={default}): ").strip()
    if not raw:
        return [default] if multi else default
    chosen = []
    for token in raw.split(","):
        t = token.strip()
        if t.isdigit() and 1 <= int(t) <= len(options):
            chosen.append(options[int(t) - 1])
        elif t in options:
            chosen.append(t)
    if not chosen:
        return [default] if multi else default
    return chosen if multi else chosen[0]


def main() -> None:
    catalog = load_profiles_catalog()
    mode_names = list(catalog["scan_modes"].keys())
    env_names = list(catalog["environments"].keys())
    net_names = list(catalog["network_topologies"].keys())

    parser = argparse.ArgumentParser(description="DXSO Enterprise Security Assessment Orchestrator")
    parser.add_argument("--org", default="", help="Organization name")
    parser.add_argument("--all", action="store_true", help="Run all 7 phases")
    parser.add_argument("--phases", default="", help="Comma-separated phases to run (e.g. 1,2,5,7)")
    parser.add_argument("--mode", choices=mode_names, default="")
    parser.add_argument("--env", choices=env_names, default="")
    parser.add_argument("--net", nargs="+", choices=net_names, default=None)

    # Phase 1
    parser.add_argument("-t", "--target", default="", help="Comma-separated target CIDRs (auto-discovers if omitted)")
    parser.add_argument("--exclude", default="", help="Comma-separated IPs to exclude")
    parser.add_argument("--baseline", default="", help="Previous master_report.json for MAC-keyed drift check")
    parser.add_argument("--snmp-switch", default="", help="Managed switch IP for optional SNMP CAM enrichment")
    parser.add_argument("--snmp-community", default="", help="Read-only SNMPv2c community")

    # Phase 2 & 5
    parser.add_argument("--ips", default="", help="Target IPs for Phase 2 (auto-loaded from Phase 1 if omitted)")
    parser.add_argument("-u", "--user", default="", help="Windows/Linux admin username")
    parser.add_argument("-p", "--password", default="", help="Admin password")
    parser.add_argument("--domain", default="", help="AD domain name")
    parser.add_argument("--transport", default="auto", choices=["auto", "winrm", "impacket", "ssh", "gpo_share", "usb_offline"])
    parser.add_argument("--offline-dir", default="", help="Folder containing USB or GPO collected audit JSON/TXT")

    # Phase 3 & 4
    parser.add_argument("-i", "--interface", default="", help="Network/wireless interface for Phases 3 & 4")
    parser.add_argument("-g", "--gateway", default="", help="Gateway IP for Phase 3")
    parser.add_argument("--corp-ssid", default="", help="Authorized corporate SSID for rogue-AP check")
    parser.add_argument("--pcap", default="", help="Existing PCAP file for Phase 4")
    parser.add_argument("--duration", type=int, default=120, help="Traffic capture duration in seconds")

    # Phase 6
    parser.add_argument("-d", "--domain-name", dest="email_domain", default="", help="Corporate email domain for Phase 6")

    # Phase 7 / OpenVAS
    parser.add_argument("--url", default="", help="Explicit target IPs/URLs for Phase 7")
    parser.add_argument("--openvas", action="store_true", help="Run OpenVAS GMP scan via Linux gvmd")
    parser.add_argument("--openvas-xml", default="", help="Ingest existing OpenVAS XML report")
    parser.add_argument("--gvm-user", default="admin")
    parser.add_argument("--gvm-pass", default="")
    parser.add_argument("--gvm-host", default="")
    parser.add_argument("--gvm-socket", default="")

    args = parser.parse_args()

    interactive = len(sys.argv) == 1
    org_name = (args.org or (input("Enter Organization Name [DXSO_Client]: ").strip() if interactive else "DXSO_Client") or "DXSO_Client").replace(" ", "_")

    scan_mode = args.mode or (_prompt_choices("Select Scan Mode:", mode_names, "standard") if interactive else "standard")
    environment = args.env or (_prompt_choices("Select Target Environment:", env_names, "mixed_enterprise") if interactive else "mixed_enterprise")
    net_topologies = args.net or (_prompt_choices("Select Network Topologies:", net_names, "cat6", multi=True) if interactive else ["cat6"])

    profile = resolve_profile(scan_mode=scan_mode, environment=environment, network_topologies=net_topologies)

    if args.all:
        selected_phases = [1, 2, 3, 4, 5, 6, 7]
    elif args.phases:
        selected_phases = sorted({int(x.strip()) for x in args.phases.split(",") if x.strip().isdigit() and 1 <= int(x.strip()) <= 7})
    elif interactive:
        print("\nPhases: [1] Discovery  [2] Endpoint  [3] Wireless  [4] Traffic  [5] Browser  [6] Email  [7] Vuln/OpenVAS  [A] All")
        ch = input("Select phases (e.g. 1,2,5,7 or A) [default: A]: ").strip().upper() or "A"
        selected_phases = [1, 2, 3, 4, 5, 6, 7] if ch == "A" else sorted({int(x.strip()) for x in ch.split(",") if x.strip().isdigit()})
    else:
        selected_phases = [1, 2, 5, 7]

    run_stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    run_dir = Path(__file__).resolve().parent / "dxso_reports" / f"{org_name}_{run_stamp}"
    run_dir.mkdir(parents=True, exist_ok=True)

    report = AssessmentReport(org_name, scan_mode=scan_mode, environment=environment, network_topologies=net_topologies)
    discovered_assets: List[Asset] = []
    discovered_subnets: List[str] = []
    exclude_list = [x.strip() for x in args.exclude.split(",") if x.strip()]

    print("=" * 64)
    print(f"DXSO Enterprise Assessment | Org={org_name} | Mode={scan_mode} | Env={environment}")
    print(f"Networks={net_topologies} | Phases={selected_phases}")
    print(f"Output={run_dir}")
    print("=" * 64)

    # Phase 1: Discovery
    if 1 in selected_phases:
        discovered_subnets = [t.strip() for t in args.target.split(",") if t.strip()] if args.target else p1.discover_local_subnets()
        if not discovered_subnets and interactive:
            t_in = input("Enter target subnet CIDR (e.g., 192.168.1.0/24): ").strip()
            if t_in:
                discovered_subnets = [t_in]
        if discovered_subnets:
            assets, f1 = p1.run_network_discovery(
                discovered_subnets,
                output_dir=str(run_dir / "1_Network_Discovery"),
                profile=profile,
                snmp_switch=args.snmp_switch,
                snmp_community=args.snmp_community,
            )
            discovered_assets = assets
            for a in assets:
                report.add_asset(a, mac_keyed=profile.mac_keyed_tracking)
            report.add_findings(f1)
            if args.baseline:
                report.add_findings(diff_assets(Path(args.baseline), assets, mac_keyed=True))

    # Phase 2: Endpoint Audit
    ep_dir = run_dir / "2_Endpoint_Audit"
    if 2 in selected_phases:
        ips = [x.strip() for x in args.ips.split(",") if x.strip()] or [a.ip for a in discovered_assets if not a.is_infrastructure]
        user = args.user
        pw = args.password
        if ips and args.transport not in ("usb_offline", "gpo_share") and not user and interactive:
            tr_choice = input(f"Endpoint transport {['auto', 'winrm', 'impacket', 'ssh', 'gpo_share', 'usb_offline']} [auto]: ").strip() or "auto"
            args.transport = tr_choice
            if tr_choice not in ("usb_offline", "gpo_share"):
                user = input("Enter Admin Username (leave blank to skip remote push): ").strip()
                if user:
                    pw = getpass.getpass("Enter Admin Password (blank for SSH key): ")
        f2 = p2.run_endpoint_audit(
            target_ips=ips if (user or args.transport in ("usb_offline", "gpo_share")) else [],
            admin_user=user,
            admin_pass=pw,
            output_dir=str(ep_dir),
            transport_mode=args.transport,
            domain=args.domain,
            offline_dir=args.offline_dir,
            profile=profile,
            assets=discovered_assets,
        )
        report.add_findings(f2)

    # Phase 3: Wireless Assessment
    if 3 in selected_phases:
        gw, iface = p1.detect_gateway_and_interface()
        f3 = p3.run_wireless_assessment(
            interface=args.interface or iface,
            gateway_ip=args.gateway or gw,
            output_dir=str(run_dir / "3_Wireless_Assessment"),
            corp_ssid=args.corp_ssid,
            internal_subnets=discovered_subnets,
            profile=profile,
        )
        report.add_findings(f3)

    # Phase 4: Traffic Analysis
    if 4 in selected_phases and (args.interface or args.pcap):
        f4 = p4.run_traffic_analysis(
            interface=args.interface or "eth0",
            duration=args.duration,
            output_dir=str(run_dir / "4_Traffic_Analysis"),
            pcap_input=args.pcap,
            profile=profile,
        )
        report.add_findings(f4)

    # Phase 5: Browser Security
    if 5 in selected_phases and ep_dir.exists():
        f5 = p5.run_browser_security(
            endpoint_dir=str(ep_dir),
            output_dir=str(run_dir / "5_Browser_Security"),
        )
        report.add_findings(f5)

    # Phase 6: Email Security
    if 6 in selected_phases:
        dom = args.email_domain or (input("Enter corporate email domain for Phase 6 [leave blank to skip]: ").strip() if interactive else "")
        if dom:
            report.add_findings(p6.run_email_security(dom, output_dir=str(run_dir / "6_Email_Security")))

    # Phase 7: Vulnerability Assessment & OpenVAS
    if 7 in selected_phases:
        v_targets = [x.strip() for x in args.url.split(",") if x.strip()] or [a.ip for a in discovered_assets]
        gvm_cfg = GVMConfig(
            socket_path=args.gvm_socket,
            host=args.gvm_host,
            username=args.gvm_user,
            password=args.gvm_pass,
            scan_config_name=profile.openvas_config_name,
        )
        f7 = p7.run_vulnerability_scan(
            targets=v_targets,
            output_dir=str(run_dir / "7_Vulnerability_Scan"),
            exclude_ips=exclude_list,
            profile=profile,
            assets=discovered_assets,
            enable_openvas=args.openvas,
            openvas_xml=args.openvas_xml,
            gvm_cfg=gvm_cfg,
        )
        report.add_findings(f7)

    # Export unified executive deliverables
    json_out = report.export_json(run_dir / "master_report.json")
    csv_out = report.export_csv(run_dir / "master_findings.csv")
    html_out = report.export_html(run_dir / "master_report.html")
    xlsx_out = report.export_excel(run_dir / "master_report.xlsx")

    counts = report.summary_counts()
    print("\n" + "=" * 64)
    print(f"ASSESSMENT COMPLETE | Assets={len(report.assets)} | Findings={len(report.findings)}")
    print(f"Severity Breakdown : {json.dumps(counts)}")
    print(f"JSON Report        : {json_out}")
    print(f"CSV Report         : {csv_out}")
    print(f"HTML Dashboard     : {html_out}")
    if xlsx_out:
        print(f"Excel Matrix       : {xlsx_out}")
    print("=" * 64)


if __name__ == "__main__":
    main()
