"""Phase 2: Selectable Multi-Transport Endpoint Audit & Security Posture Evaluator."""

import argparse
import getpass
import json
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.profiles import ExecutionProfile, resolve_profile  # noqa: E402
from core.schema import Asset, Finding  # noqa: E402
from core.transport import (  # noqa: E402
    TransportResult,
    ingest_offline_bundles,
    run_via_impacket,
    run_via_ssh,
    run_via_winrm,
)

WIN_AUDIT_SCRIPT = SCRIPT_ROOT / "audit script" / "audit.ps1"
LINUX_AUDIT_SCRIPT = SCRIPT_ROOT / "audit script" / "audit_linux.sh"


def evaluate_windows_endpoint_json(data: Dict[str, Any], target_label: str) -> List[Finding]:
    """Convert structured audit.ps1 JSON telemetry into normalized Phase 2 findings."""
    findings: List[Finding] = []
    host = data.get("hostname") or target_label
    hard = data.get("hardening", {})
    act = data.get("activation", {})
    sys_info = data.get("system", {})

    # 1. Firewall
    disabled_fw = [p.get("name") for p in hard.get("firewall_profiles", []) if not p.get("enabled")]
    if disabled_fw:
        findings.append(
            Finding(
                title="Windows Host Firewall Disabled",
                severity="High",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Host Hardening",
                evidence=f"Disabled firewall profiles: {', '.join(disabled_fw)}",
                recommendation="Enable Domain, Private, and Public Windows Defender Firewall profiles via GPO/MDM.",
                source_tool="audit.ps1",
            )
        )

    # 2. Defender / AV
    av = hard.get("defender", {})
    if not av.get("av_enabled") or not av.get("realtime_protection"):
        findings.append(
            Finding(
                title="Endpoint Antivirus / Real-Time Protection Inactive",
                severity="Critical",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Malware Defense",
                evidence=f"av_enabled={av.get('av_enabled')}, realtime={av.get('realtime_protection')}",
                recommendation="Verify enterprise EDR/Defender is active, tamper-protected, and updating signatures daily.",
                source_tool="audit.ps1",
            )
        )
    elif isinstance(av.get("sig_age_days"), int) and av["sig_age_days"] > 7:
        findings.append(
            Finding(
                title="Outdated Endpoint Antivirus Signatures",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Malware Defense",
                evidence=f"Signature age: {av['sig_age_days']} days",
                recommendation="Restore signature update connectivity (WSUS/Microsoft Update/EDR cloud).",
                source_tool="audit.ps1",
            )
        )

    # 3. SMBv1 & SMB Signing
    if hard.get("smb1_enabled"):
        findings.append(
            Finding(
                title="Legacy SMBv1 Protocol Enabled",
                severity="Critical",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Lateral Movement Risk",
                evidence="EnableSMB1Protocol = True",
                recommendation="Disable SMBv1 immediately (Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol).",
                source_tool="audit.ps1",
            )
        )
    if not hard.get("smb_signing_required"):
        findings.append(
            Finding(
                title="SMB Signing Not Required",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Lateral Movement Risk",
                evidence="RequireSecuritySignature = False",
                recommendation="Enforce SMB signing via GPO to mitigate NTLM relay attacks.",
                source_tool="audit.ps1",
            )
        )

    # 4. BitLocker, LLMNR, UAC, LAPS, RDP NLA
    bl = hard.get("bitlocker", [])
    unencrypted = [v.get("mount") for v in bl if "off" in str(v.get("protection_status", "")).lower()]
    if unencrypted and not sys_info.get("is_virtual"):
        findings.append(
            Finding(
                title="Disk Encryption (BitLocker) Disabled on Physical Endpoint",
                severity="High",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Data Protection",
                evidence=f"Unprotected volumes: {', '.join(unencrypted)}",
                recommendation="Enable BitLocker with TPM + AD/Intune key escrow.",
                source_tool="audit.ps1",
            )
        )

    if not hard.get("llmnr_disabled"):
        findings.append(
            Finding(
                title="LLMNR Name Resolution Not Disabled",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Name Resolution Poisoning",
                evidence="DNSClient EnableMulticast is not set to 0",
                recommendation="Disable LLMNR and NetBIOS-NS via GPO to prevent Responder/spoofing attacks.",
                source_tool="audit.ps1",
            )
        )

    if not hard.get("uac_enabled"):
        findings.append(
            Finding(
                title="User Account Control (UAC) Disabled",
                severity="High",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Privilege Management",
                evidence="EnableLUA != 1",
                recommendation="Enable UAC across all Windows workstations and servers.",
                source_tool="audit.ps1",
            )
        )

    if sys_info.get("domain_joined") and not hard.get("laps_installed"):
        findings.append(
            Finding(
                title="Windows LAPS Not Detected on Domain-Joined Host",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Credential Hygiene",
                evidence="LAPS CSE/policy not detected",
                recommendation="Deploy Microsoft/Windows LAPS to randomize local Administrator passwords.",
                source_tool="audit.ps1",
            )
        )

    if hard.get("rdp_enabled") and not hard.get("rdp_nla_required"):
        findings.append(
            Finding(
                title="RDP Enabled Without Network Level Authentication (NLA)",
                severity="High",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Remote Access",
                evidence="fDenyTSConnections=0 and UserAuthentication!=1",
                recommendation="Require NLA for RDP or disable RDP where unneeded.",
                source_tool="audit.ps1",
            )
        )

    # 5. Risky Shares & Unquoted Services
    for sh in data.get("shares", []):
        if sh.get("risky_acl"):
            findings.append(
                Finding(
                    title="Overly Permissive SMB Share ACL",
                    severity="High",
                    phase="Phase 2 - Endpoint Audit",
                    target=host,
                    category="Access Control",
                    evidence=f"Share '{sh.get('name')}' ({sh.get('path')}): {', '.join(sh.get('access', []))}",
                    recommendation="Remove Everyone/Authenticated Users Full/Change permissions; enforce least-privilege AD groups.",
                    source_tool="audit.ps1",
                )
            )

    unq = data.get("unquoted_services", [])
    if unq:
        findings.append(
            Finding(
                title="Unquoted Service Binary Paths Detected",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Privilege Escalation",
                evidence="; ".join(f"{s.get('name')}: {s.get('path')}" for s in unq[:5]),
                recommendation="Quote executable paths in service ImagePath registry values.",
                source_tool="audit.ps1",
            )
        )

    # 6. Licensing / KMS hygiene
    if act.get("suspicious_kms"):
        findings.append(
            Finding(
                title="Unverified / Suspicious KMS Activation Host Configured",
                severity="High",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Software Integrity",
                evidence=f"Status: {act.get('windows_status')} (KMS: {act.get('kms_host')})",
                recommendation="Verify genuine volume/retail licensing and remove unauthorized KMS emulators.",
                source_tool="audit.ps1",
            )
        )

    return findings


def evaluate_linux_endpoint_json(data: Dict[str, Any], target_label: str) -> List[Finding]:
    """Convert audit_linux.sh JSON telemetry into normalized Phase 2 findings."""
    findings: List[Finding] = []
    host = data.get("hostname") or target_label
    hard = data.get("hardening", {})

    if hard.get("firewall") == "inactive":
        findings.append(
            Finding(
                title="Linux Host Firewall Inactive",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Host Hardening",
                evidence="Neither ufw, firewalld, nftables, nor iptables rules active.",
                recommendation="Enable host-based firewall rules allowing only required management/application ports.",
                source_tool="audit_linux.sh",
            )
        )
    if str(hard.get("ssh_permit_root_login", "")).lower() in ("yes", "without-password"):
        findings.append(
            Finding(
                title="SSH Root Login Permitted",
                severity="High",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Remote Access",
                evidence=f"PermitRootLogin = {hard.get('ssh_permit_root_login')}",
                recommendation="Set 'PermitRootLogin no' in /etc/ssh/sshd_config and use named sudo accounts.",
                source_tool="audit_linux.sh",
            )
        )
    if hard.get("sudo_nopasswd_rules", 0) > 0:
        findings.append(
            Finding(
                title="Passwordless Sudo (NOPASSWD) Rules Present",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Privilege Management",
                evidence=f"Detected {hard.get('sudo_nopasswd_rules')} NOPASSWD sudoers rules.",
                recommendation="Restrict NOPASSWD rules to specific least-privilege commands or require authentication.",
                source_tool="audit_linux.sh",
            )
        )
    if isinstance(hard.get("pending_updates"), int) and hard["pending_updates"] > 0:
        findings.append(
            Finding(
                title="Pending OS Package Security Updates",
                severity="Medium",
                phase="Phase 2 - Endpoint Audit",
                target=host,
                category="Patch Management",
                evidence=f"{hard['pending_updates']} upgradeable packages detected.",
                recommendation="Apply tested OS patches during the next maintenance window.",
                source_tool="audit_linux.sh",
            )
        )
    return findings


def _select_targets_for_audit(
    target_ips: List[str],
    assets: Optional[List[Asset]],
    profile: ExecutionProfile,
) -> List[Dict[str, Any]]:
    """Build target plan, applying VDI clone deduplication when profile.vdi_dedup is enabled."""
    asset_map = {a.ip: a for a in (assets or [])}
    plan: List[Dict[str, Any]] = []
    vdi_representative_added = False

    for ip in target_ips:
        ip = ip.strip()
        if not ip:
            continue
        asset = asset_map.get(ip)
        if profile.vdi_dedup and asset and asset.is_vdi_or_thinclient and "server" not in asset.device_type.lower():
            if vdi_representative_added:
                print(f"[*] VDI Dedup: skipping redundant thin-client/clone {ip} ({asset.device_type})")
                continue
            vdi_representative_added = True

        os_guess = "windows"
        if asset and ("linux" in asset.device_type.lower() or (22 in asset.open_ports and 445 not in asset.open_ports and 5985 not in asset.open_ports)):
            os_guess = "linux"
        plan.append({"ip": ip, "os": os_guess, "asset": asset})
    return plan


def run_endpoint_audit(
    target_ips: List[str],
    admin_user: str = "",
    admin_pass: str = "",
    output_dir: str = "dxso_reports/2_Endpoint_Audit",
    transport_mode: str = "auto",
    domain: str = "",
    ssh_user: str = "",
    ssh_key: str = "",
    offline_dir: str = "",
    profile: Optional[ExecutionProfile] = None,
    assets: Optional[List[Asset]] = None,
) -> List[Finding]:
    """Execute Phase 2 endpoint audits using the selected or profile-prioritized transport."""
    prof = profile or resolve_profile()
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    all_findings: List[Finding] = []

    print(f"\n=== PHASE 2: Endpoint Deep Audit (Transport: {transport_mode}) ===")

    # 1. Always ingest USB / GPO shared-folder offline bundles if provided
    if offline_dir:
        ingested = ingest_offline_bundles(Path(offline_dir), out_path)
        print(f"[+] Ingested {len(ingested)} offline/GPO audit file(s) from {offline_dir}")

    if transport_mode in ("usb_offline", "gpo_share") and not target_ips:
        target_ips = []

    plan = _select_targets_for_audit(target_ips, assets, prof)
    if transport_mode not in ("usb_offline", "gpo_share") and plan:
        chain = prof.transport_priority if transport_mode == "auto" else [transport_mode]
        for entry in plan:
            ip, os_kind = entry["ip"], entry["os"]
            result: Optional[TransportResult] = None

            if os_kind == "linux" and "ssh" in chain:
                result = run_via_ssh(ip, ssh_user or admin_user or "root", admin_pass, LINUX_AUDIT_SCRIPT, out_path, ssh_key or None)
            else:
                for tr in chain:
                    if tr == "winrm":
                        result = run_via_winrm(ip, admin_user, admin_pass, WIN_AUDIT_SCRIPT, out_path, kms_expected_internal=prof.kms_expected_internal)
                    elif tr == "impacket":
                        result = run_via_impacket(ip, admin_user, admin_pass, WIN_AUDIT_SCRIPT, out_path, domain=domain, kms_expected_internal=prof.kms_expected_internal)
                    elif tr == "ssh":
                        result = run_via_ssh(ip, ssh_user or admin_user or "root", admin_pass, LINUX_AUDIT_SCRIPT, out_path, ssh_key or None)
                    elif tr in ("gpo_share", "usb_offline"):
                        continue
                    if result and result.success:
                        break

            if result and result.success:
                print(f"    [+] {ip} audited via {result.transport_used}")
            else:
                err = result.error if result else "No matching active transport"
                print(f"    [!] {ip} remote audit skipped/failed ({err}) -> Offline/USB/GPO collection recommended.")
                all_findings.append(
                    Finding(
                        title="Remote Endpoint Audit Blocked / Offline Collection Required",
                        severity="Info",
                        phase="Phase 2 - Endpoint Audit",
                        target=ip,
                        category="Audit Coverage",
                        evidence=err,
                        recommendation="Run audit script/run_audit.bat via USB or GPO shared folder and re-ingest output.",
                        source_tool="transport",
                    )
                )

    # 2. Evaluate all JSON audit payloads present in output_dir (both remote and offline/GPO!)
    for jf in sorted(out_path.glob("*.json")):
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if data.get("platform") == "linux":
            all_findings.extend(evaluate_linux_endpoint_json(data, jf.stem))
        elif "hardening" in data or "system" in data:
            all_findings.extend(evaluate_windows_endpoint_json(data, jf.stem))

    print(f"[+] Phase 2 complete: generated {len(all_findings)} endpoint findings.")
    return all_findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 2: Multi-Transport Endpoint Audit")
    parser.add_argument("--ips", default="", help="Comma-separated target IPs")
    parser.add_argument("-u", "--user", default="", help="Admin username")
    parser.add_argument("-p", "--password", default="", help="Admin password")
    parser.add_argument("--transport", default="auto", choices=["auto", "winrm", "impacket", "ssh", "gpo_share", "usb_offline"])
    parser.add_argument("--domain", default="", help="AD domain name for Impacket/WinRM")
    parser.add_argument("--offline-dir", default="", help="Folder containing USB or GPO collected JSON/TXT audit files")
    args = parser.parse_args()

    ips = [i.strip() for i in args.ips.split(",") if i.strip()]
    user = args.user
    pw = args.password
    if ips and args.transport not in ("usb_offline", "gpo_share"):
        user = user or input("Enter Admin Username: ")
        pw = pw or getpass.getpass("Enter Admin Password (leave blank for SSH key): ")

    run_endpoint_audit(ips, user, pw, transport_mode=args.transport, domain=args.domain, offline_dir=args.offline_dir)
