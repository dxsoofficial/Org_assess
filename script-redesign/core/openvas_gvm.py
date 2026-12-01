"""OpenVAS / Greenbone Vulnerability Management (GVM) GMP integration & XML report parser."""

from dataclasses import dataclass
from pathlib import Path
import re
import shutil
import subprocess
import time
from typing import Dict, List, Optional
import xml.etree.ElementTree as ET

from core.schema import Finding


DEFAULT_SOCKET_PATHS = [
    "/run/gvmd/gvmd.sock",
    "/var/run/gvmd/gvmd.sock",
    "/var/run/gvmd.sock",
]


@dataclass
class GVMConfig:
    socket_path: str = ""
    host: str = ""
    port: int = 9390
    username: str = "admin"
    password: str = ""
    ssh_host: str = ""
    ssh_user: str = "gvm"
    scan_config_name: str = "Full and fast"
    smb_cred_id: str = ""
    ssh_cred_id: str = ""
    snmp_cred_id: str = ""
    poll_interval_secs: int = 20
    max_wait_secs: int = 7200


def detect_gvmd_socket(preferred: str = "") -> str:
    """Locate local gvmd Unix socket on the Linux OpenVAS host."""
    candidates = [preferred] if preferred else []
    candidates.extend(DEFAULT_SOCKET_PATHS)
    for p in candidates:
        if p and Path(p).exists():
            return p
    return preferred or DEFAULT_SOCKET_PATHS[0]


def parse_openvas_xml(xml_path: Path) -> List[Finding]:
    """Parse Greenbone/OpenVAS XML report into normalized Finding objects."""
    if not xml_path.exists():
        return []
    try:
        root = ET.parse(xml_path).getroot()
    except ET.ParseError:
        return []

    findings: List[Finding] = []
    # OpenVAS XML may wrap <report><report><results><result>...</result>
    for result in root.findall(".//results/result"):
        name = (result.findtext("name") or "").strip()
        host = (result.findtext("host") or "").strip()
        port = (result.findtext("port") or "").strip()
        threat = (result.findtext("threat") or "Log").strip()
        sev_raw = (result.findtext("severity") or "").strip()
        desc = (result.findtext("description") or "").strip()

        nvt = result.find("nvt")
        solution = ""
        cves: List[str] = []
        if nvt is not None:
            if not name:
                name = (nvt.findtext("name") or "OpenVAS Finding").strip()
            solution = (nvt.findtext("solution") or "").strip()
            for ref in nvt.findall(".//refs/ref"):
                if ref.get("type", "").lower() == "cve" and ref.get("id"):
                    cves.append(ref.get("id", ""))
            cve_text = nvt.findtext("cve") or ""
            cves.extend(re.findall(r"CVE-\d{4}-\d{4,7}", cve_text))

        cves.extend(re.findall(r"CVE-\d{4}-\d{4,7}", desc))
        unique_cves = sorted(set(cves))

        cvss_val: Optional[float] = None
        try:
            cvss_val = float(sev_raw)
        except ValueError:
            cvss_val = None

        severity_input = sev_raw if cvss_val is not None else threat
        if threat.lower() == "log" and (cvss_val is None or cvss_val <= 0.0):
            severity_input = "Info"

        evidence_parts = []
        if port:
            evidence_parts.append(f"Port={port}")
        if desc:
            evidence_parts.append(desc[:350])

        findings.append(
            Finding(
                title=name or "OpenVAS Vulnerability",
                severity=severity_input,
                phase="Phase 7 - Vulnerability Scan",
                target=host or "Network",
                category="CVE / OpenVAS",
                evidence=" | ".join(evidence_parts),
                recommendation=solution[:400] if solution else "Review OpenVAS NVT remediation guidance and patch affected service.",
                cve=", ".join(unique_cves),
                cvss=cvss_val,
                source_tool="openvas",
            )
        )
    return findings


def _run_gvm_cli_xml(cfg: GVMConfig, xml_cmd: str, timeout: int = 60) -> str:
    """Execute a GMP XML command via gvm-cli (socket, tls, or ssh)."""
    cli = shutil.which("gvm-cli")
    if not cli:
        raise RuntimeError("gvm-cli not found in PATH and python-gvm not available.")

    cmd = [cli]
    if cfg.ssh_host:
        cmd.extend(["ssh", "--hostname", cfg.ssh_host, "--user", cfg.ssh_user])
    elif cfg.host:
        cmd.extend(["tls", "--hostname", cfg.host, "--port", str(cfg.port)])
    else:
        sock = detect_gvmd_socket(cfg.socket_path)
        cmd.extend(["socket", "--socketpath", sock])

    if cfg.username and cfg.password:
        cmd.extend(["--gmp-username", cfg.username, "--gmp-password", cfg.password])
    cmd.extend(["--xml", xml_cmd])

    res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if res.returncode != 0:
        raise RuntimeError(res.stderr.strip() or res.stdout.strip() or f"gvm-cli failed ({res.returncode})")
    return res.stdout


def _try_python_gvm_scan(
    hosts: List[str],
    exclude_hosts: List[str],
    out_dir: Path,
    cfg: GVMConfig,
    task_name: str,
) -> Optional[Path]:
    """Run full target -> task -> poll -> XML report export using python-gvm if installed."""
    try:
        from gvm.connections import TLSConnection, UnixSocketConnection  # type: ignore
        from gvm.protocols.gmp import Gmp  # type: ignore
        from gvm.transforms import EtreeCheckCommandTransform  # type: ignore
    except ImportError:
        return None

    conn = (
        TLSConnection(hostname=cfg.host, port=cfg.port)
        if cfg.host
        else UnixSocketConnection(path=detect_gvmd_socket(cfg.socket_path))
    )

    with Gmp(connection=conn, transform=EtreeCheckCommandTransform()) as gmp:
        gmp.authenticate(cfg.username, cfg.password)

        # Pick scan config & OpenVAS Default scanner
        configs_xml = gmp.get_scan_configs()
        config_id = ""
        for c in configs_xml.findall("config"):
            cname = (c.findtext("name") or "").strip()
            if cname.lower() == cfg.scan_config_name.lower():
                config_id = c.get("id", "")
                break
        if not config_id:
            first_cfg = configs_xml.find("config")
            config_id = first_cfg.get("id", "") if first_cfg is not None else ""

        scanners_xml = gmp.get_scanners()
        scanner_id = ""
        for s in scanners_xml.findall("scanner"):
            if "openvas" in (s.findtext("name") or "").lower():
                scanner_id = s.get("id", "")
                break

        port_lists = gmp.get_port_lists()
        port_list_id = ""
        for pl in port_lists.findall("port_list"):
            if "all iana assigned tcp" in (pl.findtext("name") or "").lower():
                port_list_id = pl.get("id", "")
                break
        if not port_list_id:
            first_pl = port_lists.find("port_list")
            port_list_id = first_pl.get("id", "") if first_pl is not None else ""

        target_kwargs: Dict[str, object] = {
            "name": f"{task_name}_Target",
            "hosts": hosts,
            "port_list_id": port_list_id,
        }
        if exclude_hosts:
            target_kwargs["exclude_hosts"] = exclude_hosts
        if cfg.smb_cred_id:
            target_kwargs["smb_credential_id"] = cfg.smb_cred_id
        if cfg.ssh_cred_id:
            target_kwargs["ssh_credential_id"] = cfg.ssh_cred_id
        if cfg.snmp_cred_id:
            target_kwargs["snmp_credential_id"] = cfg.snmp_cred_id

        t_resp = gmp.create_target(**target_kwargs)  # type: ignore[arg-type]
        target_id = t_resp.get("id", "")

        task_resp = gmp.create_task(name=task_name, config_id=config_id, target_id=target_id, scanner_id=scanner_id)
        task_id = task_resp.get("id", "")
        start_resp = gmp.start_task(task_id)
        report_id = start_resp.findtext("report_id") or ""

        deadline = time.time() + cfg.max_wait_secs
        while time.time() < deadline:
            t_info = gmp.get_task(task_id)
            status = (t_info.findtext(".//task/status") or "").strip()
            progress = (t_info.findtext(".//task/progress") or "").strip()
            print(f"    [*] OpenVAS Task '{task_name}' status={status} progress={progress}%")
            if status in ("Done", "Stopped", "Interrupted"):
                break
            time.sleep(cfg.poll_interval_secs)

        if not report_id:
            t_info = gmp.get_task(task_id)
            rep_elem = t_info.find(".//last_report/report")
            report_id = rep_elem.get("id", "") if rep_elem is not None else ""

        if not report_id:
            raise RuntimeError("OpenVAS completed without a report_id.")

        rep_xml = gmp.get_report(report_id=report_id, ignore_pagination=True)
        xml_out = out_dir / "openvas_report.xml"
        xml_out.write_bytes(ET.tostring(rep_xml, encoding="utf-8", xml_declaration=True))
        return xml_out


def run_openvas_scan(
    hosts: List[str],
    exclude_hosts: List[str],
    out_dir: Path,
    cfg: GVMConfig,
    task_name: str = "DXSO_Vuln_Scan",
) -> List[Finding]:
    """Run an OpenVAS scan via python-gvm (preferred) or verify daemon status via gvm-cli."""
    out_dir.mkdir(parents=True, exist_ok=True)
    status_file = out_dir / "openvas_scan_status.txt"

    if not hosts:
        status_file.write_text("No target hosts provided for OpenVAS.", encoding="utf-8")
        return []

    if cfg.username and cfg.password:
        try:
            xml_path = _try_python_gvm_scan(hosts, exclude_hosts, out_dir, cfg, task_name)
            if xml_path and xml_path.exists():
                status_file.write_text(f"OpenVAS scan completed. Report: {xml_path}\n", encoding="utf-8")
                return parse_openvas_xml(xml_path)
        except Exception as exc:
            status_file.write_text(f"python-gvm execution error: {exc}\n", encoding="utf-8")
            print(f"    [!] OpenVAS python-gvm scan failed: {exc}")

    # Fallback: probe daemon availability via gvm-cli so operator gets clear diagnostics
    try:
        ver_xml = _run_gvm_cli_xml(cfg, "<get_version/>", timeout=20)
        status_file.write_text(
            f"OpenVAS daemon reachable:\n{ver_xml}\n"
            "Note: Install python-gvm (`pip install python-gvm`) and provide --gvm-user/--gvm-pass "
            "to automate full target creation, scanning, and XML report ingestion.\n",
            encoding="utf-8",
        )
        print("    [+] OpenVAS daemon reachable (version verified). Provide credentials + python-gvm for automated scan.")
    except Exception as exc:
        status_file.write_text(f"OpenVAS unavailable: {exc}\n", encoding="utf-8")
        print(f"    [!] OpenVAS daemon unavailable ({exc}).")
    return []
