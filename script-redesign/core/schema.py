"""Normalized enterprise asset and vulnerability finding schema + multi-format exporters."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import csv
import html
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


SEVERITY_ORDER = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}


def normalize_severity(raw: str) -> str:
    """Normalize arbitrary severity labels or CVSS scores into standard 5-tier scale."""
    if raw is None:
        return "Info"
    s = str(raw).strip()
    if not s:
        return "Info"
    try:
        score = float(s)
        if score >= 9.0:
            return "Critical"
        if score >= 7.0:
            return "High"
        if score >= 4.0:
            return "Medium"
        if score > 0.0:
            return "Low"
        return "Info"
    except ValueError:
        pass

    low = s.lower()
    if "crit" in low:
        return "Critical"
    if "high" in low:
        return "High"
    if "med" in low or "mod" in low or "warn" in low:
        return "Medium"
    if "low" in low:
        return "Low"
    return "Info"


@dataclass
class Asset:
    """Discovered host/device record shared across all assessment phases."""

    ip: str
    hostname: str = ""
    mac: str = "Unknown"
    vendor: str = "Unknown"
    device_type: str = "Active Device"
    os_family: str = ""
    subnet: str = ""
    site: str = "Default"
    discovery_method: str = ""
    open_ports: List[int] = field(default_factory=list)
    is_vdi_or_thinclient: bool = False
    is_infrastructure: bool = False
    switch_port: str = ""
    vlan: str = ""

    def identity_key(self, mac_keyed: bool = False) -> str:
        """Return stable asset key (MAC-first for DHCP/unstructured LANs, IP-first otherwise)."""
        clean_mac = (self.mac or "").strip().upper()
        if mac_keyed and clean_mac and clean_mac not in ("UNKNOWN", "00:00:00:00:00:00"):
            return f"MAC:{clean_mac}"
        return f"IP:{self.ip}"


@dataclass
class Finding:
    """Unified security finding produced by any phase or scanner."""

    title: str
    severity: str
    phase: str
    target: str = "Network"
    category: str = "General"
    evidence: str = ""
    recommendation: str = ""
    cve: str = ""
    cvss: Optional[float] = None
    source_tool: str = ""

    def __post_init__(self) -> None:
        self.severity = normalize_severity(self.severity)

    def dedup_key(self) -> Tuple[str, str, str, str]:
        return (self.title.strip().lower(), self.target.strip().lower(), self.cve.strip().upper(), self.category.lower())


class AssessmentReport:
    """In-memory collector that deduplicates assets/findings and exports unified reports."""

    def __init__(
        self,
        org_name: str,
        scan_mode: str = "standard",
        environment: str = "mixed_enterprise",
        network_topologies: Optional[List[str]] = None,
    ) -> None:
        self.org_name = org_name
        self.scan_mode = scan_mode
        self.environment = environment
        self.network_topologies = network_topologies or []
        self.generated_at = datetime.now(timezone.utc).isoformat()
        self.assets: Dict[str, Asset] = {}
        self.findings: List[Finding] = []
        self._seen_findings = set()

    def add_asset(self, asset: Asset, mac_keyed: bool = False) -> None:
        key = asset.identity_key(mac_keyed=mac_keyed)
        if key not in self.assets:
            self.assets[key] = asset
            return
        existing = self.assets[key]
        if not existing.hostname and asset.hostname:
            existing.hostname = asset.hostname
        if (existing.mac in ("", "Unknown")) and asset.mac not in ("", "Unknown"):
            existing.mac = asset.mac
        if (existing.vendor in ("", "Unknown")) and asset.vendor not in ("", "Unknown"):
            existing.vendor = asset.vendor
        if existing.device_type in ("", "Unknown", "Active Device") and asset.device_type:
            existing.device_type = asset.device_type
        if not existing.os_family and asset.os_family:
            existing.os_family = asset.os_family
        if asset.open_ports:
            existing.open_ports = sorted(set(existing.open_ports) | set(asset.open_ports))
        existing.is_vdi_or_thinclient = existing.is_vdi_or_thinclient or asset.is_vdi_or_thinclient
        existing.is_infrastructure = existing.is_infrastructure or asset.is_infrastructure
        if not existing.switch_port and asset.switch_port:
            existing.switch_port = asset.switch_port

    def add_finding(self, finding: Finding) -> bool:
        key = finding.dedup_key()
        if key in self._seen_findings:
            return False
        self._seen_findings.add(key)
        self.findings.append(finding)
        return True

    def add_findings(self, items: Iterable[Finding]) -> int:
        added = 0
        for item in items:
            if self.add_finding(item):
                added += 1
        return added

    def sorted_findings(self) -> List[Finding]:
        return sorted(
            self.findings,
            key=lambda f: (SEVERITY_ORDER.get(f.severity, 99), f.phase, f.target, f.title),
        )

    def summary_counts(self) -> Dict[str, int]:
        counts = {k: 0 for k in SEVERITY_ORDER}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metadata": {
                "organization": self.org_name,
                "generated_at": self.generated_at,
                "scan_mode": self.scan_mode,
                "environment": self.environment,
                "network_topologies": self.network_topologies,
                "total_assets": len(self.assets),
                "total_findings": len(self.findings),
                "severity_summary": self.summary_counts(),
            },
            "assets": [asdict(a) for a in self.assets.values()],
            "findings": [asdict(f) for f in self.sorted_findings()],
        }

    def export_json(self, out_path: Path) -> Path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, indent=2)
        return out_path

    def export_csv(self, out_path: Path) -> Path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", newline="", encoding="utf-8") as fh:
            writer = csv.writer(fh)
            writer.writerow(
                ["Severity", "Phase", "Category", "Target", "Title", "CVE", "CVSS", "Source", "Evidence", "Recommendation"]
            )
            for f in self.sorted_findings():
                writer.writerow([
                    f.severity,
                    f.phase,
                    f.category,
                    f.target,
                    f.title,
                    f.cve,
                    f.cvss if f.cvss is not None else "",
                    f.source_tool,
                    f.evidence,
                    f.recommendation,
                ])
        return out_path

    def export_html(self, out_path: Path) -> Path:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        counts = self.summary_counts()
        findings_rows = []
        for f in self.sorted_findings():
            findings_rows.append(
                f"<tr class='sev-{html.escape(f.severity.lower())}'>"
                f"<td><span class='badge {html.escape(f.severity.lower())}'>{html.escape(f.severity)}</span></td>"
                f"<td>{html.escape(f.phase)}</td>"
                f"<td>{html.escape(f.target)}</td>"
                f"<td>{html.escape(f.title)}</td>"
                f"<td>{html.escape(f.cve)}</td>"
                f"<td>{html.escape(f.evidence[:300])}</td>"
                f"<td>{html.escape(f.recommendation[:300])}</td>"
                "</tr>"
            )

        asset_rows = []
        for a in self.assets.values():
            asset_rows.append(
                "<tr>"
                f"<td>{html.escape(a.ip)}</td>"
                f"<td>{html.escape(a.hostname)}</td>"
                f"<td>{html.escape(a.mac)}</td>"
                f"<td>{html.escape(a.vendor)}</td>"
                f"<td>{html.escape(a.device_type)}</td>"
                f"<td>{html.escape(','.join(str(p) for p in a.open_ports))}</td>"
                "</tr>"
            )

        doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>DXSO Security Assessment - {html.escape(self.org_name)}</title>
<style>
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; margin: 24px; background: #0f172a; color: #e2e8f0; }}
  h1, h2 {{ color: #38bdf8; }}
  .cards {{ display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }}
  .card {{ background: #1e293b; border-radius: 8px; padding: 14px 18px; min-width: 130px; border: 1px solid #334155; }}
  .card .num {{ font-size: 24px; font-weight: 700; }}
  table {{ width: 100%; border-collapse: collapse; margin-bottom: 28px; background: #1e293b; }}
  th, td {{ border: 1px solid #334155; padding: 8px 10px; text-align: left; font-size: 13px; vertical-align: top; }}
  th {{ background: #0f172a; color: #94a3b8; }}
  .badge {{ padding: 2px 8px; border-radius: 4px; font-weight: 600; font-size: 11px; text-transform: uppercase; }}
  .critical {{ background: #991b1b; color: #fecaca; }}
  .high {{ background: #9a3412; color: #fed7aa; }}
  .medium {{ background: #854d0e; color: #fef08a; }}
  .low {{ background: #1e40af; color: #bfdbfe; }}
  .info {{ background: #334155; color: #cbd5e1; }}
</style>
</head>
<body>
  <h1>DXSO Enterprise Vulnerability Assessment Report</h1>
  <p><strong>Organization:</strong> {html.escape(self.org_name)} |
     <strong>Mode:</strong> {html.escape(self.scan_mode)} |
     <strong>Environment:</strong> {html.escape(self.environment)} |
     <strong>Networks:</strong> {html.escape(', '.join(self.network_topologies))} |
     <strong>Generated:</strong> {html.escape(self.generated_at)}</p>

  <div class="cards">
    <div class="card"><div>Assets</div><div class="num">{len(self.assets)}</div></div>
    <div class="card"><div>Critical</div><div class="num">{counts['Critical']}</div></div>
    <div class="card"><div>High</div><div class="num">{counts['High']}</div></div>
    <div class="card"><div>Medium</div><div class="num">{counts['Medium']}</div></div>
    <div class="card"><div>Low</div><div class="num">{counts['Low']}</div></div>
    <div class="card"><div>Info</div><div class="num">{counts['Info']}</div></div>
  </div>

  <h2>Findings ({len(self.findings)})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Phase</th><th>Target</th><th>Title</th><th>CVE</th><th>Evidence</th><th>Recommendation</th></tr></thead>
    <tbody>{''.join(findings_rows) if findings_rows else '<tr><td colspan="7">No findings recorded.</td></tr>'}</tbody>
  </table>

  <h2>Discovered Assets ({len(self.assets)})</h2>
  <table>
    <thead><tr><th>IP</th><th>Hostname</th><th>MAC</th><th>Vendor</th><th>Type</th><th>Open Ports</th></tr></thead>
    <tbody>{''.join(asset_rows) if asset_rows else '<tr><td colspan="6">No assets recorded.</td></tr>'}</tbody>
  </table>
</body>
</html>"""
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(doc)
        return out_path

    def export_excel(self, out_path: Path) -> Optional[Path]:
        try:
            from openpyxl import Workbook
            from openpyxl.styles import PatternFill, Font
        except ImportError:
            return None

        out_path.parent.mkdir(parents=True, exist_ok=True)
        wb = Workbook()

        ws_sum = wb.active
        ws_sum.title = "Executive Summary"
        ws_sum.append(["DXSO Enterprise Vulnerability Assessment"])
        ws_sum.append(["Organization", self.org_name])
        ws_sum.append(["Scan Mode", self.scan_mode])
        ws_sum.append(["Environment", self.environment])
        ws_sum.append(["Network Topologies", ", ".join(self.network_topologies)])
        ws_sum.append(["Generated At", self.generated_at])
        ws_sum.append(["Total Assets", len(self.assets)])
        ws_sum.append(["Total Findings", len(self.findings)])
        ws_sum.append([])
        ws_sum.append(["Severity", "Count"])
        for sev, cnt in self.summary_counts().items():
            ws_sum.append([sev, cnt])

        ws_find = wb.create_sheet("Findings")
        ws_find.append(["Severity", "Phase", "Category", "Target", "Title", "CVE", "CVSS", "Source", "Evidence", "Recommendation"])
        fills = {
            "Critical": PatternFill(start_color="FF4D4D", end_color="FF4D4D", fill_type="solid"),
            "High": PatternFill(start_color="FF944D", end_color="FF944D", fill_type="solid"),
            "Medium": PatternFill(start_color="FFD24D", end_color="FFD24D", fill_type="solid"),
            "Low": PatternFill(start_color="B3D9FF", end_color="B3D9FF", fill_type="solid"),
            "Info": PatternFill(start_color="E2E8F0", end_color="E2E8F0", fill_type="solid"),
        }
        for row_idx, f in enumerate(self.sorted_findings(), start=2):
            ws_find.append([
                f.severity, f.phase, f.category, f.target, f.title,
                f.cve, f.cvss if f.cvss is not None else "", f.source_tool,
                f.evidence[:500], f.recommendation[:500],
            ])
            ws_find.cell(row=row_idx, column=1).fill = fills.get(f.severity, fills["Info"])
            ws_find.cell(row=row_idx, column=1).font = Font(bold=True)

        ws_assets = wb.create_sheet("Assets")
        ws_assets.append(["IP", "Hostname", "MAC", "Vendor", "DeviceType", "OS", "Subnet", "VDI/ThinClient", "SwitchPort", "OpenPorts"])
        for a in self.assets.values():
            ws_assets.append([
                a.ip, a.hostname, a.mac, a.vendor, a.device_type,
                a.os_family, a.subnet, "Yes" if a.is_vdi_or_thinclient else "No",
                a.switch_port, ", ".join(str(p) for p in a.open_ports),
            ])

        wb.save(out_path)
        return out_path


def diff_assets(previous_json: Path, current_assets: List[Asset], mac_keyed: bool = True) -> List[Finding]:
    """Compare current discovered assets against a prior baseline JSON to detect rogue/new devices."""
    if not previous_json.exists():
        return []
    try:
        with open(previous_json, "r", encoding="utf-8") as fh:
            prev_data = json.load(fh)
    except Exception:
        return []

    prev_keys = set()
    for item in prev_data.get("assets", []):
        prev_asset = Asset(
            ip=item.get("ip", ""),
            mac=item.get("mac", "Unknown"),
            hostname=item.get("hostname", ""),
        )
        prev_keys.add(prev_asset.identity_key(mac_keyed=mac_keyed))

    findings: List[Finding] = []
    for curr in current_assets:
        if curr.identity_key(mac_keyed=mac_keyed) not in prev_keys:
            findings.append(
                Finding(
                    title="New / Unrecognized Asset Detected Since Baseline",
                    severity="Medium",
                    phase="Phase 1 - Discovery",
                    target=curr.ip,
                    category="Asset Baseline Drift",
                    evidence=f"MAC={curr.mac}, Vendor={curr.vendor}, Hostname={curr.hostname}, Type={curr.device_type}",
                    recommendation="Verify asset authorization (NAC/DHCP reservation) and investigate potential BYOD or rogue device.",
                    source_tool="baseline_diff",
                )
            )
    return findings
