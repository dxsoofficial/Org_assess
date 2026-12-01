"""Phase 5: Browser & Internet Security Analyzer (Parses Endpoint JSON Telemetry)."""

import argparse
import json
from pathlib import Path
import sys
from typing import List

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.schema import Finding  # noqa: E402


HIGH_RISK_EXT_PERMISSIONS = {"<all_urls>", "webRequest", "webRequestBlocking", "proxy", "debugger", "cookies"}


def run_browser_security(
    endpoint_dir: str = "dxso_reports/2_Endpoint_Audit",
    output_dir: str = "dxso_reports/5_Browser_Security",
) -> List[Finding]:
    """Analyze browser proxy settings, DNS configs, and extension permissions from Phase 2 JSON outputs."""
    ep_path = Path(endpoint_dir)
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    print("\n=== PHASE 5: Internet & Browser Security ===")

    findings: List[Finding] = []
    summary_lines: List[str] = ["=== DXSO BROWSER & INTERNET SECURITY SUMMARY ===", ""]

    json_files = sorted(ep_path.glob("*.json")) if ep_path.exists() else []
    for jf in json_files:
        try:
            data = json.loads(jf.read_text(encoding="utf-8"))
        except Exception:
            continue

        host = data.get("hostname") or jf.stem
        bsec = data.get("browser_security", {})
        if not bsec:
            continue

        # 1. Proxy / PAC URL Inspection
        for px in bsec.get("proxy_settings", []):
            if px.get("proxy_enable") or px.get("auto_config_url"):
                findings.append(
                    Finding(
                        title="Custom Browser Proxy / PAC Configuration Active",
                        severity="Low",
                        phase="Phase 5 - Browser Security",
                        target=host,
                        category="Internet Egress",
                        evidence=f"User={px.get('user')}, Proxy={px.get('proxy_server')}, PAC={px.get('auto_config_url')}",
                        recommendation="Verify proxy/PAC points to an authorized corporate web gateway rather than rogue proxy.",
                        source_tool="audit.ps1",
                    )
                )

        # 2. High-Privilege Browser Extensions
        exts = bsec.get("extensions", [])
        summary_lines.append(f"Host: {host} | Extensions: {len(exts)}")
        for ext in exts:
            perms = set(str(p) for p in ext.get("permissions", []))
            risky = perms & HIGH_RISK_EXT_PERMISSIONS
            if risky:
                findings.append(
                    Finding(
                        title="High-Privilege Browser Extension Installed",
                        severity="Medium",
                        phase="Phase 5 - Browser Security",
                        target=host,
                        category="Browser Extension Risk",
                        evidence=f"{ext.get('browser')} ({ext.get('user')}): {ext.get('name')} [{ext.get('id')}] perms={sorted(risky)}",
                        recommendation="Enforce browser ExtensionInstallAllowlist via GPO/Intune and remove unapproved extensions.",
                        source_tool="audit.ps1",
                    )
                )

    (out_path / "browser_security_summary.txt").write_text("\n".join(summary_lines), encoding="utf-8")
    print(f"[+] Phase 5 complete: {len(findings)} browser/internet security findings saved to {out_path}")
    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 5: Browser & Internet Security")
    parser.add_argument("--endpoint-dir", default="dxso_reports/2_Endpoint_Audit")
    parser.add_argument("--out-dir", default="dxso_reports/5_Browser_Security")
    args = parser.parse_args()
    run_browser_security(args.endpoint_dir, args.out_dir)
