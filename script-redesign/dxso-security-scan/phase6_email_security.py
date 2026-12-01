"""Phase 6: Email Security, DNS Hygiene (SPF/DMARC/MTA-STS/DNSBL) & Brand Protection."""

import argparse
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from typing import List

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.schema import Finding  # noqa: E402


def _query_txt_records(name: str) -> List[str]:
    """Query DNS TXT records using dig or nslookup without external Python packages."""
    if shutil.which("dig"):
        res = subprocess.run(["dig", "+short", "TXT", name], capture_output=True, text=True, timeout=15)
        return [l.strip().strip('"') for l in res.stdout.splitlines() if l.strip()]
    if shutil.which("nslookup"):
        res = subprocess.run(["nslookup", "-type=txt", name], capture_output=True, text=True, timeout=15)
        return [l.strip().replace('"', "") for l in res.stdout.splitlines() if "text =" in l.lower() or "v=" in l.lower()]
    return []


def run_email_security(target_domain: str, output_dir: str = "dxso_reports/6_Email_Security") -> List[Finding]:
    """Run SPF, DMARC, MTA-STS, DNSBL, and optional OSINT brand checks."""
    out_path = Path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    findings: List[Finding] = []
    print(f"\n=== PHASE 6: Email Security & Domain Hygiene ({target_domain}) ===")

    # 1. Native SPF Evaluation
    txt_root = _query_txt_records(target_domain)
    spf_recs = [r for r in txt_root if "v=spf1" in r.lower()]
    if not spf_recs:
        findings.append(
            Finding(
                title="Missing SPF DNS Record",
                severity="High",
                phase="Phase 6 - Email Security",
                target=target_domain,
                category="Email Authentication",
                evidence="No v=spf1 TXT record found.",
                recommendation="Publish an SPF record ending with '-all' (hardfail) listing authorized mail senders.",
                source_tool="dns_txt",
            )
        )
    else:
        spf = spf_recs[0]
        if "+all" in spf or "?all" in spf:
            findings.append(
                Finding(
                    title="Permissive SPF Policy (+all / ?all)",
                    severity="Critical",
                    phase="Phase 6 - Email Security",
                    target=target_domain,
                    category="Email Authentication",
                    evidence=spf,
                    recommendation="Replace '+all'/'?all' with '-all' (or '~all' during rollout).",
                    source_tool="dns_txt",
                )
            )
        elif "~all" in spf:
            findings.append(
                Finding(
                    title="SPF Configured in Softfail (~all) Mode",
                    severity="Low",
                    phase="Phase 6 - Email Security",
                    target=target_domain,
                    category="Email Authentication",
                    evidence=spf,
                    recommendation="Tighten SPF from '~all' to '-all' once all legitimate senders are verified.",
                    source_tool="dns_txt",
                )
            )

    # 2. Native DMARC Evaluation
    dmarc_recs = [r for r in _query_txt_records(f"_dmarc.{target_domain}") if "v=dmarc1" in r.lower()]
    if not dmarc_recs:
        findings.append(
            Finding(
                title="Missing DMARC DNS Record",
                severity="High",
                phase="Phase 6 - Email Security",
                target=target_domain,
                category="Email Authentication",
                evidence="No _dmarc TXT record found.",
                recommendation="Deploy DMARC with reporting (rua=) and progress toward p=quarantine / p=reject.",
                source_tool="dns_txt",
            )
        )
    else:
        dmarc = dmarc_recs[0].lower()
        if "p=none" in dmarc:
            findings.append(
                Finding(
                    title="DMARC Policy Set to Monitoring Only (p=none)",
                    severity="Medium",
                    phase="Phase 6 - Email Security",
                    target=target_domain,
                    category="Email Authentication",
                    evidence=dmarc_recs[0],
                    recommendation="Enforce DMARC protection with p=quarantine or p=reject.",
                    source_tool="dns_txt",
                )
            )

    # 3. MTA-STS Check
    mta_sts = _query_txt_records(f"_mta-sts.{target_domain}")
    if not any("v=stsv1" in r.lower() for r in mta_sts):
        findings.append(
            Finding(
                title="MTA-STS Not Configured for Inbound Mail TLS Enforcement",
                severity="Low",
                phase="Phase 6 - Email Security",
                target=target_domain,
                category="Mail Transport Security",
                evidence="No v=STSv1 record on _mta-sts subdomain.",
                recommendation="Configure MTA-STS and TLS-RPT to prevent SMTP downgrade attacks.",
                source_tool="dns_txt",
            )
        )

    # 4. DNS Blacklist Check
    bl_lines = [f"=== SPAM BLACKLIST CHECK FOR {target_domain} ==="]
    for bl in ("dbl.spamhaus.org", "multi.surbl.org"):
        try:
            res = socket.gethostbyname(f"{target_domain}.{bl}")
            bl_lines.append(f"[!] BLACKLISTED: {bl} ({res})")
            findings.append(
                Finding(
                    title=f"Domain Flagged on Spam/Abuse Blocklist ({bl})",
                    severity="High",
                    phase="Phase 6 - Email Security",
                    target=target_domain,
                    category="Domain Reputation",
                    evidence=f"Resolved {target_domain}.{bl} -> {res}",
                    recommendation="Investigate compromised mail accounts/outbound relays and request delisting.",
                    source_tool="dnsbl",
                )
            )
        except socket.gaierror:
            bl_lines.append(f"[+] Clean: {bl}")
    (out_path / "spam_blacklist_status.txt").write_text("\n".join(bl_lines), encoding="utf-8")

    # 5. Optional Linux OSINT tools (urlcrazy, dnsrecon, theHarvester)
    if shutil.which("dnsrecon"):
        res = subprocess.run(["dnsrecon", "-d", target_domain, "-t", "std,txt"], capture_output=True, text=True, timeout=60)
        (out_path / "dns_records_hygiene.txt").write_text(res.stdout, encoding="utf-8")
    if shutil.which("urlcrazy"):
        subprocess.run(["urlcrazy", "-f", "csv", "-o", str(out_path / "phishing_domains.csv"), target_domain], capture_output=True, timeout=120)
    if shutil.which("theHarvester"):
        subprocess.run(
            ["theHarvester", "-d", target_domain, "-b", "all", "-l", "100", "-f", str(out_path / "darkweb_leak_harvest.html")],
            capture_output=True, timeout=180,
        )

    (out_path / "email_findings.json").write_text(
        json.dumps([f.__dict__ for f in findings], indent=2), encoding="utf-8"
    )
    print(f"[+] Phase 6 complete: {len(findings)} findings saved under {out_path}")
    return findings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 6: Email Security Analysis")
    parser.add_argument("-d", "--domain", required=True)
    args = parser.parse_args()
    run_email_security(args.domain)
