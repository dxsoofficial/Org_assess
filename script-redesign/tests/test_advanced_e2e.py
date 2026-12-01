"""Tier 3 (Advanced / End-to-End) Tests: Real PowerShell Execution + Full Wrapper Pipeline."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
DXSO_DIR = SCRIPT_ROOT / "dxso-security-scan"
for p in (SCRIPT_ROOT, DXSO_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core.schema import Asset, Finding
from core.transport import _persist_remote_output
import phase2_endpoint_audit as p2
import phase5_browser_security as p5
import wrapper


AUDIT_PS1 = SCRIPT_ROOT / "audit script" / "audit.ps1"
DEPLOY_GPO_PS1 = SCRIPT_ROOT / "audit script" / "deploy_gpo_audit.ps1"
HOST_DISC_PS1 = SCRIPT_ROOT / "Host-Discovery" / "Host_discovery.ps1"


class TestTier3AdvancedE2E(unittest.TestCase):
    def test_01_real_audit_ps1_standalone_and_python_ingestion(self):
        """Execute real audit.ps1 on local host (read-only) and verify Phase 2 + Phase 5 ingestion."""
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            proc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(AUDIT_PS1),
                    "-Mode", "Standalone",
                    "-OutputDir", str(tdp),
                    "-SkipBrowserHistory",
                ],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, f"audit.ps1 failed: {proc.stderr}")

            json_files = list(tdp.glob("*.json"))
            txt_files = list(tdp.glob("*.txt"))
            self.assertEqual(len(json_files), 1, "Expected 1 JSON audit report")
            self.assertEqual(len(txt_files), 1, "Expected 1 TXT audit report")

            data = json.loads(json_files[0].read_text(encoding="utf-8-sig"))
            self.assertEqual(data["schema_version"], "2.0")
            self.assertIn("system", data)
            self.assertIn("hardening", data)
            self.assertIn("browser_security", data)

            # Feed real JSON directly through Phase 2 & Phase 5
            f2 = p2.run_endpoint_audit([], output_dir=str(tdp), transport_mode="usb_offline")
            f5 = p5.run_browser_security(endpoint_dir=str(tdp), output_dir=str(tdp / "p5"))
            self.assertIsInstance(f2, list)
            self.assertIsInstance(f5, list)

    def test_02_real_audit_ps1_remotepush_stdout_json_marker_pipeline(self):
        """Execute real audit.ps1 in RemotePush stdout-JSON mode and parse via core.transport."""
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(AUDIT_PS1),
                    "-Mode", "RemotePush",
                    "-EmitStdoutJson",
                    "-InternalKmsExpected",
                    "-SkipBrowserHistory",
                ],
                capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(proc.returncode, 0, f"RemotePush failed: {proc.stderr}")
            self.assertIn("@@@ DXSO_JSON_START @@@", proc.stdout)
            self.assertIn("@@@ DXSO_JSON_END @@@", proc.stdout)

            tr = _persist_remote_output("127.0.0.1", "winrm", proc.stdout, proc.stderr, Path(td))
            self.assertTrue(tr.success)
            self.assertIsNotNone(tr.output_json)
            parsed = json.loads(tr.output_json.read_text(encoding="utf-8"))
            self.assertEqual(parsed["collection_mode"], "RemotePush")

    def test_03_real_host_discovery_ps1_loopback_ultra_safe(self):
        """Execute real Host_discovery.ps1 against 127.0.0.1 in Safe Mode."""
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            proc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(HOST_DISC_PS1),
                    "-OrgName", "DXSO Test",
                    "-Subnet", "127.0.0.1",
                    "-Mode", "Safe",
                    "-NetTier", "cat6",
                    "-RoutedL3",
                    "-OutputDir", str(tdp),
                ],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, f"Host_discovery.ps1 failed: {proc.stderr}")
            self.assertTrue((tdp / "Host-Discovery.csv").exists())
            self.assertTrue((tdp / "Host-Discovery.json").exists())
            self.assertTrue((tdp / "Host-Discovery.txt").exists())

            disc = json.loads((tdp / "Host-Discovery.json").read_text(encoding="utf-8-sig"))
            self.assertEqual(disc["scan_mode"], "ultra_safe")
            self.assertEqual(disc["net_tier"], "cat6")
            self.assertIsInstance(disc["assets"], list)
            # In unrestricted environments 127.0.0.1 responds to ICMP (total >= 1); in sandboxed ICMP environments total may be 0
            self.assertEqual(disc["total"], len(disc["assets"]))

    def test_04_real_deploy_gpo_audit_ps1_bundle(self):
        """Execute real deploy_gpo_audit.ps1 and verify GPO staging bundle creation."""
        with tempfile.TemporaryDirectory() as td:
            stage = Path(td) / "gpo_stage"
            proc = subprocess.run(
                [
                    "powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass",
                    "-File", str(DEPLOY_GPO_PS1),
                    "-SharePath", "\\\\FILESERVER\\DXSO_Drop$",
                    "-StagingDir", str(stage),
                ],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"deploy_gpo_audit.ps1 failed: {proc.stderr}")
            self.assertTrue((stage / "audit.ps1").exists())
            bat = (stage / "gpo_run.bat").read_text(encoding="ascii")
            self.assertIn("-Mode GPO", bat)
            self.assertIn("\\\\FILESERVER\\DXSO_Drop$", bat)

    def test_05_full_wrapper_orchestrator_e2e_pipeline(self):
        """Run full wrapper.py Phases 1,2,3,4,5,6,7 end-to-end with realistic mocked phase outputs."""
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            ep_json = tdp / "usb_drop" / "PC-01.json"
            ep_json.parent.mkdir(parents=True, exist_ok=True)
            ep_json.write_text(json.dumps({
                "schema_version": "2.0",
                "hostname": "PC-01",
                "system": {"domain_joined": False, "is_virtual": False},
                "activation": {"suspicious_kms": False},
                "hardening": {
                    "firewall_profiles": [{"name": "Private", "enabled": False}],
                    "defender": {"av_enabled": True, "realtime_protection": True, "sig_age_days": 0},
                    "bitlocker": [],
                    "smb1_enabled": True,
                    "smb_signing_required": False,
                    "llmnr_disabled": False,
                    "uac_enabled": True,
                    "rdp_enabled": False,
                },
                "shares": [],
                "unquoted_services": [],
                "browser_security": {
                    "proxy_settings": [],
                    "extensions": [{"user": "u1", "browser": "Edge", "id": "ext1", "name": "Ext1", "permissions": ["webRequest"]}],
                },
            }), encoding="utf-8")

            ov_xml = tdp / "ov.xml"
            ov_xml.write_text(
                """<?xml version="1.0"?><report><report><results><result>
                <name>TLS 1.0 Enabled</name><host>192.168.10.20</host><port>443/tcp</port>
                <threat>Medium</threat><severity>5.0</severity><description>Old TLS</description>
                </result></results></report></report>""",
                encoding="utf-8",
            )

            fake_assets = [
                Asset(ip="192.168.10.20", hostname="PC-01", mac="00:14:22:11:22:33", device_type="Windows Endpoint"),
            ]
            fake_f1 = [Finding("Exposed SMB Port", "Medium", "Phase 1 - Discovery", "192.168.10.20", "Exposure")]

            with patch.object(wrapper.p1, "run_network_discovery", return_value=(fake_assets, fake_f1)), \
                 patch.object(wrapper.p3, "run_wireless_assessment", return_value=[Finding("WPS Enabled", "Medium", "Phase 3 - Wireless", "AP1")]), \
                 patch.object(wrapper.p4, "run_traffic_analysis", return_value=[]), \
                 patch.object(wrapper.p6, "run_email_security", return_value=[Finding("Missing DMARC", "High", "Phase 6 - Email Security", "corp.local")]), \
                 patch("sys.argv", [
                     "wrapper.py",
                     "--org", "E2E_TestCorp",
                     "--all",
                     "--mode", "standard",
                     "--env", "windows_workgroup",
                     "--net", "no_firewall", "unmanaged_switches", "cat6",
                     "-t", "192.168.10.0/24",
                     "--transport", "usb_offline",
                     "--offline-dir", str(ep_json.parent),
                     "--pcap", "dummy.pcap",
                     "-d", "corp.local",
                     "--openvas-xml", str(ov_xml),
                 ]):
                # Redirect dxso_reports output into temp directory via __file__ patch not needed; clean up created run dir
                before_dirs = set((DXSO_DIR / "dxso_reports").glob("E2E_TestCorp_*")) if (DXSO_DIR / "dxso_reports").exists() else set()
                wrapper.main()
                after_dirs = set((DXSO_DIR / "dxso_reports").glob("E2E_TestCorp_*"))
                created = sorted(after_dirs - before_dirs)
                self.assertEqual(len(created), 1)
                run_dir = created[0]
                try:
                    m_json = json.loads((run_dir / "master_report.json").read_text(encoding="utf-8"))
                    self.assertEqual(m_json["metadata"]["total_assets"], 1)
                    self.assertGreaterEqual(m_json["metadata"]["total_findings"], 6)
                    self.assertTrue((run_dir / "master_findings.csv").exists())
                    self.assertTrue((run_dir / "master_report.html").exists())
                    self.assertTrue((run_dir / "master_report.xlsx").exists())
                finally:
                    import shutil
                    shutil.rmtree(run_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
