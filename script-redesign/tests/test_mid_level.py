"""Tier 2 (Mid-Level) Module Parser, Evaluator & Mocked Integration Tests."""

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
DXSO_DIR = SCRIPT_ROOT / "dxso-security-scan"
WIFI_DIR = SCRIPT_ROOT / "wifi"
for p in (SCRIPT_ROOT, DXSO_DIR, WIFI_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from core.openvas_gvm import parse_openvas_xml
from core.profiles import load_oui_vendors, resolve_profile
from core.schema import Asset
from core.transport import _persist_remote_output, ingest_offline_bundles
import kismet_scan
import nmap_scan
import phase1_network_discovery as p1
import phase2_endpoint_audit as p2
import phase5_browser_security as p5
import phase6_email_security as p6
import phase7_vulnerability_scan as p7
import tshark_scan


class TestTier2MidLevel(unittest.TestCase):
    def test_01_openvas_xml_multi_result_and_malformed(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            bad = tdp / "bad.xml"
            bad.write_text("<not-closed", encoding="utf-8")
            self.assertEqual(parse_openvas_xml(bad), [])

            ov = tdp / "ov_multi.xml"
            ov.write_text(
                """<?xml version="1.0"?>
<report>
  <report>
    <results>
      <result>
        <name>Remote Code Execution</name>
        <host>10.0.0.5</host>
        <port>445/tcp</port>
        <threat>High</threat>
        <severity>9.8</severity>
        <description>Details mentioning CVE-2024-1111</description>
        <nvt oid="1"><solution>Patch now</solution><refs><ref type="cve" id="CVE-2024-2222"/></refs></nvt>
      </result>
      <result>
        <name>OS Fingerprint</name>
        <host>10.0.0.5</host>
        <port>general/tcp</port>
        <threat>Log</threat>
        <severity>0.0</severity>
        <description>Windows Server detected</description>
      </result>
    </results>
  </report>
</report>""",
                encoding="utf-8",
            )
            findings = parse_openvas_xml(ov)
            self.assertEqual(len(findings), 2)
            self.assertEqual(findings[0].severity, "Critical")
            self.assertEqual(findings[0].cve, "CVE-2024-1111, CVE-2024-2222")
            self.assertEqual(findings[1].severity, "Info")

    def test_02_phase1_on_link_snmp_and_port_matrix(self):
        self.assertTrue(p1.is_subnet_on_link("192.168.1.0/24", ["192.168.1.0/24"]))
        self.assertFalse(p1.is_subnet_on_link("10.50.0.0/24", ["192.168.1.0/24"]))

        # SNMP CAM enrichment + default community check
        assets = [Asset(ip="192.168.1.50", mac="AA:BB:CC:11:22:33")]
        snmp_out = "SNMPv2-SMI::mib-2.17.4.3.1.2.170.187.204.17.34.51 = INTEGER: 14\n"
        with patch("phase1_network_discovery.shutil.which", return_value="/usr/bin/snmpwalk"), \
             patch("phase1_network_discovery.run_args", return_value=subprocess.CompletedProcess([], 0, snmp_out, "")):
            f_snmp = p1.enrich_via_snmp("192.168.1.2", "public", assets)
        self.assertEqual(assets[0].switch_port, "BridgePort-14")
        self.assertEqual(len(f_snmp), 1)
        self.assertIn("SNMP", f_snmp[0].title)

        # Ultra-safe skips port matrix
        prof_safe = resolve_profile("ultra_safe", "windows_workgroup", ["cat6"])
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(p1.generate_port_matrix(Path(td) / "hosts.txt", Path(td), prof_safe, {}), [])

        # Standard mode parses Nmap matrix XML + generates Excel + exposure findings
        prof_std = resolve_profile("standard", "windows_workgroup", ["no_firewall", "cat6"])
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            hosts_f = tdp / "hosts.txt"
            hosts_f.write_text("192.168.1.50\n", encoding="utf-8")
            (tdp / "nmap_matrix_scan.xml").write_text(
                """<?xml version="1.0"?>
<nmaprun>
  <host>
    <address addr="192.168.1.50" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="23"><state state="open"/></port>
      <port protocol="tcp" portid="445"><state state="open"/></port>
      <port protocol="tcp" portid="3389"><state state="open"/></port>
    </ports>
  </host>
</nmaprun>""",
                encoding="utf-8",
            )
            a_map = {"192.168.1.50": Asset(ip="192.168.1.50")}
            with patch("phase1_network_discovery.run_args", return_value=subprocess.CompletedProcess([], 0, "", "")):
                f_mat = p1.generate_port_matrix(hosts_f, tdp, prof_std, a_map)
            self.assertGreaterEqual(len(f_mat), 2)
            self.assertEqual(a_map["192.168.1.50"].open_ports, [23, 445, 3389])

    def test_03_kismet_sqlite_and_tshark_parsers(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            db = tdp / "capture.kismet"
            conn = sqlite3.connect(db)
            conn.execute("CREATE TABLE alerts (header TEXT, text TEXT)")
            conn.execute("INSERT INTO alerts VALUES ('DEAUTHFLOOD', 'Deauth burst detected')")
            conn.execute("CREATE TABLE devices (type TEXT, device TEXT)")
            ap_open = json.dumps({
                "kismet.device.base.type": "Wi-Fi AP",
                "kismet.device.base.mac": "DE:AD:00:11:22:33",
                "kismet.device.base.signal": {"kismet.common.signal.last_signal": -50},
                "dot11.device": {
                    "dot11.device.advertised_ssid_map": [
                        {"dot11.advertisedssid.ssid": "CorpWiFi", "dot11.advertisedssid.crypt": "Open", "dot11.advertisedssid.wps_state": 1}
                    ]
                },
            })
            conn.execute("INSERT INTO devices VALUES ('Wi-Fi AP', ?)", (ap_open,))
            conn.commit()
            conn.close()

            k_findings = kismet_scan.parse_kismetdb(str(tdp), corp_ssid="CorpWiFi", corp_oui_prefixes={"00:0B:86"})
            titles = {f["title"] for f in k_findings}
            self.assertIn("WIDS Alert: DEAUTHFLOOD", titles)
            self.assertIn("Open Unencrypted Wi-Fi Network", titles)
            self.assertIn("WPS (Wi-Fi Protected Setup) Enabled", titles)
            self.assertIn("Potential Evil-Twin / Rogue AP Broadcasting Corporate SSID", titles)
            self.assertTrue((tdp / "kismet_findings.json").exists())

            # TShark parser mocked outputs
            pcap = tdp / "capture.pcap"
            pcap.write_bytes(b"\x00" * 64)
            fake_outputs = [
                subprocess.CompletedProcess([], 0, "HTTP\nTELNET\n", ""),  # cleartext
                subprocess.CompletedProcess([], 0, "11:22:33:44:55:66\n", ""),  # WEP
                subprocess.CompletedProcess([], 0, "aa\n" * 60, ""),  # deauth spike
                subprocess.CompletedProcess([], 0, "00:11:22:33:44:55\n", ""),  # EAPOL
                subprocess.CompletedProcess([], 0, "192.168.1.9\n", ""),  # bleed
            ]
            with patch("tshark_scan.subprocess.run", side_effect=fake_outputs):
                t_findings = tshark_scan.parse_tshark_pcap(str(tdp), str(pcap))
            self.assertEqual(len(t_findings), 5)
            self.assertTrue((tdp / "tshark_findings.json").exists())

    def test_04_phase6_email_dns_checks(self):
        def fake_txt(name):
            if name.startswith("_dmarc."):
                return ["v=DMARC1; p=none; rua=mailto:sec@example.com"]
            if name.startswith("_mta-sts."):
                return []
            return ["v=spf1 include:spf.example.com +all"]

        with tempfile.TemporaryDirectory() as td, \
             patch("phase6_email_security._query_txt_records", side_effect=fake_txt), \
             patch("phase6_email_security.socket.gethostbyname", return_value="127.0.0.2"), \
             patch("phase6_email_security.shutil.which", return_value=None):
            f6 = p6.run_email_security("example.com", output_dir=td)
            titles = {f.title for f in f6}
            self.assertIn("Permissive SPF Policy (+all / ?all)", titles)
            self.assertIn("DMARC Policy Set to Monitoring Only (p=none)", titles)
            self.assertIn("MTA-STS Not Configured for Inbound Mail TLS Enforcement", titles)
            self.assertTrue(any("Blocklist" in t for t in titles))

    def test_05_phase7_nuclei_parser_and_linux_endpoint_eval(self):
        with tempfile.TemporaryDirectory() as td:
            nf = Path(td) / "nuclei.jsonl"
            nf.write_text(
                json.dumps({
                    "template-id": "cve-2023-1234",
                    "matched-at": "https://10.0.0.9",
                    "info": {"name": "Apache Test CVE", "severity": "high", "classification": {"cve-id": ["CVE-2023-1234"]}},
                }) + "\n",
                encoding="utf-8",
            )
            f_nuc = p7._parse_nuclei_jsonl(nf)
            self.assertEqual(len(f_nuc), 1)
            self.assertEqual(f_nuc[0].severity, "High")
            self.assertEqual(f_nuc[0].cve, "CVE-2023-1234")

        linux_data = {
            "platform": "linux",
            "hostname": "APP-LNX01",
            "hardening": {"firewall": "inactive", "ssh_permit_root_login": "yes", "sudo_nopasswd_rules": 2, "pending_updates": 12},
        }
        f_lnx = p2.evaluate_linux_endpoint_json(linux_data, "APP-LNX01")
        self.assertEqual(len(f_lnx), 4)

    def test_06_transport_marker_extraction_and_offline_ingestion(self):
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            stdout = 'banner\n@@@ DXSO_JSON_START @@@\n{"hostname": "PC-99", "hardening": {}}\n@@@ DXSO_JSON_END @@@\ntrailer'
            res = _persist_remote_output("10.0.0.99", "winrm", stdout, "", tdp / "out")
            self.assertTrue(res.success)
            self.assertTrue(res.output_json and res.output_json.exists())

            usb_dir = tdp / "usb"
            usb_dir.mkdir()
            (usb_dir / "HOSTA.json").write_text('{"hostname": "HOSTA"}', encoding="utf-8")
            (usb_dir / "HOSTA.txt").write_text("txt", encoding="utf-8")
            copied = ingest_offline_bundles(usb_dir, tdp / "ingested")
            self.assertEqual(len(copied), 2)


if __name__ == "__main__":
    unittest.main()
