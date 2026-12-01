"""Tier 1 (Low-Level) Unit Tests: Profiles, OUI Database, Schema, Normalization & Baseline Diff."""

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

SCRIPT_ROOT = Path(__file__).resolve().parent.parent
if str(SCRIPT_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPT_ROOT))

from core.profiles import load_oui_vendors, load_profiles_catalog, resolve_profile
from core.schema import AssessmentReport, Asset, Finding, diff_assets, normalize_severity


class TestTier1LowLevel(unittest.TestCase):
    def test_01_all_126_profile_combinations(self):
        cat = load_profiles_catalog()
        modes = list(cat["scan_modes"].keys())
        envs = list(cat["environments"].keys())
        nets = list(cat["network_topologies"].keys())

        self.assertEqual(set(modes), {"ultra_safe", "standard", "deep"})
        self.assertEqual(len(envs), 6)
        self.assertEqual(len(nets), 7)

        for m in modes:
            for e in envs:
                for n in nets:
                    p = resolve_profile(m, e, [n])
                    if m == "ultra_safe":
                        self.assertEqual(p.nmap_timing, "T2")
                        self.assertLessEqual(p.nmap_max_rate, 150)
                        self.assertFalse(p.nmap_vuln_scripts)
                        self.assertFalse(p.allow_active_port_matrix)
                    if n == "fiber" and m != "ultra_safe":
                        self.assertEqual(p.nmap_max_rate, 2500)
                        self.assertEqual(p.capture_buffer_mb, 256)
                        self.assertEqual(p.discovery_threads, 50)
                    if n == "cat6":
                        self.assertEqual(p.nmap_max_rate, 300 if m != "ultra_safe" else 150)
                        self.assertEqual(p.capture_buffer_mb, 32)
                        self.assertEqual(p.discovery_threads, 10)

    def test_02_multi_network_flag_merging_and_validation(self):
        # managed_unmanaged should win over unmanaged_switches for capture_source
        p = resolve_profile("standard", "structured", ["unmanaged_switches", "managed_unmanaged", "with_firewall", "fiber"])
        self.assertEqual(p.capture_source, "span_preferred")
        self.assertTrue(p.snmp_enrichment)
        self.assertTrue(p.firewall_aware_probes)
        self.assertEqual(p.nmap_max_rate, 2500)

        with self.assertRaises(ValueError):
            resolve_profile("invalid_mode", "structured", ["cat6"])
        with self.assertRaises(ValueError):
            resolve_profile("standard", "invalid_env", ["cat6"])
        with self.assertRaises(ValueError):
            resolve_profile("standard", "structured", ["invalid_net"])

    def test_03_oui_vendors_schema_integrity(self):
        oui = load_oui_vendors()
        self.assertGreaterEqual(len(oui), 70)
        for prefix, meta in oui.items():
            self.assertRegex(prefix, r"^[0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2}$")
            self.assertIn("vendor", meta)
            self.assertIn("role", meta)
            self.assertTrue(meta["vendor"].strip())

    def test_04_severity_normalization_edge_cases(self):
        cases = [
            (None, "Info"),
            ("", "Info"),
            ("0.0", "Info"),
            ("0.1", "Low"),
            ("3.9", "Low"),
            ("4.0", "Medium"),
            ("6.9", "Medium"),
            ("7.0", "High"),
            ("8.9", "High"),
            ("9.0", "Critical"),
            ("10.0", "Critical"),
            ("CRITICAL", "Critical"),
            ("high risk", "High"),
            ("Moderate", "Medium"),
            ("warn", "Medium"),
            ("low", "Low"),
            ("informational", "Info"),
        ]
        for raw, expected in cases:
            self.assertEqual(normalize_severity(raw), expected, f"Failed for {raw!r}")

    def test_05_asset_identity_and_finding_dedup(self):
        a_valid_mac = Asset(ip="10.0.0.10", mac="aa:bb:cc:11:22:33")
        a_zero_mac = Asset(ip="10.0.0.11", mac="00:00:00:00:00:00")
        a_unknown_mac = Asset(ip="10.0.0.12", mac="Unknown")

        self.assertEqual(a_valid_mac.identity_key(mac_keyed=True), "MAC:AA:BB:CC:11:22:33")
        self.assertEqual(a_valid_mac.identity_key(mac_keyed=False), "IP:10.0.0.10")
        self.assertEqual(a_zero_mac.identity_key(mac_keyed=True), "IP:10.0.0.11")
        self.assertEqual(a_unknown_mac.identity_key(mac_keyed=True), "IP:10.0.0.12")

        rep = AssessmentReport("OrgX", "standard", "unstructured", ["cat6"])
        rep.add_asset(Asset(ip="10.0.0.10", mac="AA:BB:CC:11:22:33", open_ports=[445]), mac_keyed=True)
        rep.add_asset(Asset(ip="10.0.0.25", mac="aa:bb:cc:11:22:33", hostname="LAPTOP-1", open_ports=[3389]), mac_keyed=True)
        self.assertEqual(len(rep.assets), 1)
        merged = next(iter(rep.assets.values()))
        self.assertEqual(merged.hostname, "LAPTOP-1")
        self.assertEqual(merged.open_ports, [445, 3389])

        # Case-insensitive dedup
        self.assertTrue(rep.add_finding(Finding("SMBv1 Enabled", "High", "Phase 2", "HOST1", "Lateral")))
        self.assertFalse(rep.add_finding(Finding("  smbv1 enabled ", "High", "Phase 2", "host1", "lateral")))

    def test_06_baseline_diff_and_report_exports(self):
        rep = AssessmentReport("OrgY", "standard", "structured", ["fiber"])
        base_asset = Asset(ip="10.0.1.5", mac="00:14:22:AA:BB:CC", hostname="SRV-1")
        rep.add_asset(base_asset, mac_keyed=True)
        rep.add_finding(Finding("Test Finding", "Critical", "Phase 7", "10.0.1.5", "CVE", cve="CVE-2025-0001", cvss=9.8))

        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            j = rep.export_json(tdp / "r.json")
            c = rep.export_csv(tdp / "r.csv")
            h = rep.export_html(tdp / "r.html")
            x = rep.export_excel(tdp / "r.xlsx")

            self.assertTrue(j.exists() and c.exists() and h.exists())
            parsed = json.loads(j.read_text(encoding="utf-8"))
            self.assertEqual(parsed["metadata"]["severity_summary"]["Critical"], 1)
            self.assertIn("CVE-2025-0001", h.read_text(encoding="utf-8"))
            if x is not None:
                self.assertTrue(x.exists())

            # Same MAC at new IP should NOT trigger drift; new MAC SHOULD trigger drift
            moved_ip = Asset(ip="10.0.1.99", mac="00:14:22:AA:BB:CC", hostname="SRV-1")
            rogue = Asset(ip="10.0.1.77", mac="DE:AD:BE:EF:00:02", hostname="BYOD-PHONE")
            drifts = diff_assets(j, [moved_ip, rogue], mac_keyed=True)
            self.assertEqual(len(drifts), 1)
            self.assertEqual(drifts[0].target, "10.0.1.77")

            # Missing baseline returns empty cleanly
            self.assertEqual(diff_assets(tdp / "missing.json", [rogue]), [])


if __name__ == "__main__":
    unittest.main()
