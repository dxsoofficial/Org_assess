# DXSO Enterprise Vulnerability Assessment Framework — Standard Operating Procedure (SOP)

> **Audience:** Security Assessors, Field Engineers, and Technical Team Leads  
> **Primary Controller:** Linux Assessment Machine (with OpenVAS / GVM) reaching out to Windows, Linux, Wireless, and Network targets  
> **Branch / Status:** Enterprise Modular Framework (`dev` branch)

---

## 1. Purpose & Architecture Overview

The **DXSO Enterprise Vulnerability Assessment Framework** is a modular, non-disruptive, 7-phase security assessment toolkit designed to operate consistently across small workgroups, Active Directory domains, segmented enterprise VLANs, VDI/thin-client estates, and hybrid networks.

### The 7 Standard Assessment Phases

| Phase | Name | Primary Script(s) | Core Outcome |
| :--- | :--- | :--- | :--- |
| **Phase 1** | Network & Host Discovery | `dxso-security-scan/phase1_network_discovery.py`<br>`Host-Discovery/Host_discovery.ps1`<br>`Host-Discovery/Host-Dis.sh` | Live asset inventory (IP, MAC, OUI vendor, OS/role), switch port mapping (optional SNMP), port risk matrix (`.xlsx`), and JSON asset catalog. |
| **Phase 2** | Endpoint Deep Audit | `dxso-security-scan/phase2_endpoint_audit.py`<br>`audit script/audit.ps1`<br>`audit script/audit_linux.sh` | Host hardening posture (Firewall, Defender/AV, BitLocker, SMBv1/Signing, LLMNR, UAC, LAPS, RDP NLA, Share ACLs, KMS hygiene, patches, apps). |
| **Phase 3** | Wireless Security Assessment | `dxso-security-scan/phase3_wireless_assessment.py`<br>`wifi/wifi_assessment_wrapper.py` | SSID/encryption audit (Open/WEP/WPA1/TKIP/PSK vs 802.1X/WPA3), WPS, Rogue/Evil-Twin APs, WIDS alerts, gateway posture. |
| **Phase 4** | Traffic & Bandwidth Analysis | `dxso-security-scan/phase4_traffic_analysis.py`<br>`data_transfer/data_transfer_wrapper.py` | Passive SPAN/TAP/PCAP inspection for cleartext protocols, top talkers, Zeek anomalies (`weird.log`), and Suricata alerts. |
| **Phase 5** | Browser & Internet Security | `dxso-security-scan/phase5_browser_security.py` | Browser proxy/PAC configuration audit and high-privilege extension permission review across all user profiles. |
| **Phase 6** | Email Security & Brand Hygiene | `dxso-security-scan/phase6_email_security.py`<br>`email_flow/email_flow_wrapper.py` | SPF, DMARC, MTA-STS, DNSBL blocklist status, and optional OSINT domain/typosquatting checks. |
| **Phase 7** | Vulnerability Assessment & OpenVAS | `dxso-security-scan/phase7_vulnerability_scan.py`<br>`core/openvas_gvm.py` | Automated OpenVAS/GVM scanning (or XML ingestion), CVE/CVSS correlation, Nmap NSE checks, and web profiling (WhatWeb/Nikto/Nuclei). |

### Repository Layout

```text
script-redesign/
├── config/
│   ├── profiles.json            # Scan modes, 6 environments, and 7 network topology presets
│   └── oui_vendors.json         # Offline IEEE MAC OUI vendor & device-role database
├── core/
│   ├── profiles.py              # Profile merger & validator
│   ├── schema.py                # Unified Asset/Finding schema, dedup, baseline diff & HTML/CSV/JSON/XLSX exporters
│   ├── transport.py             # Selectable transports: WinRM, Impacket, SSH, GPO Share, USB Offline
│   └── openvas_gvm.py           # Greenbone/OpenVAS GMP integration & XML parser
├── Host-Discovery/              # Standalone Windows (.ps1) & Linux (.sh) discovery scripts
├── audit script/                # Unified Windows audit.ps1, run_audit.bat, deploy_gpo_audit.ps1, audit_linux.sh
├── wifi/                        # Kismet, TShark, and Nmap Wi-Fi/network scanners
├── data_transfer/               # Suricata SPAN/TAP monitoring & EVE JSON parser
├── email_flow/                  # PCAP/EML/DNS email security analyzer
├── internet_usage/              # TShark internet usage parser
├── zeek_internet_usage/         # Zeek live/log usage analyzer
├── dxso-security-scan/          # Unified wrapper.py orchestrator & phase1–phase7 modules + setup.sh
├── tests/                       # Tier 1–3 automated unit, parser, PowerShell, and E2E tests
├── legacy_archive/              # Archived duplicate/legacy scripts (do not use in production)
└── requirements.txt             # Python dependencies
```

---

## 2. Pre-Engagement & Authorization Checklist

Complete **every item** before running any script in a client environment:

1. **Written Scope & Authorization:** Confirm authorized IP ranges/CIDRs, Wi-Fi SSIDs, domains, and maintenance windows.
2. **Critical Exclusions List (`--exclude`):** Obtain IPs of fragile or out-of-scope systems (OT/ICS PLCs, medical devices, legacy SCADA, primary payment terminals, production databases during peak hours).
3. **Environment & Network Intake:** Identify which client environment and network topology apply (use Section 3).
4. **Access & Credentials Preparation:**
   - **Windows Domain:** Service/admin account (or GPO write-only audit drop share) + AD domain name.
   - **Windows Workgroup (No Server):** Local admin credentials per host, or a prepared USB drive with `audit script/`.
   - **Linux / Appliances / Hypervisors:** SSH key or named sudo account.
   - **Managed Switches (Optional):** Read-only SNMPv2c/v3 access and SPAN/mirror port assignment if performing Phase 4.
   - **OpenVAS (Linux Controller):** Verify `gvmd` service is running and NVT/SCAP feeds are synced.

---

## 3. Environment & Network Selection Matrix

Use this matrix to choose the exact `--mode`, `--env`, `--net`, and `--transport` flags for `wrapper.py`.

### A. Compute / Infrastructure Environments (`--env`)

| Client Scenario | `--env` Flag | Recommended `--transport` | Key Behavior |
| :--- | :--- | :--- | :--- |
| **1. Windows without Server & Shared Folder** (Workgroup / Standalone PCs) | `windows_workgroup` | `usb_offline` or `impacket` / `winrm` | Runs USB/offline collection (`run_audit.bat`) or pushes via local admin credentials; ingests results centrally. |
| **2. Windows with Server & Shared Folder** (AD + File Server) | `windows_domain` | `gpo_share` or `winrm` / `impacket` | Treats internal KMS as legitimate; checks LAPS, SMB signing, GPO/AD posture; supports UNC drop share. |
| **3. Structured Environment** (Multi-VLAN, AD, IPAM, DMZ) | `structured` | `auto` (`winrm`, `ssh`, `impacket`, `gpo_share`) | Handles routed L3 VLANs and tests cross-VLAN segmentation across discovered subnets. |
| **4. Unstructured Environment** (Flat LAN, BYOD, DHCP churn) | `unstructured` | `auto` or `usb_offline` | Tracks assets by **MAC address** instead of volatile DHCP IP; supports `--baseline` drift detection for rogue devices. |
| **5. V-Cloud / Thin-Client Environment** (VDI, RDS, Citrix, Horizon, Wyse/IGEL) | `vdi_thinclient` | `winrm` / `ssh` / `gpo_share` | Identifies thin clients & VDI hosts; deduplicates identical non-persistent clones in Phase 2 & Phase 7. |
| **6. Mixed Enterprise Infrastructure** (Windows + Linux + NAS + Hypervisors + OOB) | `mixed_enterprise` | `auto` | Combines Windows PS/WinRM/Impacket + Linux SSH (`audit_linux.sh`) + infrastructure/OOB/NAS classification. |

### B. Network Topologies (`--net`, multiple tags allowed)

| Client Network | `--net` Flag | Effect on Assessment |
| :--- | :--- | :--- |
| **1. Without Firewall** | `no_firewall` | Elevates severity of exposed east-west admin ports (`445`, `3389`, `135`, `22`, `5900`) and missing host firewalls. |
| **2. With Firewall** | `with_firewall` | Uses multi-probe Nmap discovery (`-PE -PP -PS22,80,443,445,3389,5985 -PA80,443`) and transport fallback (`WinRM -> Impacket -> SSH -> Offline`). |
| **3. Managed & Unmanaged Switches** | `managed_unmanaged` | Enables optional SNMP MAC-CAM switch-port lookup (`--snmp-switch`) and sets traffic capture preference to SPAN mirror port. |
| **4. Unmanaged Switches Only** | `unmanaged_switches` | Disables SNMP assumptions, enforces passive/TAP capture (never ARP spoofing), and relies on endpoint telemetry. |
| **5. Hybrid Structure** (On-prem + VPN/Cloud) | `hybrid` | Forces L3-routed discovery (skips L2-only ARP assumptions on remote VPN/cloud ranges) with firewall-aware probes. |
| **6. Traditional Cat6 (100M/1G)** | `cat6` | Throttles Nmap (`--max-rate 300`, `T3`), discovery threads (`10`), and capture buffer (`32 MB`) to avoid saturating access switches. |
| **7. Optical Fiber (10G/40G Optimal)** | `fiber` | Increases Nmap rate (`--max-rate 2500`, `T4`), discovery threads (`50`), and TShark ring buffer (`256 MB`). |

### C. Scan Modes (`--mode`)

- **`ultra_safe`** — Zero port probing in discovery (`SendARP` / ICMP / rDNS / OUI only), skips active port matrix/Nikto/Nuclei, uses OpenVAS `Discovery` config, clamps Nmap rate `<= 150 pps` (`T2`). **Use first in sensitive/OT/untested networks.**
- **`standard`** *(Default)* — Balanced enterprise audit: L2/L3 discovery, 45-port MSME Excel matrix, credentialed endpoint & browser audit, passive Wi-Fi/traffic analysis, OpenVAS `Full and fast`.
- **`deep`** — Adds Nmap `--script vuln` NSE loop and Nuclei `medium,high,critical` web CVE templates alongside OpenVAS.

---

## 4. Step 1 — Environment Setup

### A. Linux Controller & OpenVAS Setup (Primary Machine)

1. Navigate to the framework directory and install system + Python dependencies:
   ```bash
   cd script-redesign/dxso-security-scan
   sudo chmod +x setup.sh
   sudo ./setup.sh
   ```
   *(Or install Python packages manually via `pip3 install -r ../requirements.txt`.)*

2. Verify OpenVAS / Greenbone (`gvmd`) is running and reachable on your Linux machine:
   ```bash
   sudo systemctl status gvmd ospd-openvas
   sudo gvm-cli socket --socketpath /run/gvmd/gvmd.sock --xml "<get_version/>"
   ```
   > **Tip:** If your user is not `root` or `_gvm`, either run the Phase 7/wrapper OpenVAS step with `sudo`, add your user to the `_gvm` group, or connect via TLS (`--gvm-host 127.0.0.1`).

3. Ensure Greenbone NVT/SCAP/CERT feeds are synced before client engagements:
   ```bash
   sudo greenbone-feed-sync
   ```

### B. Windows Endpoint Preparation (Choose Based on Client Environment)

- **Option 1 — USB / Standalone (No Server & No Shared Folder):**
  Copy the `script-redesign/audit script/` folder (containing `audit.ps1` and `run_audit.bat`) onto a USB drive. Optionally include `Host-Discovery/Host_discovery.ps1` if running local Windows discovery.
- **Option 2 — Domain GPO + Shared Folder (Windows Server):**
  Run `deploy_gpo_audit.ps1` on a Windows admin workstation to build the GPO staging folder:
  ```powershell
  cd "script-redesign\audit script"
  .\deploy_gpo_audit.ps1 -SharePath "\\FILESERVER\DXSO_AuditDrop$" -StagingDir ".\gpo_bundle"
  ```
  Configure NTFS permissions on `\\FILESERVER\DXSO_AuditDrop$` as **write-only for `Domain Computers`** (Create Files / Write Data on *This folder only*; remove Read/List for normal users).
- **Option 3 — Remote Push from Linux (`winrm` / `impacket`):**
  Ensure target Windows hosts allow WinRM (`5985`/`5986`) or Admin SMB (`445`, `ADMIN$`) from the Linux controller IP.

---

## 5. Step 2 — Phase-by-Phase Execution SOP

You can run the **full orchestrated pipeline** via `dxso-security-scan/wrapper.py`, or run individual phases/scripts standalone as needed.

### Recommended: Full Orchestrated Execution (`wrapper.py`)

#### Scenario A: Windows Domain + Shared Folder + Firewalled Cat6 + OpenVAS
```bash
cd script-redesign/dxso-security-scan
python3 wrapper.py \
  --org "Client_AD" \
  --all \
  --mode standard \
  --env windows_domain \
  --net with_firewall managed_unmanaged cat6 \
  -t 10.10.20.0/24 \
  --exclude 10.10.20.1,10.10.20.250 \
  --transport auto \
  -u "CORP\\audit_admin" \
  --domain CORP \
  -d clientdomain.com \
  --openvas --gvm-user admin --gvm-pass "<GVM_PASSWORD>"
```

#### Scenario B: Windows Workgroup (No Server/Share) + Unmanaged Switches + USB Offline Audit
1. Collect endpoint audits locally on each PC using the USB kit (`run_audit.bat` -> saves `<HOSTNAME>_<TIMESTAMP>.json/.txt` into `output/`).
2. Copy the USB `output/` folder to `/tmp/client_usb_drop` on your Linux controller and run:
   ```bash
   python3 wrapper.py \
     --org "Client_Workgroup" \
     --phases 1,2,5,6,7 \
     --mode ultra_safe \
     --env windows_workgroup \
     --net no_firewall unmanaged_switches cat6 \
     -t 192.168.1.0/24 \
     --transport usb_offline \
     --offline-dir /tmp/client_usb_drop \
     -d clientdomain.com \
     --openvas --gvm-user admin --gvm-pass "<GVM_PASSWORD>"
   ```

#### Scenario C: VDI / Thin-Client Estate on 10G Fiber + Existing OpenVAS XML Export
```bash
python3 wrapper.py \
  --org "Client_VDI" \
  --phases 1,2,5,7 \
  --mode standard \
  --env vdi_thinclient \
  --net with_firewall managed_unmanaged fiber \
  -t 172.16.10.0/23,172.16.20.0/24 \
  --transport winrm -u "CORP\\vdi_audit" \
  --openvas-xml /path/to/openvas_export.xml
```

#### Scenario D: Unstructured / BYOD LAN with Baseline Drift Check
```bash
python3 wrapper.py \
  --org "Client_FlatLAN" \
  --phases 1,2,3,5,7 \
  --mode standard \
  --env unstructured \
  --net no_firewall unmanaged_switches cat6 \
  -t 192.168.50.0/24 \
  --baseline ./dxso_reports/Client_FlatLAN_PREVIOUS/master_report.json
```

*(Running `python3 wrapper.py` with no arguments launches an interactive guided menu.)*

---

### Individual Phase Reference (Standalone Execution)

#### Phase 1: Network & Host Discovery
- **Linux (`phase1_network_discovery.py`):**
  ```bash
  python3 phase1_network_discovery.py -t 192.168.1.0/24 --mode standard --env structured --net with_firewall managed_unmanaged cat6 --snmp-switch 192.168.1.2 --snmp-community "<RO_STRING>"
  ```
- **Linux Bash Standalone (`Host-Discovery/Host-Dis.sh`):**
  ```bash
  sudo bash ../Host-Discovery/Host-Dis.sh --org ClientA --target 192.168.1.0/24 --mode safe --net-tier cat6
  ```
- **Windows Standalone (`Host-Discovery/Host_discovery.ps1`):**
  ```powershell
  .\Host_discovery.ps1 -OrgName ClientA -Subnet 192.168.1.0/24 -Mode Safe -NetTier cat6
  ```
- **Outputs:** `collated_live_hosts.txt`, `assets.json`, `port_matrix_assessment.xlsx`, `Host-Discovery.csv/.json/.txt`.

#### Phase 2 & Phase 5: Endpoint & Browser Security Audit
- **Linux Controller Push (`phase2_endpoint_audit.py`):**
  ```bash
  python3 phase2_endpoint_audit.py --ips 192.168.1.10,192.168.1.11 --transport auto -u Administrator --domain WORKGROUP
  python3 phase5_browser_security.py --endpoint-dir dxso_reports/2_Endpoint_Audit
  ```
- **Windows Local / USB (`audit script/run_audit.bat` or PowerShell):**
  - Double-click `run_audit.bat` (runs `audit.ps1 -Mode USB`, saves `.txt` + `.json` to `output/`).
  - For GPO / Domain share: `run_audit.bat "\\FILESERVER\DXSO_AuditDrop$"`
- **Linux Target Local (`audit script/audit_linux.sh`):**
  `sudo bash audit_linux.sh` (or executed automatically via `--transport ssh`).

#### Phase 3: Wireless Security Assessment
- **Linux (Monitor Mode Adapter):**
  ```bash
  sudo airmon-ng start wlan0
  sudo python3 phase3_wireless_assessment.py -i wlan0 -g 192.168.1.1 --corp-ssid "Corp_WiFi" --duration-hours 0.1
  ```
  Or standalone: `sudo python3 ../wifi/wifi_assessment_wrapper.py`
- **Windows Fallback (No Monitor Mode):**
  Running `phase3_wireless_assessment.py` on Windows automatically runs `netsh wlan show networks mode=bssid` and flags Open/WEP/TKIP SSIDs.

#### Phase 4: Traffic & Bandwidth Analysis
- **On Managed Switch SPAN Port or Network TAP (Recommended):**
  ```bash
  sudo python3 phase4_traffic_analysis.py -i eth0 -d 300
  ```
- **From Offline PCAP (Safe for Unmanaged Switches):**
  ```bash
  python3 phase4_traffic_analysis.py --pcap /path/to/capture.pcap
  ```
- **Dedicated Suricata Data-Transfer Monitor:**
  `sudo python3 ../data_transfer/data_transfer_wrapper.py`

#### Phase 6: Email Security & Domain Hygiene
- **Primary Check (SPF, DMARC, MTA-STS, DNSBL, OSINT):**
  ```bash
  python3 phase6_email_security.py -d clientdomain.com
  ```
- **Deep Email Flow / `.eml` SpamAssassin / PCAP Analysis:**
  `python3 ../email_flow/email_flow_wrapper.py`

#### Phase 7: Vulnerability Assessment & OpenVAS (Linux Machine)
- **Live Automated OpenVAS GMP Scan:**
  ```bash
  sudo python3 phase7_vulnerability_scan.py --url 192.168.1.10,192.168.1.20 --mode standard --openvas --gvm-user admin --gvm-pass "<GVM_PASSWORD>"
  ```
- **Ingest Existing OpenVAS XML Export (from Greenbone GSA UI):**
  ```bash
  python3 phase7_vulnerability_scan.py --openvas-xml /path/to/openvas_report.xml
  ```

---

## 6. Step 3 — Validation & Quality Assurance Checklist

Before wrapping up on-site, validate every phase output inside `dxso-security-scan/dxso_reports/<ORG>_<TIMESTAMP>/`:

1. **Asset Coverage Validation:**
   - Open `1_Network_Discovery/assets.json` and `port_matrix_assessment.xlsx`.
   - Confirm total discovered hosts roughly matches client DHCP leases / AD computer count / switch ARP count.
   - If firewall-hardened hosts were missed, re-run Phase 1 with `--net with_firewall`.
2. **Endpoint Collection Completeness:**
   - Check `2_Endpoint_Audit/` for one `.json` per audited host (or representative golden image + VDI/RDS servers in `vdi_thinclient` mode).
   - Search `master_findings.csv` for `"Remote Endpoint Audit Blocked"` — for any blocked hosts, collect locally via USB (`run_audit.bat`) and re-run Phase 2 + Phase 5 with `--offline-dir`.
3. **Wireless & Traffic Sanity Check:**
   - Verify `3_Wireless_Assessment/wireless_findings.json` is non-empty if wireless was in scope; confirm monitor mode was stopped (`iw dev`).
   - If `4_Traffic_Analysis/` was run, confirm `traffic_capture.pcap` size > 24 bytes (proving SPAN/TAP packets actually arrived).
4. **OpenVAS & Vulnerability Correlation:**
   - Check `7_Vulnerability_Scan/openvas_scan_status.txt` and `openvas_report.xml` to confirm the GVM task reached `Done` (`100%`) and NVT findings populated `master_report.json`.
5. **Master Deliverables Check:**
   Verify all four executive files exist and open cleanly:
   - `master_report.json` (structured asset + finding archive & future baseline)
   - `master_findings.csv` (filterable finding register)
   - `master_report.html` (visual interactive summary)
   - `master_report.xlsx` (Executive Summary, color-coded Findings, and Assets tabs)

---

## 7. Step 4 — Completion & Post-Engagement Cleanup

1. **Archive Deliverables:** Save the `dxso_reports/<ORG>_<TIMESTAMP>/` folder securely to your encrypted engagement repository (keep `master_report.json` if the client wants recurring baseline drift tracking).
2. **Client Environment Cleanup:**
   - Remove temporary GPO links, staging scripts, and the `DXSO_AuditDrop$` shared folder if created solely for the assessment.
   - Revoke or expire temporary assessment credentials (`audit_admin` / SNMP RO strings) with client IT.
   - Confirm wireless interfaces on the Linux laptop are reverted from monitor mode (`sudo airmon-ng stop wlan0mon`).
3. **Client Debrief:** Walk through `master_report.html` and `master_report.xlsx` prioritizing **Critical** and **High** findings (SMBv1, unencrypted Wi-Fi/services, permissive shares, missing AV/BitLocker, OpenVAS CVEs) with concrete remediation owners.

---

## 8. Troubleshooting & Safety Guardrails

| Symptom / Issue | Cause | Resolution |
| :--- | :--- | :--- |
| **`gvmd` socket permission denied** | Non-root user lacks access to `/run/gvmd/gvmd.sock` | Run with `sudo` or add user to `_gvm` group; or use `--gvm-host 127.0.0.1` TLS. |
| **Phase 2 WinRM / Impacket fails** | Host firewall blocks `5985`/`445` or UAC remote token filtering on workgroup PCs | Use `--transport usb_offline` (`run_audit.bat` on USB) or `--transport gpo_share`, then re-ingest via `--offline-dir`. |
| **Phase 1 misses hosts on remote VLAN** | L2 ARP does not cross routers | Add `--net with_firewall hybrid` so discovery uses L3 ICMP + TCP probes instead of ARP-only. |
| **Access switch slows down during scan** | High packet rate on 100M/1G Cat6 switch | Ensure `--net cat6` (caps Nmap to `300 pps`) or `--mode ultra_safe` (`<= 150 pps`). |
| **Browser history missing in `audit.ps1`** | `sqlite3.exe` not bundled (by design for EDR safety) | Browser extensions, permissions, and proxy/PAC checks still run natively; copy `sqlite3.exe` beside `audit.ps1` only if full URL history is explicitly approved. |
| **No traffic seen in Phase 4** | Connected to regular access port on a switch | Configure a SPAN/mirror port on a managed switch, use a network TAP, or analyze an offline PCAP (`--pcap`). Active ARP spoofing is intentionally disabled to avoid tripping DAI/Port Security. |

---

## 9. Developer & Team Maintenance Reference

### Running Automated Verification Tests

Before modifying scripts or promoting `dev` to `main`, run the 3-tier test suite (`-B` avoids `.pyc` clutter):

```bash
python3 -B -m unittest discover -s script-redesign/tests -v
```

- `tests/test_low_level.py` — All 126 profile combinations, OUI schema, severity normalization, deduplication, baseline diffing, and exports.
- `tests/test_mid_level.py` — OpenVAS XML, Phase 1 SNMP/port matrix, Kismet SQLite, TShark, Phase 6 DNS, Nuclei, Linux audit, and transport parsers.
- `tests/test_advanced_e2e.py` — Live PowerShell execution (`audit.ps1`, `Host_discovery.ps1`, `deploy_gpo_audit.ps1`) and full 7-phase `wrapper.py` E2E pipeline.

### Git Branching Workflow

1. Develop and test all upgrades on **`dev`** (`git checkout dev`).
2. Keep raw scan outputs (`dxso_reports/`, `output/`, `*.pcap`, `__pycache__/`) untracked via `.gitignore`.
3. Only merge `dev` into `main` after full validation and peer/lead confirmation:
   ```bash
   git checkout main
   git merge dev
   git push origin main
   ```
