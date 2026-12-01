"""Environment, scan-mode, and network-topology profile resolver."""

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Dict, List, Optional


CONFIG_DIR = Path(__file__).resolve().parent.parent / "config"
PROFILES_FILE = CONFIG_DIR / "profiles.json"
OUI_FILE = CONFIG_DIR / "oui_vendors.json"


@dataclass
class ExecutionProfile:
    """Resolved runtime parameters merged from scan mode, environment, and network tags."""

    scan_mode: str = "standard"
    environment: str = "mixed_enterprise"
    network_topologies: List[str] = field(default_factory=lambda: ["cat6"])

    # Discovery & Nmap behavior
    discovery_mode: str = "active"
    nmap_timing: str = "T3"
    nmap_max_rate: int = 300
    nmap_vuln_scripts: bool = False
    nmap_discovery_probes: List[str] = field(default_factory=lambda: ["-PE", "-PP", "-PS80,443,445,22"])
    allow_active_port_matrix: bool = True
    discovery_threads: int = 10
    host_timeout_mins: int = 30

    # Environment flags
    transport_priority: List[str] = field(
        default_factory=lambda: ["winrm", "ssh", "impacket", "gpo_share", "usb_offline"]
    )
    ad_expected: bool = True
    shared_folder_expected: bool = True
    vdi_dedup: bool = False
    kms_expected_internal: bool = True
    test_inter_vlan_segmentation: bool = False
    mac_keyed_tracking: bool = False

    # Network flags
    firewall_aware_probes: bool = False
    flag_east_west_exposure: bool = False
    snmp_enrichment: bool = False
    routed_l3_only: bool = False
    capture_source: str = "passive_or_tap"
    capture_buffer_mb: int = 32

    # OpenVAS / GVM
    openvas_config_name: str = "Full and fast"


def load_profiles_catalog(path: Path = PROFILES_FILE) -> Dict[str, Any]:
    """Load profiles.json catalog."""
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_oui_vendors(path: Path = OUI_FILE) -> Dict[str, Dict[str, str]]:
    """Load offline IEEE OUI vendor lookup table."""
    if not path.exists():
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def resolve_profile(
    scan_mode: str = "standard",
    environment: str = "mixed_enterprise",
    network_topologies: Optional[List[str]] = None,
) -> ExecutionProfile:
    """Merge scan mode, environment, and one or more network topology presets."""
    catalog = load_profiles_catalog()
    modes = catalog.get("scan_modes", {})
    envs = catalog.get("environments", {})
    nets = catalog.get("network_topologies", {})

    if scan_mode not in modes:
        raise ValueError(f"Unknown scan_mode '{scan_mode}'. Valid: {sorted(modes.keys())}")
    if environment not in envs:
        raise ValueError(f"Unknown environment '{environment}'. Valid: {sorted(envs.keys())}")

    selected_nets = network_topologies or ["cat6"]
    for n in selected_nets:
        if n not in nets:
            raise ValueError(f"Unknown network topology '{n}'. Valid: {sorted(nets.keys())}")

    mode_cfg = modes[scan_mode]
    env_cfg = envs[environment]

    prof = ExecutionProfile(
        scan_mode=scan_mode,
        environment=environment,
        network_topologies=list(selected_nets),
        discovery_mode=mode_cfg.get("discovery_mode", "active"),
        nmap_timing=mode_cfg.get("nmap_timing", "T3"),
        nmap_vuln_scripts=bool(mode_cfg.get("nmap_vuln_scripts", False)),
        openvas_config_name=mode_cfg.get("openvas_config_name", "Full and fast"),
        allow_active_port_matrix=bool(mode_cfg.get("allow_active_port_matrix", True)),
        transport_priority=list(env_cfg.get("transport_priority", ["winrm", "impacket", "usb_offline"])),
        ad_expected=bool(env_cfg.get("ad_expected", False)),
        shared_folder_expected=bool(env_cfg.get("shared_folder_expected", False)),
        vdi_dedup=bool(env_cfg.get("vdi_dedup", False)),
        kms_expected_internal=bool(env_cfg.get("kms_expected_internal", False)),
        test_inter_vlan_segmentation=bool(env_cfg.get("test_inter_vlan_segmentation", False)),
        mac_keyed_tracking=bool(env_cfg.get("mac_keyed_tracking", False)),
    )

    for net_name in selected_nets:
        ncfg = nets[net_name]
        if "firewall_aware_probes" in ncfg:
            prof.firewall_aware_probes = prof.firewall_aware_probes or bool(ncfg["firewall_aware_probes"])
        if "nmap_discovery_probes" in ncfg:
            prof.nmap_discovery_probes = list(ncfg["nmap_discovery_probes"])
        if "flag_east_west_exposure" in ncfg:
            prof.flag_east_west_exposure = prof.flag_east_west_exposure or bool(ncfg["flag_east_west_exposure"])
        if "snmp_enrichment" in ncfg:
            prof.snmp_enrichment = prof.snmp_enrichment or bool(ncfg["snmp_enrichment"])
        if "routed_l3_only" in ncfg:
            prof.routed_l3_only = prof.routed_l3_only or bool(ncfg["routed_l3_only"])
        if "capture_source" in ncfg:
            # Prefer span_preferred if any managed switch is present
            if ncfg["capture_source"] == "span_preferred" or prof.capture_source != "span_preferred":
                prof.capture_source = ncfg["capture_source"]
        if "nmap_max_rate" in ncfg:
            prof.nmap_max_rate = int(ncfg["nmap_max_rate"])
        if "nmap_timing_override" in ncfg and prof.scan_mode != "ultra_safe":
            prof.nmap_timing = ncfg["nmap_timing_override"]
        if "discovery_threads" in ncfg:
            prof.discovery_threads = int(ncfg["discovery_threads"])
        if "capture_buffer_mb" in ncfg:
            prof.capture_buffer_mb = int(ncfg["capture_buffer_mb"])
        if "host_timeout_mins" in ncfg:
            prof.host_timeout_mins = int(ncfg["host_timeout_mins"])

    # Ultra-safe mode never enables destructive/noisy vuln scripts or high packet rates
    if prof.scan_mode == "ultra_safe":
        prof.nmap_timing = "T2"
        prof.nmap_max_rate = min(prof.nmap_max_rate, 150)
        prof.nmap_vuln_scripts = False
        prof.allow_active_port_matrix = False

    return prof
