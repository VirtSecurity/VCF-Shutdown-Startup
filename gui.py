"""Local web GUI server for Network Manager."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import copy
from datetime import datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse
import webbrowser

import requests

from config import (
    ConfigError,
    RFC6303_NON_ALLOCATABLE_ZONES,
    RFC6303_PRIVATE_EMPTY_ZONES,
    SPECIAL_IGNORED_DNS_ZONES,
    associate_zone_with_ipam_block,
    build_mikrotik_targets,
    cidr_from_reverse_zone,
    compute_ptr_for_ip,
    compute_reverse_zone_for_cidr,
    delete_catalog_vlan,
    delete_external_bgp_peer,
    delete_ipam_block,
    delete_ipam_range,
    delete_ipam_reservation,
    delete_mikrotik_switch,
    delete_unifi_device,
    get_env_status,
    ip_from_ptr,
    load_dns_server_config,
    load_env_file,
    load_external_bgp_peers,
    load_ignored_dns_zones,
    load_inventory,
    load_ipam_state,
    load_mtu_policy,
    load_nsx_vpc_config,
    load_unifi_devices,
    load_unifi_networks,
    load_vcf_edge_spec,
    load_vcf_installer_config,
    load_vcf_spec,
    load_vcf_wld_spec,
    load_vks_supervisor_config,
    load_vlan_catalog,
    merge_discovered_unifi_devices,
    save_catalog_vlan,
    save_environment_config,
    save_external_bgp_peer,
    save_ipam_block,
    save_ipam_range,
    save_ipam_reservation,
    save_mikrotik_switch,
    save_mtu_policy,
    save_nsx_vpc_config,
    save_unifi_device,
    save_unifi_networks,
    save_vcf_edge_spec,
    save_vcf_installer_config,
    save_vcf_spec,
    save_vcf_wld_spec,
    save_vks_supervisor_config,
    set_ignored_dns_zone,
    set_mtu_port_ignored,
    set_switch_visibility,
    set_unifi_bulk_visibility,
    set_unifi_device_visibility,
    sync_discovered_vlans_to_catalog,
    update_switch_rack,
    update_unifi_device_rack,
    upsert_env_vars,
)
from providers.mikrotik import (
    BGP_NEXTHOP_CHOICES,
    BGP_ROLES,
    BONDING_MODES,
    BRIDGE_PROTOCOLS,
    FRAME_TYPES,
    HASH_POLICIES,
    LACP_RATES,
    NTP_MODES,
    MikroTikApiError,
    MikroTikClient,
    SwitchTarget,
    expand_vlan_ids,
)
from providers.dns_server import (
    SUPPORTED_RECORD_TYPES,
    DnsApiError,
    DnsServerClient,
    DnsServerConfig,
)
from providers.unifi import UniFiApiError, UniFiClient, UniFiConfig
from providers.vcf_installer import VcfInstallerApiError, VcfInstallerClient, VcfInstallerConfig
from providers.nsx_manager import NsxApiError, NsxManagerClient, NsxManagerConfig
from providers.vcenter import VCenterApiError, VCenterClient, VCenterConfig
from providers.vks_demo import (
    DEMO_NAMESPACE,
    apply_manifest_with_kubectl,
    build_fruit_inventory_manifest,
    build_vks_cluster_manifest,
    collect_demo_k8s_status,
    connect_vks_workload_cluster,
    discover_supervisor_vkr_and_class,
    kill_demo_pod,
    list_vks_clusters,
    normalize_k8s_name,
    save_demo_manifests,
    scale_demo_deployment,
)
from providers.vcf_catalog import (
    DOMAIN_CLASSIFICATIONS,
    SYSTEM_TYPE_LABELS,
    SYSTEM_TYPES,
    delete_catalog_domain,
    discover_from_vcenters,
    load_vcf_catalog,
    merge_imported_items,
    parse_installer_json,
    probe_all_catalog_items,
    save_vcf_catalog,
    upsert_catalog_domain,
)
from providers.host_power import HostPowerError, power_on_esxi_host
from providers.vcf_automation_ops import (
    VcfOpsAutomationError,
    check_vmsp_pod_health_via_ssh,
    run_vmsp_shutdown_via_sddc_ssh,
    send_webhook_notification,
    vcf_ops_set_cluster_online_state,
)
from providers.vcf_shutdown import (
    FULL_SHUTDOWN_ORCHESTRATOR,
    FULL_STARTUP_ORCHESTRATOR,
    build_vcf_startup_state,
    collect_vcf_shutdown_state,
    collect_vcf_shutdown_state_from_catalog,
    mark_shutdown_in_progress,
    record_host_step_status,
    run_domain_host_step,
    run_domain_startup_step,
    run_vcf_preflight_check,
    shutdown_domain_appliances,
    shutdown_single_vm_guest,
    shutdown_vks_gracefully,
    startup_domain_appliances,
    startup_vks_gracefully,
)
from vlan_matrix import build_vlan_matrix
from vcf_builder import (
    SUPPORTED_VCF_VERSIONS,
    apply_shared_password,
    build_blank_vcf_spec,
    build_blank_wld_spec,
    build_default_edge_spec,
    build_default_vcf_spec,
    build_default_wld_spec,
    normalize_imported_vcf_spec,
    normalize_imported_wld_spec,
    sanitize_edge_spec_for_sddc,
    sanitize_vcf_spec_for_export,
    validate_edge_spec_local,
    validate_vcf_spec,
    validate_wld_spec,
)

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

STATIC_FILES: dict[str, tuple[Path, str]] = {
    "/": (WEB_DIR / "index.html", "text/html; charset=utf-8"),
    "/index.html": (WEB_DIR / "index.html", "text/html; charset=utf-8"),
    "/styles.css": (WEB_DIR / "styles.css", "text/css; charset=utf-8"),
    "/app.js": (WEB_DIR / "app.js", "application/javascript; charset=utf-8"),
}

OPTIONS_PAYLOAD: dict[str, tuple[str, ...]] = {
    "bonding_modes": BONDING_MODES,
    "frame_types": FRAME_TYPES,
    "lacp_rates": LACP_RATES,
    "hash_policies": HASH_POLICIES,
    "bridge_protocols": BRIDGE_PROTOCOLS,
    "bgp_roles": BGP_ROLES,
    "bgp_nexthop_choices": BGP_NEXTHOP_CHOICES,
    "ntp_modes": NTP_MODES,
}


def _extract_racks(inventory: dict[str, Any]) -> list[str]:
    racks = {
        str(entry.get("rack", "")).strip()
        for entry in inventory.get("mikrotik", {}).get("switches", [])
        if str(entry.get("rack", "")).strip()
        and entry.get("visible_in_console", True) is not False
    }
    for dev in load_unifi_devices(inventory):
        if dev.get("visible_in_console", True) and dev.get("rack"):
            racks.add(dev["rack"])
    return sorted(racks, key=str.lower)


def _inventory_summary(inventory: dict[str, Any]) -> dict[str, Any]:
    mt_cfg = inventory.get("mikrotik", {})
    defaults = mt_cfg.get("defaults", {})
    switches = [
        {
            "name": str(sw.get("name") or sw.get("host") or ""),
            "host": str(sw.get("host") or ""),
            "role": str(sw.get("role") or ""),
            "rack": str(sw.get("rack") or "").strip(),
            "use_https": bool(sw.get("use_https", defaults.get("use_https", True))),
            "port": sw.get("port", defaults.get("port")),
            "username_env": str(sw.get("username_env") or ""),
            "password_env": str(sw.get("password_env") or ""),
            "enabled": sw.get("enabled", True) is not False,
            "visible_in_console": sw.get("visible_in_console", True) is not False,
            "ignored_ports": sorted(
                {str(p).strip() for p in (sw.get("ignored_ports") or []) if str(p).strip()}
            ),
        }
        for sw in mt_cfg.get("switches", [])
    ]
    unifi = inventory.get("unifi", {})
    unifi_devices = load_unifi_devices(inventory)
    vcf = inventory.get("vmware_vcf", {})
    dns_srv = load_dns_server_config(inventory)
    return {
        "switches": switches,
        "unifi_devices": unifi_devices,
        "unifi_networks": load_unifi_networks(inventory),
        "racks": _extract_racks(inventory),
        "vlans": load_vlan_catalog(inventory),
        "mtu_policy": load_mtu_policy(inventory),
        "external_bgp_peers": load_external_bgp_peers(inventory),
        "ipam": load_ipam_state(inventory),
        "options": OPTIONS_PAYLOAD,
        "integrations": {
            "unifi": {"enabled": bool(unifi.get("enabled")), "host": unifi.get("host", "")},
            "vmware_vcf": {"enabled": bool(vcf.get("enabled"))},
            "dns_server": dns_srv,
        },
    }


def _query_single_switch(target: SwitchTarget) -> dict[str, Any]:
    base_info = {
        "name": target.name,
        "host": target.host,
        "role": target.role,
        "rack": target.rack,
    }
    try:
        with MikroTikClient(target) as client:
            state = client.collect_state()
            return {"status": "ok", "provider": "mikrotik", "error": None, **state}
    except requests.exceptions.ConnectTimeout:
        msg = f"Connection timed out reaching {target.host}."
    except requests.exceptions.HTTPError as exc:
        code = exc.response.status_code if exc.response is not None else "unknown"
        msg = f"HTTP Error {code}: Check username/password or REST API permissions."
    except requests.exceptions.RequestException as exc:
        msg = f"Request failed reaching {target.host}: {exc}"
    except Exception as exc:
        msg = f"Unexpected error: {exc}"

    return {
        "status": "error",
        "provider": "mikrotik",
        "error": msg,
        "switch": base_info,
        "bridges": [],
        "bonds": [],
        "bridge_vlans": [],
        "ports": [],
        "l3_vlans": [],
        "bgp": {"connections": [], "sessions": []},
        "services": {
            "dns": {},
            "dhcp_relays": [],
            "ntp": {},
        },
    }


def _as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in ("true", "yes", "1", "on"):
        return True
    if text in ("false", "no", "0", "off"):
        return False
    raise ValueError(f"Invalid boolean value: {value}")


class NetworkManagerState:
    """Thread-safe coordinator for inventory access and live switch operations."""

    def __init__(self, inventory_path: Path, env_path: Path) -> None:
        self.inventory_path = inventory_path
        self.env_path = env_path
        self._lock = threading.Lock()
        self._log_lock = threading.Lock()
        self.log_path = self.inventory_path.parent / "logs" / "activity.log"
        self._events: list[dict[str, Any]] = self._load_recent_events()

    def _load_recent_events(self, max_items: int = 500) -> list[dict[str, Any]]:
        if not self.log_path.is_file():
            return []
        events: list[dict[str, Any]] = []
        try:
            for line in self.log_path.read_text(encoding="utf-8").splitlines()[-max_items:]:
                line = line.strip()
                if not line:
                    continue
                item = json.loads(line)
                if isinstance(item, dict):
                    events.append(item)
        except Exception:
            return []
        return events

    def record_event(
        self,
        level: str,
        action: str,
        message: str,
        status_code: int = 200,
    ) -> dict[str, Any]:
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "level": str(level or "info").lower(),
            "action": str(action or "").strip(),
            "status_code": int(status_code),
            "message": str(message or "").strip(),
        }
        with self._log_lock:
            self._events.append(entry)
            if len(self._events) > 500:
                self._events = self._events[-500:]
            try:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry) + "\n")
            except Exception:
                pass
        return entry

    def get_logs(self, level: str = "", limit: int = 250) -> dict[str, Any]:
        lvl = str(level or "").strip().lower()
        with self._log_lock:
            items = list(self._events)
        if lvl and lvl != "all":
            items = [e for e in items if e.get("level") == lvl]
        items = list(reversed(items[-max(1, min(limit, 500)) :]))
        error_count = sum(1 for e in self._events if e.get("level") == "error")
        return {
            "ok": True,
            "log_file": str(self.log_path),
            "total_count": len(self._events),
            "error_count": error_count,
            "events": items,
        }

    def clear_logs(self) -> dict[str, Any]:
        with self._log_lock:
            self._events = []
            try:
                if self.log_path.is_file():
                    self.log_path.write_text("", encoding="utf-8")
            except Exception:
                pass
        return {"ok": True, "log_file": str(self.log_path), "events": [], "total_count": 0, "error_count": 0}

    def get_vcf_spec(self) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
        saved = load_vcf_spec(inventory)
        spec = saved if saved is not None else build_default_vcf_spec(inventory=inventory, version="9.1.2.0")
        issues = validate_vcf_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": saved is not None,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def save_vcf_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else payload
        if not isinstance(spec, dict):
            raise ConfigError("Expected a VCF JSON spec object.")
        with self._lock:
            inventory = save_vcf_spec(self.inventory_path, spec)
        issues = validate_vcf_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def import_vcf_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_spec = payload.get("spec")
        if raw_spec is None and isinstance(payload.get("raw_json"), str):
            try:
                raw_spec = json.loads(payload["raw_json"])
            except json.JSONDecodeError as exc:
                raise ConfigError(f"Invalid JSON: {exc}") from exc
        if not isinstance(raw_spec, dict):
            raise ConfigError("Provide a valid VCF Installer JSON object to import.")
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            normalized = normalize_imported_vcf_spec(raw_spec, inventory=inventory)
            inventory = save_vcf_spec(self.inventory_path, normalized)
        issues = validate_vcf_spec(normalized, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": normalized,
            "issues": issues,
        }

    def reset_vcf_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        version = str(payload.get("version") or "9.1.2.0").strip()
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            spec = build_default_vcf_spec(inventory=inventory, version=version)
            inventory = save_vcf_spec(self.inventory_path, spec)
        issues = validate_vcf_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def clear_vcf_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        version = str(payload.get("version") or "9.1.2.0").strip()
        spec = build_blank_vcf_spec(version=version)
        with self._lock:
            inventory = save_vcf_spec(self.inventory_path, spec)
        issues = validate_vcf_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def export_vcf_spec_file(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        spec = payload.get("spec")
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            if not isinstance(spec, dict):
                spec = (
                    load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory)
                    if target == "workload"
                    else load_vcf_spec(inventory) or build_default_vcf_spec(inventory)
                )
        raw_name = str(payload.get("filename") or "").strip()
        if not raw_name:
            base_id = (
                str(spec.get("domainName") or "vcf-wld")
                if target == "workload"
                else f"{spec.get('sddcId') or 'vcf-mgmt'}-{spec.get('version') or '9.1.2.0'}"
            )
            raw_name = f"{base_id}.json"
        safe_name = "".join(ch if (ch.isalnum() or ch in ("-", "_", ".")) else "-" for ch in raw_name).strip(".")
        if not safe_name.lower().endswith(".json"):
            safe_name += ".json"
        export_spec = sanitize_vcf_spec_for_export(spec, target=target)
        export_dir = self.inventory_path.parent / "vcf-specs"
        export_dir.mkdir(parents=True, exist_ok=True)
        out_path = export_dir / safe_name
        out_path.write_text(json.dumps(export_spec, indent=2) + "\n", encoding="utf-8")
        return {"ok": True, "path": str(out_path), "filename": safe_name}

    def apply_vcf_shared_password_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        password = str(payload.get("password") or "")
        if not password:
            raise ConfigError("Enter a shared password first.")
        spec = payload.get("spec")
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            if not isinstance(spec, dict):
                spec = (
                    load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory)
                    if target == "workload"
                    else load_vcf_spec(inventory) or build_default_vcf_spec(inventory)
                )
            updated = apply_shared_password(spec, password)
            if target == "workload":
                inventory = save_vcf_wld_spec(self.inventory_path, updated)
                issues = validate_wld_spec(updated, inventory=inventory)
            else:
                inventory = save_vcf_spec(self.inventory_path, updated)
                issues = validate_vcf_spec(updated, inventory=inventory)
        return {"ok": True, "spec": updated, "issues": issues}

    # --- VCF 9.1.x Workload Domain Builder ---
    def get_vcf_wld_spec(self) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
        saved = load_vcf_wld_spec(inventory)
        spec = saved if saved is not None else build_default_wld_spec(inventory=inventory, version="9.1.1.0")
        issues = validate_wld_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": saved is not None,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def save_vcf_wld_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else payload
        if not isinstance(spec, dict):
            raise ConfigError("Expected a VCF Workload Domain JSON spec object.")
        with self._lock:
            inventory = save_vcf_wld_spec(self.inventory_path, spec)
        issues = validate_wld_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def import_vcf_wld_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_spec = payload.get("spec")
        if raw_spec is None and isinstance(payload.get("raw_json"), str):
            try:
                raw_spec = json.loads(payload["raw_json"])
            except json.JSONDecodeError as exc:
                raise ConfigError(f"Invalid JSON: {exc}") from exc
        if not isinstance(raw_spec, dict):
            raise ConfigError("Provide a valid VCF Workload Domain JSON object to import.")
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            normalized = normalize_imported_wld_spec(raw_spec, inventory=inventory)
            inventory = save_vcf_wld_spec(self.inventory_path, normalized)
        issues = validate_wld_spec(normalized, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": normalized,
            "issues": issues,
        }

    def reset_vcf_wld_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        version = str(payload.get("version") or "9.1.2.0").strip()
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            spec = build_default_wld_spec(inventory=inventory, version=version)
            inventory = save_vcf_wld_spec(self.inventory_path, spec)
        issues = validate_wld_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    def clear_vcf_wld_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        version = str(payload.get("version") or "9.1.2.0").strip()
        spec = build_blank_wld_spec(version=version)
        with self._lock:
            inventory = save_vcf_wld_spec(self.inventory_path, spec)
        issues = validate_wld_spec(spec, inventory=inventory)
        return {
            "ok": True,
            "is_saved": True,
            "versions": list(SUPPORTED_VCF_VERSIONS),
            "spec": spec,
            "issues": issues,
        }

    # --- VCF 9.1.x Installer & SDDC Manager API Runner ---
    def _build_vcf_installer_config(
        self,
        inventory: dict[str, Any],
        target: str = "management",
        overrides: dict[str, Any] | None = None,
    ) -> VcfInstallerConfig:
        saved = load_vcf_installer_config(inventory)
        ov = overrides or {}
        if target == "workload":
            host = str(ov.get("host") or saved.get("sddc_manager_host") or saved.get("host") or "").strip()
            user_env = str(ov.get("username_env") or saved.get("sddc_username_env") or "VCF_SDDC_USERNAME").strip()
            pass_env = str(ov.get("password_env") or saved.get("sddc_password_env") or "VCF_SDDC_PASSWORD").strip()
        else:
            host = str(ov.get("host") or saved.get("host") or "").strip()
            user_env = str(ov.get("username_env") or saved.get("username_env") or "VCF_INSTALLER_USERNAME").strip()
            pass_env = str(ov.get("password_env") or saved.get("password_env") or "VCF_INSTALLER_PASSWORD").strip()

        username = str(ov.get("username") or os.environ.get(user_env, "")).strip()
        password = str(ov.get("password") or os.environ.get(pass_env, "")).strip()
        verify_ssl = bool(ov.get("verify_ssl", saved.get("verify_ssl", False)))
        return VcfInstallerConfig(host=host, username=username, password=password, verify_ssl=verify_ssl)

    def get_vcf_installer_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = load_vcf_installer_config(inventory)
            env_status = get_env_status(
                self.env_path,
                [
                    cfg["username_env"],
                    cfg["password_env"],
                    cfg["sddc_username_env"],
                    cfg["sddc_password_env"],
                ],
            )
        return {
            "ok": True,
            "config": cfg,
            "env_status": env_status,
            "installer_username": os.environ.get(cfg["username_env"], ""),
            "sddc_username": os.environ.get(cfg["sddc_username_env"], ""),
        }

    def save_vcf_installer_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            save_vcf_installer_config(self.inventory_path, payload)
            env_updates: dict[str, str] = {}
            cfg = load_vcf_installer_config(load_inventory(self.inventory_path))
            if payload.get("installer_username"):
                env_updates[cfg["username_env"]] = str(payload["installer_username"])
            if payload.get("installer_password"):
                env_updates[cfg["password_env"]] = str(payload["installer_password"])
            if payload.get("sddc_username"):
                env_updates[cfg["sddc_username_env"]] = str(payload["sddc_username"])
            if payload.get("sddc_password"):
                env_updates[cfg["sddc_password_env"]] = str(payload["sddc_password"])
            if env_updates:
                upsert_env_vars(self.env_path, env_updates)
        return self.get_vcf_installer_state()

    def test_vcf_installer_connection(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target=target, overrides=payload)
        with VcfInstallerClient(cfg) as client:
            return client.test_connection(target=target)

    def _log_vcf_validation_result(self, target: str, result: dict[str, Any]) -> str:
        val_dir = self.inventory_path.parent / "logs" / "vcf-validations"
        val_dir.mkdir(parents=True, exist_ok=True)
        val_id = str(result.get("id") or result.get("executionId") or "unknown").strip()
        safe_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in val_id)[:48] or "unknown"
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        out_path = val_dir / f"validation-{safe_id}-{stamp}.json"
        out_path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")

        exec_st = str(result.get("executionStatus") or "UNKNOWN")
        res_st = str(result.get("resultStatus") or "UNKNOWN")
        failed_msgs: list[str] = []
        for chk in result.get("validationChecks") or []:
            if not isinstance(chk, dict):
                continue
            if str(chk.get("resultStatus") or "").upper() == "FAILED":
                desc = str(chk.get("description") or "Check")
                nested = (chk.get("errorResponse") or {}).get("nestedErrors") or []
                if nested:
                    for ne in nested:
                        if isinstance(ne, dict) and str(ne.get("errorCode") or "").endswith(".error"):
                            failed_msgs.append(f"{desc}: {ne.get('message') or ne.get('errorCode')}")
                else:
                    msg = (chk.get("errorResponse") or {}).get("message") or "FAILED"
                    failed_msgs.append(f"{desc}: {msg}")
        level = "error" if res_st.upper() == "FAILED" or failed_msgs else "info"
        summary = f"id={val_id} exec={exec_st} result={res_st}"
        if failed_msgs:
            summary += " | " + " ; ".join(failed_msgs[:6])
        summary += f" | saved={out_path.name}"
        self.record_event(level, f"VCF Validation ({target})", summary, status_code=200)
        return str(out_path)

    def run_vcf_installer_validate(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target=target, overrides=payload)
            spec = payload.get("spec")
            if not isinstance(spec, dict):
                spec = (
                    load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory)
                    if target == "workload"
                    else load_vcf_spec(inventory) or build_default_vcf_spec(inventory)
                )
        clean_spec = sanitize_vcf_spec_for_export(spec, target=target)
        with VcfInstallerClient(cfg) as client:
            res = client.validate_workload_domain(clean_spec) if target == "workload" else client.validate_management_domain(clean_spec)
        log_file = self._log_vcf_validation_result(target, res)
        return {"ok": True, "target": target, "validation": res, "log_file": log_file}

    def get_vcf_installer_validation_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        val_id = str(payload.get("validation_id") or "").strip()
        if not val_id:
            raise ConfigError("validation_id is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target=target, overrides=payload)
        with VcfInstallerClient(cfg) as client:
            res = client.get_workload_validation(val_id) if target == "workload" else client.get_management_validation(val_id)
        log_file = self._log_vcf_validation_result(target, res)
        return {"ok": True, "target": target, "validation": res, "log_file": log_file}

    def run_vcf_installer_deploy(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target=target, overrides=payload)
            spec = payload.get("spec")
            if not isinstance(spec, dict):
                spec = (
                    load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory)
                    if target == "workload"
                    else load_vcf_spec(inventory) or build_default_vcf_spec(inventory)
                )
        clean_spec = sanitize_vcf_spec_for_export(spec, target=target)
        skip_validations = bool(payload.get("skip_validations"))
        with VcfInstallerClient(cfg) as client:
            res = (
                client.deploy_workload_domain(clean_spec)
                if target == "workload"
                else client.deploy_management_domain(clean_spec, skip_validations=skip_validations)
            )
        return {"ok": True, "target": target, "deployment": res}

    def get_vcf_installer_task_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        target = str(payload.get("target") or "management").strip().lower()
        task_id = str(payload.get("task_id") or "").strip()
        if not task_id:
            raise ConfigError("task_id is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target=target, overrides=payload)
        with VcfInstallerClient(cfg) as client:
            res = client.get_task_status(task_id) if target == "workload" else client.get_management_deployment(task_id)
        return {"ok": True, "target": target, "task": res}

    # --- VCF 9.1.x Online Software Depot (Pre-Bring-Up Installer) ---
    def get_vcf_depot_status(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="management")
        with VcfInstallerClient(cfg) as client:
            return client.get_depot_settings()

    def activate_vcf_depot(self, payload: dict[str, Any]) -> dict[str, Any]:
        key_pattern = str(payload.get("key_pattern") or "").strip()
        auth_mode = str(payload.get("auth_mode") or "activation_code").strip()
        raw_custom = payload.get("custom_json")
        custom_payload: dict[str, Any] | None = None
        if isinstance(raw_custom, str) and raw_custom.strip():
            try:
                parsed = json.loads(raw_custom)
                if not isinstance(parsed, dict):
                    raise ConfigError("Custom depot JSON payload must be a JSON object.")
                custom_payload = parsed
            except json.JSONDecodeError as exc:
                raise ConfigError(f"Invalid custom JSON payload: {exc}") from exc
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="management")
        with VcfInstallerClient(cfg) as client:
            res = client.activate_online_depot(
                key_pattern=key_pattern,
                auth_mode=auth_mode,
                custom_payload=custom_payload,
            )
        self.record_event("info", "VCF Online Depot Activate", f"mode={auth_mode} keys={res.get('request_payload_keys')}", status_code=200)
        return res

    def sync_vcf_depot(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="management")
        with VcfInstallerClient(cfg) as client:
            res = client.trigger_depot_sync()
        self.record_event("info", "VCF Online Depot Sync", "Triggered depot manifest sync", status_code=200)
        return res

    def list_vcf_depot_bundles(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="management")
        with VcfInstallerClient(cfg) as client:
            return client.list_depot_bundles()

    def download_vcf_depot_bundles(self, payload: dict[str, Any]) -> dict[str, Any]:
        bundle_ids = payload.get("bundle_ids")
        if not isinstance(bundle_ids, list) or not [str(b).strip() for b in bundle_ids if str(b).strip()]:
            raise ConfigError("Select at least one bundle to download.")
        clean_ids = [str(b).strip() for b in bundle_ids if str(b).strip()]
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="management")
        results: list[dict[str, Any]] = []
        errors: list[str] = []
        with VcfInstallerClient(cfg) as client:
            for bid in clean_ids:
                try:
                    resp = client.download_bundle(bid)
                    results.append({"bundle_id": bid, "ok": True, "response": resp})
                except VcfInstallerApiError as exc:
                    errors.append(f"{bid}: {exc}")
                    results.append({"bundle_id": bid, "ok": False, "error": str(exc)})
        self.record_event(
            "warning" if errors else "info",
            "VCF Online Depot Download",
            f"Requested {len(clean_ids)} bundle(s), errors={len(errors)}",
            status_code=200,
        )
        return {"ok": len(errors) == 0, "requested": len(clean_ids), "results": results, "errors": errors}

    # --- SDDC Manager Workload Domain Prep (Network Pools, Host Commissioning, Personalities) ---
    def get_vcf_wld_sddc_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
        with VcfInstallerClient(cfg) as client:
            pools_raw = client.list_network_pools()
            hosts_raw = client.list_hosts(status="UNASSIGNED_USEABLE")
            try:
                pers_raw = client.list_personalities()
            except VcfInstallerApiError as exc:
                pers_raw = {"elements": [], "note": str(exc)}
            try:
                domains_raw = client.list_domains()
            except VcfInstallerApiError as exc:
                domains_raw = {"elements": [], "note": str(exc)}
            try:
                clusters_raw = client.list_clusters()
            except VcfInstallerApiError as exc:
                clusters_raw = {"elements": [], "note": str(exc)}
        pools = pools_raw.get("elements") if isinstance(pools_raw.get("elements"), list) else []
        hosts = hosts_raw.get("elements") if isinstance(hosts_raw.get("elements"), list) else []
        personalities = pers_raw.get("elements") if isinstance(pers_raw.get("elements"), list) else []
        domains = domains_raw.get("elements") if isinstance(domains_raw.get("elements"), list) else []
        clusters = clusters_raw.get("elements") if isinstance(clusters_raw.get("elements"), list) else []
        return {
            "ok": True,
            "host": cfg.base_url,
            "domains": domains,
            "clusters": clusters,
            "network_pools": pools,
            "unassigned_hosts": hosts,
            "personalities": personalities,
        }

    def create_vcf_wld_network_pool(self, payload: dict[str, Any]) -> dict[str, Any]:
        pool_name = str(payload.get("name") or "").strip()
        networks = payload.get("networks")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
            wld_spec = load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory)
        if not pool_name:
            dom = str(wld_spec.get("domainName") or "wld01").strip()
            pool_name = f"{dom}-np01"
        if not isinstance(networks, list) or not networks:
            networks = []
            for net in wld_spec.get("networkSpecs") or []:
                if not isinstance(net, dict):
                    continue
                ntype = str(net.get("networkType") or "").upper()
                if ntype not in ("VMOTION", "VSAN", "NFS", "ISCSI"):
                    continue
                subnet = str(net.get("subnet") or "").strip()
                mask = str(net.get("subnetMask") or "").strip()
                net_obj = None
                if "/" in subnet:
                    try:
                        net_obj = ipaddress.ip_network(subnet, strict=False)
                        if not mask:
                            mask = str(net_obj.netmask)
                    except ValueError:
                        net_obj = None
                ip_pools = []
                for rng in net.get("includeIpAddressRanges") or []:
                    if isinstance(rng, dict) and rng.get("startIpAddress") and rng.get("endIpAddress"):
                        ip_pools.append({"start": str(rng["startIpAddress"]).strip(), "end": str(rng["endIpAddress"]).strip()})
                # Auto-derive a non-overlapping IP pool (.201-.250) inside the subnet when none is configured
                if not ip_pools and isinstance(net_obj, ipaddress.IPv4Network):
                    mgmt_spec = load_vcf_spec(inventory) or {}
                    mgmt_intervals: list[tuple[int, int]] = []
                    vid_str = str(net.get("vlanId") or "").strip()
                    for mn in mgmt_spec.get("networkSpecs") or []:
                        if isinstance(mn, dict) and str(mn.get("vlanId") or "").strip() == vid_str:
                            for mr in mn.get("includeIpAddressRanges") or []:
                                if isinstance(mr, dict) and mr.get("startIpAddress") and mr.get("endIpAddress"):
                                    try:
                                        a = int(ipaddress.IPv4Address(str(mr["startIpAddress"]).strip()))
                                        b = int(ipaddress.IPv4Address(str(mr["endIpAddress"]).strip()))
                                        mgmt_intervals.append((min(a, b), max(a, b)))
                                    except ValueError:
                                        pass
                    base_int = int(net_obj.network_address)
                    bcast_int = int(net_obj.broadcast_address)
                    for offset in (201, 210, 170, 50, 20):
                        s_i = base_int + offset
                        e_i = min(bcast_int - 2, s_i + 49)
                        if s_i >= e_i or e_i >= bcast_int:
                            continue
                        overlaps = any(s_i <= m_hi and m_lo <= e_i for m_lo, m_hi in mgmt_intervals)
                        if not overlaps:
                            ip_pools.append({"start": str(ipaddress.IPv4Address(s_i)), "end": str(ipaddress.IPv4Address(e_i))})
                            break
                if not ip_pools:
                    raise ConfigError(
                        f"Network {ntype} (VLAN {net.get('vlanId')}) needs an IP Pool Range (start-end) in Step 2 (Networks & Storage)."
                    )
                networks.append(
                    {
                        "type": ntype,
                        "vlanId": int(net.get("vlanId") or 0),
                        "mtu": int(net.get("mtu") or 9000),
                        "subnet": str(net_obj.network_address) if net_obj else (subnet.split("/")[0] if "/" in subnet else subnet),
                        "mask": mask or "255.255.248.0",
                        "gateway": str(net.get("gateway") or "").strip(),
                        "ipPools": ip_pools,
                    }
                )
        if not networks:
            raise ConfigError("No VMOTION / NFS / VSAN networks found to create a Network Pool.")
        pool_body = {"name": pool_name, "networks": networks}
        with VcfInstallerClient(cfg) as client:
            res = client.create_network_pool(pool_body)
        self.record_event("info", "SDDC Manager Network Pool", f"Created network pool '{pool_name}' ({len(networks)} network(s))", status_code=200)
        return {"ok": True, "pool_spec": pool_body, "result": res}

    def commission_vcf_wld_hosts(self, payload: dict[str, Any]) -> dict[str, Any]:
        network_pool_name = str(payload.get("network_pool_name") or "").strip()
        network_pool_id = str(payload.get("network_pool_id") or "").strip()
        storage_type = str(payload.get("storage_type") or "NFS").strip().upper()
        validate_only = bool(payload.get("validate_only"))
        username = str(payload.get("username") or "root").strip()
        default_password = str(payload.get("password") or "")
        raw_hosts = payload.get("hosts")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
            wld_spec = load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory)
        if not network_pool_name and not network_pool_id:
            raise ConfigError("Select or create a Network Pool before validating/commissioning hosts.")
        if not isinstance(raw_hosts, list) or not raw_hosts:
            cl0 = ((wld_spec.get("computeSpec") or {}).get("clusterSpecs") or [{}])[0]
            raw_hosts = cl0.get("hostSpecs") or []
        with VcfInstallerClient(cfg) as client:
            if not network_pool_id:
                pools_raw = client.list_network_pools()
                pools_list = pools_raw.get("elements") if isinstance(pools_raw.get("elements"), list) else []
                for p in pools_list:
                    if not isinstance(p, dict):
                        continue
                    pname = str(p.get("name") or "").strip()
                    pid = str(p.get("id") or "").strip()
                    if pname.lower() == network_pool_name.lower() or pid == network_pool_name:
                        network_pool_id = pid
                        if pname:
                            network_pool_name = pname
                        break
            if not network_pool_id:
                raise ConfigError(
                    f"Network Pool '{network_pool_name}' was not found on SDDC Manager. Create it first in Step A or click Load Live SDDC Manager State."
                )
            commission_list: list[dict[str, Any]] = []
            for h in raw_hosts:
                if not isinstance(h, dict):
                    continue
                fqdn = str(h.get("fqdn") or h.get("hostName") or h.get("hostname") or "").strip()
                if not fqdn:
                    continue
                pwd = str(h.get("password") or default_password)
                if not pwd:
                    raise ConfigError(f"Root password is required to commission host {fqdn}.")
                commission_list.append(
                    {
                        "fqdn": fqdn,
                        "username": str(h.get("username") or username or "root").strip(),
                        "password": pwd,
                        "networkPoolId": network_pool_id,
                        "networkPoolName": network_pool_name,
                        "storageType": storage_type,
                    }
                )
            if not commission_list:
                raise ConfigError("Add at least one ESXi host FQDN to commission.")
            res = (
                client.validate_hosts_commission(commission_list)
                if validate_only
                else client.commission_hosts(commission_list)
            )
        action_lbl = "Validate Host Commission" if validate_only else "Commission Hosts"
        self.record_event(
            "info",
            f"SDDC Manager {action_lbl}",
            f"pool={network_pool_name} ({network_pool_id}) storage={storage_type} hosts={len(commission_list)}",
            status_code=200,
        )
        return {
            "ok": True,
            "validate_only": validate_only,
            "network_pool_id": network_pool_id,
            "hosts_count": len(commission_list),
            "result": res,
        }

    def get_vcf_wld_hosts_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        task_id = str(payload.get("id") or "").strip()
        mode = str(payload.get("mode") or "commission").strip().lower()
        if not task_id:
            raise ConfigError("Task or validation ID is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
        with VcfInstallerClient(cfg) as client:
            if mode == "validation":
                res = client.get_hosts_validation_status(task_id)
            else:
                res = client.get_task_status(task_id)
        return {"ok": True, "id": task_id, "mode": mode, "result": res}

    def sync_vcf_wld_from_sddc(self, payload: dict[str, Any]) -> dict[str, Any]:
        personality_id = str(payload.get("cluster_image_id") or "").strip()
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
            wld_spec = copy.deepcopy(load_vcf_wld_spec(inventory) or build_default_wld_spec(inventory))
        with VcfInstallerClient(cfg) as client:
            hosts_raw = client.list_hosts(status="UNASSIGNED_USEABLE")
            if not personality_id:
                try:
                    pers_raw = client.list_personalities()
                    pers_list = pers_raw.get("elements") if isinstance(pers_raw.get("elements"), list) else []
                    if pers_list and isinstance(pers_list[0], dict):
                        personality_id = str(pers_list[0].get("personalityId") or pers_list[0].get("id") or "").strip()
                except VcfInstallerApiError:
                    pass
        unassigned = hosts_raw.get("elements") if isinstance(hosts_raw.get("elements"), list) else []
        uuid_by_fqdn: dict[str, str] = {}
        for uh in unassigned:
            if not isinstance(uh, dict):
                continue
            fqdn = str(uh.get("fqdn") or "").strip().lower()
            hid = str(uh.get("id") or "").strip()
            if fqdn and hid:
                uuid_by_fqdn[fqdn] = hid

        clusters = (wld_spec.setdefault("computeSpec", {})).setdefault("clusterSpecs", [{}])
        if not clusters:
            clusters.append({})
        cl0 = clusters[0]
        if personality_id:
            cl0["clusterImageId"] = personality_id
        matched_hosts = 0
        for h in cl0.get("hostSpecs") or []:
            if not isinstance(h, dict):
                continue
            fqdn = str(h.get("hostName") or h.get("fqdn") or h.get("hostname") or "").strip().lower()
            if fqdn and fqdn in uuid_by_fqdn:
                h["id"] = uuid_by_fqdn[fqdn]
                matched_hosts += 1
        with self._lock:
            inventory = save_vcf_wld_spec(self.inventory_path, wld_spec)
        issues = validate_wld_spec(wld_spec, inventory=inventory)
        self.record_event("info", "SDDC Manager Workload Sync", f"clusterImageId={personality_id or 'unchanged'} matched_hosts={matched_hosts}", status_code=200)
        return {
            "ok": True,
            "cluster_image_id": personality_id,
            "matched_hosts": matched_hosts,
            "unassigned_count": len(unassigned),
            "spec": wld_spec,
            "issues": issues,
        }

    def get_vcf_edge_spec(self) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_vcf_edge_spec(inventory)
            spec = saved if saved is not None else build_default_edge_spec(inventory)
            issues = validate_edge_spec_local(spec, inventory=inventory)
        return {
            "ok": True,
            "saved": saved is not None,
            "spec": spec,
            "api_preview": sanitize_edge_spec_for_sddc(spec),
            "issues": issues,
        }

    def save_vcf_edge_spec_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            if payload.get("reset"):
                spec = build_default_edge_spec(inventory)
            else:
                spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else (load_vcf_edge_spec(inventory) or build_default_edge_spec(inventory))
            shared_pwd = payload.get("apply_password")
            if isinstance(shared_pwd, str) and shared_pwd:
                spec["edgeRootPassword"] = shared_pwd
                spec["edgeAdminPassword"] = shared_pwd
                spec["edgeAuditPassword"] = shared_pwd
            inventory = save_vcf_edge_spec(self.inventory_path, spec)
            issues = validate_edge_spec_local(spec, inventory=inventory)
        self.record_event("info", "NSX Edge & VPC Spec Saved", f"edgeCluster={spec.get('edgeClusterName', '')}", status_code=200)
        return {
            "ok": True,
            "saved": True,
            "spec": spec,
            "api_preview": sanitize_edge_spec_for_sddc(spec),
            "issues": issues,
        }

    def _resolve_edge_cluster_ids(self, client: VcfInstallerClient, clean_spec: dict[str, Any]) -> None:
        clusters_raw = client.list_clusters()
        clusters_list = clusters_raw.get("elements") if isinstance(clusters_raw.get("elements"), list) else []
        by_name = {
            str(c.get("name") or "").strip().lower(): str(c.get("id") or "").strip()
            for c in clusters_list
            if isinstance(c, dict) and c.get("name") and c.get("id")
        }
        for node in clean_spec.get("edgeNodeSpecs") or []:
            if not isinstance(node, dict):
                continue
            cname = str(node.pop("clusterName", "") or "").strip().lower()
            if not str(node.get("clusterId") or "").strip() and cname and cname in by_name:
                node["clusterId"] = by_name[cname]

    def validate_vcf_edge_cluster(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
            raw_spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else (load_vcf_edge_spec(inventory) or build_default_edge_spec(inventory))
        clean_spec = sanitize_edge_spec_for_sddc(raw_spec)
        with VcfInstallerClient(cfg) as client:
            self._resolve_edge_cluster_ids(client, clean_spec)
            result = client.validate_edge_cluster(clean_spec)
        log_file = self._log_vcf_validation_result("edge", result)
        return {"ok": True, "result": result, "log_file": log_file}

    def get_vcf_edge_validation_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        val_id = str(payload.get("id") or "").strip()
        if not val_id:
            raise ConfigError("Edge validation ID is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
        with VcfInstallerClient(cfg) as client:
            result = client.get_edge_cluster_validation_status(val_id)
        return {"ok": True, "id": val_id, "result": result}

    def deploy_vcf_edge_cluster(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vcf_installer_config(inventory, target="workload")
            raw_spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else (load_vcf_edge_spec(inventory) or build_default_edge_spec(inventory))
        clean_spec = sanitize_edge_spec_for_sddc(raw_spec)
        with VcfInstallerClient(cfg) as client:
            self._resolve_edge_cluster_ids(client, clean_spec)
            result = client.create_edge_cluster(clean_spec)
        self.record_event("info", "SDDC Manager Edge Cluster Deploy", f"edgeCluster={clean_spec.get('edgeClusterName', '')}", status_code=200)
        return {"ok": True, "result": result}

    def push_vcf_edge_bgp_peers(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            spec = payload.get("spec") if isinstance(payload.get("spec"), dict) else (load_vcf_edge_spec(inventory) or build_default_edge_spec(inventory))
            clean = sanitize_edge_spec_for_sddc(spec)
            t0_name = clean.get("tier0Name") or "wld01-t0-gw01"
            t0_asn = str(clean.get("asn") or 65101)
            local_asn = str(spec.get("remoteAsn") or 65100)
            added: list[dict[str, Any]] = []
            for idx, node in enumerate(clean.get("edgeNodeSpecs") or [], start=1):
                for u_idx, ul in enumerate(node.get("uplinkNetwork") or [], start=1):
                    raw_ip = str(ul.get("uplinkInterfaceIP") or "").strip()
                    peer_ip = raw_ip.split("/")[0].strip()
                    if not peer_ip:
                        continue
                    peers_list = ul.get("bgpPeers") if isinstance(ul.get("bgpPeers"), list) else []
                    local_ip_cidr = str((peers_list[0] if peers_list else {}).get("ip") or "").strip()
                    ul_vlan = int(ul.get("uplinkVlan") or 92)
                    mk_names = [str(s.get("name") or "") for s in (inventory.get("mikrotik", {}).get("switches") or []) if isinstance(s, dict)]
                    target_sw: list[str] = []
                    if ul_vlan == 92 and "CRS326-Top" in mk_names:
                        target_sw = ["CRS326-Top"]
                    elif ul_vlan in (93, 188) and "CRS326-Bottom" in mk_names:
                        target_sw = ["CRS326-Bottom"]
                    elif mk_names:
                        target_sw = [mk_names[0]]
                    peer_name = f"{t0_name}-edge{idx}-u{u_idx}"
                    entry = {
                        "name": peer_name,
                        "local_as": local_asn,
                        "local_address": local_ip_cidr,
                        "remote_address": peer_ip,
                        "remote_as": t0_asn,
                        "local_role": "ebgp",
                        "vlan_id": str(ul_vlan),
                        "vlan_name": "Tier-0-Route-VLAN" if ul_vlan == 92 else f"Tier-0-Route-VLAN-{ul_vlan}",
                        "output_default_originate": "always",
                        "target_switches": target_sw,
                        "description": f"NSX Tier-0 {t0_name} ({node.get('edgeNodeName', '')}) VLAN {ul_vlan}",
                    }
                    save_external_bgp_peer(self.inventory_path, entry)
                    added.append(entry)
        self.record_event("info", "NSX Edge eBGP Peers Added", f"count={len(added)} asn={t0_asn}", status_code=200)
        return {"ok": True, "added": added}

    def _build_nsx_vpc_client_config(
        self,
        inventory: dict[str, Any],
        overrides: dict[str, Any] | None = None,
    ) -> NsxManagerConfig:
        saved = load_nsx_vpc_config(inventory)
        ov = overrides if isinstance(overrides, dict) else {}
        host = str(ov.get("host") or saved.get("host") or "").strip()
        user_env = str(ov.get("username_env") or saved.get("username_env") or "NSX_WLD_USERNAME").strip()
        pass_env = str(ov.get("password_env") or saved.get("password_env") or "NSX_WLD_PASSWORD").strip()
        username = str(ov.get("username") or os.environ.get(user_env, "") or "admin").strip()
        password = str(ov.get("password") or os.environ.get(pass_env, "")).strip()
        verify_ssl = bool(ov.get("verify_ssl", saved.get("verify_ssl", False)))
        return NsxManagerConfig(host=host, username=username, password=password, verify_ssl=verify_ssl)

    def get_nsx_vpc_config_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = load_nsx_vpc_config(inventory)
            env_status = get_env_status(self.env_path, [cfg["username_env"], cfg["password_env"]])
        return {
            "ok": True,
            "config": cfg,
            "env_status": env_status,
            "username": os.environ.get(cfg["username_env"], "") or "admin",
        }

    def save_nsx_vpc_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            save_nsx_vpc_config(self.inventory_path, payload)
            cfg = load_nsx_vpc_config(load_inventory(self.inventory_path))
            env_updates: dict[str, str] = {}
            if payload.get("username"):
                env_updates[cfg["username_env"]] = str(payload["username"]).strip()
            if payload.get("password"):
                env_updates[cfg["password_env"]] = str(payload["password"])
            if env_updates:
                upsert_env_vars(self.env_path, env_updates)
        self.record_event("info", "NSX VPC Config Saved", f"host={cfg['host']}", status_code=200)
        return self.get_nsx_vpc_config_state()

    def test_nsx_vpc_connection(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_nsx_vpc_client_config(inventory, overrides=payload)
        with NsxManagerClient(cfg) as client:
            return client.test_connection()

    def get_nsx_vpc_live_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_nsx_vpc_client_config(inventory)
        with NsxManagerClient(cfg) as client:
            return client.collect_vpc_and_bgp_state()

    def enable_nsx_vpc_redistribution(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_nsx_vpc_config(inventory)
            cfg = self._build_nsx_vpc_client_config(inventory)
        t0_id = str(payload.get("tier0_id") or saved.get("tier0_id") or "").strip()
        with NsxManagerClient(cfg) as client:
            if not t0_id:
                t0s = client.list_tier0s()
                if not t0s:
                    raise NsxApiError("No Tier-0 Gateways found on NSX Manager.")
                t0_id = str(t0s[0].get("id") or "")
            lss = client.list_tier0_locale_services(t0_id)
            ls_id = str(lss[0].get("id") or "default") if lss else "default"
            res = client.enable_tier0_vpc_redistribution(t0_id, ls_id)
        self.record_event("info", "NSX Tier-0 BGP Redistribution Enabled", f"tier0={t0_id}", status_code=200)
        return {"ok": True, "tier0_id": t0_id, "locale_id": ls_id, "result": res}

    def apply_nsx_vpc_ip_blocks(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            if isinstance(payload, dict) and payload:
                save_nsx_vpc_config(self.inventory_path, payload)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_nsx_vpc_config(inventory)
            cfg = self._build_nsx_vpc_client_config(inventory)
        created: list[dict[str, Any]] = []
        with NsxManagerClient(cfg) as client:
            for bid_key, cidr_key, vis in (
                ("external_block_name", "external_cidr", "EXTERNAL"),
                ("private_tgw_block_name", "private_tgw_cidr", "PRIVATE"),
                ("private_vpc_block_name", "private_vpc_cidr", "PRIVATE"),
            ):
                name = str(saved.get(bid_key) or "").strip()
                cidr = str(saved.get(cidr_key) or "").strip()
                if not name or not cidr:
                    continue
                safe_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in name).strip("-") or "ip-block"
                res = client.upsert_ip_block(safe_id, name, cidr, visibility=vis)
                created.append({"id": safe_id, "name": name, "cidr": cidr, "visibility": vis, "path": res.get("path", f"/infra/ip-blocks/{safe_id}")})
        self.record_event("info", "NSX VPC IP Blocks Applied", f"count={len(created)}", status_code=200)
        return {"ok": True, "blocks": created}

    def apply_nsx_vpc_profile_and_vpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            if isinstance(payload, dict) and payload:
                save_nsx_vpc_config(self.inventory_path, payload)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_nsx_vpc_config(inventory)
            cfg = self._build_nsx_vpc_client_config(inventory)
        ext_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in saved["external_block_name"]).strip("-")
        tgw_blk_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in saved["private_tgw_block_name"]).strip("-")
        prof_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in saved["profile_name"]).strip("-") or "wld01-vpc-conn-profile"
        vpc_id = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "-" for ch in saved["vpc_name"]).strip("-") or "wld01-vpc-01"
        with NsxManagerClient(cfg) as client:
            tgw_path = str(saved.get("transit_gateway_path") or "").strip()
            if not tgw_path:
                tgws = client.list_transit_gateways()
                if tgws:
                    tgw_path = str(tgws[0].get("path") or "/orgs/default/projects/default/transit-gateways/default")
                else:
                    tgw_path = "/orgs/default/projects/default/transit-gateways/default"
            ecs = client.list_edge_clusters()
            t0s = client.list_tier0s()
            ec_paths = [str(e.get("path") or "") for e in ecs if isinstance(e, dict) and e.get("path")]
            t0_path = str(t0s[0].get("path") or "") if t0s else ""
            if not ec_paths and t0s:
                t0_id_0 = str(t0s[0].get("id") or "").strip()
                if t0_id_0:
                    try:
                        for ls in client.list_tier0_locale_services(t0_id_0):
                            ep = str(ls.get("edge_cluster_path") or "").strip()
                            if ep:
                                ec_paths.append(ep)
                    except NsxApiError:
                        pass
            tgw_att_res: dict[str, Any] = {}
            if t0_path:
                tgw_att_res = client.ensure_transit_gateway_tier0(tgw_path=tgw_path, tier0_path=t0_path)
                gw_conn_path = str(tgw_att_res.get("gateway_connection_path") or "").strip()
                if gw_conn_path:
                    try:
                        client.ensure_transit_gateway_public_advertise_rule(
                            tgw_path=tgw_path,
                            gw_conn_path=gw_conn_path,
                        )
                    except NsxApiError as exc:
                        self.record_event("warning", "NSX TGW Public Advertise Rule", str(exc), status_code=400)
                t0_id_0 = str(t0s[0].get("id") or "").strip()
                if t0_id_0:
                    try:
                        client.ensure_tier0_tgw_redistribution(t0_id_0)
                    except NsxApiError as exc:
                        self.record_event("warning", "NSX Tier-0 TGW Redistribution", str(exc), status_code=400)
            try:
                client.ensure_project_external_blocks(
                    external_ip_blocks=[f"/infra/ip-blocks/{ext_id}"],
                    tier0_path=t0_path,
                )
            except NsxApiError as exc:
                self.record_event("warning", "NSX Project External Blocks", str(exc), status_code=400)
            prof_res = client.upsert_vpc_connectivity_profile(
                profile_id=prof_id,
                display_name=saved["profile_name"],
                transit_gateway_path=tgw_path,
                external_ip_blocks=[f"/infra/ip-blocks/{ext_id}"],
                private_tgw_ip_blocks=[f"/infra/ip-blocks/{tgw_blk_id}"],
                edge_cluster_paths=ec_paths[:1],
            )
            vpc_res = client.upsert_vpc(
                vpc_id=vpc_id,
                display_name=saved["vpc_name"],
                private_ips=[saved["private_vpc_cidr"]],
            )
            try:
                client.attach_vpc_to_profile(
                    vpc_id=vpc_id,
                    profile_path=f"/orgs/default/projects/default/vpc-connectivity-profiles/{prof_id}",
                )
            except NsxApiError:
                pass
        self.record_event("info", "NSX VPC Profile & VPC Applied", f"profile={prof_id} vpc={vpc_id} gw_conn={tgw_att_res.get('gateway_connection_path', '')}", status_code=200)
        return {"ok": True, "gateway_connection": tgw_att_res, "profile": prof_res, "vpc": vpc_res}

    def _build_vks_vcenter_config(
        self,
        inventory: dict[str, Any],
        overrides: dict[str, Any] | None = None,
    ) -> VCenterConfig:
        saved = load_vks_supervisor_config(inventory)
        ov = overrides if isinstance(overrides, dict) else {}
        host = str(ov.get("vcenter_host") or saved.get("vcenter_host") or "").strip()
        user_env = str(ov.get("username_env") or saved.get("username_env") or "VCENTER_WLD_USERNAME").strip()
        pass_env = str(ov.get("password_env") or saved.get("password_env") or "VCENTER_WLD_PASSWORD").strip()
        username = str(ov.get("username") or os.environ.get(user_env, "") or "administrator@vsphere.local").strip()
        password = str(ov.get("password") or os.environ.get(pass_env, "")).strip()
        verify_ssl = bool(ov.get("verify_ssl", saved.get("verify_ssl", False)))
        return VCenterConfig(host=host, username=username, password=password, verify_ssl=verify_ssl)

    def get_vks_config_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = load_vks_supervisor_config(inventory)
            env_status = get_env_status(self.env_path, [cfg["username_env"], cfg["password_env"]])
        return {
            "ok": True,
            "config": cfg,
            "env_status": env_status,
            "username": os.environ.get(cfg["username_env"], "") or "administrator@vsphere.local",
        }

    def save_vks_settings(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            save_vks_supervisor_config(self.inventory_path, payload)
            cfg = load_vks_supervisor_config(load_inventory(self.inventory_path))
            env_updates: dict[str, str] = {}
            if payload.get("username"):
                env_updates[cfg["username_env"]] = str(payload["username"]).strip()
            if payload.get("password"):
                env_updates[cfg["password_env"]] = str(payload["password"])
            if env_updates:
                upsert_env_vars(self.env_path, env_updates)
        self.record_event("info", "VKS Supervisor Config Saved", f"vcenter={cfg['vcenter_host']}", status_code=200)
        return self.get_vks_config_state()

    def test_vks_vcenter_connection(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vks_vcenter_config(inventory, overrides=payload)
        with VCenterClient(cfg) as client:
            return client.test_connection()

    def get_vks_live_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_vks_vcenter_config(inventory)
        with VCenterClient(cfg) as client:
            return client.collect_vks_state()

    def reserve_vks_mgmt_ips(self, payload: dict[str, Any]) -> dict[str, Any]:
        import ipaddress as _ipaddr
        with self._lock:
            if isinstance(payload, dict) and payload:
                save_vks_supervisor_config(self.inventory_path, payload)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = load_vks_supervisor_config(inventory)
            ipam = load_ipam_state(inventory)
            blk = next((b for b in ipam["blocks"] if str(b.get("vlan_id") or "") == "40"), None)
            if not blk:
                raise ConfigError("VLAN 40 IPAM block not found.")
            start_ip = str(cfg.get("mgmt_start_ip") or "").strip()
            try:
                base = _ipaddr.IPv4Address(start_ip)
            except ValueError as exc:
                raise ConfigError(f"Invalid starting Supervisor Management IP '{start_ip}'.") from exc
            zone = str(cfg.get("dns_search_domain") or blk.get("dns_zone") or "example.local").strip()
            reserved: list[dict[str, str]] = []
            for idx in range(5):
                ip_str = str(base + idx)
                host = f"wld01-sup-cp-0{idx + 1}"
                try:
                    save_ipam_reservation(
                        self.inventory_path,
                        {
                            "block_id": blk["id"],
                            "ip": ip_str,
                            "hostname": host,
                            "dns_zone": zone,
                            "notes": "VKS Supervisor Control Plane Management IP (VLAN 40)",
                        },
                    )
                    reserved.append({"ip": ip_str, "hostname": f"{host}.{zone}"})
                except ConfigError:
                    reserved.append({"ip": ip_str, "hostname": f"{host}.{zone} (already reserved)"})
        self.record_event("info", "VKS Supervisor IPs Reserved", f"start={start_ip} count=5", status_code=200)
        return {"ok": True, "reserved": reserved}

    def enable_vks_supervisor(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            if isinstance(payload, dict) and payload:
                save_vks_supervisor_config(self.inventory_path, payload)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_vks_supervisor_config(inventory)
            nsx_vpc_cfg = load_nsx_vpc_config(inventory)
            vc_cfg = self._build_vks_vcenter_config(inventory)
        cluster_id = str(saved.get("cluster_id") or "").strip()
        if not cluster_id:
            raise ConfigError("Select a target vSphere Cluster (click Load Live vCenter State first).")
        if not saved.get("mgmt_network_id"):
            raise ConfigError("Select a VLAN 40 Management Port Group.")
        if not saved.get("storage_policy_id"):
            raise ConfigError("Select a compatible VM Storage Policy.")

        mgmt_gw = str(saved.get("mgmt_gateway") or "10.200.40.1").strip()
        mgmt_mask = str(saved.get("mgmt_subnet_mask") or "255.255.248.0").strip()
        if "/" in mgmt_gw:
            mgmt_gw_cidr = mgmt_gw
        else:
            try:
                prefix_len = ipaddress.IPv4Network(f"0.0.0.0/{mgmt_mask}").prefixlen
            except ValueError:
                prefix_len = 21
            mgmt_gw_cidr = f"{mgmt_gw}/{prefix_len}"

        profile_val = str(saved.get("vpc_connectivity_profile") or nsx_vpc_cfg.get("profile_name") or "wld01-vpc-conn-profile").strip()
        if profile_val and not profile_val.startswith("/"):
            profile_path = f"/orgs/default/projects/default/vpc-connectivity-profiles/{profile_val}"
        else:
            profile_path = profile_val or "/orgs/default/projects/default/vpc-connectivity-profiles/default"

        priv_cidr_raw = str(nsx_vpc_cfg.get("private_vpc_cidr") or "10.10.0.0/16").strip()
        try:
            priv_net = ipaddress.IPv4Network(priv_cidr_raw, strict=False)
            default_private_cidrs = [{"address": str(priv_net.network_address), "prefix": priv_net.prefixlen}]
        except ValueError:
            default_private_cidrs = [{"address": "10.10.0.0", "prefix": 16}]

        sup_name = f"{str(saved.get('cluster_name') or 'wld01').strip()}-supervisor"
        dns_ntp_services = {
            "dns": {
                "servers": [saved["dns_server"]],
                "search_domains": [saved["dns_search_domain"]],
            },
            "ntp": {
                "servers": [saved["ntp_server"]],
            },
        }
        spec: dict[str, Any] = {
            "name": sup_name,
            "control_plane": {
                "count": 3,
                "size": saved.get("size_hint") or "TINY",
                "storage_policy": saved["storage_policy_id"],
                "network": {
                    "backing": {
                        "backing": "NETWORK",
                        "network": saved["mgmt_network_id"],
                    },
                    "ip_management": {
                        "dhcp_enabled": False,
                        "gateway_address": mgmt_gw_cidr,
                        "ip_assignments": [
                            {
                                "assignee": "NODE",
                                "ranges": [
                                    {
                                        "address": saved["mgmt_start_ip"],
                                        "count": 5,
                                    }
                                ],
                            }
                        ],
                    },
                    "services": dns_ntp_services,
                },
            },
            "workloads": {
                "edge": {
                    "id": "nsx-vpc-edge",
                    "provider": "NSX",
                    "nsx": {
                        "load_balancer_size": "SMALL",
                        "routing_mode": "ROUTED",
                    },
                },
                "network": {
                    "network_type": "NSX_VPC",
                    "nsx_vpc": {
                        "nsx_project": "/orgs/default/projects/default",
                        "vpc_connectivity_profile": profile_path,
                        "default_private_cidrs": default_private_cidrs,
                    },
                    "ip_management": {
                        "dhcp_enabled": False,
                        "ip_assignments": [
                            {
                                "assignee": "SERVICE",
                                "ranges": [
                                    {
                                        "address": "10.96.0.0",
                                        "count": 1024,
                                    }
                                ],
                            }
                        ],
                    },
                    "services": dns_ntp_services,
                },
                "storage": {
                    "ephemeral_storage_policy": saved["storage_policy_id"],
                    "image_storage_policy": saved["storage_policy_id"],
                },
            },
        }
        with VCenterClient(vc_cfg) as client:
            datastores = client.list_datastores()
            ds_ids = [str(d.get("datastore") or "") for d in datastores if d.get("datastore")]
            if ds_ids:
                compat = client.check_policy_compatibility(saved["storage_policy_id"], ds_ids)
                if not compat:
                    ds_types = {str(d.get("type") or "").upper() for d in datastores if d.get("type")}
                    hint = (
                        "Select your tag-based NFS or VMFS (iSCSI / FC) Storage Policy before enabling VKS Supervisor."
                        if ds_types & {"NFS", "NFS41", "VMFS"}
                        else "Select a VM Storage Policy compatible with your cluster's datastores (e.g. vSAN Default Storage Policy)."
                    )
                    raise ConfigError(
                        f"Selected VM Storage Policy ({saved['storage_policy_id']}) has 0 compatible datastores on this vCenter. {hint}"
                    )
            res = client.enable_supervisor(cluster_id, spec)
        self.record_event("info", "VKS Supervisor Enable Submitted", f"cluster={cluster_id} profile={profile_path}", status_code=200)
        return {"ok": True, "cluster_id": cluster_id, "supervisor_name": sup_name, "result": res}

    def disable_vks_supervisor(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_vks_supervisor_config(inventory)
            vc_cfg = self._build_vks_vcenter_config(inventory)
        sup_id = str((payload or {}).get("supervisor_id") or "").strip()
        cluster_id = str((payload or {}).get("cluster_id") or saved.get("cluster_id") or "").strip()
        if not sup_id and not cluster_id:
            raise ConfigError("Supervisor ID or Cluster ID is required to disable the Supervisor.")
        with VCenterClient(vc_cfg) as client:
            res = client.disable_supervisor(sup_id, cluster_id=cluster_id)
        self.record_event("info", "VKS Supervisor Disable Submitted", f"supervisor={sup_id or cluster_id}", status_code=200)
        return {"ok": True, "supervisor_id": sup_id, "cluster_id": cluster_id, "result": res}

    def create_vks_nfs_storage_policy(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_cfg = self._build_vks_vcenter_config(inventory)
        ds_id = str((payload or {}).get("datastore_id") or "").strip()
        cat_name = str((payload or {}).get("category_name") or "Storage").strip() or "Storage"
        tag_name = str((payload or {}).get("tag_name") or "").strip()
        policy_name = str((payload or {}).get("policy_name") or "").strip()
        with VCenterClient(vc_cfg) as client:
            res = client.ensure_datastore_tag_and_policy(
                datastore_id=ds_id,
                category_name=cat_name,
                tag_name=tag_name,
                policy_name=policy_name,
            )
        if res.get("policy_id"):
            with self._lock:
                save_vks_supervisor_config(self.inventory_path, {"storage_policy_id": res["policy_id"]})
        self.record_event(
            "info",
            f"VKS {res.get('storage_label', 'Storage')} Policy Ready",
            f"policy={res.get('policy_name', policy_name)} ({res.get('policy_id', '')}) datastore={res.get('datastore_name', '')}",
            status_code=200,
        )
        return res

    def create_vks_namespace(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            if isinstance(payload, dict) and payload:
                save_vks_supervisor_config(self.inventory_path, payload)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_vks_supervisor_config(inventory)
            vc_cfg = self._build_vks_vcenter_config(inventory)
        ns_name = str(saved.get("namespace_name") or "wld01-vks-ns01").strip().lower()
        cluster_id = str(saved.get("cluster_id") or "").strip()
        if not ns_name or not cluster_id:
            raise ConfigError("Namespace name and target Supervisor cluster are required.")
        spec: dict[str, Any] = {
            "namespace": ns_name,
            "cluster": cluster_id,
            "description": f"VKS Namespace on NSX VPC ({saved.get('vpc_name', 'wld01-vpc-01')})",
        }
        if saved.get("storage_policy_id"):
            spec["storage_specs"] = [{"policy": saved["storage_policy_id"]}]
        spec["vm_service_spec"] = {"vm_classes": ["best-effort-small", "best-effort-medium", "best-effort-large"]}
        with VCenterClient(vc_cfg) as client:
            res = client.create_namespace(spec)
        self.record_event("info", "VKS Namespace Created", f"namespace={ns_name}", status_code=200)
        return {"ok": True, "namespace": ns_name, "result": res}

    def _resolve_vks_demo_context(self, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        """Pull live/saved VKS Supervisor metadata (VIP, namespace, cluster, StorageClass) for the 3-tier demo."""
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_vks_supervisor_config(inventory)
            vc_cfg: VCenterConfig | None = None
            try:
                vc_cfg = self._build_vks_vcenter_config(inventory)
            except ConfigError:
                vc_cfg = None

        ov = overrides if isinstance(overrides, dict) else {}
        supervisor_vip = str(ov.get("supervisor_vip") or "").strip()
        storage_class = str(ov.get("storage_class") or "").strip()
        vks_namespace = str(ov.get("namespace_name") or saved.get("namespace_name") or "wld01-vks-ns01").strip()
        vks_cluster = str(ov.get("vks_cluster_name") or saved.get("vks_cluster_name") or "vks-cl01").strip()
        app_namespace = str(ov.get("app_namespace") or DEMO_NAMESPACE).strip() or DEMO_NAMESPACE
        supervisor_status = ""
        vcenter_namespaces: list[str] = []

        if vc_cfg and vc_cfg.host and vc_cfg.password:
            try:
                with VCenterClient(vc_cfg) as client:
                    sups = client.list_supervisors()
                    if sups:
                        s0 = sups[0]
                        if not supervisor_vip:
                            supervisor_vip = str(
                                s0.get("api_server_cluster_endpoint")
                                or s0.get("control_plane_api_endpoint")
                                or ""
                            ).split(",")[0].strip()
                        supervisor_status = str(s0.get("config_status") or s0.get("status") or "").upper()
                    nss = client.list_namespaces()
                    vcenter_namespaces = [str(n.get("namespace") or "") for n in nss if n.get("namespace")]
                    if not storage_class:
                        policies = client.list_storage_policies()
                        pol_id = str(saved.get("storage_policy_id") or "").strip()
                        matched = next((p for p in policies if str(p.get("policy") or "") == pol_id), None)
                        if matched and matched.get("name"):
                            storage_class = normalize_k8s_name(str(matched["name"]))
            except VCenterApiError:
                pass

        if not storage_class:
            storage_class = "wld01-nfs-policy"
        ctx_for_vkr = str(ov.get("kubectl_context") or "").strip()
        vkr_info = discover_supervisor_vkr_and_class(context=ctx_for_vkr, namespace=vks_namespace)
        k8s_version = str(ov.get("k8s_version") or vkr_info.get("selected_version") or "v1.33.0---vmware.1-fips-vkr.1").strip()
        cluster_class = str(ov.get("cluster_class") or vkr_info.get("selected_class") or "builtin-generic-v3.2.0").strip()
        vm_class = str(ov.get("vm_class") or vkr_info.get("selected_vm_class") or "best-effort-medium").strip()
        cluster_yaml = build_vks_cluster_manifest(
            cluster_name=vks_cluster,
            namespace=vks_namespace,
            storage_class=storage_class,
            k8s_version=k8s_version,
            cluster_class=cluster_class,
            vm_class=vm_class,
        )
        app_yaml = build_fruit_inventory_manifest(
            app_namespace=app_namespace,
            storage_class=storage_class,
            supervisor_vip=supervisor_vip,
            vks_cluster_name=vks_cluster,
        )
        files = save_demo_manifests(BASE_DIR, cluster_yaml, app_yaml, cluster_name=vks_cluster)
        return {
            "vcenter_host": saved.get("vcenter_host", ""),
            "username": vc_cfg.username if vc_cfg else "administrator@vsphere.local",
            "supervisor_vip": supervisor_vip,
            "supervisor_status": supervisor_status,
            "namespace_name": vks_namespace,
            "vcenter_namespaces": vcenter_namespaces,
            "vks_cluster_name": vks_cluster,
            "app_namespace": app_namespace,
            "storage_class": storage_class,
            "k8s_version": k8s_version,
            "available_versions": vkr_info.get("versions") or [],
            "cluster_class": cluster_class,
            "available_classes": vkr_info.get("cluster_classes") or [],
            "cluster_yaml": cluster_yaml,
            "app_yaml": app_yaml,
            **files,
        }

    def get_vks_demo_state(self, context: str = "") -> dict[str, Any]:
        meta = self._resolve_vks_demo_context()
        k8s = collect_demo_k8s_status(app_namespace=meta["app_namespace"], context=context)
        clusters = list_vks_clusters(meta["namespace_name"])
        return {"ok": True, "vks": meta, "k8s": k8s, "clusters": clusters}

    def connect_vks_demo_cluster(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_cfg = self._build_vks_vcenter_config(inventory)
        meta = self._resolve_vks_demo_context(overrides=payload)
        sup_vip = str(meta.get("supervisor_vip") or "").strip()
        if not sup_vip:
            raise ConfigError("Supervisor VIP is required to connect to the VKS workload cluster.")
        try:
            res = connect_vks_workload_cluster(
                supervisor_vip=sup_vip,
                cluster_name=meta["vks_cluster_name"],
                namespace=meta["namespace_name"],
                username=vc_cfg.username,
                password=vc_cfg.password,
            )
        except RuntimeError as exc:
            raise ConfigError(str(exc)) from exc
        ctx_name = str(res.get("context") or meta["vks_cluster_name"])
        k8s = collect_demo_k8s_status(app_namespace=meta["app_namespace"], context=ctx_name)
        clusters = list_vks_clusters(meta["namespace_name"])
        self.record_event("info", "VKS Workload Cluster Connected", f"context={ctx_name}", status_code=200)
        return {"ok": True, "context": ctx_name, "connect": res, "vks": meta, "k8s": k8s, "clusters": clusters}

    def deploy_vks_demo_cluster(self, payload: dict[str, Any]) -> dict[str, Any]:
        # Ensure default VM Classes (best-effort-small/medium/large) are bound to the target vSphere Namespace
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_vks_supervisor_config(inventory)
            try:
                vc_cfg = self._build_vks_vcenter_config(inventory)
            except ConfigError:
                vc_cfg = None
        ns_target = str((payload or {}).get("namespace_name") or saved.get("namespace_name") or "wld01-vks-ns01").strip()
        if vc_cfg and vc_cfg.host and vc_cfg.password and ns_target:
            try:
                with VCenterClient(vc_cfg) as client:
                    client.ensure_namespace_vm_classes(ns_target)
            except VCenterApiError as exc:
                self.record_event("warning", "VKS Namespace VM Class Bind", str(exc), status_code=400)

        meta = self._resolve_vks_demo_context(overrides=payload)
        ctx = str((payload or {}).get("kubectl_context") or "").strip()
        try:
            res = apply_manifest_with_kubectl(
                meta["cluster_yaml"],
                context=ctx,
                delete=False,
                manifest_path=meta.get("cluster_yaml_path", ""),
            )
        except RuntimeError as exc:
            raise ConfigError(str(exc)) from exc
        self.record_event("info", "VKS Demo Cluster Submitted", f"cluster={meta['vks_cluster_name']} ns={meta['namespace_name']}", status_code=200)
        return {"ok": True, "vks": meta, "apply": res}

    def deploy_vks_demo_app(self, payload: dict[str, Any]) -> dict[str, Any]:
        meta = self._resolve_vks_demo_context(overrides=payload)
        ctx = str((payload or {}).get("kubectl_context") or "").strip()
        try:
            res = apply_manifest_with_kubectl(
                meta["app_yaml"],
                context=ctx,
                delete=False,
                manifest_path=meta.get("app_yaml_path", ""),
            )
        except RuntimeError as exc:
            raise ConfigError(str(exc)) from exc
        k8s = collect_demo_k8s_status(app_namespace=meta["app_namespace"], context=ctx)
        self.record_event("info", "VKS 3-Tier Fruit Inventory Deployed", f"ns={meta['app_namespace']} sc={meta['storage_class']}", status_code=200)
        return {"ok": True, "vks": meta, "apply": res, "k8s": k8s}

    def teardown_vks_demo_app(self, payload: dict[str, Any]) -> dict[str, Any]:
        meta = self._resolve_vks_demo_context(overrides=payload)
        ctx = str((payload or {}).get("kubectl_context") or "").strip()
        try:
            res = apply_manifest_with_kubectl(
                meta["app_yaml"],
                context=ctx,
                delete=True,
                manifest_path=meta.get("app_yaml_path", ""),
            )
        except RuntimeError as exc:
            raise ConfigError(str(exc)) from exc
        k8s = collect_demo_k8s_status(app_namespace=meta["app_namespace"], context=ctx)
        self.record_event("info", "VKS 3-Tier Fruit Inventory Removed", f"ns={meta['app_namespace']}", status_code=200)
        return {"ok": True, "vks": meta, "delete": res, "k8s": k8s}

    def scale_vks_demo_app(self, payload: dict[str, Any]) -> dict[str, Any]:
        meta = self._resolve_vks_demo_context(overrides=payload)
        ctx = str((payload or {}).get("kubectl_context") or "").strip()
        results: list[dict[str, Any]] = []
        targets = (payload or {}).get("targets")
        if isinstance(targets, list) and targets:
            pairs = [(str(t.get("deployment") or "").strip(), int(t.get("replicas", 2))) for t in targets if isinstance(t, dict)]
        else:
            pairs = [(str((payload or {}).get("deployment") or "").strip(), int((payload or {}).get("replicas", 2)))]
        try:
            for dep, reps in pairs:
                results.append(scale_demo_deployment(dep, reps, app_namespace=meta["app_namespace"], context=ctx))
        except (RuntimeError, ValueError) as exc:
            raise ConfigError(str(exc)) from exc
        k8s = collect_demo_k8s_status(app_namespace=meta["app_namespace"], context=ctx)
        clusters = list_vks_clusters(meta["namespace_name"])
        summary_str = ", ".join(f"{r['deployment']}={r['replicas']}" for r in results)
        self.record_event("info", "VKS Demo Scaled", summary_str, status_code=200)
        return {"ok": True, "scaled": results, "vks": meta, "k8s": k8s, "clusters": clusters}

    def kill_vks_demo_pod(self, payload: dict[str, Any]) -> dict[str, Any]:
        meta = self._resolve_vks_demo_context(overrides=payload)
        ctx = str((payload or {}).get("kubectl_context") or "").strip()
        app_label = str((payload or {}).get("app_label") or "fruit-db").strip()
        try:
            res = kill_demo_pod(app_label, app_namespace=meta["app_namespace"], context=ctx)
        except RuntimeError as exc:
            raise ConfigError(str(exc)) from exc
        k8s = collect_demo_k8s_status(app_namespace=meta["app_namespace"], context=ctx)
        clusters = list_vks_clusters(meta["namespace_name"])
        self.record_event("info", "VKS Demo Self-Healing Triggered", f"app={app_label}", status_code=200)
        return {"ok": True, "result": res, "vks": meta, "k8s": k8s, "clusters": clusters}

    def _get_vks_vcenter_config_from_catalog(self, catalog: dict[str, Any]) -> VCenterConfig | None:
        """Resolve the Workload/VKS vCenter config directly from standalone vcf-catalog.json."""
        for it in catalog.get("items") or []:
            if str(it.get("domain_type") or "").upper() == "VKS" and it.get("vcenter_host"):
                cfg = self._resolve_catalog_vcenter_config(str(it["vcenter_host"]), "WORKLOAD", str(it.get("domain_name") or ""))
                if cfg:
                    return cfg
        for d in catalog.get("domains") or []:
            if str(d.get("type") or "").upper() == "WORKLOAD" and d.get("vcenter_host"):
                cfg = self._resolve_catalog_vcenter_config(str(d["vcenter_host"]), "WORKLOAD", str(d.get("name") or ""))
                if cfg:
                    return cfg
        return None

    def get_vcf_shutdown_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
        state = collect_vcf_shutdown_state_from_catalog(
            catalog,
            resolve_vc_config_fn=self._resolve_catalog_vcenter_config,
            progress_path=BASE_DIR / "vcf-shutdown-state.json",
        )
        state["full_shutdown"] = FULL_SHUTDOWN_ORCHESTRATOR.get_status()
        if state["full_shutdown"].get("running"):
            state["any_shutting_down"] = True
        return state

    def start_vcf_full_shutdown(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
            vc_configs = self._collect_all_vcenter_configs({})
            wld_vc_cfg = self._get_vks_vcenter_config_from_catalog(catalog)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        return FULL_SHUTDOWN_ORCHESTRATOR.start(
            get_state_fn=self.get_vcf_shutdown_state,
            save_startup_plan_fn=lambda st: build_vcf_startup_state(st, save_path=BASE_DIR / "vcf-startup-plan.json"),
            inventory={},
            wld_vc_cfg=wld_vc_cfg,
            vc_configs=vc_configs,
            esxi_root_password=esxi_pwd,
            state_path=BASE_DIR / "vcf-shutdown-state.json",
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
        )

    def cancel_vcf_full_shutdown(self) -> dict[str, Any]:
        self.record_event("warning", "VCF Magic Shutdown", "User requested abort/cancel of Full Fleet Shutdown.", status_code=200)
        return FULL_SHUTDOWN_ORCHESTRATOR.request_cancel()

    def reset_vcf_full_shutdown(self) -> dict[str, Any]:
        self.record_event("warning", "VCF Magic Shutdown", "User reset Magic Shutdown state to start over.", status_code=200)
        return FULL_SHUTDOWN_ORCHESTRATOR.reset(BASE_DIR / "vcf-shutdown-state.json")

    def resume_vcf_full_shutdown_if_needed(self) -> dict[str, Any] | None:
        """Resume an interrupted One-Click Magic Shutdown automatically on gui.py startup."""
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
            vc_configs = self._collect_all_vcenter_configs({})
            wld_vc_cfg = self._get_vks_vcenter_config_from_catalog(catalog)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        return FULL_SHUTDOWN_ORCHESTRATOR.maybe_resume_from_disk(
            get_state_fn=self.get_vcf_shutdown_state,
            save_startup_plan_fn=lambda st: build_vcf_startup_state(st, save_path=BASE_DIR / "vcf-startup-plan.json"),
            inventory={},
            wld_vc_cfg=wld_vc_cfg,
            vc_configs=vc_configs,
            esxi_root_password=esxi_pwd,
            state_path=BASE_DIR / "vcf-shutdown-state.json",
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
        )

    def _startup_plan_path(self) -> Path:
        return BASE_DIR / "vcf-startup-plan.json"

    def _has_valid_startup_plan(self) -> bool:
        p = self._startup_plan_path()
        if not p.is_file():
            return False
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            return isinstance(data, dict) and isinstance(data.get("stages"), list) and len(data["stages"]) > 0
        except Exception:
            return False

    def _require_startup_plan(self) -> None:
        if not self._has_valid_startup_plan():
            self.record_event(
                "error",
                "VCF Startup Blocked",
                "Refused to run VCF Startup because 'vcf-startup-plan.json' is missing. Run VCF Shutdown at least once first.",
                status_code=400,
            )
            raise ConfigError(
                "Refusing to run VCF Startup: 'vcf-startup-plan.json' is missing. "
                "You must run VCF Shutdown at least once first so the startup plan file is generated."
            )

    def get_vcf_startup_state(self) -> dict[str, Any]:
        shutdown_st = self.get_vcf_shutdown_state()
        plan_exists = self._has_valid_startup_plan()
        # Do NOT auto-create vcf-startup-plan.json on GET — it is only generated when VCF Shutdown runs.
        res = build_vcf_startup_state(shutdown_st, save_path=None)
        res["startup_plan_exists"] = plan_exists
        res["startup_plan_file"] = str(self._startup_plan_path()) if plan_exists else ""
        res["full_startup"] = FULL_STARTUP_ORCHESTRATOR.get_status()
        return res

    def start_vcf_full_startup(self) -> dict[str, Any]:
        self._require_startup_plan()
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
            vc_configs = self._collect_all_vcenter_configs({})
            wld_vc_cfg = self._get_vks_vcenter_config_from_catalog(catalog)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        return FULL_STARTUP_ORCHESTRATOR.start(
            get_startup_state_fn=self.get_vcf_startup_state,
            inventory={},
            wld_vc_cfg=wld_vc_cfg,
            vc_configs=vc_configs,
            esxi_root_password=esxi_pwd,
            state_path=BASE_DIR / "vcf-shutdown-state.json",
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
        )

    def cancel_vcf_full_startup(self) -> dict[str, Any]:
        self.record_event("warning", "VCF Magic Start", "User requested abort/cancel of Full Fleet Startup.", status_code=200)
        return FULL_STARTUP_ORCHESTRATOR.request_cancel()

    def reset_vcf_full_startup(self) -> dict[str, Any]:
        self.record_event("warning", "VCF Magic Start", "User reset Magic Start state to start over.", status_code=200)
        return FULL_STARTUP_ORCHESTRATOR.reset(BASE_DIR / "vcf-shutdown-state.json")

    def run_vcf_preflight(self, mode: str = "both") -> dict[str, Any]:
        """Section 3: Run non-destructive Preflight / Dry-Run check across catalog, credentials, vSAN & plans."""
        with self._lock:
            load_env_file(self.env_path)
            esxi_pwd = str(os.getenv("ESXI_ROOT_PASSWORD") or "").strip()
        shut_state = self.get_vcf_shutdown_state()
        vc_cfgs = self._build_catalog_vcenter_configs()
        plan_path = BASE_DIR / "vcf-startup-plan.json"
        res = run_vcf_preflight_check(
            shut_state,
            vc_cfgs,
            esxi_root_password=esxi_pwd,
            startup_plan_path=plan_path,
            mode=mode,
            log_fn=lambda lvl, act, msg: self.record_event(lvl, act, msg, status_code=200),
        )
        return res

    def test_webhook(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Section 6: Send a test webhook notification using WEBHOOK_URL from .env (or payload)."""
        with self._lock:
            load_env_file(self.env_path)
            env_url = str(os.getenv("WEBHOOK_URL") or "").strip()
        url = str((payload or {}).get("webhook_url") or env_url).strip()
        if not url:
            raise ConfigError("Set WEBHOOK_URL in .env (or Setup) before testing webhook notifications.")
        try:
            res = send_webhook_notification(
                url,
                title="VCF Shutdown & Startup Manager — Test Notification",
                message="Webhook delivery verified! Scheduled ShutdownAll / StartupAll runs will post summaries here.",
                level="info",
                elapsed_sec=1,
            )
            self.record_event("info", "Webhook Test", res.get("detail", "OK"), status_code=200)
            return res
        except VcfOpsAutomationError as exc:
            self.record_event("error", "Webhook Test", str(exc), status_code=500)
            raise ConfigError(str(exc)) from exc

    def run_vmsp_pod_health(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Section 5 (Experimental): Check VMSP Kubernetes node/pod recovery status via SSH."""
        with self._lock:
            load_env_file(self.env_path)
            ssh_user = str(os.getenv("VMSP_SSH_USERNAME") or "vmware-system-user").strip()
            ssh_pwd = str(os.getenv("VMSP_SSH_PASSWORD") or "").strip()
            cat = load_vcf_catalog(self._vcf_catalog_path())
        cp_host = str((payload or {}).get("cp_host") or "").strip()
        if not cp_host:
            # Auto-pick first VMSP Control Plane VM from catalog (or first VMSP VM)
            vmsp_items = [it for it in (cat.get("items") or []) if it.get("system_type") == "vcf_services_runtime"]
            if vmsp_items:
                cp_host = str(vmsp_items[0].get("ip_address") or vmsp_items[0].get("fqdn") or vmsp_items[0].get("hostname") or "").strip()
        if not cp_host:
            raise ConfigError("No VMSP Control Plane node host/IP found. Provide cp_host or discover VMSP VMs first.")
        try:
            return check_vmsp_pod_health_via_ssh(
                cp_host,
                ssh_user=ssh_user,
                ssh_password=ssh_pwd,
                log_fn=lambda lvl, act, msg: self.record_event(lvl, act, msg, status_code=200),
            )
        except VcfOpsAutomationError as exc:
            raise ConfigError(str(exc)) from exc

    def run_vmsp_shutdown_script(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Section 2a: Trigger Broadcom KB 454795 VMSP shutdown script on SDDC Manager via SSH."""
        with self._lock:
            load_env_file(self.env_path)
            vcf_user = str(os.getenv("SDDC_SSH_USERNAME") or "vcf").strip()
            vcf_pwd = str(os.getenv("SDDC_SSH_PASSWORD") or "").strip()
            root_pwd = str(os.getenv("SDDC_ROOT_PASSWORD") or "").strip()
            cat = load_vcf_catalog(self._vcf_catalog_path())
        sddc_host = str((payload or {}).get("sddc_host") or "").strip()
        if not sddc_host:
            sddc_it = next((it for it in (cat.get("items") or []) if it.get("system_type") == "sddc_manager"), None)
            if sddc_it:
                sddc_host = str(sddc_it.get("fqdn") or sddc_it.get("ip_address") or "").strip()
        try:
            return run_vmsp_shutdown_via_sddc_ssh(
                sddc_host,
                vcf_user=vcf_user,
                vcf_password=vcf_pwd,
                root_password=root_pwd,
                log_fn=lambda lvl, act, msg: self.record_event(lvl, act, msg, status_code=200),
            )
        except VcfOpsAutomationError as exc:
            raise ConfigError(str(exc)) from exc

    def set_vcf_ops_online_state(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Section 2b: Bring VCF Operations cluster OFFLINE or ONLINE via CaSA REST API."""
        with self._lock:
            load_env_file(self.env_path)
            ops_user = str(os.getenv("VCF_OPS_USERNAME") or "admin").strip()
            ops_pwd = str(os.getenv("VCF_OPS_PASSWORD") or "").strip()
            cat = load_vcf_catalog(self._vcf_catalog_path())
        online = bool(payload.get("online"))
        ops_host = str(payload.get("ops_host") or "").strip()
        if not ops_host:
            ops_it = next((it for it in (cat.get("items") or []) if it.get("system_type") == "vcf_ops_node"), None)
            if ops_it:
                ops_host = str(ops_it.get("fqdn") or ops_it.get("ip_address") or "").strip()
        try:
            return vcf_ops_set_cluster_online_state(
                ops_host,
                online=online,
                username=ops_user,
                password=ops_pwd,
                log_fn=lambda lvl, act, msg: self.record_event(lvl, act, msg, status_code=200),
            )
        except VcfOpsAutomationError as exc:
            raise ConfigError(str(exc)) from exc

    def power_on_catalog_host(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Section 1 (Experimental): Trigger configured WoL / Redfish / Custom Cmd power-on for a catalog ESXi host."""
        item_id = str((payload or {}).get("id") or "").strip().lower()
        if not item_id:
            raise ConfigError("Host catalog 'id' is required.")
        with self._lock:
            load_env_file(self.env_path)
            env_map = dict(os.environ)
            cat = load_vcf_catalog(self._vcf_catalog_path())
        item = next((it for it in (cat.get("items") or []) if str(it.get("id") or "").lower() == item_id), None)
        if not item:
            raise ConfigError(f"Host '{item_id}' not found in catalog.")
        try:
            return power_on_esxi_host(
                item,
                env_map=env_map,
                log_fn=lambda lvl, act, msg: self.record_event(lvl, act, msg, status_code=200),
            )
        except HostPowerError as exc:
            raise ConfigError(str(exc)) from exc

    def resume_vcf_full_startup_if_needed(self) -> dict[str, Any] | None:
        """Resume an interrupted One-Click Magic Start automatically on gui.py startup (only if vcf-startup-plan.json exists)."""
        if not self._has_valid_startup_plan():
            return None
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
            vc_configs = self._collect_all_vcenter_configs({})
            wld_vc_cfg = self._get_vks_vcenter_config_from_catalog(catalog)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        return FULL_STARTUP_ORCHESTRATOR.maybe_resume_from_disk(
            get_startup_state_fn=self.get_vcf_startup_state,
            inventory={},
            wld_vc_cfg=wld_vc_cfg,
            vc_configs=vc_configs,
            esxi_root_password=esxi_pwd,
            state_path=BASE_DIR / "vcf-shutdown-state.json",
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
        )

    # ── Standalone VCF Import & Classification Catalog (vcf-catalog.json) ────────
    def _vcf_catalog_path(self) -> Path:
        return BASE_DIR / "vcf-catalog.json"

    def _serialize_vcf_catalog(self, catalog: dict[str, Any]) -> dict[str, Any]:
        items = list(catalog.get("items") or [])
        domains = list(catalog.get("domains") or [])
        return {
            "version": 2,
            "catalog_file": str(self._vcf_catalog_path()),
            "updated_at": catalog.get("updated_at", 0),
            "domains": domains,
            "items": items,
            "domain_classifications": [{"key": k, "label": lbl} for k, lbl in DOMAIN_CLASSIFICATIONS],
            "system_types": [{"key": k, "label": lbl} for k, lbl in SYSTEM_TYPES],
            "counts": {
                "total": len(items),
                "mgmt_domains": sum(1 for d in domains if d.get("type") == "MANAGEMENT"),
                "wld_domains": sum(1 for d in domains if d.get("type") == "WORKLOAD"),
                "management": sum(1 for i in items if i.get("domain_type") == "MANAGEMENT"),
                "workload": sum(1 for i in items if i.get("domain_type") == "WORKLOAD"),
                "vks": sum(1 for i in items if i.get("domain_type") == "VKS"),
                "unclassified": sum(1 for i in items if i.get("domain_type") not in ("MANAGEMENT", "WORKLOAD", "VKS")),
                "online": sum(1 for i in items if i.get("live_status") == "online"),
                "offline": sum(1 for i in items if i.get("live_status") == "offline"),
            },
        }

    def get_vcf_catalog(self) -> dict[str, Any]:
        with self._lock:
            cat = load_vcf_catalog(self._vcf_catalog_path())
        return self._serialize_vcf_catalog(cat)

    def import_vcf_catalog_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        raw_spec = payload.get("spec")
        if raw_spec is None:
            raw_text = str(payload.get("raw_json") or "").strip()
            if not raw_text:
                raise ConfigError("Provide an Installer JSON file or paste JSON text to import.")
            try:
                raw_spec = json.loads(raw_text)
            except json.JSONDecodeError as exc:
                raise ConfigError(f"Invalid JSON: {exc}") from exc
        if not isinstance(raw_spec, dict):
            raise ConfigError("Installer JSON must be a JSON object.")

        source_name = str(payload.get("source_name") or "installer.json").strip() or "installer.json"
        default_domain_type = str(payload.get("default_domain_type") or "").strip().upper()
        default_domain_name = str(payload.get("default_domain_name") or "").strip()
        replace_existing = bool(payload.get("replace_existing"))

        parsed = parse_installer_json(
            raw_spec,
            source_name=source_name,
            default_domain_type=default_domain_type,
            default_domain_name=default_domain_name,
        )
        with self._lock:
            existing = load_vcf_catalog(self._vcf_catalog_path())
            merged, added, updated = merge_imported_items(existing, parsed["items"], replace_existing=replace_existing)
            saved = save_vcf_catalog(merged, self._vcf_catalog_path())
        self.record_event(
            "info",
            "VCF Catalog Import",
            f"Imported '{source_name}' ({len(parsed['items'])} item(s): +{added} new, {updated} updated; DNS domain='{parsed['dns_domain'] or 'n/a'}').",
            status_code=200,
        )
        out = self._serialize_vcf_catalog(saved)
        out["import_summary"] = {
            "source_name": source_name,
            "dns_domain": parsed["dns_domain"],
            "inferred_domain_type": parsed["inferred_domain_type"],
            "inferred_domain_name": parsed["inferred_domain_name"],
            "parsed_count": len(parsed["items"]),
            "added": added,
            "updated": updated,
        }
        return out

    def _resolve_catalog_vcenter_config(self, vc_host: str, d_type: str, d_name: str) -> VCenterConfig | None:
        if d_type == "MANAGEMENT":
            user = (os.environ.get("VCENTER_MGMT_USERNAME") or os.environ.get("VCENTER_WLD_USERNAME") or "administrator@vsphere.local").strip()
            pwd = (os.environ.get("VCENTER_MGMT_PASSWORD") or os.environ.get("VCENTER_WLD_PASSWORD") or os.environ.get("VCF_INSTALLER_PASSWORD") or "").strip()
        else:
            user = (os.environ.get("VCENTER_WLD_USERNAME") or os.environ.get("VCENTER_MGMT_USERNAME") or "administrator@vsphere.local").strip()
            pwd = (os.environ.get("VCENTER_WLD_PASSWORD") or os.environ.get("VCENTER_MGMT_PASSWORD") or os.environ.get("VCF_INSTALLER_PASSWORD") or "").strip()
        if not pwd:
            return None
        return VCenterConfig(host=vc_host, username=user, password=pwd, verify_ssl=False, timeout=20)

    def probe_vcf_catalog(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        item_ids = payload.get("item_ids") if isinstance(payload, dict) and isinstance(payload.get("item_ids"), list) else None
        with self._lock:
            load_env_file(self.env_path)
            cat = load_vcf_catalog(self._vcf_catalog_path())
        probed = probe_all_catalog_items(cat, item_ids=item_ids)

        # Automatically query any reachable vCenters (with supplied .env credentials) to discover
        # connected ESXi hosts, VMs, VKS Supervisors/Namespaces, and Runtime Management Services VMs/Pods
        discovery_report: dict[str, Any] | None = None
        has_vc = any(str(i.get("system_type") or "") == "vcenter" for i in (probed.get("items") or [])) or any(
            bool(d.get("vcenter_host")) for d in (probed.get("domains") or [])
        )
        if has_vc:
            try:
                probed, discovery_report = discover_from_vcenters(probed, self._resolve_catalog_vcenter_config)
            except Exception as exc:
                self.record_event("warning", "VCF Auto-Discovery", f"Auto vCenter discovery skipped: {exc}", status_code=200)

        with self._lock:
            saved = save_vcf_catalog(probed, self._vcf_catalog_path())
        out = self._serialize_vcf_catalog(saved)
        if discovery_report is not None:
            out["discovery_report"] = discovery_report
        extra_disc = (
            f"; auto-discovered {discovery_report.get('discovered_count', 0)} vCenter object(s)"
            if discovery_report
            else ""
        )
        self.record_event(
            "info",
            "VCF Catalog Probe",
            f"Probed {len(item_ids) if item_ids else out['counts']['total']} item(s) via DNS + Ping + HTTP/HTTPS GET ({out['counts']['online']} online, {out['counts']['offline']} offline){extra_disc}.",
            status_code=200,
        )
        return out

    def update_vcf_catalog_item(self, payload: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ConfigError("Invalid item update payload.")
        item_id = str(payload.get("id") or "").strip().lower()
        hostname = str(payload.get("hostname") or "").strip()
        fqdn = str(payload.get("fqdn") or hostname).strip()
        if not item_id and not fqdn:
            raise ConfigError("Item 'id' or 'fqdn' is required.")

        with self._lock:
            cat = load_vcf_catalog(self._vcf_catalog_path())
            items = list(cat.get("items") or [])
            idx = next((i for i, it in enumerate(items) if str(it.get("id") or "").lower() == (item_id or fqdn.lower())), -1)

            if idx >= 0:
                it = dict(items[idx])
                if "hostname" in payload and hostname:
                    it["hostname"] = hostname
                if "fqdn" in payload and fqdn:
                    it["fqdn"] = fqdn
                if "ip_address" in payload:
                    it["ip_address"] = str(payload.get("ip_address") or "").strip()
                if "domain_type" in payload:
                    dt = str(payload.get("domain_type") or "UNCLASSIFIED").strip().upper()
                    it["domain_type"] = dt if dt in ("MANAGEMENT", "WORKLOAD", "VKS", "UNCLASSIFIED") else "UNCLASSIFIED"
                if "domain_name" in payload:
                    it["domain_name"] = str(payload.get("domain_name") or "").strip()
                if "system_type" in payload:
                    st = str(payload.get("system_type") or "unknown").strip()
                    it["system_type"] = st
                    it["system_type_label"] = SYSTEM_TYPE_LABELS.get(st, st)
                    it["user_locked_type"] = True
                    if st in ("vcf_ops_fleet", "vmsp_hosted_service"):
                        it["monitor_only"] = True
                if "monitor_only" in payload:
                    it["monitor_only"] = bool(payload.get("monitor_only"))
                for p_key in ("power_on_method", "mac_address", "bmc_host", "bmc_username", "power_on_cmd"):
                    if p_key in payload:
                        it[p_key] = str(payload.get(p_key) or "").strip()
                items[idx] = it
            else:
                st = str(payload.get("system_type") or "unknown").strip()
                dt = str(payload.get("domain_type") or "UNCLASSIFIED").strip().upper()
                short_h = hostname or (fqdn.split(".")[0] if "." in fqdn else fqdn)
                items.append(
                    {
                        "id": fqdn.lower(),
                        "hostname": short_h,
                        "fqdn": fqdn,
                        "ip_address": str(payload.get("ip_address") or "").strip(),
                        "json_ip": "",
                        "dns_ip": "",
                        "dns_note": "",
                        "domain_type": dt if dt in ("MANAGEMENT", "WORKLOAD", "VKS", "UNCLASSIFIED") else "UNCLASSIFIED",
                        "domain_name": str(payload.get("domain_name") or "").strip(),
                        "system_type": st,
                        "system_type_label": SYSTEM_TYPE_LABELS.get(st, st),
                        "json_hint_type": st,
                        "detected_system_type": "",
                        "detected_system_label": "",
                        "monitor_only": bool(payload.get("monitor_only") or st in ("vcf_ops_fleet", "vmsp_hosted_service")),
                        "user_locked_type": st != "unknown",
                        "source_file": "manual",
                        "source_section": "manual",
                        "live_status": "not_probed",
                        "probe_evidence": "",
                        "ping_ok": None,
                        "ping_ms": None,
                        "http_status": None,
                        "https_status": None,
                    }
                )
            saved = save_vcf_catalog({"version": 1, "items": items}, self._vcf_catalog_path())
        return self._serialize_vcf_catalog(saved)

    def delete_vcf_catalog_item(self, payload: dict[str, Any]) -> dict[str, Any]:
        item_id = str((payload or {}).get("id") or "").strip().lower()
        if not item_id:
            raise ConfigError("Item 'id' is required.")
        with self._lock:
            cat = load_vcf_catalog(self._vcf_catalog_path())
            items = [it for it in (cat.get("items") or []) if str(it.get("id") or "").lower() != item_id]
            saved = save_vcf_catalog({"version": 1, "items": items}, self._vcf_catalog_path())
        return self._serialize_vcf_catalog(saved)

    def clear_vcf_catalog(self) -> dict[str, Any]:
        with self._lock:
            saved = save_vcf_catalog({"version": 2, "domains": [], "items": []}, self._vcf_catalog_path())
            for stale_file in (BASE_DIR / "vcf-shutdown-state.json", BASE_DIR / "vcf-startup-plan.json"):
                try:
                    stale_file.unlink(missing_ok=True)
                except OSError:
                    pass
        self.record_event(
            "warning",
            "VCF Catalog Cleared",
            "Cleared all domains & items from vcf-catalog.json and removed cached shutdown/startup state files.",
            status_code=200,
        )
        return self._serialize_vcf_catalog(saved)

    def clear_all_local_data(self, base_dir: Path | None = None) -> dict[str, Any]:
        """Factory-reset all local data: .env logins, catalog, shutdown/startup plans, all root *.json files, and activity logs."""
        root = base_dir or BASE_DIR
        removed_files: list[str] = []
        cleared_env_keys: list[str] = []

        try:
            FULL_SHUTDOWN_ORCHESTRATOR.reset(None)
        except Exception:
            pass
        try:
            FULL_STARTUP_ORCHESTRATOR.reset(None)
        except Exception:
            pass

        with self._lock:
            env_target = (root / ".env") if base_dir is not None else self.env_path
            if env_target.is_file():
                try:
                    for raw_line in env_target.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = raw_line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            k = line.split("=", 1)[0].strip()
                            if k and k in os.environ:
                                os.environ.pop(k, None)
                                cleared_env_keys.append(k)
                    env_target.unlink(missing_ok=True)
                    removed_files.append(env_target.name)
                except OSError:
                    pass
            for known_key in (
                "VCENTER_MGMT_USERNAME", "VCENTER_MGMT_PASSWORD",
                "VCENTER_WLD_USERNAME", "VCENTER_WLD_PASSWORD",
                "ESXI_ROOT_USERNAME", "ESXI_ROOT_PASSWORD",
                "SDDC_MANAGER_USERNAME", "SDDC_MANAGER_PASSWORD",
                "VCF_INSTALLER_USERNAME", "VCF_INSTALLER_PASSWORD",
                "AUTO_VMSP_SHUTDOWN", "SDDC_SSH_USERNAME", "SDDC_SSH_PASSWORD", "SDDC_ROOT_PASSWORD",
                "AUTO_VCF_OPS_CASA", "VCF_OPS_USERNAME", "VCF_OPS_PASSWORD",
                "BMC_DEFAULT_USERNAME", "BMC_DEFAULT_PASSWORD", "WOL_BROADCAST", "WOL_PORT",
                "VMSP_SSH_USERNAME", "VMSP_SSH_PASSWORD", "WEBHOOK_URL",
            ):
                if known_key in os.environ:
                    os.environ.pop(known_key, None)
                    if known_key not in cleared_env_keys:
                        cleared_env_keys.append(known_key)

            for jf in sorted(root.glob("*.json")):
                if jf.is_file():
                    try:
                        jf.unlink(missing_ok=True)
                        removed_files.append(jf.name)
                    except OSError:
                        pass

            log_file = (root / "logs" / "activity.log") if base_dir is not None else self.log_path
            if log_file.is_file():
                try:
                    log_file.unlink(missing_ok=True)
                    removed_files.append("logs/activity.log")
                except OSError:
                    pass
            if hasattr(self, "_events") and isinstance(self._events, list):
                self._events.clear()

        summary = f"Cleared all local data: removed {len(removed_files)} file(s) and cleared {len(cleared_env_keys)} credential key(s)."
        return {
            "ok": True,
            "removed_files": removed_files,
            "cleared_env_keys": sorted(set(cleared_env_keys)),
            "summary": summary,
        }

    def upsert_vcf_catalog_domain(self, payload: dict[str, Any]) -> dict[str, Any]:
        name = str((payload or {}).get("name") or "").strip()
        dtype = str((payload or {}).get("type") or "WORKLOAD").strip().upper()
        parent_mgmt = str((payload or {}).get("parent_mgmt_domain") or "").strip()
        vc_host = str((payload or {}).get("vcenter_host") or "").strip()
        dom_id = str((payload or {}).get("id") or "").strip()
        auto_discover = bool((payload or {}).get("auto_discover", True))
        with self._lock:
            load_env_file(self.env_path)
            cat = load_vcf_catalog(self._vcf_catalog_path())
            updated = upsert_catalog_domain(
                cat,
                name=name,
                domain_type=dtype,
                parent_mgmt_domain=parent_mgmt,
                vcenter_host=vc_host,
                domain_id=dom_id,
            )
            saved = save_vcf_catalog(updated, self._vcf_catalog_path())

        discovery_report: dict[str, Any] | None = None
        if auto_discover and vc_host:
            try:
                merged, discovery_report = discover_from_vcenters(saved, self._resolve_catalog_vcenter_config, domain_filter=name)
                with self._lock:
                    saved = save_vcf_catalog(merged, self._vcf_catalog_path())
            except Exception as exc:
                self.record_event("warning", "VCF Auto-Discovery", f"Auto-discovery on '{vc_host}' skipped: {exc}", status_code=200)

        self.record_event(
            "info",
            "VCF Catalog Domain Saved",
            f"Saved {dtype} domain '{name}'"
            + (f" (linked to Management Domain '{parent_mgmt}')" if parent_mgmt else "")
            + (f" — auto-discovered {discovery_report.get('discovered_count', 0)} object(s) from {vc_host}" if discovery_report else ""),
            status_code=200,
        )
        out = self._serialize_vcf_catalog(saved)
        if discovery_report is not None:
            out["discovery_report"] = discovery_report
        return out

    def delete_vcf_catalog_domain(self, payload: dict[str, Any]) -> dict[str, Any]:
        dom_id = str((payload or {}).get("id") or "").strip()
        if not dom_id:
            raise ConfigError("Domain 'id' is required.")
        with self._lock:
            cat = load_vcf_catalog(self._vcf_catalog_path())
            updated = delete_catalog_domain(cat, dom_id)
            saved = save_vcf_catalog(updated, self._vcf_catalog_path())
        return self._serialize_vcf_catalog(saved)

    def discover_vcf_catalog_vcenters(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        domain_filter = str((payload or {}).get("domain_name") or "").strip()
        with self._lock:
            load_env_file(self.env_path)
            cat = load_vcf_catalog(self._vcf_catalog_path())

        merged, report = discover_from_vcenters(cat, self._resolve_catalog_vcenter_config, domain_filter=domain_filter)
        with self._lock:
            saved = save_vcf_catalog(merged, self._vcf_catalog_path())
        err_detail = f" | {' | '.join(report['errors'])}" if report.get("errors") else ""
        self.record_event(
            "warning" if report.get("errors") else "info",
            "VCF vCenter Discovery",
            f"Discovered {report.get('discovered_count', 0)} object(s) (+{report.get('added', 0)} new, {report.get('updated', 0)} updated) across {len(report.get('vcenters_queried', []))} vCenter(s); errors={len(report.get('errors', []))}.{err_detail}",
            status_code=200,
        )
        out = self._serialize_vcf_catalog(saved)
        out["discovery_report"] = report
        return out

    def run_vcf_shutdown_vks(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
            wld_vc_cfg = self._get_vks_vcenter_config_from_catalog(catalog)
            if not wld_vc_cfg:
                raise ConfigError("No Workload / VKS vCenter found in vcf-catalog.json.")
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        try:
            build_vcf_startup_state(self.get_vcf_shutdown_state(), save_path=self._startup_plan_path())
        except Exception:
            pass
        mark_shutdown_in_progress(BASE_DIR / "vcf-shutdown-state.json", "VKS", active=True)
        res = shutdown_vks_gracefully(
            {},
            wld_vc_cfg,
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
            esxi_root_password=esxi_pwd,
        )
        return res

    def run_vcf_startup_vks(self) -> dict[str, Any]:
        self._require_startup_plan()
        with self._lock:
            load_env_file(self.env_path)
            catalog = load_vcf_catalog(self._vcf_catalog_path())
            wld_vc_cfg = self._get_vks_vcenter_config_from_catalog(catalog)
            if not wld_vc_cfg:
                raise ConfigError("No Workload / VKS vCenter found in vcf-catalog.json.")
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        mark_shutdown_in_progress(BASE_DIR / "vcf-shutdown-state.json", "VKS", active=False)
        return startup_vks_gracefully(
            {},
            wld_vc_cfg,
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
            esxi_root_password=esxi_pwd,
        )

    def _collect_all_vcenter_configs(self, inventory: dict[str, Any]) -> list[VCenterConfig]:
        """Return VCenterConfig entries for all Management & Workload vCenters in vcf-catalog.json."""
        catalog = load_vcf_catalog(self._vcf_catalog_path())
        configs: list[VCenterConfig] = []
        seen_hosts: set[str] = set()
        for d in catalog.get("domains") or []:
            vh = str(d.get("vcenter_host") or "").strip()
            if vh and vh.lower() not in seen_hosts:
                cfg = self._resolve_catalog_vcenter_config(vh, str(d.get("type") or "WORKLOAD").upper(), str(d.get("name") or ""))
                if cfg:
                    configs.append(cfg)
                    seen_hosts.add(vh.lower())
        for it in catalog.get("items") or []:
            if str(it.get("system_type") or "") != "vcenter":
                continue
            vh = str(it.get("fqdn") or it.get("ip_address") or it.get("hostname") or "").strip()
            if vh and vh.lower() not in seen_hosts:
                cfg = self._resolve_catalog_vcenter_config(vh, str(it.get("domain_type") or "WORKLOAD").upper(), str(it.get("domain_name") or ""))
                if cfg:
                    configs.append(cfg)
                    seen_hosts.add(vh.lower())
        return configs

    def run_vcf_shutdown_domain(self, payload: dict[str, Any]) -> dict[str, Any]:
        target_name = str((payload or {}).get("domain_name") or "").strip()
        if not target_name:
            raise ConfigError("domain_name is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_configs = self._collect_all_vcenter_configs(inventory)
        state = self.get_vcf_shutdown_state()
        try:
            build_vcf_startup_state(state, save_path=BASE_DIR / "vcf-startup-plan.json")
        except Exception:
            pass
        dom = next((d for d in state.get("domains") or [] if str(d.get("name") or "").lower() == target_name.lower()), None)
        if not dom:
            raise ConfigError(f"Domain '{target_name}' not found.")
        mode = str((payload or {}).get("mode") or "").strip().lower()
        state_file = BASE_DIR / "vcf-shutdown-state.json"
        if mode == "nsx":
            mark_shutdown_in_progress(state_file, f"{dom['name']}:nsx", active=True)
            return shutdown_domain_appliances(
                dom,
                vc_configs,
                log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
                only_nsx=True,
            )
        if mode == "vcenter":
            mark_shutdown_in_progress(state_file, f"{dom['name']}:vcenter", active=True)
            return shutdown_domain_appliances(
                dom,
                vc_configs,
                log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
                only_vcenter=True,
            )
        mark_shutdown_in_progress(state_file, str(dom["name"]), active=True)
        # Default: keep vCenter online until Step B2; on Management domains also keep NSX for next-to-last step
        exclude_nsx = bool(dom.get("type") == "MANAGEMENT") and mode != "all_appliances"
        exclude_vc = True if mode != "all_appliances" else False
        return shutdown_domain_appliances(
            dom,
            vc_configs,
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
            exclude_vcenter=exclude_vc,
            exclude_nsx=exclude_nsx,
        )

    def run_vcf_startup_domain(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._require_startup_plan()
        target_name = str((payload or {}).get("domain_name") or "").strip()
        if not target_name:
            raise ConfigError("domain_name is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_configs = self._collect_all_vcenter_configs(inventory)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        state = self.get_vcf_startup_state()
        dom = next((d for d in state.get("domains") or [] if str(d.get("name") or "").lower() == target_name.lower()), None)
        if not dom:
            raise ConfigError(f"Domain '{target_name}' not found.")
        mark_shutdown_in_progress(BASE_DIR / "vcf-shutdown-state.json", str(dom["name"]), active=False)
        return startup_domain_appliances(
            dom,
            vc_configs,
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
            exclude_vmsp=(str(dom.get("type") or "").upper() == "MANAGEMENT"),
            esxi_root_password=esxi_pwd,
        )

    def run_vcf_startup_domain_step(self, payload: dict[str, Any]) -> dict[str, Any]:
        self._require_startup_plan()
        target_name = str((payload or {}).get("domain_name") or "").strip()
        step = str((payload or {}).get("step") or "").strip()
        if not target_name or not step:
            raise ConfigError("domain_name and step are required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_configs = self._collect_all_vcenter_configs(inventory)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        state = self.get_vcf_startup_state()
        dom = next((d for d in state.get("domains") or [] if str(d.get("name") or "").lower() == target_name.lower()), None)
        if not dom:
            raise ConfigError(f"Domain '{target_name}' not found.")
        mark_shutdown_in_progress(BASE_DIR / "vcf-shutdown-state.json", str(dom["name"]), active=False)
        return run_domain_startup_step(
            dom,
            step=step,
            vc_configs=vc_configs,
            esxi_root_password=esxi_pwd,
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
        )

    def run_vcf_shutdown_single_vm(self, payload: dict[str, Any]) -> dict[str, Any]:
        vm_id = str((payload or {}).get("vm_id") or "").strip()
        vm_name = str((payload or {}).get("vm_name") or "").strip()
        vc_host = str((payload or {}).get("vcenter_host") or "").strip().lower()
        action = str((payload or {}).get("action") or "guest_shutdown").strip().lower()
        if not vm_id:
            raise ConfigError("vm_id is required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_configs = self._collect_all_vcenter_configs(inventory)
        target_vc = next((c for c in vc_configs if c.host.lower() == vc_host), None) or (vc_configs[0] if vc_configs else None)
        if not target_vc:
            raise ConfigError("No vCenter credentials available to shut down this VM.")
        return shutdown_single_vm_guest(
            target_vc,
            vm_id=vm_id,
            vm_name=vm_name,
            action=action,
            log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
        )

    def run_vcf_shutdown_domain_hosts(self, payload: dict[str, Any]) -> dict[str, Any]:
        target_name = str((payload or {}).get("domain_name") or "").strip()
        step = str((payload or {}).get("step") or "").strip()
        if not target_name or not step:
            raise ConfigError("domain_name and step are required.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            vc_configs = self._collect_all_vcenter_configs(inventory)
            esxi_pwd = (
                os.environ.get("ESXI_ROOT_PASSWORD")
                or os.environ.get("VCF_ESXI_PASSWORD")
                or os.environ.get("VCF_INSTALLER_PASSWORD")
                or ""
            ).strip()
        state = self.get_vcf_shutdown_state()
        dom = next((d for d in state.get("domains") or [] if str(d.get("name") or "").lower() == target_name.lower()), None)
        if not dom:
            raise ConfigError(f"Domain '{target_name}' not found.")
        if step in ("shutdown_vcenter", "maintenance_mode", "shutdown_hosts"):
            try:
                build_vcf_startup_state(state, save_path=self._startup_plan_path())
                if step == "shutdown_vcenter":
                    vc_loc = (dom.get("vcenter_esxi_host") or {}).get("fqdn") or (dom.get("anchor_esxi_host") or {}).get("fqdn") or "unknown"
                    self.record_event(
                        "info",
                        f"VCF Shutdown — {dom['name']} Pre-vCenter Verify",
                        f"Final pre-vCenter verification saved to vcf-startup-plan.json (vCenter verified on '{vc_loc}').",
                        status_code=200,
                    )
            except Exception:
                pass
        state_file = BASE_DIR / "vcf-shutdown-state.json"
        auto_shutdown_hosts = bool((payload or {}).get("auto_shutdown_hosts"))
        if step == "shutdown_vcenter":
            mark_shutdown_in_progress(state_file, f"{dom['name']}:vcenter", active=True)
        elif step == "shutdown_hosts" or (step == "maintenance_mode" and auto_shutdown_hosts):
            mark_shutdown_in_progress(state_file, f"{dom['name']}:hosts", active=True)
        record_host_step_status(state_file, str(dom["name"]), step, "in_progress", "Running...")
        try:
            res = run_domain_host_step(
                dom,
                step=step,
                vc_configs=vc_configs,
                esxi_root_password=esxi_pwd,
                log_fn=lambda lvl, title, msg: self.record_event(lvl, title, msg, status_code=200 if lvl != "error" else 500),
                auto_shutdown_hosts=auto_shutdown_hosts,
            )
            final_st = "done" if res.get("ok") else "error"
            if step in ("shutdown_vcenter", "shutdown_hosts") and res.get("ok"):
                final_st = "in_progress"
            record_host_step_status(state_file, str(dom["name"]), step, final_st, str(res.get("summary") or ""))
            return res
        except Exception as exc:
            record_host_step_status(state_file, str(dom["name"]), step, "error", str(exc))
            raise

    def get_inventory(self) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path)
        return _inventory_summary(inventory)

    def set_switch_rack(self, switch_name: str, rack: str) -> dict[str, Any]:
        with self._lock:
            inventory = update_switch_rack(self.inventory_path, switch_name, rack)
        return _inventory_summary(inventory)

    def save_vlan(
        self,
        vlan_id: str,
        name: str,
        cidr: str | None = None,
        sync_ipam: bool = False,
    ) -> dict[str, Any]:
        with self._lock:
            inventory = save_catalog_vlan(
                self.inventory_path,
                vlan_id,
                name,
                cidr=cidr,
                sync_ipam=sync_ipam,
            )
        return _inventory_summary(inventory)

    def remove_vlan(self, vlan_id: str) -> dict[str, Any]:
        with self._lock:
            inventory = delete_catalog_vlan(self.inventory_path, vlan_id)
        return _inventory_summary(inventory)

    def set_mtu_policy(
        self,
        target_mtu: str,
        target_l2mtu: str,
        ignore_hw_capped: bool | None = None,
        ignored_ports: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            inventory = save_mtu_policy(
                self.inventory_path,
                target_mtu=target_mtu,
                target_l2mtu=target_l2mtu,
                ignore_hw_capped=ignore_hw_capped,
                ignored_ports=ignored_ports,
            )
        return _inventory_summary(inventory)

    def toggle_mtu_ignored_port(
        self,
        switch_name: str,
        interface: str,
        ignore: bool = True,
    ) -> dict[str, Any]:
        with self._lock:
            inventory = set_mtu_port_ignored(
                self.inventory_path,
                switch_name=switch_name,
                interface=interface,
                ignore=ignore,
            )
        return _inventory_summary(inventory)

    def _get_target(self, switch_name: str) -> SwitchTarget:
        if not switch_name.strip():
            raise ConfigError("Missing 'switch' name.")
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            targets = build_mikrotik_targets(inventory, switch_filters=[switch_name])
        return targets[0]

    def _build_unifi_config(self, inventory: dict[str, Any], overrides: dict[str, Any] | None = None) -> UniFiConfig:
        unifi = inventory.get("unifi", {}) if isinstance(inventory.get("unifi"), dict) else {}
        ov = overrides or {}
        host = str(ov.get("host") or unifi.get("host") or "").strip()
        if not host:
            raise ConfigError("UniFi controller host/IP is required (e.g. https://10.200.0.1).")
        site = str(ov.get("site") or unifi.get("site") or "default").strip() or "default"
        api_key_env = str(ov.get("api_key_env") or unifi.get("api_key_env") or "UNIFI_API_KEY").strip()
        user_env = str(ov.get("username_env") or unifi.get("username_env") or "UNIFI_USERNAME").strip()
        pass_env = str(ov.get("password_env") or unifi.get("password_env") or "UNIFI_PASSWORD").strip()
        verify_ssl = bool(ov.get("verify_ssl", unifi.get("verify_ssl", False)))

        api_key = os.environ.get(api_key_env, "").strip()
        username = os.environ.get(user_env, "").strip()
        password = os.environ.get(pass_env, "").strip()
        if not api_key and not (username and password):
            raise ConfigError(
                f"Set '{api_key_env}' (or '{user_env}' / '{pass_env}') in .env before connecting to UniFi."
            )
        return UniFiConfig(
            host=host,
            site=site,
            api_key=api_key,
            username=username,
            password=password,
            verify_ssl=verify_ssl,
            timeout=float(unifi.get("timeout", 5.0)),
        )

    def _fetch_visible_unifi_cards(self, inventory: dict[str, Any]) -> list[dict[str, Any]]:
        unifi_cfg = inventory.get("unifi", {})
        if not isinstance(unifi_cfg, dict) or not unifi_cfg.get("enabled"):
            return []

        visible_devs = [
            dev for dev in load_unifi_devices(inventory) if dev.get("visible_in_console", True)
        ]
        if not visible_devs:
            return []

        live_by_key: dict[str, dict[str, Any]] = {}
        fetch_error: str | None = None
        try:
            cfg = self._build_unifi_config(inventory)
            with UniFiClient(cfg) as client:
                for live in client.collect_devices():
                    for k in (live.get("id"), live.get("mac"), live.get("name")):
                        if k:
                            live_by_key[str(k).strip().lower()] = live
        except Exception as exc:
            fetch_error = str(exc)

        cards: list[dict[str, Any]] = []
        for dev in visible_devs:
            matched: dict[str, Any] | None = None
            for k in (dev.get("id"), dev.get("mac"), dev.get("name")):
                if k and str(k).strip().lower() in live_by_key:
                    matched = live_by_key[str(k).strip().lower()]
                    break

            is_online = bool(matched and matched.get("state") == "ONLINE")
            if fetch_error:
                status = "error"
                err_msg: str | None = fetch_error
            elif matched:
                status = "ok" if is_online else "error"
                err_msg = None if is_online else f"UniFi device state: {matched.get('state', 'OFFLINE')}"
            else:
                status = "error"
                err_msg = "Device not found in latest UniFi controller poll."

            cards.append(
                {
                    "status": status,
                    "provider": "unifi",
                    "error": err_msg,
                    "switch": {
                        "id": dev["id"],
                        "name": (matched or {}).get("name") or dev["name"],
                        "host": (matched or {}).get("host") or dev.get("host", ""),
                        "mac": (matched or {}).get("mac") or dev.get("mac", ""),
                        "model": (matched or {}).get("model") or dev.get("model", ""),
                        "role": f"unifi-{(matched or {}).get('device_type') or dev.get('device_type', 'device')}",
                        "device_type": (matched or {}).get("device_type") or dev.get("device_type", "other"),
                        "rack": dev.get("rack", ""),
                        "version": (matched or {}).get("version", ""),
                        "jumbo_frames": (matched or {}).get("jumbo_frames"),
                    },
                    "bridges": [],
                    "bonds": (matched or {}).get("bonds", []),
                    "bridge_vlans": [],
                    "ports": (matched or {}).get("ports", []),
                    "l3_vlans": [],
                    "bgp": {"connections": [], "sessions": []},
                    "services": {"dns": {}, "dhcp_relays": [], "ntp": {}},
                }
            )
        return cards

    def fetch_switches(self, switch_filter: str | None = None) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            filters = [switch_filter] if switch_filter else None
            mt_switches = inventory.get("mikrotik", {}).get("switches", [])
            targets = (
                build_mikrotik_targets(inventory, switch_filters=filters, include_hidden=False)
                if mt_switches
                else []
            )

        summary = _inventory_summary(inventory)
        if targets:
            max_workers = max(1, min(len(targets), 8))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                results = list(pool.map(_query_single_switch, targets))
        else:
            results = []

        unifi_cards = self._fetch_visible_unifi_cards(inventory) if not switch_filter else []
        unifi_nets = load_unifi_networks(inventory)
        unifi_enabled = bool(isinstance(inventory.get("unifi"), dict) and inventory["unifi"].get("enabled"))
        unifi_online = bool(unifi_enabled and unifi_nets)
        if not switch_filter and unifi_enabled:
            try:
                ucfg = self._build_unifi_config(inventory)
                with UniFiClient(ucfg) as uclient:
                    live_nets = uclient.collect_networks()
                unifi_online = True
                if live_nets:
                    with self._lock:
                        save_unifi_networks(self.inventory_path, live_nets)
                    unifi_nets = live_nets
            except Exception:
                pass

        if not switch_filter:
            discovered_vlans: list[dict[str, str]] = []
            for sw_res in results:
                if sw_res.get("status") != "ok":
                    continue
                for l3 in sw_res.get("l3_vlans", []) or []:
                    vid = str(l3.get("vlan_id") or "").strip()
                    if vid:
                        discovered_vlans.append({"id": vid, "name": str(l3.get("name") or "").strip(), "cidr": ""})
                for bv in sw_res.get("bridge_vlans", []) or []:
                    for vid in expand_vlan_ids(str(bv.get("vlan_ids") or "")):
                        discovered_vlans.append({"id": vid, "name": "", "cidr": ""})
                for port in sw_res.get("ports", []) or []:
                    pvid = str(port.get("pvid") or "").strip()
                    if pvid.isdigit():
                        discovered_vlans.append({"id": pvid, "name": "", "cidr": ""})
            for unet in unifi_nets:
                vid = str(unet.get("vlan_id") or "").strip()
                if vid:
                    discovered_vlans.append(
                        {"id": vid, "name": str(unet.get("name") or "").strip(), "cidr": str(unet.get("cidr") or "").strip()}
                    )
            if discovered_vlans:
                with self._lock:
                    inventory = sync_discovered_vlans_to_catalog(self.inventory_path, discovered_vlans)
                    summary = _inventory_summary(inventory)

        vlan_matrix = build_vlan_matrix(
            results,
            catalog_vlans=summary["vlans"],
            integrations=summary["integrations"],
            unifi_networks=unifi_nets,
            unifi_online=unifi_online,
        )

        return {
            "switches": results + unifi_cards,
            "racks": summary["racks"],
            "vlans": summary["vlans"],
            "unifi_networks": summary["unifi_networks"],
            "mtu_policy": summary["mtu_policy"],
            "external_bgp_peers": summary["external_bgp_peers"],
            "ipam": summary["ipam"],
            "vlan_matrix": vlan_matrix,
            "options": OPTIONS_PAYLOAD,
            "integrations": summary["integrations"],
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    def mutate_switch(
        self,
        switch_name: str,
        action: Callable[[MikroTikClient], Any],
    ) -> dict[str, Any]:
        target = self._get_target(switch_name)
        with MikroTikClient(target) as client:
            action(client)
            fresh_state = client.collect_state()
        return {
            "ok": True,
            "switch_state": {"status": "ok", "error": None, **fresh_state},
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    def deploy_vlans_bulk(
        self,
        switch_names: list[str],
        vlans: list[dict[str, Any]],
        create_l3_iface: bool = True,
        create_bridge_vlan: bool = False,
    ) -> dict[str, Any]:
        if not switch_names:
            raise ConfigError("Select at least one target switch.")
        if not vlans:
            raise ConfigError("Select at least one VLAN to deploy.")

        include_unifi = any(str(s).strip().lower() == "unifi" for s in switch_names)
        mikrotik_names = [s for s in switch_names if str(s).strip().lower() != "unifi"]
        if mikrotik_names and not create_l3_iface and not create_bridge_vlan:
            raise ConfigError("Select at least one VLAN target type to create.")

        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            targets = build_mikrotik_targets(inventory, switch_filters=mikrotik_names) if mikrotik_names else []

        def _deploy_one(target: SwitchTarget) -> dict[str, Any]:
            created = 0
            skipped = 0
            try:
                with MikroTikClient(target) as client:
                    state = client.collect_state()
                    bridge_name = (state.get("bridges") or [{}])[0].get("name") or "bridge"
                    existing_l3_ids = {
                        str(item.get("vlan_id", "")).strip()
                        for item in state.get("l3_vlans", [])
                    }
                    existing_bridge_ids: set[str] = set()
                    for bv in state.get("bridge_vlans", []):
                        existing_bridge_ids.update(expand_vlan_ids(bv.get("vlan_ids", "")))

                    for entry in vlans:
                        vid = str(entry.get("vlan_id", "")).strip()
                        vname = str(entry.get("name", "")).strip() or f"vlan{vid}"
                        if not vid:
                            continue

                        if create_l3_iface:
                            if vid in existing_l3_ids:
                                skipped += 1
                            else:
                                client.save_vlan_interface(
                                    bridge=bridge_name,
                                    vlan_id=vid,
                                    name=vname,
                                )
                                existing_l3_ids.add(vid)
                                created += 1

                        if create_bridge_vlan:
                            if vid in existing_bridge_ids:
                                skipped += 1
                            else:
                                client.save_bridge_vlan(
                                    bridge=bridge_name,
                                    vlan_ids=vid,
                                )
                                existing_bridge_ids.add(vid)
                                created += 1

                return {
                    "switch": target.name,
                    "status": "ok",
                    "created": created,
                    "skipped": skipped,
                    "error": None,
                }
            except Exception as exc:
                return {
                    "switch": target.name,
                    "status": "error",
                    "created": created,
                    "skipped": skipped,
                    "error": str(exc),
                }

        results: list[dict[str, Any]] = []
        if targets:
            max_workers = max(1, min(len(targets), 8))
            with ThreadPoolExecutor(max_workers=max_workers) as pool:
                results.extend(pool.map(_deploy_one, targets))

        if include_unifi:
            u_created = 0
            u_skipped = 0
            try:
                ucfg = self._build_unifi_config(inventory)
                ipam_state = load_ipam_state(inventory)
                blocks_by_vlan = {str(b.get("vlan_id") or ""): b for b in ipam_state["blocks"] if b.get("vlan_id")}
                catalog_by_id = {v["id"]: v for v in load_vlan_catalog(inventory)}
                ranges_by_blk: dict[str, dict[str, Any]] = {}
                for rng in ipam_state["block_reservations"]:
                    if str(rng.get("purpose") or "").lower() == "dhcp":
                        ranges_by_blk.setdefault(rng["block_id"], rng)

                with UniFiClient(ucfg) as uclient:
                    existing_nets = uclient.collect_networks()
                    existing_vids = {str(n.get("vlan_id") or "").strip() for n in existing_nets}
                    for entry in vlans:
                        vid = str(entry.get("vlan_id", "")).strip()
                        vname = str(entry.get("name", "")).strip() or f"VLAN-{vid}"
                        if not vid or vid == "1" or vid in existing_vids:
                            u_skipped += 1
                            continue
                        blk = blocks_by_vlan.get(vid, {})
                        cat = catalog_by_id.get(vid, {})
                        cidr = str(entry.get("cidr") or blk.get("cidr") or cat.get("cidr") or "").strip()
                        gw = str(entry.get("gateway") or blk.get("gateway") or "").strip()
                        dhcp_rng = ranges_by_blk.get(blk.get("id", ""), {})
                        uclient.create_network(
                            name=vname,
                            vlan_id=vid,
                            cidr=cidr,
                            gateway=gw,
                            purpose="auto",
                            dhcp_enabled=bool(dhcp_rng),
                            dhcp_start=str(dhcp_rng.get("start_ip") or ""),
                            dhcp_stop=str(dhcp_rng.get("end_ip") or ""),
                        )
                        existing_vids.add(vid)
                        u_created += 1
                    refreshed_nets = uclient.collect_networks()
                with self._lock:
                    save_unifi_networks(self.inventory_path, refreshed_nets)
                results.append(
                    {"switch": "UniFi", "status": "ok", "created": u_created, "skipped": u_skipped, "error": None}
                )
            except Exception as exc:
                results.append(
                    {"switch": "UniFi", "status": "error", "created": u_created, "skipped": u_skipped, "error": str(exc)}
                )

        return {"ok": not any(r["status"] == "error" for r in results), "results": results}

    def unconfigure_vlans_bulk(
        self,
        switch_names: list[str],
        vlan_ids: list[str],
        remove_l3_iface: bool = True,
        remove_bridge_vlan: bool = True,
        reset_pvid: bool = True,
        remove_from_catalog: bool = False,
    ) -> dict[str, Any]:
        if not switch_names and not remove_from_catalog:
            raise ConfigError("Select at least one target switch.")
        cleaned_vids = [str(v).strip() for v in vlan_ids if str(v).strip()]
        if not cleaned_vids:
            raise ConfigError("Select at least one VLAN to remove.")
        include_unifi = any(str(s).strip().lower() == "unifi" for s in switch_names)
        mikrotik_names = [s for s in switch_names if str(s).strip().lower() != "unifi"]
        if mikrotik_names and not (remove_l3_iface or remove_bridge_vlan or reset_pvid):
            raise ConfigError("Select at least one switch removal option.")

        results: list[dict[str, Any]] = []
        if switch_names:
            with self._lock:
                load_env_file(self.env_path)
                inventory = load_inventory(self.inventory_path)
                targets = build_mikrotik_targets(inventory, switch_filters=mikrotik_names) if mikrotik_names else []

            def _remove_one(target: SwitchTarget) -> dict[str, Any]:
                removed_total = 0
                skipped_total = 0
                try:
                    with MikroTikClient(target) as client:
                        for vid in cleaned_vids:
                            outcome = client.unconfigure_vlan(
                                vlan_id=vid,
                                remove_l3_iface=remove_l3_iface,
                                remove_bridge_vlan=remove_bridge_vlan,
                                reset_pvid=reset_pvid,
                            )
                            count = int(outcome.get("removed", 0))
                            if count > 0:
                                removed_total += count
                            else:
                                skipped_total += 1
                    return {
                        "switch": target.name,
                        "status": "ok",
                        "removed": removed_total,
                        "skipped": skipped_total,
                        "error": None,
                    }
                except Exception as exc:
                    return {
                        "switch": target.name,
                        "status": "error",
                        "removed": removed_total,
                        "skipped": skipped_total,
                        "error": str(exc),
                    }

            if targets:
                max_workers = max(1, min(len(targets), 8))
                with ThreadPoolExecutor(max_workers=max_workers) as pool:
                    results.extend(pool.map(_remove_one, targets))

            if include_unifi:
                u_removed = 0
                u_skipped = 0
                try:
                    ucfg = self._build_unifi_config(inventory)
                    with UniFiClient(ucfg) as uclient:
                        for vid in cleaned_vids:
                            if vid == "1":
                                u_skipped += 1
                                continue
                            outcome = uclient.delete_network(vlan_id=vid)
                            if int(outcome.get("removed", 0)) > 0:
                                u_removed += 1
                            else:
                                u_skipped += 1
                        refreshed_nets = uclient.collect_networks()
                    with self._lock:
                        save_unifi_networks(self.inventory_path, refreshed_nets)
                    results.append(
                        {"switch": "UniFi", "status": "ok", "removed": u_removed, "skipped": u_skipped, "error": None}
                    )
                except Exception as exc:
                    results.append(
                        {"switch": "UniFi", "status": "error", "removed": u_removed, "skipped": u_skipped, "error": str(exc)}
                    )

        all_ok = not any(r["status"] == "error" for r in results)
        if remove_from_catalog and all_ok:
            with self._lock:
                for vid in cleaned_vids:
                    delete_catalog_vlan(self.inventory_path, vid)

        return {"ok": all_ok, "results": results}

    def sync_services_bulk(
        self,
        switch_names: list[str],
        dns_servers: str | None = None,
        allow_remote_requests: bool | None = None,
        ntp_enabled: bool | None = None,
        ntp_servers: str | None = None,
        ntp_mode: str = "unicast",
    ) -> dict[str, Any]:
        if not switch_names:
            raise ConfigError("Select at least one target switch.")
        apply_dns = dns_servers is not None and (dns_servers.strip() != "" or allow_remote_requests is not None)
        apply_ntp = ntp_enabled is not None or (ntp_servers is not None and ntp_servers.strip() != "")
        if not apply_dns and not apply_ntp:
            raise ConfigError("Specify DNS and/or NTP settings to apply.")

        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            targets = build_mikrotik_targets(inventory, switch_filters=switch_names)

        def _sync_one(target: SwitchTarget) -> dict[str, Any]:
            try:
                with MikroTikClient(target) as client:
                    if apply_dns:
                        client.configure_dns(
                            servers=dns_servers or "",
                            allow_remote_requests=allow_remote_requests,
                        )
                    if apply_ntp:
                        client.configure_ntp(
                            enabled=True if ntp_enabled is None else ntp_enabled,
                            servers=ntp_servers or "",
                            mode=ntp_mode or "unicast",
                        )
                return {"switch": target.name, "status": "ok", "error": None}
            except Exception as exc:
                return {"switch": target.name, "status": "error", "error": str(exc)}

        max_workers = max(1, min(len(targets), 8))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            results = list(pool.map(_sync_one, targets))

        return {"ok": not any(r["status"] == "error" for r in results), "results": results}

    def save_external_peer(self, peer: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = save_external_bgp_peer(self.inventory_path, peer)
        return _inventory_summary(inventory)

    def remove_external_peer(self, name: str) -> dict[str, Any]:
        with self._lock:
            inventory = delete_external_bgp_peer(self.inventory_path, name)
        return _inventory_summary(inventory)

    def automesh_ibgp(
        self,
        nodes: list[dict[str, str]],
        local_as: str,
        address_families: str = "ip",
        nexthop_choice: str = "force-self",
    ) -> dict[str, Any]:
        cleaned_nodes = [
            {
                "switch": str(n.get("switch", "")).strip(),
                "bgp_ip": str(n.get("bgp_ip", "")).strip(),
            }
            for n in nodes
            if str(n.get("switch", "")).strip()
        ]
        if len(cleaned_nodes) < 2:
            raise ConfigError("Select at least 2 switches to build an iBGP full mesh.")

        try:
            asn = int(str(local_as).strip())
        except ValueError as exc:
            raise ConfigError("Local AS must be an integer AS number.") from exc
        if not 1 <= asn <= 4294967295:
            raise ConfigError("Local AS must be between 1 and 4294967295.")

        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            targets = build_mikrotik_targets(
                inventory, switch_filters=[n["switch"] for n in cleaned_nodes]
            )

        target_by_name = {t.name: t for t in targets}
        for node in cleaned_nodes:
            if not node["bgp_ip"]:
                node["bgp_ip"] = target_by_name[node["switch"]].host

        ips = [n["bgp_ip"] for n in cleaned_nodes]
        if len(set(ips)) != len(ips):
            raise ConfigError("Each switch in an iBGP mesh must have a unique BGP IP / Router ID.")

        def _mesh_one(node: dict[str, str]) -> dict[str, Any]:
            sw_name = node["switch"]
            my_ip = node["bgp_ip"]
            target = target_by_name[sw_name]
            created = 0
            skipped = 0
            try:
                with MikroTikClient(target) as client:
                    state = client.collect_state()
                    existing_remotes = {
                        str(c.get("remote_address", "")).strip()
                        for c in state.get("bgp", {}).get("connections", [])
                    }
                    for peer_node in cleaned_nodes:
                        if peer_node["switch"] == sw_name:
                            continue
                        peer_ip = peer_node["bgp_ip"]
                        if peer_ip in existing_remotes:
                            skipped += 1
                            continue
                        safe_peer = "".join(
                            ch.lower() if ch.isalnum() else "-" for ch in peer_node["switch"]
                        ).strip("-")
                        client.save_bgp_connection(
                            name=f"ibgp-{safe_peer}",
                            local_as=str(asn),
                            remote_address=peer_ip,
                            remote_as=str(asn),
                            local_role="ibgp",
                            router_id=my_ip,
                            local_address=my_ip,
                            address_families=address_families or "ip",
                            nexthop_choice=nexthop_choice or "force-self",
                            multihop=False,
                            disabled=False,
                        )
                        existing_remotes.add(peer_ip)
                        created += 1
                return {"switch": sw_name, "status": "ok", "created": created, "skipped": skipped, "error": None}
            except Exception as exc:
                return {"switch": sw_name, "status": "error", "created": created, "skipped": skipped, "error": str(exc)}

        max_workers = max(1, min(len(cleaned_nodes), 8))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            results = list(pool.map(_mesh_one, cleaned_nodes))

        return {"ok": not any(r["status"] == "error" for r in results), "results": results}

    def deploy_external_peer(
        self,
        peer_name: str,
        switch_names: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            peers = load_external_bgp_peers(inventory)
            peer = next(
                (p for p in peers if p["name"].lower() == peer_name.strip().lower()),
                None,
            )
            if not peer:
                raise ConfigError(f"External eBGP peer '{peer_name}' not found in inventory.json.")
            chosen_switches = switch_names if switch_names else peer["target_switches"]
            if not chosen_switches:
                raise ConfigError("Select at least one switch to peer with this external target.")
            targets = build_mikrotik_targets(inventory, switch_filters=chosen_switches)

        def _deploy_ext_one(target: SwitchTarget) -> dict[str, Any]:
            created = 0
            skipped = 0
            updated = 0
            l3_gw_res: dict[str, Any] | None = None
            try:
                with MikroTikClient(target) as client:
                    # 1. If peer specifies an L3 transit VLAN + gateway CIDR (e.g. VLAN 92 -> 10.200.92.1/22), ensure it exists with l3-hw-offloading=no
                    peer_vid = str(peer.get("vlan_id") or "").strip()
                    peer_local_addr = str(peer.get("local_address") or "").strip()
                    if peer_vid.isdigit() and "/" in peer_local_addr:
                        l3_gw_res = client.ensure_l3_vlan_gateway(
                            vlan_id=peer_vid,
                            address_cidr=peer_local_addr,
                            name=str(peer.get("vlan_name") or "").strip(),
                            mtu=9218,
                            l3_hw_offloading=False,
                        )

                    state = client.collect_state()
                    existing_by_remote = {
                        str(c.get("remote_address", "")).strip(): c
                        for c in state.get("bgp", {}).get("connections", [])
                    }
                    safe_name = "".join(
                        ch.lower() if ch.isalnum() else "-" for ch in peer["name"]
                    ).strip("-")
                    def_orig = str(peer.get("output_default_originate") or "").strip()
                    if not def_orig and str(peer.get("local_role") or "ebgp").strip().lower() == "ebgp":
                        def_orig = "always"
                    existing_conn = existing_by_remote.get(peer["remote_address"])
                    if existing_conn and existing_conn.get("id"):
                        client.save_bgp_connection(
                            name=str(existing_conn.get("name") or f"ebgp-{safe_name}"),
                            local_as=peer["local_as"],
                            remote_address=peer["remote_address"],
                            remote_as=peer["remote_as"],
                            local_role=peer["local_role"] or "ebgp",
                            router_id=target.host,
                            local_address=peer_local_addr.split("/")[0].strip(),
                            address_families="ip",
                            nexthop_choice="default",
                            multihop=bool(peer["multihop"]),
                            disabled=False,
                            output_default_originate=def_orig,
                            connection_id=str(existing_conn["id"]),
                        )
                        updated += 1
                    elif existing_conn:
                        skipped += 1
                    else:
                        client.save_bgp_connection(
                            name=f"ebgp-{safe_name}",
                            local_as=peer["local_as"],
                            remote_address=peer["remote_address"],
                            remote_as=peer["remote_as"],
                            local_role=peer["local_role"] or "ebgp",
                            router_id=target.host,
                            local_address=peer_local_addr.split("/")[0].strip(),
                            address_families="ip",
                            nexthop_choice="default",
                            multihop=bool(peer["multihop"]),
                            disabled=False,
                            output_default_originate=def_orig,
                        )
                        created += 1
                return {
                    "switch": target.name,
                    "status": "ok",
                    "created": created,
                    "updated": updated,
                    "skipped": skipped,
                    "l3_gateway": l3_gw_res,
                    "error": None,
                }
            except Exception as exc:
                return {"switch": target.name, "status": "error", "created": created, "updated": updated, "skipped": skipped, "error": str(exc)}

        max_workers = max(1, min(len(targets), 8))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            results = list(pool.map(_deploy_ext_one, targets))

        return {"ok": not any(r["status"] == "error" for r in results), "results": results}

    def get_setup_state(self) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {
                "mikrotik": {"defaults": {}, "switches": []},
                "unifi": {},
                "vmware_vcf": {},
            }
            summary = _inventory_summary(inventory)
            mt_defaults = inventory.get("mikrotik", {}).get("defaults", {})
            unifi = inventory.get("unifi", {})
            vcf = inventory.get("vmware_vcf", {})
            dns_srv = load_dns_server_config(inventory)
            vc = vcf.get("vcenter", {}) if isinstance(vcf.get("vcenter"), dict) else {}
            nsx = vcf.get("nsx", {}) if isinstance(vcf.get("nsx"), dict) else {}

            env_keys: list[str] = [
                str(mt_defaults.get("username_env") or "MIKROTIK_USERNAME"),
                str(mt_defaults.get("password_env") or "MIKROTIK_PASSWORD"),
                str(unifi.get("api_key_env") or "UNIFI_API_KEY"),
                str(unifi.get("username_env") or "UNIFI_USERNAME"),
                str(unifi.get("password_env") or "UNIFI_PASSWORD"),
                str(vc.get("username_env") or "VCENTER_USERNAME"),
                str(vc.get("password_env") or "VCENTER_PASSWORD"),
                str(nsx.get("username_env") or "NSX_USERNAME"),
                str(nsx.get("password_env") or "NSX_PASSWORD"),
                dns_srv["username_env"],
                dns_srv["password_env"],
                dns_srv["api_key_env"],
                "VCENTER_MGMT_USERNAME",
                "VCENTER_MGMT_PASSWORD",
                "VCENTER_WLD_USERNAME",
                "VCENTER_WLD_PASSWORD",
                "ESXI_ROOT_USERNAME",
                "ESXI_ROOT_PASSWORD",
                "SDDC_MANAGER_USERNAME",
                "SDDC_MANAGER_PASSWORD",
                "VCF_INSTALLER_USERNAME",
                "VCF_INSTALLER_PASSWORD",
            ]
            for sw in summary["switches"]:
                if sw.get("username_env"):
                    env_keys.append(sw["username_env"])
                if sw.get("password_env"):
                    env_keys.append(sw["password_env"])
            unique_env_keys = list(dict.fromkeys(env_keys))
            env_status = get_env_status(self.env_path, unique_env_keys)
            env_usernames = {
                k: str(os.environ.get(k) or "").strip()
                for k in unique_env_keys
                if k.endswith("_USERNAME")
            }

        return {
            "switches": summary["switches"],
            "unifi_devices": summary["unifi_devices"],
            "racks": summary["racks"],
            "env_usernames": env_usernames,
            "defaults": {
                "username_env": str(mt_defaults.get("username_env") or "MIKROTIK_USERNAME"),
                "password_env": str(mt_defaults.get("password_env") or "MIKROTIK_PASSWORD"),
                "use_https": bool(mt_defaults.get("use_https", True)),
                "verify_ssl": bool(mt_defaults.get("verify_ssl", False)),
                "timeout": float(mt_defaults.get("timeout", 5)),
            },
            "unifi": {
                "enabled": bool(unifi.get("enabled", False)),
                "host": str(unifi.get("host", "")),
                "site": str(unifi.get("site", "default") or "default"),
                "api_key_env": str(unifi.get("api_key_env") or "UNIFI_API_KEY"),
                "username_env": str(unifi.get("username_env") or "UNIFI_USERNAME"),
                "password_env": str(unifi.get("password_env") or "UNIFI_PASSWORD"),
                "verify_ssl": bool(unifi.get("verify_ssl", False)),
            },
            "vmware_vcf": {
                "enabled": bool(vcf.get("enabled", False)),
                "vcenter": {
                    "host": str(vc.get("host", "")),
                    "username_env": str(vc.get("username_env") or "VCENTER_USERNAME"),
                    "password_env": str(vc.get("password_env") or "VCENTER_PASSWORD"),
                    "verify_ssl": bool(vc.get("verify_ssl", False)),
                },
                "nsx": {
                    "host": str(nsx.get("host", "")),
                    "username_env": str(nsx.get("username_env") or "NSX_USERNAME"),
                    "password_env": str(nsx.get("password_env") or "NSX_PASSWORD"),
                    "verify_ssl": bool(nsx.get("verify_ssl", False)),
                },
            },
            "dns_server": dns_srv,
            "env_status": env_status,
        }

    def save_switch_entry(
        self,
        switch_data: dict[str, Any],
        original_name: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            save_mikrotik_switch(self.inventory_path, switch_data, original_name=original_name)
        return self.get_setup_state()

    def remove_switch_entry(self, switch_name: str) -> dict[str, Any]:
        with self._lock:
            delete_mikrotik_switch(self.inventory_path, switch_name)
        return self.get_setup_state()

    def set_mikrotik_visibility(self, switch_name: str, visible: bool) -> dict[str, Any]:
        with self._lock:
            set_switch_visibility(self.inventory_path, switch_name, visible)
        return self.get_setup_state()

    def discover_unifi_devices(self, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = (
                load_inventory(self.inventory_path)
                if self.inventory_path.is_file()
                else {"mikrotik": {"defaults": {}, "switches": []}, "unifi": {}}
            )
            cfg = self._build_unifi_config(inventory, overrides=overrides)

        with UniFiClient(cfg) as client:
            discovered = client.collect_devices()

        with self._lock:
            merge_discovered_unifi_devices(self.inventory_path, discovered)
        state = self.get_setup_state()
        state["discovered_count"] = len(discovered)
        return state

    def save_unifi_device_entry(
        self,
        device_data: dict[str, Any],
        original_id: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            save_unifi_device(self.inventory_path, device_data, original_id=original_id)
        return self.get_setup_state()

    def toggle_unifi_device_visibility(self, device_id: str, visible: bool) -> dict[str, Any]:
        with self._lock:
            set_unifi_device_visibility(self.inventory_path, device_id, visible)
        return self.get_setup_state()

    def bulk_unifi_visibility(self, mode: str) -> dict[str, Any]:
        with self._lock:
            set_unifi_bulk_visibility(self.inventory_path, mode)
        return self.get_setup_state()

    def set_unifi_rack(self, device_id: str, rack: str) -> dict[str, Any]:
        with self._lock:
            inventory = update_unifi_device_rack(self.inventory_path, device_id, rack)
        return _inventory_summary(inventory)

    def remove_unifi_device_entry(self, device_id: str) -> dict[str, Any]:
        with self._lock:
            delete_unifi_device(self.inventory_path, device_id)
        return self.get_setup_state()

    def update_env_entries(self, updates: dict[str, str]) -> dict[str, Any]:
        with self._lock:
            updated_keys = upsert_env_vars(self.env_path, updates)
        state = self.get_setup_state()
        state["updated_keys"] = updated_keys
        return state

    def update_environments(
        self,
        unifi_data: dict[str, Any] | None = None,
        vcf_data: dict[str, Any] | None = None,
        dns_server_data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            save_environment_config(
                self.inventory_path,
                unifi_data=unifi_data,
                vcf_data=vcf_data,
                dns_server_data=dns_server_data,
            )
        return self.get_setup_state()

    def _build_dns_config(
        self,
        overrides: dict[str, Any] | None = None,
        require_enabled: bool = False,
    ) -> DnsServerConfig:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            saved = load_dns_server_config(inventory)

        ov = overrides or {}
        if require_enabled and not saved.get("enabled"):
            raise ConfigError("Remote DNS server integration is disabled. Enable it in Setup first.")

        provider = str(ov.get("provider") or saved["provider"] or "active_directory").strip().lower()
        host = str(ov.get("host") if "host" in ov else saved["host"]).strip()
        if not host:
            raise ConfigError("DNS server host / Domain Controller IP is required.")

        port_raw = str(ov.get("port") if "port" in ov else (saved["port"] or "")).strip()
        port = int(port_raw) if port_raw.isdigit() else None
        zone = str(ov.get("zone") if "zone" in ov else saved["zone"]).strip()

        user_env = str(ov.get("username_env") or saved["username_env"] or "DNS_USERNAME").strip()
        pass_env = str(ov.get("password_env") or saved["password_env"] or "DNS_PASSWORD").strip()
        api_env = str(ov.get("api_key_env") or saved["api_key_env"] or "DNS_API_KEY").strip()

        username = str(ov.get("username") or os.environ.get(user_env, "")).strip()
        password = str(ov.get("password") or os.environ.get(pass_env, ""))
        api_key = str(ov.get("api_key") or os.environ.get(api_env, "")).strip()

        if provider != "active_directory" and not api_key and not (username and password):
            raise ConfigError(
                f"Credentials not found in '{user_env}'/'{pass_env}' or '{api_env}'. Save credentials in Setup first."
            )

        return DnsServerConfig(
            host=host,
            provider=provider,
            port=port,
            zone=zone,
            username=username,
            password=password,
            api_key=api_key,
            tsig_key_name=str(ov.get("tsig_key_name") or saved.get("tsig_key_name") or "").strip(),
            use_https=bool(ov.get("use_https", saved.get("use_https", False))),
            verify_ssl=bool(ov.get("verify_ssl", saved.get("verify_ssl", False))),
        )

    def test_dns_connection(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = self._build_dns_config(overrides=payload, require_enabled=False)
        with DnsServerClient(cfg) as client:
            zones = client.list_zones()
        return {"ok": True, "provider": cfg.provider, "zones": zones}

    def get_dns_zones(self) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        with DnsServerClient(cfg) as client:
            zones = client.list_zones()

        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            ipam = load_ipam_state(inventory)

        rev_blocks_by_zone: dict[str, dict[str, Any]] = {}
        block_networks: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, dict[str, Any]]] = []
        for blk in ipam["blocks"]:
            rz = str(blk.get("reverse_zone") or "").strip().lower()
            if rz:
                rev_blocks_by_zone[rz] = blk
            auto_rz = compute_reverse_zone_for_cidr(blk["cidr"]).lower()
            rev_blocks_by_zone.setdefault(auto_rz, blk)
            try:
                block_networks.append((ipaddress.ip_network(blk["cidr"], strict=False), blk))
            except ValueError:
                pass

        ignored_zones = set(load_ignored_dns_zones(inventory))
        non_alloc_zones = set(RFC6303_NON_ALLOCATABLE_ZONES)
        private_empty_zones = set(RFC6303_PRIVATE_EMPTY_ZONES)

        annotated: list[dict[str, Any]] = []
        for z in zones:
            zname = str(z.get("name") or "").strip().rstrip(".")
            zlower = zname.lower()
            is_rev = bool(z.get("is_reverse")) or zlower.endswith(".arpa")
            matched_blk = rev_blocks_by_zone.get(zlower) if is_rev else None
            if is_rev and matched_blk is None:
                rev_cidr = cidr_from_reverse_zone(zlower)
                if rev_cidr:
                    try:
                        rev_net = ipaddress.ip_network(rev_cidr, strict=False)
                        enclosing = [
                            (bnet.prefixlen, blk)
                            for bnet, blk in block_networks
                            if bnet.version == rev_net.version and rev_net.subnet_of(bnet)
                        ]
                        if enclosing:
                            enclosing.sort(key=lambda pair: pair[0], reverse=True)
                            matched_blk = enclosing[0][1]
                    except ValueError:
                        pass
            is_ignored = zlower in ignored_zones and not (zlower in private_empty_zones and matched_blk)
            is_non_alloc = is_ignored and zlower in non_alloc_zones
            is_private_empty = is_ignored and zlower in private_empty_zones and not matched_blk
            is_special_ignored = is_non_alloc or is_private_empty
            annotated.append(
                {
                    **z,
                    "has_cidr": True if not is_rev else bool(matched_blk),
                    "matched_cidr": matched_blk["cidr"] if matched_blk else "",
                    "matched_block_id": matched_blk["id"] if matched_blk else "",
                    "ignored": is_ignored,
                    "is_special_ignored": is_special_ignored,
                    "ignore_reason": (
                        "RFC 6303 non-allocatable reverse zone"
                        if is_non_alloc
                        else (
                            "RFC 6303 default empty zone"
                            if is_private_empty
                            else ("Ignored for IPAM/DNS reconciliation" if is_ignored else "")
                        )
                    ),
                }
            )

        return {
            "ok": True,
            "provider": cfg.provider,
            "default_zone": cfg.zone,
            "record_types": list(SUPPORTED_RECORD_TYPES),
            "zones": annotated,
        }

    def get_dns_records(self, zone: str) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        target_zone = zone.strip() or cfg.zone
        if not target_zone:
            raise ConfigError("Select or specify a DNS zone.")
        with DnsServerClient(cfg) as client:
            records = client.list_records(target_zone)
        return {"ok": True, "zone": target_zone, "records": records}

    def create_dns_record(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        zone = str(payload.get("zone") or cfg.zone).strip()
        if not zone:
            raise ConfigError("DNS zone is required.")
        ttl_raw = str(payload.get("ttl") or "3600").strip()
        ttl = int(ttl_raw) if ttl_raw.isdigit() else 3600
        with DnsServerClient(cfg) as client:
            result = client.add_record(
                zone=zone,
                name=str(payload.get("name") or "").strip(),
                record_type=str(payload.get("type") or "A").strip(),
                value=str(payload.get("value") or "").strip(),
                ttl=ttl,
                create_ptr=bool(_as_bool(payload.get("create_ptr"))),
            )
        return result

    def remove_dns_record(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        zone = str(payload.get("zone") or cfg.zone).strip()
        if not zone:
            raise ConfigError("DNS zone is required.")
        with DnsServerClient(cfg) as client:
            return client.delete_record(
                zone=zone,
                name=str(payload.get("name") or "").strip(),
                record_type=str(payload.get("type") or "").strip(),
                value=str(payload.get("value") or "").strip(),
            )

    def edit_dns_record(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        zone = str(payload.get("zone") or cfg.zone).strip()
        if not zone:
            raise ConfigError("DNS zone is required.")
        ttl_raw = str(payload.get("ttl") or "3600").strip()
        ttl = int(ttl_raw) if ttl_raw.isdigit() else 3600
        with DnsServerClient(cfg) as client:
            return client.edit_record(
                zone=zone,
                old_name=str(payload.get("old_name") or "").strip(),
                old_type=str(payload.get("old_type") or "").strip(),
                old_value=str(payload.get("old_value") or "").strip(),
                new_name=str(payload.get("name") or "").strip(),
                new_type=str(payload.get("type") or "A").strip(),
                new_value=str(payload.get("value") or "").strip(),
                ttl=ttl,
            )

    def create_dns_zone(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        with DnsServerClient(cfg) as client:
            return client.create_zone(
                zone_name=str(payload.get("zone") or "").strip(),
                network_id=str(payload.get("network_id") or "").strip(),
            )

    def set_default_dns_zone(self, zone: str) -> dict[str, Any]:
        clean_zone = str(zone or "").strip().rstrip(".")
        with self._lock:
            inventory = load_inventory(self.inventory_path)
            dns_cfg = inventory.setdefault("dns_server", {})
            if not isinstance(dns_cfg, dict):
                dns_cfg = {}
                inventory["dns_server"] = dns_cfg
            dns_cfg["zone"] = clean_zone
            self.inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
        return {"ok": True, "default_zone": clean_zone}

    def get_ipam(self) -> dict[str, Any]:
        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            return {"ipam": load_ipam_state(inventory)}

    def save_ipam_block_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = save_ipam_block(self.inventory_path, payload)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def remove_ipam_block_entry(self, block_id: str) -> dict[str, Any]:
        with self._lock:
            inventory = delete_ipam_block(self.inventory_path, block_id)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def save_ipam_range_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = save_ipam_range(self.inventory_path, payload)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def remove_ipam_range_entry(self, range_id: str) -> dict[str, Any]:
        with self._lock:
            inventory = delete_ipam_range(self.inventory_path, range_id)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def set_dns_zone_ignored_entry(self, zone: str, ignored: bool) -> dict[str, Any]:
        with self._lock:
            inventory = set_ignored_dns_zone(self.inventory_path, zone, ignored)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def associate_dns_zone_with_block(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = associate_zone_with_ipam_block(
                self.inventory_path,
                block_id=str(payload.get("block_id") or "").strip(),
                zone_name=str(payload.get("zone") or "").strip(),
                zone_type=str(payload.get("zone_type") or "auto").strip(),
            )
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def save_ipam_reservation_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            inventory = save_ipam_reservation(self.inventory_path, payload)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def remove_ipam_reservation_entry(self, res_id: str) -> dict[str, Any]:
        with self._lock:
            inventory = delete_ipam_reservation(self.inventory_path, res_id)
        return {"ok": True, "ipam": load_ipam_state(inventory)}

    def sync_ipam_reservations_to_dns(self, payload: dict[str, Any]) -> dict[str, Any]:
        cfg = self._build_dns_config(require_enabled=True)
        res_id = str(payload.get("reservation_id") or "").strip()
        block_id = str(payload.get("block_id") or "").strip()
        create_ptr_override = _as_bool(payload.get("create_ptr"))

        with self._lock:
            inventory = load_inventory(self.inventory_path)
            ipam = load_ipam_state(inventory)

        blocks_by_id = {b["id"]: b for b in ipam["blocks"]}
        targets = ipam["reservations"]
        if res_id:
            targets = [r for r in targets if r["id"] == res_id]
        elif block_id:
            targets = [r for r in targets if r["block_id"] == block_id]

        if not targets:
            raise ConfigError("No matching IPAM reservations found to sync to DNS.")

        synced: list[dict[str, Any]] = []
        errors: list[str] = []
        with DnsServerClient(cfg) as client:
            for item in targets:
                blk = blocks_by_id.get(item["block_id"], {})
                fwd_zone = str(item.get("dns_zone") or blk.get("dns_zone") or cfg.zone).strip()
                if not fwd_zone:
                    errors.append(f"{item['ip']}: Missing forward DNS zone.")
                    continue
                ip_val = item["ip"]
                rtype = "AAAA" if ":" in ip_val else "A"
                do_ptr = item.get("create_ptr", True) if create_ptr_override is None else create_ptr_override
                try:
                    client.add_record(
                        zone=fwd_zone,
                        name=item["hostname"],
                        record_type=rtype,
                        value=ip_val,
                        ttl=3600,
                        create_ptr=False,
                    )
                    ptr_info = ""
                    if do_ptr:
                        rev_zone, ptr_host = compute_ptr_for_ip(ip_val, blk.get("reverse_zone", ""))
                        fqdn_target = f"{item['hostname'].rstrip('.')}.{fwd_zone.rstrip('.')}."
                        client.add_record(
                            zone=rev_zone,
                            name=ptr_host,
                            record_type="PTR",
                            value=fqdn_target,
                            ttl=3600,
                        )
                        ptr_info = f" + PTR ({ptr_host}.{rev_zone})"
                    synced.append({"ip": ip_val, "fqdn": f"{item['hostname']}.{fwd_zone}", "ptr": ptr_info})
                except Exception as exc:
                    errors.append(f"{item['hostname']}.{fwd_zone} ({ip_val}): {exc}")

        return {
            "ok": not errors,
            "synced_count": len(synced),
            "synced": synced,
            "errors": errors,
        }

    def populate_ipam_from_dns(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Query both forward and reverse DNS zones and populate IPAM reservations for matching CIDRs."""
        cfg = self._build_dns_config(require_enabled=True)
        target_block_id = str(payload.get("block_id") or "").strip()

        with self._lock:
            inventory = load_inventory(self.inventory_path)
            ipam = load_ipam_state(inventory)

        blocks = [
            b for b in ipam["blocks"] if not target_block_id or b["id"] == target_block_id
        ]
        if not blocks:
            raise ConfigError("Add an IPAM block with a CIDR range first before populating from DNS.")

        block_nets = {
            b["id"]: ipaddress.ip_network(b["cidr"], strict=False)
            for b in blocks
        }
        existing_ips = {r["ip"] for r in ipam["reservations"]}

        added_items: list[dict[str, Any]] = []
        skipped = 0
        zone_cache: dict[str, list[dict[str, Any]]] = {}

        matched_block_rev_zones = {
            str(b.get("reverse_zone") or "").strip().rstrip(".").lower()
            for b in blocks
            if b.get("reverse_zone")
        } | {compute_reverse_zone_for_cidr(b["cidr"]).lower() for b in blocks}
        private_empty_zones = set(RFC6303_PRIVATE_EMPTY_ZONES)
        ignored_zones = {
            z
            for z in load_ignored_dns_zones(inventory)
            if not (z in private_empty_zones and z in matched_block_rev_zones)
        }
        with DnsServerClient(cfg) as client:
            all_zones = client.list_zones()
            fwd_zones = [
                z["name"]
                for z in all_zones
                if str(z.get("name") or "").strip().rstrip(".").lower() not in ignored_zones
                and not z.get("is_reverse")
                and not str(z.get("name") or "").lower().endswith(".arpa")
                and not str(z.get("name") or "").lower().startswith(("_msdcs.", "domaindnszones.", "forestdnszones."))
            ]
            rev_zones = [
                z["name"]
                for z in all_zones
                if str(z.get("name") or "").strip().rstrip(".").lower() not in ignored_zones
                and (z.get("is_reverse") or str(z.get("name") or "").lower().endswith(".arpa"))
            ]

            def _get_recs(zname: str) -> list[dict[str, Any]]:
                if zname not in zone_cache:
                    try:
                        zone_cache[zname] = client.list_records(zname)
                    except DnsApiError:
                        zone_cache[zname] = []
                return zone_cache[zname]

            # Collect candidates per IP: {ip_str: {"block_id", "hostname", "dns_zone", "source"}}
            candidates: dict[str, dict[str, str]] = {}
            discovered_fwd_zone_by_block: dict[str, str] = {}

            # 1. Scan forward zones for A / AAAA records inside target block CIDRs
            for blk in blocks:
                blk_net = block_nets[blk["id"]]
                preferred_fwd = [blk["dns_zone"]] if blk.get("dns_zone") else ([cfg.zone] if cfg.zone else [])
                scan_fwd = [z for z in preferred_fwd if z in fwd_zones] or fwd_zones
                for fz in scan_fwd:
                    for rec in _get_recs(fz):
                        rtype = str(rec.get("type") or "").upper()
                        if rtype not in ("A", "AAAA"):
                            continue
                        rname = str(rec.get("name") or "").strip()
                        if not rname or rname == "@":
                            continue
                        val = str(rec.get("value") or "").strip()
                        try:
                            ip_obj = ipaddress.ip_address(val)
                        except ValueError:
                            continue
                        if ip_obj.version == blk_net.version and ip_obj in blk_net:
                            discovered_fwd_zone_by_block.setdefault(blk["id"], fz)
                            candidates.setdefault(
                                str(ip_obj),
                                {
                                    "block_id": blk["id"],
                                    "ip": str(ip_obj),
                                    "hostname": rname,
                                    "dns_zone": fz,
                                    "source": f"DNS {rtype} ({fz})",
                                },
                            )

            # 2. Scan reverse lookup zones for PTR records mapped into target block CIDRs
            for rz in rev_zones:
                for rec in _get_recs(rz):
                    if str(rec.get("type") or "").upper() != "PTR":
                        continue
                    ip_str = ip_from_ptr(rz, str(rec.get("name") or ""))
                    if not ip_str:
                        continue
                    try:
                        ip_obj = ipaddress.ip_address(ip_str)
                    except ValueError:
                        continue
                    matched_blk = next(
                        (
                            b
                            for b in blocks
                            if ip_obj.version == block_nets[b["id"]].version and ip_obj in block_nets[b["id"]]
                        ),
                        None,
                    )
                    if not matched_blk:
                        continue
                    ptr_fqdn = str(rec.get("value") or "").strip().rstrip(".")
                    if not ptr_fqdn:
                        continue
                    blk_zone = str(matched_blk.get("dns_zone") or cfg.zone or "").strip().rstrip(".")
                    if blk_zone and ptr_fqdn.lower().endswith(f".{blk_zone.lower()}"):
                        host_only = ptr_fqdn[: -(len(blk_zone) + 1)]
                        z_name = blk_zone
                    elif "." in ptr_fqdn:
                        host_only, z_name = ptr_fqdn.split(".", 1)
                    else:
                        host_only, z_name = ptr_fqdn, blk_zone

                    if z_name:
                        discovered_fwd_zone_by_block.setdefault(matched_blk["id"], z_name)
                    if str(ip_obj) not in candidates:
                        candidates[str(ip_obj)] = {
                            "block_id": matched_blk["id"],
                            "ip": str(ip_obj),
                            "hostname": host_only,
                            "dns_zone": z_name,
                            "source": f"Reverse PTR ({rz})",
                        }

        with self._lock:
            for ip_str, cand in candidates.items():
                if ip_str in existing_ips:
                    skipped += 1
                    continue
                try:
                    save_ipam_reservation(
                        self.inventory_path,
                        {
                            "block_id": cand["block_id"],
                            "ip": cand["ip"],
                            "hostname": cand["hostname"],
                            "dns_zone": cand["dns_zone"],
                            "create_ptr": True,
                            "notes": f"Imported from {cand['source']}",
                        },
                    )
                    existing_ips.add(ip_str)
                    added_items.append(cand)
                except ConfigError:
                    skipped += 1

            latest_inv = load_inventory(self.inventory_path)
            if discovered_fwd_zone_by_block:
                ipam_raw = latest_inv.setdefault("ipam", {})
                raw_blocks = ipam_raw.get("blocks") if isinstance(ipam_raw.get("blocks"), list) else []
                blocks_updated = False
                for raw_blk in raw_blocks:
                    if not isinstance(raw_blk, dict):
                        continue
                    bid = str(raw_blk.get("id") or "").strip()
                    if bid in discovered_fwd_zone_by_block and not str(raw_blk.get("dns_zone") or "").strip():
                        raw_blk["dns_zone"] = discovered_fwd_zone_by_block[bid]
                        blocks_updated = True
                if blocks_updated:
                    self.inventory_path.write_text(json.dumps(latest_inv, indent=2) + "\n", encoding="utf-8")
            latest_ipam = load_ipam_state(latest_inv)

        return {
            "ok": True,
            "added_count": len(added_items),
            "skipped_count": skipped,
            "ipam": latest_ipam,
        }

    def check_ipam_dns_status(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Check live Forward (A/AAAA) and Reverse (PTR) DNS status for selected IPAM reservations."""
        cfg = self._build_dns_config(require_enabled=True)
        raw_ids = payload.get("reservation_ids")
        target_ids = {str(x).strip() for x in raw_ids if str(x).strip()} if isinstance(raw_ids, list) else set()
        target_block_id = str(payload.get("block_id") or "").strip()

        with self._lock:
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            ipam = load_ipam_state(inventory)

        blocks_by_id = {b["id"]: b for b in ipam["blocks"]}
        targets = []
        for res in ipam["reservations"]:
            if target_ids and res["id"] not in target_ids:
                continue
            if not target_ids and target_block_id and res["block_id"] != target_block_id:
                continue
            targets.append(res)

        if not targets:
            raise ConfigError("Select at least one IPAM reservation to check DNS status.")

        zone_cache: dict[str, list[dict[str, Any]]] = {}
        results: dict[str, dict[str, Any]] = {}

        with DnsServerClient(cfg) as client:
            all_zones = client.list_zones()
            available_zones = {
                str(z.get("name") or "").strip().rstrip(".").lower(): str(z.get("name") or "").strip().rstrip(".")
                for z in all_zones
                if str(z.get("name") or "").strip()
            }

            def _get_recs(zname: str) -> list[dict[str, Any]]:
                key = str(zname or "").strip().rstrip(".").lower()
                if not key:
                    return []
                actual = available_zones.get(key, zname.strip().rstrip("."))
                if key not in zone_cache:
                    try:
                        zone_cache[key] = client.list_records(actual)
                    except DnsApiError:
                        zone_cache[key] = []
                return zone_cache[key]

            for res in targets:
                blk = blocks_by_id.get(res["block_id"], {})
                ip_str = str(res.get("ip") or "").strip()
                hostname = str(res.get("hostname") or "").strip()
                fwd_zone = str(res.get("dns_zone") or blk.get("dns_zone") or cfg.zone or "").strip().rstrip(".")
                expected_fqdn = f"{hostname}.{fwd_zone}" if (fwd_zone and hostname) else hostname

                # 1. Forward DNS check (A / AAAA)
                fwd_status = "no_zone"
                fwd_detail = "No forward zone configured"
                if fwd_zone:
                    recs = _get_recs(fwd_zone)
                    by_name = [
                        r
                        for r in recs
                        if str(r.get("type") or "").upper() in ("A", "AAAA")
                        and str(r.get("name") or "").strip().lower() == hostname.lower()
                    ]
                    by_ip = [
                        r
                        for r in recs
                        if str(r.get("type") or "").upper() in ("A", "AAAA")
                        and str(r.get("value") or "").strip() == ip_str
                    ]
                    if any(str(r.get("value") or "").strip() == ip_str for r in by_name):
                        fwd_status = "match"
                        fwd_detail = f"{expected_fqdn} -> {ip_str}"
                    elif by_name:
                        actual_ips = ", ".join(str(r.get("value") or "").strip() for r in by_name)
                        fwd_status = "mismatch"
                        fwd_detail = f"{hostname} points to {actual_ips}"
                    elif by_ip:
                        actual_names = ", ".join(str(r.get("name") or "").strip() for r in by_ip)
                        fwd_status = "mismatch"
                        fwd_detail = f"{ip_str} is mapped to {actual_names}"
                    else:
                        fwd_status = "missing"
                        fwd_detail = f"Not found in {fwd_zone}"

                # 2. Reverse DNS check (PTR) — check both /24 auto zone and block reverse_zone
                rev_candidates: list[tuple[str, str]] = []
                try:
                    auto_rz, auto_host = compute_ptr_for_ip(ip_str, "")
                    rev_candidates.append((auto_rz, auto_host))
                    blk_rz_cfg = str(blk.get("reverse_zone") or "").strip().rstrip(".")
                    if blk_rz_cfg and blk_rz_cfg.lower() != auto_rz.lower():
                        blk_rz, blk_host = compute_ptr_for_ip(ip_str, blk_rz_cfg)
                        rev_candidates.append((blk_rz, blk_host))
                except ValueError:
                    pass

                # Prefer zones that actually exist on the DNS server
                rev_candidates.sort(key=lambda pair: (0 if pair[0].lower() in available_zones else 1))

                rev_status = "missing"
                rev_detail = "No PTR record found"
                matched_rev_zone = rev_candidates[0][0] if rev_candidates else ""
                for rz, ptr_host in rev_candidates:
                    if rz.lower() not in available_zones and len(rev_candidates) > 1:
                        continue
                    recs = _get_recs(rz)
                    ptr_recs = [
                        r
                        for r in recs
                        if str(r.get("type") or "").upper() == "PTR"
                        and str(r.get("name") or "").strip().rstrip(".").lower() == ptr_host.lower()
                    ]
                    if ptr_recs:
                        matched_rev_zone = rz
                        targets_found = [str(r.get("value") or "").strip().rstrip(".") for r in ptr_recs]
                        if any(
                            t.lower() == expected_fqdn.lower() or t.lower() == hostname.lower()
                            for t in targets_found
                        ):
                            rev_status = "match"
                            rev_detail = f"{ptr_host}.{rz} -> {targets_found[0]}"
                        else:
                            rev_status = "mismatch"
                            rev_detail = f"PTR points to {', '.join(targets_found)}"
                        break

                results[res["id"]] = {
                    "forward_status": fwd_status,
                    "forward_detail": fwd_detail,
                    "reverse_status": rev_status,
                    "reverse_detail": rev_detail,
                    "reverse_zone": matched_rev_zone,
                }

        return {
            "ok": True,
            "checked_count": len(results),
            "results": results,
        }

    def discover_unifi_networks(self, overrides: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            cfg = self._build_unifi_config(inventory, overrides=overrides)

        with UniFiClient(cfg) as client:
            networks = client.collect_networks()

        with self._lock:
            save_unifi_networks(self.inventory_path, networks)
            discovered = [
                {
                    "id": str(n.get("vlan_id") or "").strip(),
                    "name": str(n.get("name") or "").strip(),
                    "cidr": str(n.get("cidr") or "").strip(),
                }
                for n in networks
                if str(n.get("vlan_id") or "").strip()
            ]
            latest_inv = sync_discovered_vlans_to_catalog(self.inventory_path, discovered)
            summary = _inventory_summary(latest_inv)
        return {
            "ok": True,
            "discovered_count": len(networks),
            "unifi_networks": summary["unifi_networks"],
            "vlans": summary["vlans"],
            "ipam": summary["ipam"],
        }

    def create_unifi_vlan_network(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Create a VLAN network on UniFi (L3 Corporate/Gateway or L2 VLAN-Only) and sync inventory.json."""
        vid = str(payload.get("vlan_id") or "").strip()
        name = str(payload.get("name") or "").strip() or f"VLAN-{vid}"
        purpose = str(payload.get("purpose") or "auto").strip().lower()
        cidr = str(payload.get("cidr") or "").strip()
        gateway = str(payload.get("gateway") or "").strip()
        dhcp_enabled = bool(_as_bool(payload.get("dhcp_enabled")))
        dhcp_start = str(payload.get("dhcp_start") or "").strip()
        dhcp_stop = str(payload.get("dhcp_stop") or "").strip()
        save_to_inv = _as_bool(payload.get("save_to_inventory"))
        if save_to_inv is None:
            save_to_inv = True

        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            ucfg = self._build_unifi_config(inventory)
            ipam_state = load_ipam_state(inventory)
            blk = next((b for b in ipam_state["blocks"] if str(b.get("vlan_id") or "") == vid), None)
            cat = next((v for v in load_vlan_catalog(inventory) if v["id"] == vid), None)
            if not cidr and purpose != "vlan-only":
                cidr = str((blk or {}).get("cidr") or (cat or {}).get("cidr") or "").strip()
            if not gateway and blk:
                gateway = str(blk.get("gateway") or "").strip()

        with UniFiClient(ucfg) as client:
            client.create_network(
                name=name,
                vlan_id=vid,
                cidr=cidr,
                gateway=gateway,
                purpose=purpose,
                dhcp_enabled=dhcp_enabled,
                dhcp_start=dhcp_start,
                dhcp_stop=dhcp_stop,
            )
            networks = client.collect_networks()

        with self._lock:
            save_unifi_networks(self.inventory_path, networks)
            if save_to_inv:
                save_catalog_vlan(
                    self.inventory_path,
                    vlan_id=vid,
                    name=name,
                    cidr=cidr if cidr else None,
                    sync_ipam=bool(cidr),
                )
                if cidr and gateway:
                    inv_now = load_inventory(self.inventory_path)
                    ipam_now = load_ipam_state(inv_now)
                    matched_blk = next((b for b in ipam_now["blocks"] if str(b.get("vlan_id") or "") == vid), None)
                    if matched_blk and not matched_blk.get("gateway"):
                        save_ipam_block(
                            self.inventory_path,
                            {**matched_blk, "gateway": gateway},
                        )
            inventory = load_inventory(self.inventory_path)
            summary = _inventory_summary(inventory)

        return {
            "ok": True,
            "unifi_networks": summary["unifi_networks"],
            "vlans": summary["vlans"],
            "ipam": summary["ipam"],
        }

    def delete_unifi_vlan_network(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Delete a VLAN network from UniFi and refresh cached UniFi networks in inventory.json."""
        vid = str(payload.get("vlan_id") or "").strip()
        net_id = str(payload.get("network_id") or "").strip()
        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path)
            ucfg = self._build_unifi_config(inventory)

        with UniFiClient(ucfg) as client:
            client.delete_network(vlan_id=vid, network_id=net_id)
            networks = client.collect_networks()

        with self._lock:
            save_unifi_networks(self.inventory_path, networks)
            inventory = load_inventory(self.inventory_path)
            summary = _inventory_summary(inventory)

        return {
            "ok": True,
            "unifi_networks": summary["unifi_networks"],
        }

    def reconcile_vlan_entry(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Update a VLAN catalog entry + CIDR and optionally create/link its IPAM block & DHCP pool."""
        vlan_id = str(payload.get("vlan_id") or "").strip()
        name = str(payload.get("name") or "").strip()
        cidr = str(payload.get("cidr") or "").strip()
        sync_ipam = bool(_as_bool(payload.get("sync_ipam")))
        gateway = str(payload.get("gateway") or "").strip()
        dns_zone = str(payload.get("dns_zone") or "").strip()
        dhcp_start = str(payload.get("dhcp_start") or "").strip()
        dhcp_stop = str(payload.get("dhcp_stop") or "").strip()

        with self._lock:
            inv = save_catalog_vlan(
                self.inventory_path,
                vlan_id=vlan_id,
                name=name,
                cidr=cidr,
                sync_ipam=sync_ipam and not (gateway or dns_zone),
            )
            if sync_ipam and cidr:
                ipam_now = load_ipam_state(inv)
                existing_blk = next(
                    (b for b in ipam_now["blocks"] if str(b.get("vlan_id") or "") == str(int(vlan_id))),
                    None,
                )
                blk_id = existing_blk["id"] if existing_blk else f"blk-vlan-{int(vlan_id)}"
                inv = save_ipam_block(
                    self.inventory_path,
                    {
                        "id": blk_id,
                        "name": name or (existing_blk["name"] if existing_blk else f"VLAN-{vlan_id}"),
                        "cidr": cidr,
                        "vlan_id": str(int(vlan_id)),
                        "gateway": gateway or (existing_blk.get("gateway", "") if existing_blk else ""),
                        "dns_zone": dns_zone or (existing_blk.get("dns_zone", "") if existing_blk else ""),
                    },
                )
                if dhcp_start and dhcp_stop:
                    try:
                        save_ipam_range(
                            self.inventory_path,
                            {
                                "block_id": blk_id,
                                "name": f"{name or 'VLAN-' + vlan_id}-DHCP",
                                "start_ip": dhcp_start,
                                "end_ip": dhcp_stop,
                                "purpose": "dhcp",
                            },
                        )
                    except ConfigError:
                        pass
                inv = load_inventory(self.inventory_path)
        return {"ok": True, **_inventory_summary(inv)}

    def test_mikrotik_connection(self, payload: dict[str, Any]) -> dict[str, Any]:
        host = str(payload.get("host", "")).strip()
        if not host:
            raise ConfigError("Host IP is required to test connection.")
        use_https = bool(payload.get("use_https", False))
        port_raw = str(payload.get("port", "") or "").strip()
        port = int(port_raw) if port_raw else None

        with self._lock:
            load_env_file(self.env_path)
            inventory = load_inventory(self.inventory_path) if self.inventory_path.is_file() else {}
            defaults = inventory.get("mikrotik", {}).get("defaults", {})
            user_env = str(payload.get("username_env") or defaults.get("username_env") or "MIKROTIK_USERNAME")
            pass_env = str(payload.get("password_env") or defaults.get("password_env") or "MIKROTIK_PASSWORD")
            username = str(payload.get("username") or os.environ.get(user_env, "")).strip()
            password = str(payload.get("password") or os.environ.get(pass_env, "")).strip()

        if not username or not password:
            raise ConfigError(
                f"Credentials not found in '{user_env}' / '{pass_env}'. Save credentials in .env first."
            )

        target = SwitchTarget(
            name=str(payload.get("name") or host),
            host=host,
            port=port,
            username=username,
            password=password,
            use_https=use_https,
            verify_ssl=False,
            timeout=5.0,
        )
        with MikroTikClient(target) as client:
            bridges = client.get_endpoint("interface/bridge")
        bridge_names = [str(b.get("name", "")) for b in bridges if b.get("name")]
        return {"ok": True, "bridges": bridge_names}


def make_handler(app_state: NetworkManagerState) -> type[BaseHTTPRequestHandler]:
    """Create a request handler bound to a NetworkManagerState instance."""

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, status: HTTPStatus, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, status: HTTPStatus, payload: dict[str, Any]) -> None:
            method = getattr(self, "_req_method", "GET")
            path = urlparse(getattr(self, "path", "")).path
            status_int = int(status)
            if status_int >= 400:
                err_msg = str(payload.get("error") or f"HTTP {status_int}")
                app_state.record_event("error", f"{method} {path}", err_msg, status_code=status_int)
            elif method == "POST" and path not in ("/api/logs/clear",):
                errs: list[str] = []
                if isinstance(payload.get("errors"), list):
                    errs.extend(str(e) for e in payload["errors"] if e)
                if isinstance(payload.get("results"), list):
                    for r in payload["results"]:
                        if isinstance(r, dict) and r.get("status") == "error":
                            errs.append(f"{r.get('switch', 'target')}: {r.get('error', 'failed')}")
                if errs:
                    app_state.record_event("warning", f"{method} {path}", " | ".join(errs), status_code=status_int)
                else:
                    app_state.record_event("info", f"{method} {path}", "OK", status_code=status_int)
            raw = json.dumps(payload).encode("utf-8")
            self._send_bytes(status, "application/json; charset=utf-8", raw)

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("Expected JSON object.")
            return data

        def do_GET(self) -> None:  # noqa: N802
            self._req_method = "GET"
            parsed = urlparse(self.path)
            if parsed.path == "/favicon.ico":
                self.send_response(HTTPStatus.NO_CONTENT)
                self.end_headers()
                return
            if parsed.path in STATIC_FILES:
                file_path, content_type = STATIC_FILES[parsed.path]
                if not file_path.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Missing asset: {file_path.name}"})
                    return
                self._send_bytes(HTTPStatus.OK, content_type, file_path.read_bytes())
                return

            try:
                if parsed.path == "/api/inventory":
                    self._send_json(HTTPStatus.OK, app_state.get_inventory())
                    return

                if parsed.path == "/api/setup":
                    self._send_json(HTTPStatus.OK, app_state.get_setup_state())
                    return

                if parsed.path == "/api/switches":
                    params = parse_qs(parsed.query)
                    switch_filter = params.get("switch", [None])[0]
                    self._send_json(HTTPStatus.OK, app_state.fetch_switches(switch_filter))
                    return

                if parsed.path == "/api/dns/zones":
                    self._send_json(HTTPStatus.OK, app_state.get_dns_zones())
                    return

                if parsed.path == "/api/dns/records":
                    params = parse_qs(parsed.query)
                    zone_name = str(params.get("zone", [""])[0]).strip()
                    self._send_json(HTTPStatus.OK, app_state.get_dns_records(zone_name))
                    return

                if parsed.path == "/api/ipam":
                    self._send_json(HTTPStatus.OK, app_state.get_ipam())
                    return

                if parsed.path == "/api/logs":
                    params = parse_qs(parsed.query)
                    lvl = str(params.get("level", [""])[0]).strip()
                    lim_raw = str(params.get("limit", ["250"])[0]).strip()
                    lim = int(lim_raw) if lim_raw.isdigit() else 250
                    self._send_json(HTTPStatus.OK, app_state.get_logs(level=lvl, limit=lim))
                    return

                if parsed.path == "/api/vcf/spec":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_spec())
                    return

                if parsed.path == "/api/vcf/wld/spec":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_wld_spec())
                    return

                if parsed.path == "/api/vcf/installer/config":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_installer_state())
                    return

                if parsed.path == "/api/vcf/depot/status":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_depot_status())
                    return

                if parsed.path == "/api/vcf/depot/bundles":
                    self._send_json(HTTPStatus.OK, app_state.list_vcf_depot_bundles())
                    return

                if parsed.path == "/api/vcf/wld/sddc-state":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_wld_sddc_state())
                    return

                if parsed.path == "/api/vcf/edge/spec":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_edge_spec())
                    return

                if parsed.path == "/api/nsx/vpc/config":
                    self._send_json(HTTPStatus.OK, app_state.get_nsx_vpc_config_state())
                    return

                if parsed.path == "/api/nsx/vpc/state":
                    self._send_json(HTTPStatus.OK, app_state.get_nsx_vpc_live_state())
                    return

                if parsed.path == "/api/vks/config":
                    self._send_json(HTTPStatus.OK, app_state.get_vks_config_state())
                    return

                if parsed.path == "/api/vks/state":
                    self._send_json(HTTPStatus.OK, app_state.get_vks_live_state())
                    return

                if parsed.path == "/api/demos/vks/state":
                    params = parse_qs(parsed.query)
                    ctx = str(params.get("context", [""])[0]).strip()
                    self._send_json(HTTPStatus.OK, app_state.get_vks_demo_state(context=ctx))
                    return

                if parsed.path == "/api/vcf/shutdown/state":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_shutdown_state())
                    return

                if parsed.path == "/api/vcf/startup/state":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_startup_state())
                    return

                if parsed.path == "/api/vcf/catalog":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_catalog())
                    return
            except (ConfigError, DnsApiError, VcfInstallerApiError, NsxApiError, VCenterApiError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})

        def do_POST(self) -> None:  # noqa: N802
            self._req_method = "POST"
            parsed = urlparse(self.path)
            try:
                body = self._read_json_body()
                switch_name = str(body.get("switch", "")).strip()

                if parsed.path == "/api/switches/rack":
                    provider = str(body.get("provider", "mikrotik")).strip().lower()
                    device_id = str(body.get("device_id") or switch_name).strip()
                    if not device_id:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing 'switch' name."})
                        return
                    rack = str(body.get("rack", "")).strip()
                    if provider == "unifi":
                        summary = app_state.set_unifi_rack(device_id, rack)
                    else:
                        summary = app_state.set_switch_rack(device_id, rack)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "switch": device_id,
                            "rack": rack,
                            "racks": summary["racks"],
                            "switches": summary["switches"],
                            "unifi_devices": summary["unifi_devices"],
                        },
                    )
                    return

                if parsed.path == "/api/mikrotik/bridge":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.configure_bridge(
                            bridge_id=str(body.get("bridge_id", "")).strip(),
                            vlan_filtering=_as_bool(body.get("vlan_filtering")),
                            protocol_mode=body.get("protocol_mode"),
                            mtu=body.get("mtu"),
                            l2mtu=body.get("l2mtu"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mtu/policy":
                    ignored_ports_raw = body.get("ignored_ports")
                    ignored_ports = (
                        [str(p).strip() for p in ignored_ports_raw if str(p).strip()]
                        if isinstance(ignored_ports_raw, list)
                        else None
                    )
                    summary = app_state.set_mtu_policy(
                        target_mtu=str(body.get("target_mtu", "")).strip(),
                        target_l2mtu=str(body.get("target_l2mtu", "")).strip(),
                        ignore_hw_capped=_as_bool(body.get("ignore_hw_capped")),
                        ignored_ports=ignored_ports,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "mtu_policy": summary["mtu_policy"]})
                    return

                if parsed.path == "/api/mtu/ignore":
                    ignore_flag = _as_bool(body.get("ignore"))
                    summary = app_state.toggle_mtu_ignored_port(
                        switch_name=switch_name,
                        interface=str(body.get("interface", "")).strip(),
                        ignore=True if ignore_flag is None else ignore_flag,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "mtu_policy": summary["mtu_policy"]})
                    return

                if parsed.path == "/api/mikrotik/mtu":
                    interfaces = [
                        str(i).strip()
                        for i in (body.get("interfaces") or [])
                        if str(i).strip()
                    ]
                    single_iface = str(body.get("interface", "")).strip()
                    if single_iface and single_iface not in interfaces:
                        interfaces.append(single_iface)
                    if not interfaces:
                        raise ValueError("Select at least one interface to update MTU.")

                    mtu_val = body.get("mtu")
                    l2mtu_val = body.get("l2mtu")
                    skip_hw_capped = bool(_as_bool(body.get("skip_hw_capped")))
                    skipped: list[str] = []

                    def _apply_mtu(client: MikroTikClient) -> None:
                        eth_by_name = {
                            str(e.get("name", "")): e
                            for e in client.get_endpoint("interface/ethernet")
                        }
                        bond_names = {
                            str(b.get("name", ""))
                            for b in client.get_endpoint("interface/bonding")
                        }
                        l2_str = str(l2mtu_val).strip() if l2mtu_val is not None else ""
                        mtu_str = str(mtu_val).strip() if mtu_val is not None else ""

                        for iface in interfaces:
                            if iface in bond_names:
                                if mtu_str:
                                    client.configure_interface_mtu(iface, mtu=mtu_str, l2mtu=None)
                                else:
                                    skipped.append(f"{iface} (bond inherits L2MTU)")
                                continue

                            eth = eth_by_name.get(iface)
                            if eth and l2_str and skip_hw_capped:
                                max_l2 = str(eth.get("max-l2mtu", "")).strip()
                                if max_l2.isdigit() and int(l2_str) > int(max_l2):
                                    skipped.append(f"{iface} (max-l2mtu {max_l2})")
                                    if mtu_str:
                                        client.configure_interface_mtu(iface, mtu=mtu_str, l2mtu=None)
                                    continue

                            client.configure_interface_mtu(iface, mtu=mtu_str or None, l2mtu=l2_str or None)

                    result = app_state.mutate_switch(switch_name, _apply_mtu)
                    result["skipped"] = skipped
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/port":
                    in_bridge = _as_bool(body.get("in_bridge"))
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.configure_port(
                            interface=str(body.get("interface", "")).strip(),
                            bridge=str(body.get("bridge", "")).strip(),
                            pvid=body.get("pvid"),
                            frame_types=body.get("frame_types"),
                            ingress_filtering=_as_bool(body.get("ingress_filtering")),
                            in_bridge=True if in_bridge is None else in_bridge,
                            bridge_port_id=body.get("bridge_port_id"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/bridge-ports/bulk":
                    in_bridge = _as_bool(body.get("in_bridge"))
                    if in_bridge is None:
                        raise ValueError("Missing 'in_bridge' boolean.")
                    bridge_name = str(body.get("bridge", "")).strip()
                    interfaces = [
                        str(item).strip()
                        for item in (body.get("interfaces") or [])
                        if str(item).strip()
                    ]
                    if not interfaces:
                        raise ValueError("Select at least one port.")

                    def _bulk_bridge_ports(client: MikroTikClient) -> None:
                        target_bridge = bridge_name
                        if in_bridge and not target_bridge:
                            bridges = client.get_endpoint("interface/bridge")
                            target_bridge = str((bridges or [{}])[0].get("name") or "bridge")
                        for iface in interfaces:
                            client.configure_port(
                                interface=iface,
                                bridge=target_bridge,
                                in_bridge=in_bridge,
                            )

                    result = app_state.mutate_switch(switch_name, _bulk_bridge_ports)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/vlan":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.save_bridge_vlan(
                            bridge=str(body.get("bridge", "")).strip(),
                            vlan_ids=str(body.get("vlan_ids", "")).strip(),
                            tagged=body.get("tagged"),
                            untagged=body.get("untagged"),
                            vlan_entry_id=body.get("vlan_entry_id"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/vlan/delete":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.delete_bridge_vlan(
                            vlan_entry_id=str(body.get("vlan_entry_id", "")).strip(),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/vlan-interface":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.save_vlan_interface(
                            bridge=str(body.get("bridge", "")).strip(),
                            vlan_id=str(body.get("vlan_id", "")).strip(),
                            name=str(body.get("name", "")).strip(),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/vlans/catalog":
                    sync_ipam_flag = _as_bool(body.get("sync_ipam"))
                    summary = app_state.save_vlan(
                        vlan_id=str(body.get("vlan_id", "")).strip(),
                        name=str(body.get("name", "")).strip(),
                        cidr=body.get("cidr"),
                        sync_ipam=bool(sync_ipam_flag),
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "vlans": summary["vlans"], "ipam": summary["ipam"]},
                    )
                    return

                if parsed.path == "/api/vlans/reconcile":
                    result = app_state.reconcile_vlan_entry(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/vlans/catalog/delete":
                    summary = app_state.remove_vlan(
                        vlan_id=str(body.get("vlan_id", "")).strip(),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "vlans": summary["vlans"]})
                    return

                if parsed.path == "/api/vlans/deploy":
                    create_l3 = _as_bool(body.get("create_l3_iface"))
                    create_bridge = _as_bool(body.get("create_bridge_vlan"))
                    result = app_state.deploy_vlans_bulk(
                        switch_names=[str(s).strip() for s in (body.get("switches") or []) if str(s).strip()],
                        vlans=body.get("vlans") or [],
                        create_l3_iface=True if create_l3 is None else create_l3,
                        create_bridge_vlan=False if create_bridge is None else create_bridge,
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/vlans/remove":
                    rm_l3 = _as_bool(body.get("remove_l3_iface"))
                    rm_bridge = _as_bool(body.get("remove_bridge_vlan"))
                    reset_pvid = _as_bool(body.get("reset_pvid"))
                    rm_catalog = _as_bool(body.get("remove_from_catalog"))
                    result = app_state.unconfigure_vlans_bulk(
                        switch_names=[str(s).strip() for s in (body.get("switches") or []) if str(s).strip()],
                        vlan_ids=[str(v).strip() for v in (body.get("vlan_ids") or []) if str(v).strip()],
                        remove_l3_iface=True if rm_l3 is None else rm_l3,
                        remove_bridge_vlan=True if rm_bridge is None else rm_bridge,
                        reset_pvid=True if reset_pvid is None else reset_pvid,
                        remove_from_catalog=False if rm_catalog is None else rm_catalog,
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/bgp":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.save_bgp_connection(
                            name=str(body.get("name", "")).strip(),
                            local_as=str(body.get("as", "")).strip(),
                            remote_address=str(body.get("remote_address", "")).strip(),
                            remote_as=str(body.get("remote_as", "")).strip(),
                            local_role=str(body.get("local_role", "ibgp")).strip(),
                            router_id=str(body.get("router_id", "")).strip(),
                            local_address=str(body.get("local_address", "")).strip(),
                            address_families=str(body.get("address_families", "ip")).strip(),
                            nexthop_choice=str(body.get("nexthop_choice", "default")).strip(),
                            multihop=bool(_as_bool(body.get("multihop"))),
                            disabled=bool(_as_bool(body.get("disabled"))),
                            connection_id=body.get("connection_id"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/bgp/delete":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.delete_bgp_connection(
                            connection_id=str(body.get("connection_id", "")).strip(),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/bgp/clear":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.clear_bgp_sessions(
                            session_id=body.get("session_id"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/dns":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.configure_dns(
                            servers=body.get("servers") or "",
                            allow_remote_requests=_as_bool(body.get("allow_remote_requests")),
                            cache_size=body.get("cache_size"),
                            use_doh_server=body.get("use_doh_server"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/dhcp-relay":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.save_dhcp_relay(
                            name=str(body.get("name", "")).strip(),
                            interface=str(body.get("interface", "")).strip(),
                            dhcp_server=body.get("dhcp_server") or "",
                            local_address=str(body.get("local_address", "")).strip(),
                            disabled=bool(_as_bool(body.get("disabled"))),
                            relay_id=body.get("relay_id"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/dhcp-relay/delete":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.delete_dhcp_relay(
                            relay_id=str(body.get("relay_id", "")).strip(),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/ntp":
                    enabled = _as_bool(body.get("enabled"))
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.configure_ntp(
                            enabled=True if enabled is None else enabled,
                            servers=body.get("servers") or "",
                            mode=str(body.get("mode", "unicast")).strip() or "unicast",
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/services/sync":
                    result = app_state.sync_services_bulk(
                        switch_names=[str(s).strip() for s in (body.get("switches") or []) if str(s).strip()],
                        dns_servers=body.get("dns_servers"),
                        allow_remote_requests=_as_bool(body.get("allow_remote_requests")),
                        ntp_enabled=_as_bool(body.get("ntp_enabled")),
                        ntp_servers=body.get("ntp_servers"),
                        ntp_mode=str(body.get("ntp_mode", "unicast")).strip() or "unicast",
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/bgp/automesh":
                    result = app_state.automesh_ibgp(
                        nodes=body.get("nodes") or [],
                        local_as=str(body.get("as", "")).strip(),
                        address_families=str(body.get("address_families", "ip")).strip() or "ip",
                        nexthop_choice=str(body.get("nexthop_choice", "force-self")).strip() or "force-self",
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/bgp/external":
                    summary = app_state.save_external_peer(body)
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "external_bgp_peers": summary["external_bgp_peers"]},
                    )
                    return

                if parsed.path == "/api/bgp/external/delete":
                    summary = app_state.remove_external_peer(str(body.get("name", "")).strip())
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "external_bgp_peers": summary["external_bgp_peers"]},
                    )
                    return

                if parsed.path == "/api/bgp/external/deploy":
                    switches = [str(s).strip() for s in (body.get("switches") or []) if str(s).strip()]
                    result = app_state.deploy_external_peer(
                        peer_name=str(body.get("name", "")).strip(),
                        switch_names=switches or None,
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/setup/switch":
                    state = app_state.save_switch_entry(
                        switch_data=body.get("switch_data") if isinstance(body.get("switch_data"), dict) else body,
                        original_name=body.get("original_name"),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/switch/delete":
                    state = app_state.remove_switch_entry(str(body.get("name", "")).strip())
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/env":
                    updates = body.get("vars")
                    if not isinstance(updates, dict):
                        raise ValueError("Expected 'vars' object mapping env var names to values.")
                    state = app_state.update_env_entries({str(k): str(v) for k, v in updates.items()})
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/clear-all":
                    res = app_state.clear_all_local_data()
                    self._send_json(HTTPStatus.OK, res)
                    return

                if parsed.path == "/api/setup/environments":
                    state = app_state.update_environments(
                        unifi_data=body.get("unifi"),
                        vcf_data=body.get("vmware_vcf"),
                        dns_server_data=body.get("dns_server"),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/test-dns":
                    result = app_state.test_dns_connection(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/dns/zone":
                    result = app_state.create_dns_zone(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/dns/default-zone":
                    result = app_state.set_default_dns_zone(str(body.get("zone") or "").strip())
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/dns/record":
                    result = app_state.create_dns_record(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/dns/record/edit":
                    result = app_state.edit_dns_record(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/dns/record/delete":
                    result = app_state.remove_dns_record(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/ipam/block":
                    self._send_json(HTTPStatus.OK, app_state.save_ipam_block_entry(body))
                    return

                if parsed.path == "/api/ipam/block/delete":
                    self._send_json(HTTPStatus.OK, app_state.remove_ipam_block_entry(str(body.get("id") or "").strip()))
                    return

                if parsed.path == "/api/ipam/range":
                    self._send_json(HTTPStatus.OK, app_state.save_ipam_range_entry(body))
                    return

                if parsed.path == "/api/ipam/range/delete":
                    self._send_json(HTTPStatus.OK, app_state.remove_ipam_range_entry(str(body.get("id") or "").strip()))
                    return

                if parsed.path == "/api/ipam/reservation":
                    self._send_json(HTTPStatus.OK, app_state.save_ipam_reservation_entry(body))
                    return

                if parsed.path == "/api/ipam/reservation/delete":
                    self._send_json(HTTPStatus.OK, app_state.remove_ipam_reservation_entry(str(body.get("id") or "").strip()))
                    return

                if parsed.path == "/api/ipam/sync-dns":
                    self._send_json(HTTPStatus.OK, app_state.sync_ipam_reservations_to_dns(body))
                    return

                if parsed.path == "/api/ipam/populate-from-dns":
                    self._send_json(HTTPStatus.OK, app_state.populate_ipam_from_dns(body))
                    return

                if parsed.path == "/api/ipam/check-dns":
                    self._send_json(HTTPStatus.OK, app_state.check_ipam_dns_status(body))
                    return

                if parsed.path == "/api/ipam/ignored-zones":
                    ign = _as_bool(body.get("ignored"))
                    if ign is None:
                        ign = True
                    self._send_json(
                        HTTPStatus.OK,
                        app_state.set_dns_zone_ignored_entry(str(body.get("zone") or "").strip(), ign),
                    )
                    return

                if parsed.path == "/api/ipam/block/associate-zone":
                    self._send_json(HTTPStatus.OK, app_state.associate_dns_zone_with_block(body))
                    return

                if parsed.path == "/api/unifi/networks/discover":
                    self._send_json(HTTPStatus.OK, app_state.discover_unifi_networks(overrides=body))
                    return

                if parsed.path == "/api/unifi/vlan":
                    self._send_json(HTTPStatus.OK, app_state.create_unifi_vlan_network(body))
                    return

                if parsed.path == "/api/unifi/vlan/delete":
                    self._send_json(HTTPStatus.OK, app_state.delete_unifi_vlan_network(body))
                    return

                if parsed.path == "/api/logs/clear":
                    self._send_json(HTTPStatus.OK, app_state.clear_logs())
                    return

                if parsed.path == "/api/vcf/spec":
                    self._send_json(HTTPStatus.OK, app_state.save_vcf_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/spec/import":
                    self._send_json(HTTPStatus.OK, app_state.import_vcf_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/spec/reset":
                    self._send_json(HTTPStatus.OK, app_state.reset_vcf_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/spec/clear":
                    self._send_json(HTTPStatus.OK, app_state.clear_vcf_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/spec/export-file":
                    self._send_json(HTTPStatus.OK, app_state.export_vcf_spec_file(body))
                    return

                if parsed.path == "/api/vcf/spec/apply-password":
                    self._send_json(HTTPStatus.OK, app_state.apply_vcf_shared_password_entry(body))
                    return

                if parsed.path == "/api/vcf/wld/spec":
                    self._send_json(HTTPStatus.OK, app_state.save_vcf_wld_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/wld/spec/import":
                    self._send_json(HTTPStatus.OK, app_state.import_vcf_wld_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/wld/spec/reset":
                    self._send_json(HTTPStatus.OK, app_state.reset_vcf_wld_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/wld/spec/clear":
                    self._send_json(HTTPStatus.OK, app_state.clear_vcf_wld_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/installer/config":
                    self._send_json(HTTPStatus.OK, app_state.save_vcf_installer_settings(body))
                    return

                if parsed.path == "/api/vcf/installer/test":
                    self._send_json(HTTPStatus.OK, app_state.test_vcf_installer_connection(body))
                    return

                if parsed.path == "/api/vcf/installer/validate":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_installer_validate(body))
                    return

                if parsed.path == "/api/vcf/installer/validation-status":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_installer_validation_status(body))
                    return

                if parsed.path == "/api/vcf/installer/deploy":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_installer_deploy(body))
                    return

                if parsed.path == "/api/vcf/installer/task-status":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_installer_task_status(body))
                    return

                if parsed.path == "/api/vcf/depot/activate":
                    self._send_json(HTTPStatus.OK, app_state.activate_vcf_depot(body))
                    return

                if parsed.path == "/api/vcf/depot/sync":
                    self._send_json(HTTPStatus.OK, app_state.sync_vcf_depot())
                    return

                if parsed.path == "/api/vcf/depot/download":
                    self._send_json(HTTPStatus.OK, app_state.download_vcf_depot_bundles(body))
                    return

                if parsed.path == "/api/vcf/wld/network-pool":
                    self._send_json(HTTPStatus.OK, app_state.create_vcf_wld_network_pool(body))
                    return

                if parsed.path == "/api/vcf/wld/hosts/commission":
                    self._send_json(HTTPStatus.OK, app_state.commission_vcf_wld_hosts(body))
                    return

                if parsed.path == "/api/vcf/wld/hosts/status":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_wld_hosts_status(body))
                    return

                if parsed.path == "/api/vcf/wld/sync-from-sddc":
                    self._send_json(HTTPStatus.OK, app_state.sync_vcf_wld_from_sddc(body))
                    return

                if parsed.path == "/api/vcf/edge/spec":
                    self._send_json(HTTPStatus.OK, app_state.save_vcf_edge_spec_entry(body))
                    return

                if parsed.path == "/api/vcf/edge/validate":
                    self._send_json(HTTPStatus.OK, app_state.validate_vcf_edge_cluster(body))
                    return

                if parsed.path == "/api/vcf/edge/validation-status":
                    self._send_json(HTTPStatus.OK, app_state.get_vcf_edge_validation_status(body))
                    return

                if parsed.path == "/api/vcf/edge/deploy":
                    self._send_json(HTTPStatus.OK, app_state.deploy_vcf_edge_cluster(body))
                    return

                if parsed.path == "/api/vcf/edge/push-bgp":
                    self._send_json(HTTPStatus.OK, app_state.push_vcf_edge_bgp_peers(body))
                    return

                if parsed.path == "/api/nsx/vpc/config":
                    self._send_json(HTTPStatus.OK, app_state.save_nsx_vpc_settings(body))
                    return

                if parsed.path == "/api/nsx/vpc/test":
                    self._send_json(HTTPStatus.OK, app_state.test_nsx_vpc_connection(body))
                    return

                if parsed.path == "/api/nsx/vpc/bgp-redistribute":
                    self._send_json(HTTPStatus.OK, app_state.enable_nsx_vpc_redistribution(body))
                    return

                if parsed.path == "/api/nsx/vpc/apply-blocks":
                    self._send_json(HTTPStatus.OK, app_state.apply_nsx_vpc_ip_blocks(body))
                    return

                if parsed.path == "/api/nsx/vpc/apply-profile":
                    self._send_json(HTTPStatus.OK, app_state.apply_nsx_vpc_profile_and_vpc(body))
                    return

                if parsed.path == "/api/vks/config":
                    self._send_json(HTTPStatus.OK, app_state.save_vks_settings(body))
                    return

                if parsed.path == "/api/vks/test":
                    self._send_json(HTTPStatus.OK, app_state.test_vks_vcenter_connection(body))
                    return

                if parsed.path == "/api/vks/reserve-ips":
                    self._send_json(HTTPStatus.OK, app_state.reserve_vks_mgmt_ips(body))
                    return

                if parsed.path == "/api/vks/enable":
                    self._send_json(HTTPStatus.OK, app_state.enable_vks_supervisor(body))
                    return

                if parsed.path == "/api/vks/disable":
                    self._send_json(HTTPStatus.OK, app_state.disable_vks_supervisor(body))
                    return

                if parsed.path == "/api/vks/storage-policy":
                    self._send_json(HTTPStatus.OK, app_state.create_vks_nfs_storage_policy(body))
                    return

                if parsed.path == "/api/vks/namespace":
                    self._send_json(HTTPStatus.OK, app_state.create_vks_namespace(body))
                    return

                if parsed.path == "/api/demos/vks/deploy-cluster":
                    self._send_json(HTTPStatus.OK, app_state.deploy_vks_demo_cluster(body))
                    return

                if parsed.path == "/api/demos/vks/connect-cluster":
                    self._send_json(HTTPStatus.OK, app_state.connect_vks_demo_cluster(body))
                    return

                if parsed.path == "/api/demos/vks/deploy-app":
                    self._send_json(HTTPStatus.OK, app_state.deploy_vks_demo_app(body))
                    return

                if parsed.path == "/api/demos/vks/teardown-app":
                    self._send_json(HTTPStatus.OK, app_state.teardown_vks_demo_app(body))
                    return

                if parsed.path == "/api/demos/vks/scale":
                    self._send_json(HTTPStatus.OK, app_state.scale_vks_demo_app(body))
                    return

                if parsed.path == "/api/demos/vks/kill-pod":
                    self._send_json(HTTPStatus.OK, app_state.kill_vks_demo_pod(body))
                    return

                if parsed.path == "/api/vcf/shutdown/vks":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_shutdown_vks())
                    return

                if parsed.path == "/api/vcf/shutdown/domain":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_shutdown_domain(body))
                    return

                if parsed.path == "/api/vcf/shutdown/vm":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_shutdown_single_vm(body))
                    return

                if parsed.path == "/api/vcf/shutdown/domain-hosts":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_shutdown_domain_hosts(body))
                    return

                if parsed.path == "/api/vcf/shutdown/full/start":
                    self._send_json(HTTPStatus.OK, app_state.start_vcf_full_shutdown())
                    return

                if parsed.path == "/api/vcf/shutdown/full/cancel":
                    self._send_json(HTTPStatus.OK, app_state.cancel_vcf_full_shutdown())
                    return

                if parsed.path == "/api/vcf/shutdown/full/reset":
                    self._send_json(HTTPStatus.OK, app_state.reset_vcf_full_shutdown())
                    return

                if parsed.path == "/api/vcf/startup/vks":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_startup_vks())
                    return

                if parsed.path == "/api/vcf/startup/domain":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_startup_domain(body))
                    return

                if parsed.path == "/api/vcf/startup/domain-step":
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_startup_domain_step(body))
                    return

                if parsed.path == "/api/vcf/startup/full/start":
                    self._send_json(HTTPStatus.OK, app_state.start_vcf_full_startup())
                    return

                if parsed.path == "/api/vcf/startup/full/cancel":
                    self._send_json(HTTPStatus.OK, app_state.cancel_vcf_full_startup())
                    return

                if parsed.path == "/api/vcf/startup/full/reset":
                    self._send_json(HTTPStatus.OK, app_state.reset_vcf_full_startup())
                    return

                if parsed.path == "/api/vcf/preflight":
                    payload = self._read_json_body()
                    self._send_json(HTTPStatus.OK, app_state.run_vcf_preflight(mode=str(payload.get("mode") or "both")))
                    return

                if parsed.path == "/api/vcf/webhook/test":
                    payload = self._read_json_body()
                    self._send_json(HTTPStatus.OK, app_state.test_webhook(payload))
                    return

                if parsed.path == "/api/vcf/vmsp/health":
                    payload = self._read_json_body()
                    self._send_json(HTTPStatus.OK, app_state.run_vmsp_pod_health(payload))
                    return

                if parsed.path == "/api/vcf/vmsp/shutdown":
                    payload = self._read_json_body()
                    self._send_json(HTTPStatus.OK, app_state.run_vmsp_shutdown_script(payload))
                    return

                if parsed.path == "/api/vcf/ops/online-state":
                    payload = self._read_json_body()
                    self._send_json(HTTPStatus.OK, app_state.set_vcf_ops_online_state(payload))
                    return

                if parsed.path == "/api/vcf/catalog/power-on-host":
                    payload = self._read_json_body()
                    self._send_json(HTTPStatus.OK, app_state.power_on_catalog_host(payload))
                    return

                if parsed.path == "/api/vcf/catalog/import":
                    self._send_json(HTTPStatus.OK, app_state.import_vcf_catalog_json(body))
                    return

                if parsed.path == "/api/vcf/catalog/probe":
                    self._send_json(HTTPStatus.OK, app_state.probe_vcf_catalog(body))
                    return

                if parsed.path == "/api/vcf/catalog/update":
                    self._send_json(HTTPStatus.OK, app_state.update_vcf_catalog_item(body))
                    return

                if parsed.path == "/api/vcf/catalog/delete":
                    self._send_json(HTTPStatus.OK, app_state.delete_vcf_catalog_item(body))
                    return

                if parsed.path == "/api/vcf/catalog/clear":
                    self._send_json(HTTPStatus.OK, app_state.clear_vcf_catalog())
                    return

                if parsed.path == "/api/vcf/catalog/domain":
                    self._send_json(HTTPStatus.OK, app_state.upsert_vcf_catalog_domain(body))
                    return

                if parsed.path == "/api/vcf/catalog/domain/delete":
                    self._send_json(HTTPStatus.OK, app_state.delete_vcf_catalog_domain(body))
                    return

                if parsed.path == "/api/vcf/catalog/discover-vcenter":
                    self._send_json(HTTPStatus.OK, app_state.discover_vcf_catalog_vcenters(body))
                    return

                if parsed.path == "/api/setup/test-mikrotik":
                    result = app_state.test_mikrotik_connection(body)
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/setup/switch/visibility":
                    vis = _as_bool(body.get("visible_in_console"))
                    if vis is None:
                        raise ValueError("Missing 'visible_in_console' boolean.")
                    state = app_state.set_mikrotik_visibility(
                        str(body.get("name", "")).strip(),
                        vis,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/unifi/discover":
                    state = app_state.discover_unifi_devices(overrides=body)
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/unifi/device":
                    state = app_state.save_unifi_device_entry(
                        device_data=body.get("device_data") if isinstance(body.get("device_data"), dict) else body,
                        original_id=body.get("original_id"),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/unifi/device/visibility":
                    vis = _as_bool(body.get("visible_in_console"))
                    if vis is None:
                        raise ValueError("Missing 'visible_in_console' boolean.")
                    state = app_state.toggle_unifi_device_visibility(
                        str(body.get("id", "")).strip(),
                        vis,
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/unifi/device/bulk-visibility":
                    state = app_state.bulk_unifi_visibility(str(body.get("mode", "")).strip())
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/setup/unifi/device/rack":
                    summary = app_state.set_unifi_rack(
                        str(body.get("id", "")).strip(),
                        str(body.get("rack", "")).strip(),
                    )
                    state = app_state.get_setup_state()
                    self._send_json(HTTPStatus.OK, {"ok": True, **state, "racks": summary["racks"]})
                    return

                if parsed.path == "/api/setup/unifi/device/delete":
                    state = app_state.remove_unifi_device_entry(str(body.get("id", "")).strip())
                    self._send_json(HTTPStatus.OK, {"ok": True, **state})
                    return

                if parsed.path == "/api/mikrotik/bond":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.save_bond(
                            name=str(body.get("name", "")).strip(),
                            mode=str(body.get("mode", "")).strip(),
                            slaves=body.get("slaves") or [],
                            lacp_rate=body.get("lacp_rate"),
                            transmit_hash_policy=body.get("transmit_hash_policy"),
                            bond_id=body.get("bond_id"),
                            add_to_bridge=body.get("add_to_bridge"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

                if parsed.path == "/api/mikrotik/bond/delete":
                    result = app_state.mutate_switch(
                        switch_name,
                        lambda client: client.delete_bond(
                            bond_id=str(body.get("bond_id", "")).strip(),
                            bond_name=body.get("bond_name"),
                        ),
                    )
                    self._send_json(HTTPStatus.OK, result)
                    return

            except (ConfigError, MikroTikApiError, DnsApiError, UniFiApiError, VcfInstallerApiError, NsxApiError, VCenterApiError, ValueError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
                return
            except requests.exceptions.HTTPError as exc:
                code = exc.response.status_code if exc.response is not None else "unknown"
                self._send_json(
                    HTTPStatus.BAD_GATEWAY,
                    {"error": f"Switch returned HTTP {code}: Check credentials or API write permissions."},
                )
                return
            except requests.exceptions.RequestException as exc:
                self._send_json(HTTPStatus.BAD_GATEWAY, {"error": f"Switch connection failed: {exc}"})
                return
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown endpoint: {parsed.path}"})

    return Handler


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Launch the VCF Shutdown & Startup Manager local web GUI.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8766, help="Port to listen on (default: 8766).")
    parser.add_argument(
        "--inventory",
        type=Path,
        default=BASE_DIR / "inventory.json",
        help="Path to inventory JSON file (default: inventory.json).",
    )
    parser.add_argument(
        "--env",
        type=Path,
        default=BASE_DIR / ".env",
        help="Path to .env credentials file (default: .env).",
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="",
        help="Optional headless CLI action: ShutdownAll or StartupAll (runs without launching the web interface).",
    )
    parser.add_argument(
        "--shutdown-all",
        "--ShutdownAll",
        dest="shutdown_all",
        action="store_true",
        help="Run hands-free Full VCF Fleet Graceful Shutdown from the command line without launching the web UI.",
    )
    parser.add_argument(
        "--startup-all",
        "--StartupAll",
        dest="startup_all",
        action="store_true",
        help="Run hands-free Full VCF Fleet Ordered Startup from the command line without launching the web UI (requires vcf-startup-plan.json).",
    )
    parser.add_argument(
        "--dry-run",
        dest="dry_run",
        action="store_true",
        help="Validate credentials, vSAN, anchor hosts, and print the exact execution order without making any changes.",
    )
    parser.add_argument(
        "--preflight",
        dest="preflight",
        action="store_true",
        help="Run a standalone Preflight / Dry-Run check from the command line without launching the web UI.",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Start the server without opening a browser tab automatically.",
    )
    return parser.parse_args(argv)


def _run_cli_orchestration(app_state: NetworkManagerState, mode: str) -> int:
    """Run ShutdownAll or StartupAll headlessly from the CLI without launching the web server."""
    is_shutdown = mode == "shutdown"
    label = "ShutdownAll" if is_shutdown else "StartupAll"
    orchestrator = FULL_SHUTDOWN_ORCHESTRATOR if is_shutdown else FULL_STARTUP_ORCHESTRATOR
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Starting headless VCF {label}...", flush=True)
    try:
        if is_shutdown:
            app_state.start_vcf_full_shutdown()
        else:
            app_state.start_vcf_full_startup()
    except Exception as exc:
        print(f"ERROR: Could not start {label}: {exc}", file=sys.stderr, flush=True)
        return 1

    seen_count = 0
    last_action = ""
    try:
        while True:
            st = orchestrator.get_status()
            hist = st.get("history") if isinstance(st.get("history"), list) else []
            if len(hist) < seen_count:
                seen_count = 0
            for entry in hist[seen_count:]:
                ts = str(entry.get("ts") or time.strftime("%H:%M:%S"))
                lvl = str(entry.get("level") or "info").upper()
                msg = str(entry.get("message") or "")
                print(f"[{ts}] [{lvl}] {msg}", flush=True)
            seen_count = len(hist)
            cur = str(st.get("current_action") or "")
            if cur and cur != last_action and (not hist or hist[-1].get("message") != cur):
                print(f"[{time.strftime('%H:%M:%S')}] [STATUS] {cur}", flush=True)
                last_action = cur
            if not st.get("running"):
                outcome = str(st.get("outcome") or "").lower()
                err = str(st.get("error") or "")
                if outcome == "completed":
                    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] VCF {label} completed successfully.", flush=True)
                    return 0
                print(
                    f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] VCF {label} ended with outcome='{outcome}'"
                    + (f": {err}" if err else "."),
                    file=sys.stderr,
                    flush=True,
                )
                return 1
            time.sleep(2.0)
    except KeyboardInterrupt:
        print(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] Interrupt received — requesting graceful cancellation of {label}...", file=sys.stderr, flush=True)
        try:
            orchestrator.request_cancel()
        except Exception:
            pass
        return 130


def _detect_lan_ip() -> str:
    import socket
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("1.1.1.1", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return ""


def _run_cli_preflight(app_state: NetworkManagerState, mode: str) -> int:
    """Run Preflight / Dry-Run headlessly from the CLI and print checks + execution order."""
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] Running VCF Preflight / Dry-Run (mode={mode}) — no changes will be made...", flush=True)
    res = app_state.run_vcf_preflight(mode=mode)
    for chk in res.get("checks") or []:
        st = str(chk.get("status") or "ok").upper()
        print(f"  [{st:7}] {chk.get('category', '')} ({chk.get('target', '')}): {chk.get('detail', '')}", flush=True)
    if mode in ("shutdown", "both"):
        print("\nPlanned Shutdown Order:", flush=True)
        for stage in res.get("shutdown_plan") or []:
            print(f"  Domain: {stage['domain']} ({stage['type']})", flush=True)
            for s in stage.get("steps") or []:
                print(f"    {s.get('order')}. {s.get('name')} [{s.get('category')}] (current: {s.get('status')})", flush=True)
    if mode in ("startup", "both"):
        print("\nPlanned Startup Order:", flush=True)
        for stage in res.get("startup_plan") or []:
            print(f"  Domain: {stage['domain']} ({stage['type']})", flush=True)
            for idx, s in enumerate(stage.get("steps") or [], start=1):
                po = f" [power_on: {s['power_on_method']}]" if s.get("power_on_method") else ""
                print(f"    {idx}. {s.get('name')} [{s.get('category')}]{po} (current: {s.get('status')})", flush=True)
    print(f"\n{res.get('summary', '')}", flush=True)
    return 0 if res.get("ok") else 1


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    cmd_norm = str(getattr(args, "command", "") or "").strip().lower()
    want_shutdown = bool(getattr(args, "shutdown_all", False)) or cmd_norm in ("shutdownall", "shutdown-all")
    want_startup = bool(getattr(args, "startup_all", False)) or cmd_norm in ("startupall", "startup-all")
    want_dry_run = bool(getattr(args, "dry_run", False))
    want_preflight = bool(getattr(args, "preflight", False))
    if cmd_norm and not (want_shutdown or want_startup):
        print(f"ERROR: Unknown command '{args.command}'. Use ShutdownAll or StartupAll.", file=sys.stderr)
        return 2
    if want_shutdown and want_startup:
        print("ERROR: Specify either ShutdownAll or StartupAll, not both.", file=sys.stderr)
        return 2

    app_state = NetworkManagerState(args.inventory, args.env)
    if want_preflight or want_dry_run:
        mode = "shutdown" if want_shutdown else ("startup" if want_startup else "both")
        return _run_cli_preflight(app_state, mode)
    if want_shutdown:
        return _run_cli_orchestration(app_state, "shutdown")
    if want_startup:
        return _run_cli_orchestration(app_state, "startup")

    try:
        resumed_shut = app_state.resume_vcf_full_shutdown_if_needed()
        if resumed_shut and resumed_shut.get("running"):
            print("Resumed in-progress One-Click VCF Fleet Shutdown from vcf-shutdown-state.json.")
        resumed_start = app_state.resume_vcf_full_startup_if_needed()
        if resumed_start and resumed_start.get("running"):
            print("Resumed in-progress One-Click VCF Fleet Startup from vcf-shutdown-state.json.")
    except Exception as exc:
        print(f"Warning: Could not check/resume Magic Shutdown/Startup state: {exc}")
    server = ThreadingHTTPServer((args.host, args.port), make_handler(app_state))
    is_wildcard = args.host in ("0.0.0.0", "::", "")
    browser_host = "127.0.0.1" if is_wildcard else args.host
    browser_url = f"http://{browser_host}:{args.port}"
    if is_wildcard:
        lan_ip = _detect_lan_ip()
        print(f"VCF Shutdown & Startup Manager listening on all interfaces ({args.host}:{args.port}):")
        print(f"  Local:   {browser_url}")
        if lan_ip:
            print(f"  Network: http://{lan_ip}:{args.port}")
    else:
        print(f"VCF Shutdown & Startup Manager running at {browser_url}")
    print("Press Ctrl+C to stop.")

    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(browser_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping VCF Shutdown & Startup Manager.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
