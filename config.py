"""Environment (.env) and inventory loading helpers."""

import ipaddress
import json
import os
from pathlib import Path
import re
from typing import Any

from providers.mikrotik import SwitchTarget


class ConfigError(Exception):
    """Raised when inventory or credential configuration is missing or invalid."""


_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _format_env_value(value: str) -> str:
    if value == "":
        return ""
    needs_quotes = any(ch in value for ch in (" ", "\t", "#", "$", "'", '"', "="))
    if not needs_quotes:
        return value
    if "'" not in value:
        return f"'{value}'"
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _parse_env_file_map(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_env_file(env_path: Path) -> None:
    """Load key=value pairs from a .env file into os.environ without overwriting existing vars."""
    for key, value in _parse_env_file_map(env_path).items():
        os.environ.setdefault(key, value)


def get_env_status(env_path: Path, var_names: list[str]) -> dict[str, dict[str, Any]]:
    """Return whether each env var is configured (without exposing secret values)."""
    file_vars = _parse_env_file_map(env_path)
    status: dict[str, dict[str, Any]] = {}
    all_names = list(dict.fromkeys([*var_names, *file_vars.keys()]))
    for name in all_names:
        cleaned = str(name or "").strip()
        if not cleaned:
            continue
        val = file_vars.get(cleaned) or os.environ.get(cleaned, "")
        status[cleaned] = {
            "is_set": bool(val),
            "length": len(val),
        }
    return status


def upsert_env_vars(env_path: Path, updates: dict[str, str]) -> list[str]:
    """Update or append key=value entries in .env and os.environ while preserving comments."""
    cleaned_updates: dict[str, str] = {}
    for raw_key, raw_val in updates.items():
        key = str(raw_key or "").strip()
        if not key:
            continue
        if not _ENV_KEY_RE.match(key):
            raise ConfigError(
                f"Invalid environment variable name '{key}'. Use letters, numbers, and underscores only."
            )
        val = str(raw_val or "")
        if val == "":
            continue
        cleaned_updates[key] = val

    if not cleaned_updates:
        return []

    existing_lines = (
        env_path.read_text(encoding="utf-8").splitlines()
        if env_path.is_file()
        else []
    )
    new_lines: list[str] = []
    seen: set[str] = set()

    for raw_line in existing_lines:
        stripped = raw_line.strip()
        candidate = stripped[len("export "):].lstrip() if stripped.startswith("export ") else stripped
        if stripped and not stripped.startswith("#") and "=" in candidate:
            key = candidate.split("=", 1)[0].strip()
            if key in cleaned_updates:
                new_lines.append(f"{key}={_format_env_value(cleaned_updates[key])}")
                seen.add(key)
                continue
        new_lines.append(raw_line)

    for key, val in cleaned_updates.items():
        if key not in seen:
            new_lines.append(f"{key}={_format_env_value(val)}")

    env_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    for key, val in cleaned_updates.items():
        os.environ[key] = val

    return sorted(cleaned_updates.keys())


def load_inventory(inventory_path: Path) -> dict[str, Any]:
    """Load and validate the JSON inventory file."""
    if not inventory_path.is_file():
        example_path = inventory_path.with_name("inventory.example.json")
        raise ConfigError(
            f"Inventory file not found: {inventory_path}. "
            f"Copy {example_path.name} to {inventory_path.name} and enter your switch IPs."
        )

    try:
        data = json.loads(inventory_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in {inventory_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ConfigError(f"Expected a JSON object at top level of {inventory_path}.")
    return data


def _require_env(var_name: str, switch_name: str) -> str:
    value = os.environ.get(var_name, "").strip()
    if not value:
        raise ConfigError(
            f"Missing environment variable '{var_name}' for switch '{switch_name}'. "
            "Set it in .env or your shell environment."
        )
    return value


def build_mikrotik_targets(
    inventory: dict[str, Any],
    switch_filters: list[str] | None = None,
    include_hidden: bool = True,
) -> list[SwitchTarget]:
    """Build SwitchTarget objects from the 'mikrotik' section of inventory."""
    mt_cfg = inventory.get("mikrotik")
    if not isinstance(mt_cfg, dict):
        raise ConfigError("Inventory is missing a 'mikrotik' section.")

    defaults = mt_cfg.get("defaults", {})
    raw_switches = mt_cfg.get("switches", [])
    if not isinstance(raw_switches, list) or not raw_switches:
        raise ConfigError("No switches defined under 'mikrotik.switches' in inventory.")

    wanted = {s.strip().lower() for s in (switch_filters or []) if s.strip()}
    targets: list[SwitchTarget] = []

    for entry in raw_switches:
        if entry.get("enabled", True) is False:
            continue
        if not include_hidden and entry.get("visible_in_console", True) is False:
            continue

        name = str(entry.get("name") or entry.get("host") or "").strip()
        host = str(entry.get("host") or "").strip()
        if not host:
            raise ConfigError(f"Switch entry '{name or '<unnamed>'}' is missing 'host'.")

        if wanted and name.lower() not in wanted and host.lower() not in wanted:
            continue

        username_env = str(
            entry.get("username_env") or defaults.get("username_env") or "MIKROTIK_USERNAME"
        )
        password_env = str(
            entry.get("password_env") or defaults.get("password_env") or "MIKROTIK_PASSWORD"
        )

        targets.append(
            SwitchTarget(
                name=name,
                host=host,
                role=str(entry.get("role", "")),
                rack=str(entry.get("rack", "")).strip(),
                port=entry.get("port", defaults.get("port")),
                username=_require_env(username_env, name),
                password=_require_env(password_env, name),
                use_https=bool(entry.get("use_https", defaults.get("use_https", True))),
                verify_ssl=bool(entry.get("verify_ssl", defaults.get("verify_ssl", False))),
                timeout=float(entry.get("timeout", defaults.get("timeout", 5.0))),
            )
        )

    if wanted and not targets:
        raise ConfigError(f"No configured MikroTik switches matched: {', '.join(switch_filters or [])}")
    return targets


def update_switch_rack(inventory_path: Path, switch_name: str, rack: str) -> dict[str, Any]:
    """Update a MikroTik switch's rack assignment in inventory.json and save the file."""
    inventory = load_inventory(inventory_path)
    mt_cfg = inventory.get("mikrotik")
    if not isinstance(mt_cfg, dict) or not isinstance(mt_cfg.get("switches"), list):
        raise ConfigError("Inventory is missing 'mikrotik.switches'.")

    target_key = switch_name.strip().lower()
    cleaned_rack = rack.strip()
    matched = False

    for entry in mt_cfg["switches"]:
        name = str(entry.get("name") or entry.get("host") or "").strip().lower()
        host = str(entry.get("host") or "").strip().lower()
        if target_key in (name, host):
            if cleaned_rack:
                entry["rack"] = cleaned_rack
            else:
                entry.pop("rack", None)
            matched = True
            break

    if not matched:
        raise ConfigError(f"Switch '{switch_name}' was not found in {inventory_path.name}.")

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def save_mikrotik_switch(
    inventory_path: Path,
    switch_data: dict[str, Any],
    original_name: str | None = None,
) -> dict[str, Any]:
    """Add or update a MikroTik switch entry in inventory.json."""
    name = str(switch_data.get("name", "")).strip()
    host = str(switch_data.get("host", "")).strip()
    if not name:
        raise ConfigError("Switch name is required.")
    if not host:
        raise ConfigError("Switch IP / host is required.")

    inventory = (
        load_inventory(inventory_path)
        if inventory_path.is_file()
        else {"mikrotik": {"defaults": {}, "switches": []}}
    )
    mt_cfg = inventory.setdefault("mikrotik", {})
    switches = mt_cfg.setdefault("switches", [])
    if not isinstance(switches, list):
        raise ConfigError("Inventory 'mikrotik.switches' must be a list.")

    entry: dict[str, Any] = {
        "name": name,
        "host": host,
    }
    role = str(switch_data.get("role", "")).strip()
    if role:
        entry["role"] = role
    rack = str(switch_data.get("rack", "")).strip()
    if rack:
        entry["rack"] = rack
    if "use_https" in switch_data and switch_data["use_https"] is not None:
        entry["use_https"] = bool(switch_data["use_https"])
    port_raw = str(switch_data.get("port", "") or "").strip()
    if port_raw:
        try:
            port_num = int(port_raw)
        except ValueError as exc:
            raise ConfigError("Port must be an integer between 1 and 65535.") from exc
        if not 1 <= port_num <= 65535:
            raise ConfigError("Port must be between 1 and 65535.")
        entry["port"] = port_num

    user_env = str(switch_data.get("username_env", "")).strip()
    pass_env = str(switch_data.get("password_env", "")).strip()
    if user_env:
        if not _ENV_KEY_RE.match(user_env):
            raise ConfigError(f"Invalid username_env '{user_env}'.")
        entry["username_env"] = user_env
    if pass_env:
        if not _ENV_KEY_RE.match(pass_env):
            raise ConfigError(f"Invalid password_env '{pass_env}'.")
        entry["password_env"] = pass_env

    if switch_data.get("enabled") is False:
        entry["enabled"] = False
    if switch_data.get("visible_in_console") is False:
        entry["visible_in_console"] = False

    match_key = (original_name or name).strip().lower()
    for idx, existing in enumerate(switches):
        ex_name = str(existing.get("name") or existing.get("host") or "").strip().lower()
        if ex_name == match_key:
            if name.lower() != match_key and any(
                i != idx and str(s.get("name", "")).strip().lower() == name.lower()
                for i, s in enumerate(switches)
            ):
                raise ConfigError(f"Another switch named '{name}' already exists.")
            if "ignored_ports" in switch_data:
                raw_ignored = switch_data.get("ignored_ports") or []
            else:
                raw_ignored = existing.get("ignored_ports") or []
            cleaned_ignored = (
                sorted({str(p).strip() for p in raw_ignored if str(p).strip()})
                if isinstance(raw_ignored, list)
                else []
            )
            if cleaned_ignored:
                entry["ignored_ports"] = cleaned_ignored
            switches[idx] = entry
            break
    else:
        if any(str(s.get("name", "")).strip().lower() == name.lower() for s in switches):
            raise ConfigError(f"A switch named '{name}' already exists.")
        if isinstance(switch_data.get("ignored_ports"), list):
            cleaned_ignored = sorted(
                {str(p).strip() for p in switch_data["ignored_ports"] if str(p).strip()}
            )
            if cleaned_ignored:
                entry["ignored_ports"] = cleaned_ignored
        switches.append(entry)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def set_switch_visibility(
    inventory_path: Path,
    switch_name: str,
    visible: bool,
) -> dict[str, Any]:
    """Set whether a MikroTik switch appears in the main console views."""
    inventory = load_inventory(inventory_path)
    mt_cfg = inventory.get("mikrotik")
    if not isinstance(mt_cfg, dict) or not isinstance(mt_cfg.get("switches"), list):
        raise ConfigError("Inventory is missing 'mikrotik.switches'.")

    target_key = str(switch_name or "").strip().lower()
    matched = False
    for entry in mt_cfg["switches"]:
        name = str(entry.get("name") or entry.get("host") or "").strip().lower()
        host = str(entry.get("host") or "").strip().lower()
        if target_key in (name, host):
            if visible:
                entry.pop("visible_in_console", None)
            else:
                entry["visible_in_console"] = False
            matched = True
            break

    if not matched:
        raise ConfigError(f"Switch '{switch_name}' was not found in {inventory_path.name}.")

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def load_unifi_devices(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    """Return normalized UniFi device entries from inventory['unifi']['devices']."""
    unifi_cfg = inventory.get("unifi", {})
    if not isinstance(unifi_cfg, dict):
        return []
    raw_devices = unifi_cfg.get("devices", [])
    if not isinstance(raw_devices, list):
        return []

    devices: list[dict[str, Any]] = []
    for entry in raw_devices:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("host") or entry.get("mac") or entry.get("id") or "").strip()
        dev_id = str(entry.get("id") or entry.get("mac") or name).strip()
        if not dev_id:
            continue
        devices.append(
            {
                "id": dev_id,
                "name": name or dev_id,
                "mac": str(entry.get("mac") or "").strip().lower(),
                "host": str(entry.get("host") or "").strip(),
                "model": str(entry.get("model") or "").strip(),
                "device_type": str(entry.get("device_type") or "other").strip().lower() or "other",
                "rack": str(entry.get("rack") or "").strip(),
                "state": str(entry.get("state") or "").strip(),
                "visible_in_console": entry.get("visible_in_console", True) is not False,
            }
        )
    return devices


def _unifi_match_keys(entry: dict[str, Any]) -> set[str]:
    keys: set[str] = set()
    for field in ("id", "mac", "name"):
        val = str(entry.get(field) or "").strip().lower()
        if val:
            keys.add(val)
    return keys


def save_unifi_device(
    inventory_path: Path,
    device_data: dict[str, Any],
    original_id: str | None = None,
) -> dict[str, Any]:
    """Add or update a UniFi device entry in inventory['unifi']['devices']."""
    name = str(device_data.get("name", "")).strip()
    mac = str(device_data.get("mac", "")).strip().lower()
    dev_id = str(device_data.get("id") or mac or name).strip()
    if not name and not dev_id:
        raise ConfigError("UniFi device name or ID/MAC is required.")
    if not name:
        name = dev_id

    inventory = (
        load_inventory(inventory_path)
        if inventory_path.is_file()
        else {"mikrotik": {"defaults": {}, "switches": []}, "unifi": {}}
    )
    unifi_cfg = inventory.setdefault("unifi", {})
    if not isinstance(unifi_cfg, dict):
        unifi_cfg = {}
        inventory["unifi"] = unifi_cfg
    devices = unifi_cfg.setdefault("devices", [])
    if not isinstance(devices, list):
        raise ConfigError("Inventory 'unifi.devices' must be a list.")

    entry: dict[str, Any] = {
        "id": dev_id,
        "name": name,
    }
    if mac:
        entry["mac"] = mac
    host = str(device_data.get("host", "")).strip()
    if host:
        entry["host"] = host
    model = str(device_data.get("model", "")).strip()
    if model:
        entry["model"] = model
    dev_type = str(device_data.get("device_type") or "switch").strip().lower()
    if dev_type:
        entry["device_type"] = dev_type
    rack = str(device_data.get("rack", "")).strip()
    if rack:
        entry["rack"] = rack
    state = str(device_data.get("state", "")).strip()
    if state:
        entry["state"] = state
    if device_data.get("visible_in_console") is False:
        entry["visible_in_console"] = False

    match_key = (original_id or dev_id).strip().lower()
    for idx, existing in enumerate(devices):
        if isinstance(existing, dict) and match_key in _unifi_match_keys(existing):
            devices[idx] = entry
            break
    else:
        devices.append(entry)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def merge_discovered_unifi_devices(
    inventory_path: Path,
    discovered: list[dict[str, Any]],
) -> dict[str, Any]:
    """Merge discovered UniFi devices into inventory.json, preserving rack and visibility choices."""
    inventory = (
        load_inventory(inventory_path)
        if inventory_path.is_file()
        else {"mikrotik": {"defaults": {}, "switches": []}, "unifi": {}}
    )
    unifi_cfg = inventory.setdefault("unifi", {})
    if not isinstance(unifi_cfg, dict):
        unifi_cfg = {}
        inventory["unifi"] = unifi_cfg
    existing_list = unifi_cfg.get("devices", [])
    if not isinstance(existing_list, list):
        existing_list = []

    merged: list[dict[str, Any]] = []
    seen_indices: set[int] = set()

    for disc in discovered:
        disc_keys = _unifi_match_keys(disc)
        matched_idx: int | None = None
        matched_existing: dict[str, Any] = {}
        for idx, ex in enumerate(existing_list):
            if idx in seen_indices or not isinstance(ex, dict):
                continue
            if disc_keys & _unifi_match_keys(ex):
                matched_idx = idx
                matched_existing = ex
                seen_indices.add(idx)
                break

        dev_type = str(disc.get("device_type") or matched_existing.get("device_type") or "other").strip().lower()
        # Preserve existing choice; default newly discovered switches/gateways visible and APs/other hidden
        if matched_idx is not None and "visible_in_console" in matched_existing:
            visible = matched_existing.get("visible_in_console") is not False
        elif matched_idx is not None:
            visible = True
        else:
            visible = dev_type in ("switch", "gateway")

        entry: dict[str, Any] = {
            "id": str(disc.get("id") or matched_existing.get("id") or disc.get("mac") or disc.get("name")),
            "name": str(disc.get("name") or matched_existing.get("name") or "UniFi Device"),
        }
        mac = str(disc.get("mac") or matched_existing.get("mac") or "").strip().lower()
        if mac:
            entry["mac"] = mac
        host = str(disc.get("host") or matched_existing.get("host") or "").strip()
        if host:
            entry["host"] = host
        model = str(disc.get("model") or matched_existing.get("model") or "").strip()
        if model:
            entry["model"] = model
        if dev_type:
            entry["device_type"] = dev_type
        rack = str(matched_existing.get("rack") or disc.get("rack") or "").strip()
        if rack:
            entry["rack"] = rack
        state = str(disc.get("state") or matched_existing.get("state") or "").strip()
        if state:
            entry["state"] = state
        if not visible:
            entry["visible_in_console"] = False
        merged.append(entry)

    # Keep any manually added UniFi devices that weren't in the live discovery list
    for idx, ex in enumerate(existing_list):
        if idx not in seen_indices and isinstance(ex, dict):
            merged.append(ex)

    unifi_cfg["devices"] = merged
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def set_unifi_device_visibility(
    inventory_path: Path,
    device_id: str,
    visible: bool,
) -> dict[str, Any]:
    """Toggle whether a UniFi device is shown in the console."""
    inventory = load_inventory(inventory_path)
    unifi_cfg = inventory.get("unifi", {})
    devices = unifi_cfg.get("devices", []) if isinstance(unifi_cfg, dict) else []
    target = str(device_id or "").strip().lower()
    matched = False
    for entry in devices:
        if isinstance(entry, dict) and target in _unifi_match_keys(entry):
            if visible:
                entry.pop("visible_in_console", None)
            else:
                entry["visible_in_console"] = False
            matched = True
            break

    if not matched:
        raise ConfigError(f"UniFi device '{device_id}' was not found in {inventory_path.name}.")

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def set_unifi_bulk_visibility(inventory_path: Path, mode: str) -> dict[str, Any]:
    """Bulk update UniFi device console visibility ('all', 'none', or 'switches_only')."""
    inventory = load_inventory(inventory_path)
    unifi_cfg = inventory.get("unifi", {})
    devices = unifi_cfg.get("devices", []) if isinstance(unifi_cfg, dict) else []
    cleaned_mode = str(mode or "").strip().lower()
    if cleaned_mode not in ("all", "none", "switches_only"):
        raise ConfigError(f"Invalid bulk visibility mode '{mode}'.")

    for entry in devices:
        if not isinstance(entry, dict):
            continue
        if cleaned_mode == "all":
            entry.pop("visible_in_console", None)
        elif cleaned_mode == "none":
            entry["visible_in_console"] = False
        else:
            dev_type = str(entry.get("device_type") or "").strip().lower()
            if dev_type in ("switch", "gateway"):
                entry.pop("visible_in_console", None)
            else:
                entry["visible_in_console"] = False

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def update_unifi_device_rack(
    inventory_path: Path,
    device_id: str,
    rack: str,
) -> dict[str, Any]:
    """Update a UniFi device's rack assignment in inventory.json."""
    inventory = load_inventory(inventory_path)
    unifi_cfg = inventory.get("unifi", {})
    devices = unifi_cfg.get("devices", []) if isinstance(unifi_cfg, dict) else []
    target = str(device_id or "").strip().lower()
    cleaned_rack = rack.strip()
    matched = False
    for entry in devices:
        if isinstance(entry, dict) and target in _unifi_match_keys(entry):
            if cleaned_rack:
                entry["rack"] = cleaned_rack
            else:
                entry.pop("rack", None)
            matched = True
            break

    if not matched:
        raise ConfigError(f"UniFi device '{device_id}' was not found in {inventory_path.name}.")

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_unifi_device(inventory_path: Path, device_id: str) -> dict[str, Any]:
    """Remove a UniFi device from inventory['unifi']['devices']."""
    inventory = load_inventory(inventory_path)
    unifi_cfg = inventory.get("unifi", {})
    if isinstance(unifi_cfg, dict) and isinstance(unifi_cfg.get("devices"), list):
        target = str(device_id or "").strip().lower()
        unifi_cfg["devices"] = [
            entry
            for entry in unifi_cfg["devices"]
            if not (isinstance(entry, dict) and target in _unifi_match_keys(entry))
        ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_mikrotik_switch(inventory_path: Path, switch_name: str) -> dict[str, Any]:
    """Remove a MikroTik switch from inventory.json."""
    target = str(switch_name or "").strip().lower()
    inventory = load_inventory(inventory_path)
    mt_cfg = inventory.get("mikrotik", {})
    switches = mt_cfg.get("switches", [])
    if isinstance(switches, list):
        mt_cfg["switches"] = [
            sw
            for sw in switches
            if str(sw.get("name") or sw.get("host") or "").strip().lower() != target
        ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



DNS_SERVER_PROVIDERS = (
    "active_directory",
    "powerdns",
    "technitium",
    "bind_rfc2136",
)


def load_dns_server_config(inventory: dict[str, Any]) -> dict[str, Any]:
    """Return normalized remote DNS server configuration from inventory['dns_server']."""
    raw = inventory.get("dns_server", {})
    if not isinstance(raw, dict):
        raw = {}
    provider = str(raw.get("provider") or "active_directory").strip().lower()
    if provider not in DNS_SERVER_PROVIDERS:
        provider = "active_directory"
    port_val = raw.get("port")
    return {
        "enabled": bool(raw.get("enabled", False)),
        "provider": provider,
        "host": str(raw.get("host") or "").strip(),
        "port": int(port_val) if str(port_val or "").strip().isdigit() else None,
        "zone": str(raw.get("zone") or "").strip(),
        "username_env": str(raw.get("username_env") or "DNS_USERNAME").strip() or "DNS_USERNAME",
        "password_env": str(raw.get("password_env") or "DNS_PASSWORD").strip() or "DNS_PASSWORD",
        "api_key_env": str(raw.get("api_key_env") or "DNS_API_KEY").strip() or "DNS_API_KEY",
        "tsig_key_name": str(raw.get("tsig_key_name") or "").strip(),
        "use_https": bool(raw.get("use_https", False)),
        "verify_ssl": bool(raw.get("verify_ssl", False)),
    }


def save_environment_config(
    inventory_path: Path,
    unifi_data: dict[str, Any] | None = None,
    vcf_data: dict[str, Any] | None = None,
    dns_server_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Update UniFi, VMware VCF 9.x, and/or remote DNS server settings in inventory.json."""
    inventory = load_inventory(inventory_path)

    if isinstance(unifi_data, dict):
        cur = inventory.get("unifi", {}) if isinstance(inventory.get("unifi"), dict) else {}
        inventory["unifi"] = {
            **cur,
            "enabled": bool(unifi_data.get("enabled", cur.get("enabled", False))),
            "host": str(unifi_data.get("host", cur.get("host", ""))).strip(),
            "site": str(unifi_data.get("site", cur.get("site", "default"))).strip() or "default",
            "api_key_env": str(unifi_data.get("api_key_env", cur.get("api_key_env", "UNIFI_API_KEY"))).strip() or "UNIFI_API_KEY",
            "username_env": str(unifi_data.get("username_env", cur.get("username_env", "UNIFI_USERNAME"))).strip() or "UNIFI_USERNAME",
            "password_env": str(unifi_data.get("password_env", cur.get("password_env", "UNIFI_PASSWORD"))).strip() or "UNIFI_PASSWORD",
            "verify_ssl": bool(unifi_data.get("verify_ssl", cur.get("verify_ssl", False))),
        }

    if isinstance(vcf_data, dict):
        cur_vcf = inventory.get("vmware_vcf", {}) if isinstance(inventory.get("vmware_vcf"), dict) else {}
        cur_vc = cur_vcf.get("vcenter", {}) if isinstance(cur_vcf.get("vcenter"), dict) else {}
        cur_nsx = cur_vcf.get("nsx", {}) if isinstance(cur_vcf.get("nsx"), dict) else {}
        in_vc = vcf_data.get("vcenter", {}) if isinstance(vcf_data.get("vcenter"), dict) else {}
        in_nsx = vcf_data.get("nsx", {}) if isinstance(vcf_data.get("nsx"), dict) else {}

        inventory["vmware_vcf"] = {
            **cur_vcf,
            "enabled": bool(vcf_data.get("enabled", cur_vcf.get("enabled", False))),
            "vcenter": {
                **cur_vc,
                "host": str(in_vc.get("host", cur_vc.get("host", ""))).strip(),
                "username_env": str(in_vc.get("username_env", cur_vc.get("username_env", "VCENTER_USERNAME"))).strip() or "VCENTER_USERNAME",
                "password_env": str(in_vc.get("password_env", cur_vc.get("password_env", "VCENTER_PASSWORD"))).strip() or "VCENTER_PASSWORD",
                "verify_ssl": bool(in_vc.get("verify_ssl", cur_vc.get("verify_ssl", False))),
            },
            "nsx": {
                **cur_nsx,
                "host": str(in_nsx.get("host", cur_nsx.get("host", ""))).strip(),
                "username_env": str(in_nsx.get("username_env", cur_nsx.get("username_env", "NSX_USERNAME"))).strip() or "NSX_USERNAME",
                "password_env": str(in_nsx.get("password_env", cur_nsx.get("password_env", "NSX_PASSWORD"))).strip() or "NSX_PASSWORD",
                "verify_ssl": bool(in_nsx.get("verify_ssl", cur_nsx.get("verify_ssl", False))),
            },
        }

    if isinstance(dns_server_data, dict):
        cur_dns = load_dns_server_config(inventory)
        provider = str(dns_server_data.get("provider", cur_dns["provider"])).strip().lower()
        if provider not in DNS_SERVER_PROVIDERS:
            raise ConfigError(
                f"Unsupported DNS provider '{provider}'. Choose one of: {', '.join(DNS_SERVER_PROVIDERS)}."
            )
        port_raw = str(
            dns_server_data.get("port")
            if "port" in dns_server_data
            else (cur_dns["port"] or "")
        ).strip()
        port_val: int | None = None
        if port_raw:
            try:
                port_val = int(port_raw)
            except ValueError as exc:
                raise ConfigError("DNS port must be an integer between 1 and 65535.") from exc
            if not 1 <= port_val <= 65535:
                raise ConfigError("DNS port must be between 1 and 65535.")

        dns_entry: dict[str, Any] = {
            "enabled": bool(dns_server_data.get("enabled", cur_dns["enabled"])),
            "provider": provider,
            "host": str(dns_server_data.get("host", cur_dns["host"])).strip(),
            "zone": str(dns_server_data.get("zone", cur_dns["zone"])).strip(),
            "username_env": str(dns_server_data.get("username_env", cur_dns["username_env"])).strip() or "DNS_USERNAME",
            "password_env": str(dns_server_data.get("password_env", cur_dns["password_env"])).strip() or "DNS_PASSWORD",
            "api_key_env": str(dns_server_data.get("api_key_env", cur_dns["api_key_env"])).strip() or "DNS_API_KEY",
            "use_https": bool(dns_server_data.get("use_https", cur_dns["use_https"])),
            "verify_ssl": bool(dns_server_data.get("verify_ssl", cur_dns["verify_ssl"])),
        }
        if port_val is not None:
            dns_entry["port"] = port_val
        tsig = str(dns_server_data.get("tsig_key_name", cur_dns["tsig_key_name"])).strip()
        if tsig:
            dns_entry["tsig_key_name"] = tsig
        inventory["dns_server"] = dns_entry

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def load_vlan_catalog(inventory: dict[str, Any]) -> list[dict[str, str]]:
    """Return planned/catalog VLAN entries from inventory['vlans'] including optional CIDR."""
    raw = inventory.get("vlans", [])
    if not isinstance(raw, list):
        return []
    result: list[dict[str, str]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        vid = str(entry.get("id", "")).strip()
        if not vid:
            continue
        result.append(
            {
                "id": vid,
                "name": str(entry.get("name", "")).strip(),
                "cidr": str(entry.get("cidr", "")).strip(),
            }
        )
    return result


def _normalize_optional_cidr(cidr_raw: str | None) -> str:
    cleaned = str(cidr_raw or "").strip()
    if not cleaned:
        return ""
    try:
        return str(ipaddress.ip_network(cleaned, strict=False))
    except ValueError as exc:
        raise ConfigError(f"Invalid CIDR '{cleaned}': {exc}") from exc


def save_catalog_vlan(
    inventory_path: Path,
    vlan_id: str,
    name: str,
    cidr: str | None = None,
    sync_ipam: bool = False,
) -> dict[str, Any]:
    """Add or update a VLAN entry (id, name, cidr) in inventory.json."""
    vid = str(vlan_id or "").strip()
    try:
        vid_num = int(vid)
    except ValueError as exc:
        raise ConfigError("VLAN ID must be an integer between 1 and 4094.") from exc
    if not 1 <= vid_num <= 4094:
        raise ConfigError("VLAN ID must be between 1 and 4094.")

    cleaned_vid = str(vid_num)
    cleaned_name = str(name or "").strip()
    cleaned_cidr = _normalize_optional_cidr(cidr) if cidr is not None else None

    inventory = load_inventory(inventory_path)
    vlans = inventory.setdefault("vlans", [])
    if not isinstance(vlans, list):
        raise ConfigError("Inventory 'vlans' must be a list.")

    final_cidr = ""
    for entry in vlans:
        if isinstance(entry, dict) and str(entry.get("id", "")).strip() == cleaned_vid:
            entry["name"] = cleaned_name
            if cleaned_cidr is not None:
                entry["cidr"] = cleaned_cidr
            else:
                entry.setdefault("cidr", "")
            final_cidr = str(entry.get("cidr") or "").strip()
            break
    else:
        final_cidr = cleaned_cidr or ""
        vlans.append({"id": cleaned_vid, "name": cleaned_name, "cidr": final_cidr})

    vlans.sort(key=lambda item: int(str(item.get("id", 0))))
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")

    if sync_ipam and final_cidr:
        existing_ipam = load_ipam_state(inventory)
        matched_blk = next(
            (b for b in existing_ipam["blocks"] if str(b.get("vlan_id") or "") == cleaned_vid),
            None,
        )
        save_ipam_block(
            inventory_path,
            {
                "id": matched_blk["id"] if matched_blk else _slug_id("blk", f"vlan-{cleaned_vid}"),
                "name": matched_blk["name"] if matched_blk else (cleaned_name or f"VLAN-{cleaned_vid}"),
                "cidr": final_cidr,
                "vlan_id": cleaned_vid,
                "gateway": matched_blk.get("gateway", "") if matched_blk else "",
                "dns_zone": matched_blk.get("dns_zone", "") if matched_blk else "",
                "reverse_zone": compute_reverse_zone_for_cidr(final_cidr),
            },
        )
        return load_inventory(inventory_path)
    return inventory


def sync_discovered_vlans_to_catalog(
    inventory_path: Path,
    discovered: list[dict[str, str]],
) -> dict[str, Any]:
    """Ensure all discovered MikroTik/UniFi VLANs exist in inventory['vlans'] with a cidr keypair."""
    inventory = load_inventory(inventory_path)
    vlans = inventory.setdefault("vlans", [])
    if not isinstance(vlans, list):
        vlans = []
        inventory["vlans"] = vlans

    by_id: dict[str, dict[str, Any]] = {}
    for entry in vlans:
        if isinstance(entry, dict):
            vid = str(entry.get("id", "")).strip()
            if vid:
                if "cidr" not in entry:
                    entry["cidr"] = ""
                by_id[vid] = entry

    changed = False
    for item in discovered:
        vid_raw = str(item.get("id") or item.get("vlan_id") or "").strip()
        if not vid_raw.isdigit():
            continue
        vid_num = int(vid_raw)
        if not 1 <= vid_num <= 4094:
            continue
        vid = str(vid_num)
        vname = str(item.get("name") or "").strip()
        raw_cidr = str(item.get("cidr") or "").strip()
        norm_cidr = ""
        if raw_cidr:
            try:
                norm_cidr = str(ipaddress.ip_network(raw_cidr, strict=False))
            except ValueError:
                norm_cidr = ""

        if vid in by_id:
            existing = by_id[vid]
            if vname and not str(existing.get("name") or "").strip():
                existing["name"] = vname
                changed = True
            if norm_cidr and not str(existing.get("cidr") or "").strip():
                existing["cidr"] = norm_cidr
                changed = True
            if "cidr" not in existing:
                existing["cidr"] = ""
                changed = True
        else:
            new_entry = {"id": vid, "name": vname or f"vlan{vid}", "cidr": norm_cidr}
            vlans.append(new_entry)
            by_id[vid] = new_entry
            changed = True

    if changed:
        vlans.sort(key=lambda item: int(str(item.get("id", 0))))
        inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def load_unifi_networks(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    """Return normalized UniFi networks stored under inventory['unifi']['networks']."""
    unifi_cfg = inventory.get("unifi", {})
    if not isinstance(unifi_cfg, dict):
        return []
    raw = unifi_cfg.get("networks", [])
    if not isinstance(raw, list):
        return []
    networks: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        networks.append(
            {
                "id": str(entry.get("id") or name),
                "name": name,
                "vlan_id": str(entry.get("vlan_id") or "1").strip(),
                "ip_subnet": str(entry.get("ip_subnet") or "").strip(),
                "cidr": str(entry.get("cidr") or "").strip(),
                "gateway": str(entry.get("gateway") or "").strip(),
                "dhcp_start": str(entry.get("dhcp_start") or "").strip(),
                "dhcp_stop": str(entry.get("dhcp_stop") or "").strip(),
                "enabled": entry.get("enabled", True) is not False,
            }
        )
    return networks


def save_unifi_networks(inventory_path: Path, networks: list[dict[str, Any]]) -> dict[str, Any]:
    """Save discovered UniFi networks (VLANs + CIDRs) into inventory['unifi']['networks']."""
    inventory = load_inventory(inventory_path)
    unifi_cfg = inventory.setdefault("unifi", {})
    if not isinstance(unifi_cfg, dict):
        unifi_cfg = {}
        inventory["unifi"] = unifi_cfg
    unifi_cfg["networks"] = networks
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_catalog_vlan(inventory_path: Path, vlan_id: str) -> dict[str, Any]:
    """Remove a planned VLAN entry from inventory.json."""
    cleaned_vid = str(vlan_id or "").strip()
    inventory = load_inventory(inventory_path)
    vlans = inventory.get("vlans", [])
    if isinstance(vlans, list):
        inventory["vlans"] = [
            entry
            for entry in vlans
            if not (isinstance(entry, dict) and str(entry.get("id", "")).strip() == cleaned_vid)
        ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def load_mtu_policy(inventory: dict[str, Any]) -> dict[str, Any]:
    """Return consistent MTU/L2MTU policy and per-switch ignored ports from inventory."""
    raw = inventory.get("mtu_policy", {})
    if not isinstance(raw, dict):
        raw = {}

    ignored_set: set[str] = set()
    # Read per-switch ignored_ports from mikrotik.switches
    mt_cfg = inventory.get("mikrotik", {})
    if isinstance(mt_cfg, dict) and isinstance(mt_cfg.get("switches"), list):
        for sw in mt_cfg["switches"]:
            if not isinstance(sw, dict):
                continue
            sw_name = str(sw.get("name") or sw.get("host") or "").strip()
            sw_ignored = sw.get("ignored_ports", [])
            if sw_name and isinstance(sw_ignored, list):
                for iface in sw_ignored:
                    iface_str = str(iface).strip()
                    if iface_str:
                        ignored_set.add(f"{sw_name}:{iface_str}")

    # Fallback support for legacy top-level mtu_policy.ignored_ports
    legacy_ignored = raw.get("ignored_ports", [])
    if isinstance(legacy_ignored, list):
        for entry in legacy_ignored:
            cleaned = str(entry).strip()
            if cleaned:
                ignored_set.add(cleaned)

    return {
        "target_mtu": str(raw.get("target_mtu", "")).strip(),
        "target_l2mtu": str(raw.get("target_l2mtu", "")).strip(),
        "ignore_hw_capped": bool(raw.get("ignore_hw_capped", False)),
        "ignored_ports": sorted(ignored_set),
    }


def _apply_switch_ignored_ports(inventory: dict[str, Any], ignored_pairs: list[str]) -> None:
    """Distribute 'switch:interface' ignore entries into each switch's ignored_ports list."""
    by_switch: dict[str, set[str]] = {}
    for item in ignored_pairs:
        text = str(item).strip()
        if ":" not in text:
            continue
        sw_part, iface_part = text.split(":", 1)
        sw_key = sw_part.strip().lower()
        iface = iface_part.strip()
        if sw_key and iface:
            by_switch.setdefault(sw_key, set()).add(iface)

    mt_cfg = inventory.get("mikrotik", {})
    switches = mt_cfg.get("switches", []) if isinstance(mt_cfg, dict) else []
    if not isinstance(switches, list):
        return

    for sw in switches:
        if not isinstance(sw, dict):
            continue
        sw_name = str(sw.get("name") or "").strip().lower()
        sw_host = str(sw.get("host") or "").strip().lower()
        ports = sorted(by_switch.get(sw_name) or by_switch.get(sw_host) or set())
        if ports:
            sw["ignored_ports"] = ports
        else:
            sw.pop("ignored_ports", None)


def save_mtu_policy(
    inventory_path: Path,
    target_mtu: str = "",
    target_l2mtu: str = "",
    ignore_hw_capped: bool | None = None,
    ignored_ports: list[str] | None = None,
) -> dict[str, Any]:
    """Save the consistent MTU/L2MTU policy and per-switch ignore rules in inventory.json."""
    cleaned_mtu = str(target_mtu or "").strip()
    cleaned_l2mtu = str(target_l2mtu or "").strip()

    for label, val, min_v, max_v in (
        ("Target MTU", cleaned_mtu, 68, 10218),
        ("Target L2MTU", cleaned_l2mtu, 68, 10218),
    ):
        if val:
            try:
                num = int(val)
            except ValueError as exc:
                raise ConfigError(f"{label} must be an integer.") from exc
            if not min_v <= num <= max_v:
                raise ConfigError(f"{label} must be between {min_v} and {max_v}.")

    inventory = load_inventory(inventory_path)
    existing = load_mtu_policy(inventory)
    final_ignore_hw = existing["ignore_hw_capped"] if ignore_hw_capped is None else bool(ignore_hw_capped)

    if ignored_ports is not None:
        _apply_switch_ignored_ports(inventory, ignored_ports)

    if cleaned_mtu or cleaned_l2mtu or final_ignore_hw:
        policy: dict[str, Any] = {
            "target_mtu": cleaned_mtu,
            "target_l2mtu": cleaned_l2mtu,
        }
        if final_ignore_hw:
            policy["ignore_hw_capped"] = True
        inventory["mtu_policy"] = policy
    else:
        inventory.pop("mtu_policy", None)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def set_mtu_port_ignored(
    inventory_path: Path,
    switch_name: str,
    interface: str,
    ignore: bool = True,
) -> dict[str, Any]:
    """Add or remove a port from the target switch's 'ignored_ports' list in inventory.json."""
    sw = str(switch_name or "").strip()
    iface = str(interface or "").strip()
    if not sw or not iface:
        raise ConfigError("Switch name and interface are required.")

    inventory = load_inventory(inventory_path)
    mt_cfg = inventory.get("mikrotik")
    if not isinstance(mt_cfg, dict) or not isinstance(mt_cfg.get("switches"), list):
        raise ConfigError("Inventory is missing 'mikrotik.switches'.")

    target_key = sw.lower()
    matched = False
    for entry in mt_cfg["switches"]:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or entry.get("host") or "").strip().lower()
        host = str(entry.get("host") or "").strip().lower()
        if target_key in (name, host):
            current = {
                str(p).strip()
                for p in (entry.get("ignored_ports") or [])
                if str(p).strip()
            }
            if ignore:
                current.add(iface)
            else:
                current.discard(iface)
            if current:
                entry["ignored_ports"] = sorted(current)
            else:
                entry.pop("ignored_ports", None)
            matched = True
            break

    if not matched:
        raise ConfigError(f"Switch '{switch_name}' was not found in {inventory_path.name}.")

    # Clean up any legacy top-level mtu_policy.ignored_ports if present
    raw_policy = inventory.get("mtu_policy")
    if isinstance(raw_policy, dict) and "ignored_ports" in raw_policy:
        legacy_list = [
            str(p).strip()
            for p in (raw_policy.get("ignored_ports") or [])
            if str(p).strip() and str(p).strip().lower() != f"{target_key}:{iface.lower()}"
        ]
        if legacy_list:
            # Merge remaining legacy entries onto matching switches without clearing existing ones
            by_sw: dict[str, set[str]] = {}
            for item in legacy_list:
                if ":" not in item:
                    continue
                sw_part, if_part = item.split(":", 1)
                if sw_part.strip() and if_part.strip():
                    by_sw.setdefault(sw_part.strip().lower(), set()).add(if_part.strip())
            for sw_entry in mt_cfg["switches"]:
                if not isinstance(sw_entry, dict):
                    continue
                s_name = str(sw_entry.get("name") or "").strip().lower()
                s_host = str(sw_entry.get("host") or "").strip().lower()
                extra = by_sw.get(s_name) or by_sw.get(s_host)
                if extra:
                    merged = {str(p).strip() for p in (sw_entry.get("ignored_ports") or []) if str(p).strip()} | extra
                    sw_entry["ignored_ports"] = sorted(merged)
        raw_policy.pop("ignored_ports", None)
        if not (raw_policy.get("target_mtu") or raw_policy.get("target_l2mtu") or raw_policy.get("ignore_hw_capped")):
            inventory.pop("mtu_policy", None)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def load_external_bgp_peers(inventory: dict[str, Any]) -> list[dict[str, Any]]:
    """Return planned/external eBGP peers from inventory['external_bgp_peers']."""
    raw = inventory.get("external_bgp_peers", [])
    if not isinstance(raw, list):
        return []
    peers: list[dict[str, Any]] = []
    for entry in raw:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip()
        remote_address = str(entry.get("remote_address", "")).strip()
        if not name or not remote_address:
            continue
        targets = entry.get("target_switches", [])
        peers.append(
            {
                "name": name,
                "source_type": str(entry.get("source_type", "NSX Edge")).strip() or "NSX Edge",
                "remote_address": remote_address,
                "remote_as": str(entry.get("remote_as", "")).strip(),
                "local_as": str(entry.get("local_as", "")).strip(),
                "local_address": str(entry.get("local_address", "")).strip(),
                "local_role": str(entry.get("local_role", "ebgp")).strip() or "ebgp",
                "vlan_id": str(entry.get("vlan_id", "")).strip(),
                "vlan_name": str(entry.get("vlan_name", "")).strip(),
                "output_default_originate": str(entry.get("output_default_originate", "")).strip(),
                "multihop": bool(entry.get("multihop", False)),
                "target_switches": [str(s).strip() for s in targets if str(s).strip()]
                if isinstance(targets, list)
                else [],
                "notes": str(entry.get("notes") or entry.get("description") or "").strip(),
            }
        )
    return peers


def save_external_bgp_peer(inventory_path: Path, peer: dict[str, Any]) -> dict[str, Any]:
    """Add or update an external/planned eBGP peer in inventory.json."""
    name = str(peer.get("name", "")).strip()
    remote_address = str(peer.get("remote_address", "")).strip()
    remote_as = str(peer.get("remote_as", "")).strip()
    local_as = str(peer.get("local_as", "")).strip()

    if not name:
        raise ConfigError("External peer name is required.")
    if not remote_address:
        raise ConfigError("External peer IP address is required.")
    for label, val in (("Remote AS", remote_as), ("Local AS", local_as)):
        try:
            num = int(val)
        except ValueError as exc:
            raise ConfigError(f"{label} must be an integer AS number.") from exc
        if not 1 <= num <= 4294967295:
            raise ConfigError(f"{label} must be between 1 and 4294967295.")

    raw_targets = peer.get("target_switches", [])
    cleaned_targets = (
        [str(s).strip() for s in raw_targets if str(s).strip()]
        if isinstance(raw_targets, list)
        else []
    )
    entry = {
        "name": name,
        "source_type": str(peer.get("source_type", "NSX Edge")).strip() or "NSX Edge",
        "remote_address": remote_address,
        "remote_as": remote_as,
        "local_as": local_as,
        "local_address": str(peer.get("local_address", "")).strip(),
        "local_role": str(peer.get("local_role", "ebgp")).strip() or "ebgp",
        "vlan_id": str(peer.get("vlan_id", "")).strip(),
        "vlan_name": str(peer.get("vlan_name", "")).strip(),
        "output_default_originate": str(peer.get("output_default_originate", "")).strip(),
        "multihop": bool(peer.get("multihop", False)),
        "target_switches": cleaned_targets,
        "notes": str(peer.get("notes") or peer.get("description") or "").strip(),
    }

    inventory = load_inventory(inventory_path)
    peers = inventory.setdefault("external_bgp_peers", [])
    if not isinstance(peers, list):
        raise ConfigError("Inventory 'external_bgp_peers' must be a list.")

    for idx, existing in enumerate(peers):
        if isinstance(existing, dict) and str(existing.get("name", "")).strip().lower() == name.lower():
            peers[idx] = entry
            break
    else:
        peers.append(entry)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_external_bgp_peer(inventory_path: Path, name: str) -> dict[str, Any]:
    """Remove an external eBGP peer from inventory.json."""
    target = str(name or "").strip().lower()
    inventory = load_inventory(inventory_path)
    peers = inventory.get("external_bgp_peers", [])
    if isinstance(peers, list):
        inventory["external_bgp_peers"] = [
            p
            for p in peers
            if not (isinstance(p, dict) and str(p.get("name", "")).strip().lower() == target)
        ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def compute_reverse_zone_for_cidr(cidr: str) -> str:
    """Compute the standard ARPA reverse lookup zone name for an IPv4/IPv6 network CIDR."""
    net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
    if net.version == 4:
        octets = net.network_address.exploded.split(".")
        if net.prefixlen >= 24:
            return f"{octets[2]}.{octets[1]}.{octets[0]}.in-addr.arpa"
        if net.prefixlen >= 16:
            return f"{octets[1]}.{octets[0]}.in-addr.arpa"
        return f"{octets[0]}.in-addr.arpa"

    nibbles = net.network_address.reverse_pointer.split(".")
    # reverse_pointer has 32 hex nibbles + 'ip6' + 'arpa'
    drop = max(0, (128 - net.prefixlen) // 4)
    return ".".join(nibbles[drop:])


# RFC 6303 (Locally Served DNS Zones) non-allocatable / special-use zones
# plus Windows AD's built-in 255.in-addr.arpa broadcast reverse zone.
RFC6303_NON_ALLOCATABLE_ZONES: tuple[str, ...] = (
    # IPv4 special-use (RFC 6303 §4.1, §4.3 + Windows AD 255.in-addr.arpa)
    "0.in-addr.arpa",
    "127.in-addr.arpa",
    "254.169.in-addr.arpa",
    "2.0.192.in-addr.arpa",
    "100.51.198.in-addr.arpa",
    "113.0.203.in-addr.arpa",
    "255.in-addr.arpa",
    "255.255.255.255.in-addr.arpa",
    # IPv6 unspecified, loopback, documentation, and link-local (RFC 6303 §4.4–4.6)
    "0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
    "8.b.d.0.1.0.0.2.ip6.arpa",
    "8.e.f.ip6.arpa",
    "9.e.f.ip6.arpa",
    "a.e.f.ip6.arpa",
    "b.e.f.ip6.arpa",
)

# RFC 6303 §4.2 / §4.5 private-space default empty zones (excluded when no
# IPAM block explicitly matches that exact aggregate reverse zone).
RFC6303_PRIVATE_EMPTY_ZONES: tuple[str, ...] = (
    "10.in-addr.arpa",
    *(f"{octet}.172.in-addr.arpa" for octet in range(16, 32)),
    "168.192.in-addr.arpa",
    "d.f.ip6.arpa",
)

# Combined full RFC 6303 default empty zone list (+ Windows AD 255.in-addr.arpa)
SPECIAL_IGNORED_DNS_ZONES: tuple[str, ...] = (
    *RFC6303_NON_ALLOCATABLE_ZONES,
    *RFC6303_PRIVATE_EMPTY_ZONES,
)


def load_ignored_dns_zones(inventory: dict[str, Any]) -> list[str]:
    """Return normalized DNS zones excluded from IPAM/DNS reconciliation (RFC 6303 defaults minus unignored, plus custom)."""
    raw = inventory.get("ipam") if isinstance(inventory.get("ipam"), dict) else {}
    unignored = {
        str(z or "").strip().rstrip(".").lower()
        for z in (raw.get("unignored_dns_zones") if isinstance(raw.get("unignored_dns_zones"), list) else [])
        if str(z or "").strip()
    }
    zones: set[str] = set(SPECIAL_IGNORED_DNS_ZONES) - unignored
    custom = raw.get("ignored_dns_zones") if isinstance(raw.get("ignored_dns_zones"), list) else []
    for item in custom:
        cleaned = str(item or "").strip().rstrip(".").lower()
        if cleaned:
            zones.add(cleaned)
    return sorted(zones)


def set_ignored_dns_zone(
    inventory_path: Path,
    zone_name: str,
    ignored: bool,
) -> dict[str, Any]:
    """Ignore or un-ignore any DNS zone (custom or RFC 6303 default) for IPAM/DNS reconciliation."""
    cleaned = str(zone_name or "").strip().rstrip(".").lower()
    if not cleaned:
        raise ConfigError("DNS zone name is required.")

    inventory = load_inventory(inventory_path)
    ipam = inventory.setdefault("ipam", {})
    if not isinstance(ipam, dict):
        ipam = {}
        inventory["ipam"] = ipam

    existing_ignored = ipam.get("ignored_dns_zones")
    custom_ignored = {
        str(z or "").strip().rstrip(".").lower()
        for z in (existing_ignored if isinstance(existing_ignored, list) else [])
        if str(z or "").strip()
    }
    existing_unignored = ipam.get("unignored_dns_zones")
    unignored = {
        str(z or "").strip().rstrip(".").lower()
        for z in (existing_unignored if isinstance(existing_unignored, list) else [])
        if str(z or "").strip()
    }

    if ignored:
        unignored.discard(cleaned)
        if cleaned not in SPECIAL_IGNORED_DNS_ZONES:
            custom_ignored.add(cleaned)
    else:
        custom_ignored.discard(cleaned)
        if cleaned in SPECIAL_IGNORED_DNS_ZONES:
            unignored.add(cleaned)

    ipam["ignored_dns_zones"] = sorted(custom_ignored)
    ipam["unignored_dns_zones"] = sorted(unignored)
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def associate_zone_with_ipam_block(
    inventory_path: Path,
    block_id: str,
    zone_name: str,
    zone_type: str = "auto",
) -> dict[str, Any]:
    """Associate a forward or reverse DNS zone with an existing IPAM CIDR/VLAN block and un-ignore it if ignored."""
    clean_bid = str(block_id or "").strip()
    clean_zone = str(zone_name or "").strip().rstrip(".")
    if not clean_bid:
        raise ConfigError("Target IPAM block is required.")
    if not clean_zone:
        raise ConfigError("DNS zone name is required.")

    ztype = str(zone_type or "auto").strip().lower()
    is_reverse = ztype == "reverse" or (ztype == "auto" and clean_zone.lower().endswith(".arpa"))

    inventory = load_inventory(inventory_path)
    ipam = inventory.setdefault("ipam", {})
    blocks = ipam.get("blocks") if isinstance(ipam.get("blocks"), list) else []
    target = next((b for b in blocks if isinstance(b, dict) and str(b.get("id") or "").strip() == clean_bid), None)
    if target is None:
        raise ConfigError(f"IPAM block '{clean_bid}' not found.")

    if is_reverse:
        target["reverse_zone"] = clean_zone
    else:
        target["dns_zone"] = clean_zone

    # Automatically un-ignore the zone if it was previously ignored
    zlower = clean_zone.lower()
    custom_ignored = {
        str(z or "").strip().rstrip(".").lower()
        for z in (ipam.get("ignored_dns_zones") if isinstance(ipam.get("ignored_dns_zones"), list) else [])
        if str(z or "").strip()
    }
    unignored = {
        str(z or "").strip().rstrip(".").lower()
        for z in (ipam.get("unignored_dns_zones") if isinstance(ipam.get("unignored_dns_zones"), list) else [])
        if str(z or "").strip()
    }
    custom_ignored.discard(zlower)
    if zlower in SPECIAL_IGNORED_DNS_ZONES:
        unignored.add(zlower)
    ipam["ignored_dns_zones"] = sorted(custom_ignored)
    ipam["unignored_dns_zones"] = sorted(unignored)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def compute_ptr_for_ip(ip_str: str, reverse_zone: str = "") -> tuple[str, str]:
    """Return (reverse_zone_name, record_host_name) for an IP address."""
    ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
    pointer = ip_obj.reverse_pointer  # e.g. '21.0.200.10.in-addr.arpa'
    clean_zone = str(reverse_zone or "").strip().rstrip(".")
    if not clean_zone:
        if ip_obj.version == 4:
            parts = pointer.split(".", 1)
            return parts[1], parts[0]
        parts = pointer.split(".", 16)
        return parts[-1], ".".join(parts[:-1])

    suffix = f".{clean_zone.lower()}"
    if pointer.lower().endswith(suffix):
        rel = pointer[: -len(suffix)]
        return clean_zone, rel or "@"
    return clean_zone, pointer + "."


def ip_from_ptr(reverse_zone: str, host_name: str) -> str:
    """Reconstruct an IPv4 address string from a reverse zone and PTR host label."""
    z = str(reverse_zone or "").strip().rstrip(".").lower()
    h = str(host_name or "").strip().rstrip(".").lower()
    if not h or h == "@":
        return ""
    full = h if h.endswith(".in-addr.arpa") else f"{h}.{z}"
    if not full.endswith(".in-addr.arpa"):
        return ""
    body = full[: -len(".in-addr.arpa")]
    parts = body.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return ""
    return ".".join(reversed(parts))


def cidr_from_reverse_zone(reverse_zone: str) -> str:
    """Derive a normalized CIDR prefix from an in-addr.arpa or ip6.arpa reverse zone name."""
    z = str(reverse_zone or "").strip().rstrip(".").lower()
    if z.endswith(".in-addr.arpa"):
        body = z[: -len(".in-addr.arpa")]
        if not body:
            return ""
        parts = body.split(".")
        if not (1 <= len(parts) <= 4) or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return ""
        octets = list(reversed(parts))
        prefixlen = len(octets) * 8
        while len(octets) < 4:
            octets.append("0")
        try:
            return str(ipaddress.ip_network(f"{'.'.join(octets)}/{prefixlen}", strict=False))
        except ValueError:
            return ""
    if z.endswith(".ip6.arpa"):
        body = z[: -len(".ip6.arpa")]
        if not body:
            return ""
        nibbles = body.split(".")
        if not (1 <= len(nibbles) <= 32) or not all(len(n) == 1 and n in "0123456789abcdef" for n in nibbles):
            return ""
        rev_hex = "".join(reversed(nibbles)).ljust(32, "0")
        groups = [rev_hex[i : i + 4] for i in range(0, 32, 4)]
        prefixlen = len(nibbles) * 4
        try:
            return str(ipaddress.ip_network(f"{':'.join(groups)}/{prefixlen}", strict=False))
        except ValueError:
            return ""
    return ""


def _slug_id(prefix: str, text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9]+", "-", str(text or "").strip().lower()).strip("-")
    return f"{prefix}-{cleaned or 'item'}"


def _usable_host_bounds(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> tuple[int, int, int]:
    """Return (first_host_int, last_host_int, usable_count)."""
    if net.num_addresses <= 2:
        first_i = int(net.network_address)
        last_i = int(net.broadcast_address)
        return first_i, last_i, int(net.num_addresses)
    first_i = int(net.network_address) + 1
    last_i = int(net.broadcast_address) - 1
    return first_i, last_i, max(0, int(net.num_addresses) - 2)


def _suggest_next_free_ip(
    net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    gateway: str,
    ranges: list[dict[str, Any]],
    reservations: list[dict[str, Any]],
) -> str:
    first_i, last_i, _ = _usable_host_bounds(net)
    used_ints: set[int] = set()
    if gateway:
        try:
            used_ints.add(int(ipaddress.ip_address(gateway)))
        except ValueError:
            pass
    for res in reservations:
        try:
            used_ints.add(int(ipaddress.ip_address(res["ip"])))
        except (KeyError, ValueError):
            pass

    range_spans: list[tuple[int, int]] = []
    for rng in ranges:
        try:
            s_i = int(ipaddress.ip_address(rng["start_ip"]))
            e_i = int(ipaddress.ip_address(rng["end_ip"]))
            range_spans.append((min(s_i, e_i), max(s_i, e_i)))
        except (KeyError, ValueError):
            pass

    limit = min(last_i, first_i + 65536)
    cur = first_i
    while cur <= limit:
        in_range = any(s <= cur <= e for s, e in range_spans)
        if not in_range and cur not in used_ints:
            return str(ipaddress.ip_address(cur))
        cur += 1
    return ""


def load_ipam_state(inventory: dict[str, Any]) -> dict[str, Any]:
    """Load normalized IPAM blocks, range reservations, and IP/DNS reservations with stats."""
    raw = inventory.get("ipam", {})
    if not isinstance(raw, dict):
        raw = {}

    raw_blocks = raw.get("blocks", []) if isinstance(raw.get("blocks"), list) else []
    raw_ranges = (
        raw.get("block_reservations", [])
        if isinstance(raw.get("block_reservations"), list)
        else []
    )
    raw_res = raw.get("reservations", []) if isinstance(raw.get("reservations"), list) else []

    ranges: list[dict[str, Any]] = []
    for item in raw_ranges:
        if not isinstance(item, dict) or not item.get("block_id"):
            continue
        start_ip = str(item.get("start_ip") or "").strip()
        end_ip = str(item.get("end_ip") or "").strip()
        if not start_ip or not end_ip:
            continue
        try:
            count = max(1, int(ipaddress.ip_address(end_ip)) - int(ipaddress.ip_address(start_ip)) + 1)
        except ValueError:
            count = 0
        ranges.append(
            {
                "id": str(item.get("id") or _slug_id("rng", f"{item.get('block_id')}-{start_ip}")),
                "block_id": str(item.get("block_id")).strip(),
                "name": str(item.get("name") or f"{start_ip}-{end_ip}").strip(),
                "start_ip": start_ip,
                "end_ip": end_ip,
                "count": count,
                "purpose": str(item.get("purpose") or "dhcp").strip(),
                "notes": str(item.get("notes") or "").strip(),
            }
        )

    reservations: list[dict[str, Any]] = []
    for item in raw_res:
        if not isinstance(item, dict) or not item.get("ip"):
            continue
        reservations.append(
            {
                "id": str(item.get("id") or _slug_id("ip", str(item.get("ip")))),
                "block_id": str(item.get("block_id") or "").strip(),
                "ip": str(item.get("ip") or "").strip(),
                "hostname": str(item.get("hostname") or "").strip(),
                "dns_zone": str(item.get("dns_zone") or "").strip(),
                "mac": str(item.get("mac") or "").strip().lower(),
                "status": str(item.get("status") or "reserved").strip() or "reserved",
                "create_ptr": bool(item.get("create_ptr", True)),
                "notes": str(item.get("notes") or "").strip(),
            }
        )

    blocks: list[dict[str, Any]] = []
    for item in raw_blocks:
        if not isinstance(item, dict) or not item.get("cidr"):
            continue
        cidr_str = str(item.get("cidr")).strip()
        try:
            net = ipaddress.ip_network(cidr_str, strict=False)
        except ValueError:
            continue
        bid = str(item.get("id") or _slug_id("blk", item.get("name") or cidr_str))
        gateway = str(item.get("gateway") or "").strip()
        blk_ranges = [r for r in ranges if r["block_id"] == bid]
        blk_res = [r for r in reservations if r["block_id"] == bid]
        _, _, usable_total = _usable_host_bounds(net)

        occupied: set[int] = set()
        if gateway:
            try:
                occupied.add(int(ipaddress.ip_address(gateway)))
            except ValueError:
                pass
        for r in blk_res:
            try:
                occupied.add(int(ipaddress.ip_address(r["ip"])))
            except ValueError:
                pass
        range_count = 0
        for rng in blk_ranges:
            try:
                s_i = int(ipaddress.ip_address(rng["start_ip"]))
                e_i = int(ipaddress.ip_address(rng["end_ip"]))
                span = max(0, e_i - s_i + 1)
                range_count += span
            except ValueError:
                pass

        used_total = min(usable_total, len(occupied) + range_count)
        free_total = max(0, usable_total - used_total)
        util_pct = round((used_total / usable_total) * 100, 1) if usable_total else 0.0
        rev_zone = str(item.get("reverse_zone") or "").strip() or compute_reverse_zone_for_cidr(str(net))
        blk_vlan = str(item.get("vlan_id") or "").strip()

        blocks.append(
            {
                "id": bid,
                "name": str(item.get("name") or str(net)).strip(),
                "cidr": str(net),
                "vlan_id": blk_vlan,
                "gateway": gateway,
                "dns_zone": str(item.get("dns_zone") or "").strip(),
                "reverse_zone": rev_zone,
                "description": str(item.get("description") or "").strip(),
                "usable_hosts": usable_total,
                "reserved_count": len(blk_res),
                "range_ips_count": range_count,
                "free_hosts": free_total,
                "utilization_pct": util_pct,
                "next_free_ip": _suggest_next_free_ip(net, gateway, blk_ranges, blk_res),
                "has_vlan": False,  # updated right below
            }
        )

    catalog_vlans = load_vlan_catalog(inventory)
    catalog_vlan_ids = {v["id"] for v in catalog_vlans}
    blocks_by_id = {b["id"]: b for b in blocks}
    blocks_by_vlan = {b["vlan_id"] for b in blocks if b.get("vlan_id")}

    for b in blocks:
        vid = b["vlan_id"]
        desc_l = f"{b.get('name', '')} {b.get('description', '')}".lower()
        b["has_vlan"] = bool(vid and vid in catalog_vlan_ids)
        b["routed_only"] = bool(
            not b["has_vlan"]
            and (
                b.get("routed_only")
                or "bgp" in desc_l
                or "vpc-external" in desc_l
                or "vpc external" in desc_l
            )
        )

    for rng in ranges:
        parent_blk = blocks_by_id.get(rng["block_id"])
        rng["has_valid_cidr"] = bool(parent_blk and parent_blk.get("cidr"))
        rng["has_vlan"] = bool(parent_blk and (parent_blk.get("has_vlan") or parent_blk.get("routed_only")))
        rng["unassociated"] = not (rng["has_valid_cidr"] and rng["has_vlan"])

    vlans_missing_cidr = [
        v for v in catalog_vlans if not v.get("cidr") and v["id"] not in blocks_by_vlan
    ]
    unassociated_blocks = [b for b in blocks if not b["has_vlan"] and not b["routed_only"]]
    unassociated_ranges = [r for r in ranges if r["unassociated"]]

    blocks.sort(key=lambda b: (b["name"].lower(), b["cidr"]))
    reservations.sort(key=lambda r: (r["block_id"], tuple(int(p) if p.isdigit() else 0 for p in r["ip"].replace(":", ".").split("."))))
    custom_ignored = sorted(
        {
            str(z or "").strip().rstrip(".").lower()
            for z in (raw.get("ignored_dns_zones") if isinstance(raw.get("ignored_dns_zones"), list) else [])
            if str(z or "").strip()
        }
    )
    unignored = sorted(
        {
            str(z or "").strip().rstrip(".").lower()
            for z in (raw.get("unignored_dns_zones") if isinstance(raw.get("unignored_dns_zones"), list) else [])
            if str(z or "").strip()
        }
    )
    return {
        "blocks": blocks,
        "block_reservations": ranges,
        "reservations": reservations,
        "vlans_missing_cidr": vlans_missing_cidr,
        "unassociated_blocks_count": len(unassociated_blocks),
        "unassociated_ranges_count": len(unassociated_ranges),
        "ignored_dns_zones": load_ignored_dns_zones(inventory),
        "custom_ignored_dns_zones": custom_ignored,
        "unignored_dns_zones": unignored,
        "special_ignored_dns_zones": list(SPECIAL_IGNORED_DNS_ZONES),
    }


def save_ipam_block(inventory_path: Path, block_data: dict[str, Any]) -> dict[str, Any]:
    """Create or update an IPAM CIDR subnet block in inventory.json."""
    name = str(block_data.get("name") or "").strip()
    cidr_raw = str(block_data.get("cidr") or "").strip()
    if not name:
        raise ConfigError("IPAM block name is required.")
    if not cidr_raw:
        raise ConfigError("CIDR network (e.g. 10.200.0.0/24) is required.")
    try:
        net = ipaddress.ip_network(cidr_raw, strict=False)
    except ValueError as exc:
        raise ConfigError(f"Invalid CIDR '{cidr_raw}': {exc}") from exc

    gateway = str(block_data.get("gateway") or "").strip()
    if gateway:
        try:
            gw_ip = ipaddress.ip_address(gateway)
        except ValueError as exc:
            raise ConfigError(f"Invalid gateway IP '{gateway}'.") from exc
        if gw_ip.version != net.version or gw_ip not in net:
            raise ConfigError(f"Gateway {gateway} must be inside {net}.")

    rev_zone = str(block_data.get("reverse_zone") or "").strip() or compute_reverse_zone_for_cidr(str(net))
    editing_id = str(block_data.get("id") or "").strip()
    block_id = editing_id or _slug_id("blk", name)

    inventory = load_inventory(inventory_path)
    ipam = inventory.setdefault("ipam", {})
    blocks = ipam.setdefault("blocks", [])
    if not isinstance(blocks, list):
        raise ConfigError("Inventory 'ipam.blocks' must be a list.")

    for existing in blocks:
        if not isinstance(existing, dict):
            continue
        if editing_id and str(existing.get("id") or "") == editing_id:
            continue
        if str(existing.get("id") or "") == block_id:
            raise ConfigError(f"IPAM block ID/name '{name}' already exists.")
        try:
            ex_net = ipaddress.ip_network(str(existing.get("cidr") or ""), strict=False)
            if ex_net.version == net.version and ex_net.overlaps(net):
                raise ConfigError(f"CIDR {net} overlaps existing IPAM block '{existing.get('name')}' ({ex_net}).")
        except ValueError:
            pass

    entry = {
        "id": block_id,
        "name": name,
        "cidr": str(net),
        "vlan_id": str(block_data.get("vlan_id") or "").strip(),
        "gateway": gateway,
        "dns_zone": str(block_data.get("dns_zone") or "").strip(),
        "reverse_zone": rev_zone,
        "description": str(block_data.get("description") or "").strip(),
    }

    for idx, existing in enumerate(blocks):
        if isinstance(existing, dict) and str(existing.get("id") or "") == block_id:
            blocks[idx] = entry
            break
    else:
        blocks.append(entry)

    # Keep the corresponding VLAN entry's cidr keypair populated in inventory['vlans']
    linked_vid = entry["vlan_id"]
    if linked_vid.isdigit() and 1 <= int(linked_vid) <= 4094:
        clean_vid = str(int(linked_vid))
        vlans = inventory.setdefault("vlans", [])
        if isinstance(vlans, list):
            for v_entry in vlans:
                if isinstance(v_entry, dict) and str(v_entry.get("id", "")).strip() == clean_vid:
                    v_entry["cidr"] = entry["cidr"]
                    if not str(v_entry.get("name") or "").strip():
                        v_entry["name"] = name
                    break
            else:
                vlans.append({"id": clean_vid, "name": name, "cidr": entry["cidr"]})
            vlans.sort(key=lambda item: int(str(item.get("id", 0))))

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_ipam_block(inventory_path: Path, block_id: str) -> dict[str, Any]:
    """Remove an IPAM block and its child ranges/reservations from inventory.json."""
    target = str(block_id or "").strip()
    inventory = load_inventory(inventory_path)
    ipam = inventory.get("ipam")
    if isinstance(ipam, dict):
        if isinstance(ipam.get("blocks"), list):
            ipam["blocks"] = [b for b in ipam["blocks"] if not (isinstance(b, dict) and str(b.get("id") or "") == target)]
        if isinstance(ipam.get("block_reservations"), list):
            ipam["block_reservations"] = [
                r for r in ipam["block_reservations"] if not (isinstance(r, dict) and str(r.get("block_id") or "") == target)
            ]
        if isinstance(ipam.get("reservations"), list):
            ipam["reservations"] = [
                r for r in ipam["reservations"] if not (isinstance(r, dict) and str(r.get("block_id") or "") == target)
            ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def save_ipam_range(inventory_path: Path, range_data: dict[str, Any]) -> dict[str, Any]:
    """Create or update a contiguous IP block reservation (pool/range) within an IPAM block."""
    block_id = str(range_data.get("block_id") or "").strip()
    name = str(range_data.get("name") or "").strip()
    start_raw = str(range_data.get("start_ip") or "").strip()
    end_raw = str(range_data.get("end_ip") or "").strip()
    cidr_sub = str(range_data.get("cidr") or "").strip()

    if not block_id:
        raise ConfigError("Select an IPAM block for this range reservation.")
    if not name:
        raise ConfigError("Range reservation name is required.")

    if cidr_sub and not (start_raw and end_raw):
        try:
            sub_net = ipaddress.ip_network(cidr_sub, strict=False)
        except ValueError as exc:
            raise ConfigError(f"Invalid range CIDR '{cidr_sub}': {exc}") from exc
        start_ip = sub_net.network_address
        end_ip = sub_net.broadcast_address
    else:
        try:
            start_ip = ipaddress.ip_address(start_raw)
            end_ip = ipaddress.ip_address(end_raw)
        except ValueError as exc:
            raise ConfigError("Enter valid Start IP and End IP (or a sub-CIDR).") from exc

    if start_ip.version != end_ip.version or int(start_ip) > int(end_ip):
        raise ConfigError("Start IP must be less than or equal to End IP of the same IP version.")

    inventory = load_inventory(inventory_path)
    state = load_ipam_state(inventory)
    parent = next((b for b in state["blocks"] if b["id"] == block_id), None)
    if not parent:
        raise ConfigError(f"IPAM block '{block_id}' not found.")

    parent_net = ipaddress.ip_network(parent["cidr"], strict=False)
    if start_ip.version != parent_net.version or start_ip not in parent_net or end_ip not in parent_net:
        raise ConfigError(f"Range {start_ip}-{end_ip} must fall inside {parent_net}.")

    rng_id = str(range_data.get("id") or _slug_id("rng", f"{block_id}-{name}-{start_ip}")).strip()
    ipam = inventory.setdefault("ipam", {})
    ranges = ipam.setdefault("block_reservations", [])
    if not isinstance(ranges, list):
        raise ConfigError("Inventory 'ipam.block_reservations' must be a list.")

    for existing in ranges:
        if not isinstance(existing, dict) or existing.get("block_id") != block_id:
            continue
        if str(existing.get("id") or "") == rng_id:
            continue
        try:
            ex_s = int(ipaddress.ip_address(str(existing.get("start_ip") or "")))
            ex_e = int(ipaddress.ip_address(str(existing.get("end_ip") or "")))
            if not (int(end_ip) < ex_s or int(start_ip) > ex_e):
                raise ConfigError(
                    f"Range overlaps existing block reservation '{existing.get('name')}' ({existing.get('start_ip')}-{existing.get('end_ip')})."
                )
        except ValueError:
            pass

    entry = {
        "id": rng_id,
        "block_id": block_id,
        "name": name,
        "start_ip": str(start_ip),
        "end_ip": str(end_ip),
        "purpose": str(range_data.get("purpose") or "dhcp").strip() or "dhcp",
        "notes": str(range_data.get("notes") or "").strip(),
    }

    for idx, existing in enumerate(ranges):
        if isinstance(existing, dict) and str(existing.get("id") or "") == rng_id:
            ranges[idx] = entry
            break
    else:
        ranges.append(entry)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_ipam_range(inventory_path: Path, range_id: str) -> dict[str, Any]:
    """Remove a block range reservation from inventory.json."""
    target = str(range_id or "").strip()
    inventory = load_inventory(inventory_path)
    ipam = inventory.get("ipam")
    if isinstance(ipam, dict) and isinstance(ipam.get("block_reservations"), list):
        ipam["block_reservations"] = [
            r for r in ipam["block_reservations"] if not (isinstance(r, dict) and str(r.get("id") or "") == target)
        ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def save_ipam_reservation(inventory_path: Path, res_data: dict[str, Any]) -> dict[str, Any]:
    """Create or update an individual IP + DNS name reservation in inventory.json."""
    block_id = str(res_data.get("block_id") or "").strip()
    ip_raw = str(res_data.get("ip") or "").strip()
    hostname = str(res_data.get("hostname") or "").strip()
    if not block_id:
        raise ConfigError("Select an IPAM block.")
    if not ip_raw:
        raise ConfigError("IP address is required.")
    if not hostname:
        raise ConfigError("DNS hostname is required.")

    try:
        ip_obj = ipaddress.ip_address(ip_raw)
    except ValueError as exc:
        raise ConfigError(f"Invalid IP address '{ip_raw}'.") from exc

    inventory = load_inventory(inventory_path)
    state = load_ipam_state(inventory)
    parent = next((b for b in state["blocks"] if b["id"] == block_id), None)
    if not parent:
        raise ConfigError(f"IPAM block '{block_id}' not found.")

    parent_net = ipaddress.ip_network(parent["cidr"], strict=False)
    if ip_obj.version != parent_net.version or ip_obj not in parent_net:
        raise ConfigError(f"IP {ip_obj} must be inside {parent_net}.")

    dns_zone = str(res_data.get("dns_zone") or parent.get("dns_zone") or "").strip()
    editing_id = str(res_data.get("id") or "").strip()
    res_id = editing_id or _slug_id("ip", f"{ip_obj}-{hostname}")

    ipam = inventory.setdefault("ipam", {})
    reservations = ipam.setdefault("reservations", [])
    if not isinstance(reservations, list):
        raise ConfigError("Inventory 'ipam.reservations' must be a list.")

    for existing in reservations:
        if not isinstance(existing, dict):
            continue
        if editing_id and str(existing.get("id") or "") == editing_id:
            continue
        if str(existing.get("ip") or "").strip() == str(ip_obj):
            raise ConfigError(f"IP {ip_obj} is already reserved for '{existing.get('hostname')}'.")
        if (
            dns_zone
            and str(existing.get("dns_zone") or "").strip().lower() == dns_zone.lower()
            and str(existing.get("hostname") or "").strip().lower() == hostname.lower()
        ):
            raise ConfigError(
                f"Hostname '{hostname}.{dns_zone}' is already reserved on {existing.get('ip')}."
            )

    entry = {
        "id": res_id,
        "block_id": block_id,
        "ip": str(ip_obj),
        "hostname": hostname,
        "dns_zone": dns_zone,
        "mac": str(res_data.get("mac") or "").strip().lower(),
        "status": str(res_data.get("status") or "reserved").strip() or "reserved",
        "create_ptr": bool(res_data.get("create_ptr", True)),
        "notes": str(res_data.get("notes") or "").strip(),
    }

    for idx, existing in enumerate(reservations):
        if isinstance(existing, dict) and str(existing.get("id") or "") == res_id:
            reservations[idx] = entry
            break
    else:
        reservations.append(entry)

    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory



def delete_ipam_reservation(inventory_path: Path, reservation_id: str) -> dict[str, Any]:
    """Remove an IP/DNS reservation from inventory.json."""
    target = str(reservation_id or "").strip()
    inventory = load_inventory(inventory_path)
    ipam = inventory.get("ipam")
    if isinstance(ipam, dict) and isinstance(ipam.get("reservations"), list):
        ipam["reservations"] = [
            r for r in ipam["reservations"] if not (isinstance(r, dict) and str(r.get("id") or "") == target)
        ]
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory

def load_vcf_spec(inventory: dict[str, Any]) -> dict[str, Any] | None:
    """Return the saved VCF 9.x Management Domain JSON spec from inventory.json, or None if not saved yet."""
    raw = inventory.get("vcf_management_domain")
    return raw if isinstance(raw, dict) and raw else None


def save_vcf_spec(inventory_path: Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Persist the VCF 9.x Management Domain JSON spec into inventory.json."""
    if not isinstance(spec, dict):
        raise ConfigError("VCF Management Domain spec must be a JSON object.")
    inventory = load_inventory(inventory_path)
    inventory["vcf_management_domain"] = spec
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory


def load_vcf_wld_spec(inventory: dict[str, Any]) -> dict[str, Any] | None:
    """Return the saved VCF 9.x Workload Domain JSON spec from inventory.json, or None."""
    raw = inventory.get("vcf_workload_domain")
    return raw if isinstance(raw, dict) and raw else None


def save_vcf_wld_spec(inventory_path: Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Persist the VCF 9.x Workload Domain JSON spec into inventory.json."""
    if not isinstance(spec, dict):
        raise ConfigError("VCF Workload Domain spec must be a JSON object.")
    inventory = load_inventory(inventory_path)
    inventory["vcf_workload_domain"] = spec
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory


def load_vcf_edge_spec(inventory: dict[str, Any]) -> dict[str, Any] | None:
    """Return the saved NSX Edge Cluster & VPC/VKS plan from inventory.json, or None."""
    raw = inventory.get("vcf_edge_cluster")
    return raw if isinstance(raw, dict) and raw else None


def save_vcf_edge_spec(inventory_path: Path, spec: dict[str, Any]) -> dict[str, Any]:
    """Persist the NSX Edge Cluster & VPC/VKS plan into inventory.json."""
    if not isinstance(spec, dict):
        raise ConfigError("NSX Edge Cluster spec must be a JSON object.")
    inventory = load_inventory(inventory_path)
    inventory["vcf_edge_cluster"] = spec
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory


def load_nsx_vpc_config(inventory: dict[str, Any]) -> dict[str, Any]:
    """Return Workload Domain NSX Manager & VPC/Transit Gateway settings from inventory.json."""
    raw = inventory.get("nsx_vpc") if isinstance(inventory.get("nsx_vpc"), dict) else {}
    wld = inventory.get("vcf_workload_domain") if isinstance(inventory.get("vcf_workload_domain"), dict) else {}
    edge = inventory.get("vcf_edge_cluster") if isinstance(inventory.get("vcf_edge_cluster"), dict) else {}
    vpc_plan = edge.get("vpcPlan") if isinstance(edge.get("vpcPlan"), dict) else {}
    default_host = str((wld.get("nsxTSpec") or {}).get("vipFqdn") or "wld01-nsx-vip-01.example.local").strip()
    return {
        "host": str(raw.get("host") or default_host).strip(),
        "username_env": str(raw.get("username_env") or "NSX_WLD_USERNAME").strip() or "NSX_WLD_USERNAME",
        "password_env": str(raw.get("password_env") or "NSX_WLD_PASSWORD").strip() or "NSX_WLD_PASSWORD",
        "verify_ssl": bool(raw.get("verify_ssl", False)),
        "external_block_name": str(raw.get("external_block_name") or "wld01-vpc-external-block").strip(),
        "external_cidr": str(raw.get("external_cidr") or vpc_plan.get("externalCidr") or "10.200.184.0/23").strip(),
        "private_tgw_block_name": str(raw.get("private_tgw_block_name") or "wld01-vpc-private-tgw-block").strip(),
        "private_tgw_cidr": str(raw.get("private_tgw_cidr") or vpc_plan.get("privateTgwCidr") or "10.20.0.0/16").strip(),
        "private_vpc_block_name": str(raw.get("private_vpc_block_name") or "wld01-vpc-private-block").strip(),
        "private_vpc_cidr": str(raw.get("private_vpc_cidr") or vpc_plan.get("privateVpcCidr") or "10.10.0.0/16").strip(),
        "profile_name": str(raw.get("profile_name") or "wld01-vpc-conn-profile").strip(),
        "vpc_name": str(raw.get("vpc_name") or vpc_plan.get("vpcName") or "wld01-vpc-01").strip(),
        "tier0_id": str(raw.get("tier0_id") or "").strip(),
        "transit_gateway_path": str(raw.get("transit_gateway_path") or "").strip(),
    }


def save_nsx_vpc_config(inventory_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Persist Workload Domain NSX Manager & VPC/Transit Gateway settings into inventory.json."""
    inventory = load_inventory(inventory_path) if inventory_path.is_file() else {}
    current = load_nsx_vpc_config(inventory)
    for key in (
        "host",
        "username_env",
        "password_env",
        "external_block_name",
        "external_cidr",
        "private_tgw_block_name",
        "private_tgw_cidr",
        "private_vpc_block_name",
        "private_vpc_cidr",
        "profile_name",
        "vpc_name",
        "tier0_id",
        "transit_gateway_path",
    ):
        if key in payload and payload[key] is not None:
            current[key] = str(payload[key]).strip()
    if "verify_ssl" in payload:
        current["verify_ssl"] = bool(payload["verify_ssl"])
    inventory["nsx_vpc"] = current
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory


def _suggest_consecutive_free_ips(inventory: dict[str, Any], vlan_id: str = "40", count: int = 5) -> list[str]:
    """Find `count` consecutive unreserved IPv4 addresses on the target VLAN's IPAM block."""
    ipam = load_ipam_state(inventory)
    blk = next((b for b in ipam["blocks"] if str(b.get("vlan_id") or "") == str(vlan_id)), None)
    if not blk:
        return [f"10.200.40.{201 + i}" for i in range(count)]
    try:
        net = ipaddress.IPv4Network(blk["cidr"], strict=False)
    except ValueError:
        return [f"10.200.40.{201 + i}" for i in range(count)]
    used: set[int] = set()
    if blk.get("gateway"):
        try:
            used.add(int(ipaddress.IPv4Address(blk["gateway"])))
        except ValueError:
            pass
    for r in ipam["reservations"]:
        try:
            used.add(int(ipaddress.IPv4Address(str(r.get("ip") or "").strip())))
        except ValueError:
            pass
    for rng in ipam["block_reservations"]:
        if rng.get("block_id") != blk.get("id"):
            continue
        try:
            s_i = int(ipaddress.IPv4Address(rng["start_ip"]))
            e_i = int(ipaddress.IPv4Address(rng["end_ip"]))
            for x in range(min(s_i, e_i), max(s_i, e_i) + 1):
                used.add(x)
        except Exception:
            pass
    # Prefer starting at .200+ in the block so we stay clear of appliances & hosts
    base_int = int(net.network_address)
    end_int = int(net.broadcast_address) - 1
    start_search = min(end_int - count, base_int + 201) if (end_int - base_int) > 210 else base_int + 2
    for candidate in range(start_search, end_int - count + 2):
        if all((candidate + off) not in used for off in range(count)):
            return [str(ipaddress.IPv4Address(candidate + off)) for off in range(count)]
    return [f"10.200.40.{201 + i}" for i in range(count)]


def load_vks_supervisor_config(inventory: dict[str, Any]) -> dict[str, Any]:
    """Return Workload Domain VKS Supervisor settings from inventory.json."""
    raw = inventory.get("vks_supervisor") if isinstance(inventory.get("vks_supervisor"), dict) else {}
    wld = inventory.get("vcf_workload_domain") if isinstance(inventory.get("vcf_workload_domain"), dict) else {}
    nsx_vpc = load_nsx_vpc_config(inventory)
    vc = wld.get("vcenterSpec") if isinstance(wld.get("vcenterSpec"), dict) else {}
    vc_net = vc.get("networkDetailsSpec") if isinstance(vc.get("networkDetailsSpec"), dict) else {}
    cl0 = ((wld.get("computeSpec") or {}).get("clusterSpecs") or [{}])[0]
    default_vc = str(vc_net.get("dnsName") or "wld01-vcenter01.example.local").strip()
    dns_list = wld.get("dnsServers") if isinstance(wld.get("dnsServers"), list) and wld.get("dnsServers") else ["10.200.0.15"]
    ntp_list = wld.get("ntpServers") if isinstance(wld.get("ntpServers"), list) and wld.get("ntpServers") else ["10.200.0.15"]
    suggested_ips = _suggest_consecutive_free_ips(inventory, vlan_id="40", count=5)
    return {
        "vcenter_host": str(raw.get("vcenter_host") or default_vc).strip(),
        "username_env": str(raw.get("username_env") or "VCENTER_WLD_USERNAME").strip() or "VCENTER_WLD_USERNAME",
        "password_env": str(raw.get("password_env") or "VCENTER_WLD_PASSWORD").strip() or "VCENTER_WLD_PASSWORD",
        "verify_ssl": bool(raw.get("verify_ssl", False)),
        "cluster_id": str(raw.get("cluster_id") or "").strip(),
        "cluster_name": str(raw.get("cluster_name") or cl0.get("name") or "wld01-cluster01").strip(),
        "size_hint": str(raw.get("size_hint") or "TINY").strip().upper(),
        "mgmt_network_id": str(raw.get("mgmt_network_id") or "").strip(),
        "mgmt_start_ip": str(raw.get("mgmt_start_ip") or suggested_ips[0]).strip(),
        "mgmt_subnet_mask": str(raw.get("mgmt_subnet_mask") or vc_net.get("subnetMask") or "255.255.248.0").strip(),
        "mgmt_gateway": str(raw.get("mgmt_gateway") or vc_net.get("gateway") or "10.200.40.1").strip(),
        "dns_server": str(raw.get("dns_server") or dns_list[0]).strip(),
        "dns_search_domain": str(raw.get("dns_search_domain") or "example.local").strip(),
        "ntp_server": str(raw.get("ntp_server") or ntp_list[0]).strip(),
        "storage_policy_id": str(raw.get("storage_policy_id") or "").strip(),
        "vpc_connectivity_profile": str(raw.get("vpc_connectivity_profile") or nsx_vpc.get("profile_name") or "wld01-vpc-conn-profile").strip(),
        "vpc_name": str(raw.get("vpc_name") or nsx_vpc.get("vpc_name") or "wld01-vpc-01").strip(),
        "external_cidr": str(raw.get("external_cidr") or nsx_vpc.get("external_cidr") or "10.200.184.0/23").strip(),
        "namespace_name": str(raw.get("namespace_name") or "wld01-vks-ns01").strip(),
        "vks_cluster_name": str(raw.get("vks_cluster_name") or "vks-cl01").strip(),
        "suggested_5_ips": suggested_ips,
    }


def save_vks_supervisor_config(inventory_path: Path, payload: dict[str, Any]) -> dict[str, Any]:
    """Persist Workload Domain VKS Supervisor settings into inventory.json."""
    inventory = load_inventory(inventory_path) if inventory_path.is_file() else {}
    current = load_vks_supervisor_config(inventory)
    current.pop("suggested_5_ips", None)
    for key in (
        "vcenter_host",
        "username_env",
        "password_env",
        "cluster_id",
        "cluster_name",
        "size_hint",
        "mgmt_network_id",
        "mgmt_start_ip",
        "mgmt_subnet_mask",
        "mgmt_gateway",
        "dns_server",
        "dns_search_domain",
        "ntp_server",
        "storage_policy_id",
        "vpc_connectivity_profile",
        "vpc_name",
        "external_cidr",
        "namespace_name",
        "vks_cluster_name",
    ):
        if key in payload and payload[key] is not None:
            current[key] = str(payload[key]).strip()
    if "verify_ssl" in payload:
        current["verify_ssl"] = bool(payload["verify_ssl"])
    inventory["vks_supervisor"] = current
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory


def load_vcf_installer_config(inventory: dict[str, Any]) -> dict[str, Any]:
    """Return VCF 9.1.x Installer / SDDC Manager API connection settings from inventory.json."""
    raw = inventory.get("vcf_installer") if isinstance(inventory.get("vcf_installer"), dict) else {}
    return {
        "host": str(raw.get("host") or "").strip(),
        "sddc_manager_host": str(raw.get("sddc_manager_host") or "").strip(),
        "username_env": str(raw.get("username_env") or "VCF_INSTALLER_USERNAME").strip() or "VCF_INSTALLER_USERNAME",
        "password_env": str(raw.get("password_env") or "VCF_INSTALLER_PASSWORD").strip() or "VCF_INSTALLER_PASSWORD",
        "sddc_username_env": str(raw.get("sddc_username_env") or "VCF_SDDC_USERNAME").strip() or "VCF_SDDC_USERNAME",
        "sddc_password_env": str(raw.get("sddc_password_env") or "VCF_SDDC_PASSWORD").strip() or "VCF_SDDC_PASSWORD",
        "verify_ssl": bool(raw.get("verify_ssl", False)),
    }


def save_vcf_installer_config(inventory_path: Path, cfg: dict[str, Any]) -> dict[str, Any]:
    """Persist VCF 9.1.x Installer / SDDC Manager API connection settings into inventory.json."""
    inventory = load_inventory(inventory_path)
    existing = load_vcf_installer_config(inventory)
    inventory["vcf_installer"] = {
        "host": str(cfg["host"] if "host" in cfg and cfg["host"] is not None else existing.get("host", "")).strip(),
        "sddc_manager_host": str(
            cfg["sddc_manager_host"]
            if "sddc_manager_host" in cfg and cfg["sddc_manager_host"] is not None
            else existing.get("sddc_manager_host", "")
        ).strip(),
        "username_env": str(cfg.get("username_env") or existing.get("username_env") or "VCF_INSTALLER_USERNAME").strip()
        or "VCF_INSTALLER_USERNAME",
        "password_env": str(cfg.get("password_env") or existing.get("password_env") or "VCF_INSTALLER_PASSWORD").strip()
        or "VCF_INSTALLER_PASSWORD",
        "sddc_username_env": str(
            cfg.get("sddc_username_env") or existing.get("sddc_username_env") or "VCF_SDDC_USERNAME"
        ).strip()
        or "VCF_SDDC_USERNAME",
        "sddc_password_env": str(
            cfg.get("sddc_password_env") or existing.get("sddc_password_env") or "VCF_SDDC_PASSWORD"
        ).strip()
        or "VCF_SDDC_PASSWORD",
        "verify_ssl": bool(cfg.get("verify_ssl", existing.get("verify_ssl", False))),
    }
    inventory_path.write_text(json.dumps(inventory, indent=2) + "\n", encoding="utf-8")
    return inventory
