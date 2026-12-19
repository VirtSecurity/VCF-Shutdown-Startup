"""Optional ESXi Host Power-On helpers (Experimental / Community-Tested).

Supports three opt-in per-host power-on mechanisms during VCF Startup:
  1. Wake-on-LAN (WoL) magic packet (UDP broadcast, stdlib socket)
  2. Standard DMTF Redfish API (Dell iDRAC, HPE iLO, Supermicro, Lenovo XCC)
  3. Custom shell command hook (e.g., ipmitool, smart plug API, parent hypervisor CLI)

All methods are strictly opt-in: if a host does not configure `power_on_method`,
Startup preserves its default behavior of waiting for the host to come online.
"""
from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import subprocess
import urllib.error
import urllib.request
from typing import Any, Callable


class HostPowerError(RuntimeError):
    """Raised when a configured host power-on action fails."""


_MAC_HEX_RE = re.compile(r"^[0-9a-fA-F]{12}$")


def normalize_mac_address(mac: str) -> str:
    """Validate and return a canonical colon-separated MAC address (AA:BB:CC:DD:EE:FF)."""
    cleaned = re.sub(r"[^0-9a-fA-F]", "", str(mac or ""))
    if not _MAC_HEX_RE.match(cleaned):
        raise HostPowerError(f"Invalid MAC address: {mac!r} (expected 12 hex digits, e.g. AA:BB:CC:DD:EE:FF)")
    pairs = [cleaned[i : i + 2].upper() for i in range(0, 12, 2)]
    return ":".join(pairs)


def build_wol_magic_packet(mac_address: str) -> bytes:
    """Build a standard 102-byte Wake-on-LAN magic packet."""
    canonical = normalize_mac_address(mac_address)
    mac_bytes = bytes.fromhex(canonical.replace(":", ""))
    return b"\xff" * 6 + mac_bytes * 16


def send_wol_magic_packet(
    mac_address: str,
    broadcast: str = "255.255.255.255",
    port: int = 9,
) -> dict[str, Any]:
    """Send a Wake-on-LAN UDP magic packet to wake a sleeping/powered-off host."""
    canonical = normalize_mac_address(mac_address)
    packet = build_wol_magic_packet(canonical)
    bcast = str(broadcast or "255.255.255.255").strip()
    udp_port = int(port or 9)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(packet, (bcast, udp_port))
    except OSError as exc:
        raise HostPowerError(f"WoL send failed for {canonical} via {bcast}:{udp_port}: {exc}") from exc
    return {
        "ok": True,
        "method": "wol",
        "mac_address": canonical,
        "broadcast": bcast,
        "port": udp_port,
        "detail": f"Sent 102-byte WoL magic packet to {canonical} ({bcast}:{udp_port})",
    }


def _redfish_request(
    base_url: str,
    path: str,
    username: str,
    password: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    verify_ssl: bool = False,
    timeout: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {
        "Authorization": f"Basic {token}",
        "Accept": "application/json",
    }
    data_bytes = None
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            body = json.loads(raw) if raw else {}
            return int(resp.status), body if isinstance(body, dict) else {}
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise HostPowerError(f"Redfish HTTP {exc.code} on {method} {path}: {err_body or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise HostPowerError(f"Redfish unreachable at {base_url}: {exc.reason}") from exc


def redfish_power_on(
    bmc_host: str,
    username: str,
    password: str,
    *,
    verify_ssl: bool = False,
    timeout: float = 15.0,
) -> dict[str, Any]:
    """Power on a bare-metal server via standard DMTF Redfish API.

    Discovers the first ComputerSystem under `/redfish/v1/Systems`, checks its
    `PowerState`, and issues `POST .../Actions/ComputerSystem.Reset` with
    `{"ResetType": "On"}` if the host is not already powered on.
    """
    host = str(bmc_host or "").strip()
    if not host:
        raise HostPowerError("BMC host/IP is required for Redfish power-on.")
    if not username or not password:
        raise HostPowerError(f"Redfish credentials are required for BMC '{host}'.")
    base_url = host if host.startswith(("http://", "https://")) else f"https://{host}"

    _, systems = _redfish_request(base_url, "/redfish/v1/Systems", username, password, verify_ssl=verify_ssl, timeout=timeout)
    members = systems.get("Members") if isinstance(systems.get("Members"), list) else []
    if not members or not isinstance(members[0], dict) or not members[0].get("@odata.id"):
        raise HostPowerError(f"Redfish {host}: No ComputerSystem members returned by /redfish/v1/Systems.")
    sys_path = str(members[0]["@odata.id"])

    _, sys_info = _redfish_request(base_url, sys_path, username, password, verify_ssl=verify_ssl, timeout=timeout)
    power_state = str(sys_info.get("PowerState") or "").strip()
    if power_state.lower() == "on":
        return {
            "ok": True,
            "method": "redfish",
            "bmc_host": host,
            "system_path": sys_path,
            "power_state": power_state,
            "already_on": True,
            "detail": f"Redfish {host} ({sys_path}) is already PowerState=On.",
        }

    actions = sys_info.get("Actions") if isinstance(sys_info.get("Actions"), dict) else {}
    reset_action = actions.get("#ComputerSystem.Reset") if isinstance(actions.get("#ComputerSystem.Reset"), dict) else {}
    reset_target = str(reset_action.get("target") or f"{sys_path.rstrip('/')}/Actions/ComputerSystem.Reset")

    status_code, _ = _redfish_request(
        base_url,
        reset_target,
        username,
        password,
        method="POST",
        payload={"ResetType": "On"},
        verify_ssl=verify_ssl,
        timeout=timeout,
    )
    return {
        "ok": True,
        "method": "redfish",
        "bmc_host": host,
        "system_path": sys_path,
        "reset_target": reset_target,
        "http_status": status_code,
        "already_on": False,
        "detail": f"Redfish {host}: sent ResetType=On to {reset_target} (HTTP {status_code}).",
    }


def run_custom_power_on_command(
    command: str,
    *,
    host_fqdn: str = "",
    host_ip: str = "",
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Execute a user-configured custom shell command hook to power on a host.

    Supports `{host}` / `{fqdn}` and `{ip}` placeholders in the command string.
    """
    cmd_tpl = str(command or "").strip()
    if not cmd_tpl:
        raise HostPowerError("Custom power-on command is empty.")
    rendered = (
        cmd_tpl.replace("{fqdn}", str(host_fqdn or ""))
        .replace("{host}", str(host_fqdn or host_ip or ""))
        .replace("{ip}", str(host_ip or ""))
    )
    try:
        proc = subprocess.run(
            rendered,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise HostPowerError(f"Custom power-on command timed out after {int(timeout)}s.") from exc
    except OSError as exc:
        raise HostPowerError(f"Custom power-on command failed to launch: {exc}") from exc

    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        raise HostPowerError(f"Custom power-on command exited with code {proc.returncode}: {err or out or '(no output)'}")
    return {
        "ok": True,
        "method": "custom_cmd",
        "returncode": proc.returncode,
        "stdout": out[:500],
        "detail": f"Custom power-on command succeeded (exit 0){': ' + out[:120] if out else ''}",
    }


def power_on_esxi_host(
    host_item: dict[str, Any],
    *,
    env_map: dict[str, str] | None = None,
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Dispatch optional power-on for an ESXi host catalog item.

    Returns `{ok: True, skipped: True}` when no `power_on_method` is configured.
    """
    env = env_map or {}
    method = str(host_item.get("power_on_method") or "").strip().lower()
    h_name = str(host_item.get("fqdn") or host_item.get("name") or host_item.get("hostname") or "").strip()
    h_ip = str(host_item.get("ip") or "").strip()

    if not method or method == "none":
        return {"ok": True, "skipped": True, "method": "none", "host": h_name, "detail": "No power-on hook configured."}

    if method == "wol":
        mac = str(host_item.get("mac_address") or "").strip()
        bcast = str(host_item.get("wol_broadcast") or env.get("WOL_BROADCAST") or "255.255.255.255").strip()
        port = int(host_item.get("wol_port") or env.get("WOL_PORT") or 9)
        res = send_wol_magic_packet(mac, broadcast=bcast, port=port)
        if log_fn:
            log_fn("info", f"Host Power-On (WoL) — {h_name}", res["detail"])
        return {**res, "host": h_name, "skipped": False}

    if method == "redfish":
        bmc_host = str(host_item.get("bmc_host") or "").strip()
        bmc_user = str(host_item.get("bmc_username") or env.get("BMC_DEFAULT_USERNAME") or "root").strip()
        bmc_pass = str(host_item.get("bmc_password") or env.get("BMC_DEFAULT_PASSWORD") or "").strip()
        res = redfish_power_on(bmc_host, bmc_user, bmc_pass, verify_ssl=False)
        if log_fn:
            log_fn("info", f"Host Power-On (Redfish) — {h_name}", res["detail"])
        return {**res, "host": h_name, "skipped": False}

    if method == "custom_cmd":
        cmd = str(host_item.get("power_on_cmd") or "").strip()
        res = run_custom_power_on_command(cmd, host_fqdn=h_name, host_ip=h_ip)
        if log_fn:
            log_fn("info", f"Host Power-On (Custom Cmd) — {h_name}", res["detail"])
        return {**res, "host": h_name, "skipped": False}

    raise HostPowerError(f"Unsupported power_on_method '{method}' for host '{h_name}'.")
