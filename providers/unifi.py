"""Ubiquiti UniFi Network API client for device discovery and status monitoring."""

from dataclasses import dataclass
import ipaddress
from typing import Any

import requests
import urllib3


class UniFiApiError(RuntimeError):
    """Raised when the UniFi controller rejects a request or returns an unexpected payload."""


@dataclass(frozen=True)
class UniFiConfig:
    """Connection parameters for a local UniFi OS / Network controller."""

    host: str
    site: str = "default"
    api_key: str = ""
    username: str = ""
    password: str = ""
    verify_ssl: bool = False
    timeout: float = 5.0

    @property
    def base_url(self) -> str:
        raw = self.host.strip().rstrip("/")
        if raw.startswith("http://") or raw.startswith("https://"):
            return raw
        return f"https://{raw}"


def _classify_device_type(
    model: str = "",
    raw_type: str = "",
    features: list[str] | None = None,
) -> str:
    t = raw_type.strip().lower()
    if t in ("usw", "switch"):
        return "switch"
    if t in ("ugw", "udm", "uxg", "ucg", "gateway"):
        return "gateway"
    if t in ("uap", "ap"):
        return "ap"

    feat_set = {str(f).strip().lower() for f in (features or []) if str(f).strip()}
    if "switching" in feat_set and "gateway" not in feat_set:
        return "switch"
    if "gateway" in feat_set or "routing" in feat_set:
        return "gateway"
    if "accesspoint" in feat_set or "wifi" in feat_set:
        return "ap"

    m = model.strip().upper()
    if m.startswith(("UDM", "UXG", "USG", "UCG", "EFG")):
        return "gateway"
    if m.startswith(("USW", "US-", "ECS-")):
        return "switch"
    if m.startswith(("UAP", "U6", "U7", "UK", "AC-")):
        return "ap"
    return "other"


def _normalize_classic_ports(port_table: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ports: list[dict[str, Any]] = []
    for entry in port_table:
        if not isinstance(entry, dict):
            continue
        idx = entry.get("port_idx")
        name = str(entry.get("name") or (f"Port {idx}" if idx is not None else "")).strip()
        if not name:
            continue
        enabled = entry.get("enable", True) is not False
        up = bool(entry.get("up"))
        state = "DISABLED" if not enabled else ("UP" if up else "DOWN")
        media = str(entry.get("media") or "").upper()
        is_sfp = "SFP" in media or "QSFP" in media or bool(entry.get("is_uplink")) and "SFP" in name.upper()
        speed_val = entry.get("speed")
        speed = f"{speed_val}M" if speed_val else ""
        ports.append(
            {
                "name": name,
                "port_idx": idx,
                "type": "sfp" if is_sfp else "ether",
                "media": media or ("SFP+" if is_sfp else "RJ45"),
                "state": state,
                "speed": speed,
                "poe": bool(entry.get("poe_enable")),
                "poe_power": entry.get("poe_power", ""),
                "pvid": str(entry.get("native_networkconf_id") or "1"),
                "frame_types": "unifi-port",
                "in_bridge": True,
                "tagged": [],
                "untagged": [],
                "mtu": "",
                "l2mtu": "",
                "actual_mtu": "",
                "max_l2mtu": "",
            }
        )
    return ports


def _extract_v1_bonds(raw_ports: Any) -> list[dict[str, Any]]:
    """Extract LACP / aggregated port groups from UniFi Integration API v1 port objects when present."""
    if not isinstance(raw_ports, list):
        return []
    groups: dict[str, list[dict[str, Any]]] = {}
    for entry in raw_ports:
        if not isinstance(entry, dict):
            continue
        idx = entry.get("idx", entry.get("portIdx"))
        name = str(entry.get("name") or (f"Port {idx}" if idx is not None else "")).strip()
        if not name:
            continue
        agg_key = (
            entry.get("aggregationGroup")
            or entry.get("lagId")
            or entry.get("aggregatedPortIdx")
            or (f"lag-{idx}" if str(entry.get("opMode") or "").lower() == "aggregate" else None)
        )
        if agg_key is not None and str(agg_key).strip():
            groups.setdefault(str(agg_key).strip(), []).append(
                {
                    "name": name,
                    "up": str(entry.get("state") or "").upper() == "UP" or entry.get("up") is True,
                }
            )
    bonds: list[dict[str, Any]] = []
    for gid, members in sorted(groups.items()):
        slaves = [m["name"] for m in members]
        active = [m["name"] for m in members if m["up"]]
        bonds.append(
            {
                "id": f"unifi-lag-{gid}",
                "name": f"LAG-{gid}",
                "mode": "802.3ad (UniFi LAG)",
                "slaves": ", ".join(slaves),
                "active_ports": ", ".join(active) or "none",
                "lacp_rate": "-",
                "transmit_hash_policy": "-",
                "provider": "unifi",
            }
        )
    return bonds


def _extract_classic_bonds(raw_device: dict[str, Any]) -> list[dict[str, Any]]:
    """Extract LACP / aggregated port groups from UniFi Classic stat/device payload."""
    port_table = raw_device.get("port_table") if isinstance(raw_device.get("port_table"), list) else []
    by_idx = {
        int(p["port_idx"]): p
        for p in port_table
        if isinstance(p, dict) and str(p.get("port_idx", "")).isdigit()
    }
    bonds: list[dict[str, Any]] = []
    seen_primary: set[int] = set()

    for p in port_table:
        if not isinstance(p, dict):
            continue
        if str(p.get("op_mode") or "").lower() != "aggregate":
            continue
        p_idx = p.get("port_idx")
        if not str(p_idx).isdigit():
            continue
        primary = int(p_idx)
        if primary in seen_primary:
            continue
        seen_primary.add(primary)
        num_ports = int(p.get("aggregate_num_ports") or 2)
        member_indices = list(range(primary, primary + max(2, num_ports)))
        slaves: list[str] = []
        active: list[str] = []
        for midx in member_indices:
            mp = by_idx.get(midx)
            mname = str((mp or {}).get("name") or f"Port {midx}").strip()
            slaves.append(mname)
            if mp and mp.get("up") is True:
                active.append(mname)
        bonds.append(
            {
                "id": f"unifi-lag-{primary}",
                "name": str(p.get("name") or f"LAG-{primary}-{member_indices[-1]}").strip(),
                "mode": "802.3ad (UniFi LAG)",
                "slaves": ", ".join(slaves),
                "active_ports": ", ".join(active) or "none",
                "lacp_rate": "-",
                "transmit_hash_policy": "-",
                "provider": "unifi",
            }
        )
    return bonds


def _extract_jumbo_frames(raw: dict[str, Any]) -> bool | None:
    for key in ("jumboframeEnabled", "jumboFrameEnabled", "jumboframe_enabled", "jumbo_frame_enabled"):
        if key in raw and isinstance(raw[key], bool):
            return raw[key]
    return None


def _normalize_v1_ports(raw_ports: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_ports, list):
        return []
    ports: list[dict[str, Any]] = []
    for entry in raw_ports:
        if not isinstance(entry, dict):
            continue
        idx = entry.get("idx", entry.get("portIdx"))
        name = str(entry.get("name") or (f"Port {idx}" if idx is not None else "")).strip()
        if not name:
            continue
        raw_state = str(entry.get("state") or "").upper()
        if raw_state in ("DISABLED", "INACTIVE"):
            state = "DISABLED"
        elif raw_state == "UP" or entry.get("up") is True:
            state = "UP"
        else:
            state = "DOWN"
        connector = str(entry.get("connector") or entry.get("media") or "").upper()
        is_sfp = "SFP" in connector or "QSFP" in connector
        speed_mbps = entry.get("speedMbps", entry.get("speed"))
        speed = f"{speed_mbps}M" if speed_mbps else ""
        ports.append(
            {
                "name": name,
                "port_idx": idx,
                "type": "sfp" if is_sfp else "ether",
                "media": connector or ("SFP+" if is_sfp else "RJ45"),
                "state": state,
                "speed": speed,
                "poe": bool(entry.get("poe")),
                "poe_power": "",
                "pvid": "1",
                "frame_types": "unifi-port",
                "in_bridge": True,
                "tagged": [],
                "untagged": [],
                "mtu": "",
                "l2mtu": "",
                "actual_mtu": "",
                "max_l2mtu": "",
            }
        )
    return ports


class UniFiClient:
    """Read-only client for UniFi Network Integration API v1 and Classic Controller API."""

    def __init__(self, config: UniFiConfig) -> None:
        self.config = config
        self._session = requests.Session()
        if not config.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def __enter__(self) -> "UniFiClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._session.close()

    def _v1_headers(self) -> dict[str, str]:
        return {
            "Accept": "application/json",
            "X-API-Key": self.config.api_key,
        }

    def _resolve_v1_site_id(self) -> str:
        headers = self._v1_headers()
        sites_url = f"{self.config.base_url}/proxy/network/integration/v1/sites"
        sites_resp = self._session.get(
            sites_url,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not sites_resp.ok:
            raise UniFiApiError(f"UniFi API HTTP {sites_resp.status_code} listing sites")

        sites_data = sites_resp.json().get("data", [])
        if not isinstance(sites_data, list) or not sites_data:
            raise UniFiApiError("No UniFi sites returned by Integration API.")

        wanted_site = self.config.site.strip().lower() or "default"
        site_id = ""
        for site in sites_data:
            ref = str(site.get("internalReference") or "").strip().lower()
            name = str(site.get("name") or "").strip().lower()
            sid = str(site.get("id") or "").strip()
            if wanted_site in (ref, name, sid.lower()):
                site_id = sid
                break
        if not site_id:
            site_id = str(sites_data[0].get("id") or "")
        if not site_id:
            raise UniFiApiError("Unable to resolve UniFi site ID.")
        return site_id

    @staticmethod
    def _parse_subnet(ip_subnet: str) -> tuple[str, str]:
        cleaned = str(ip_subnet or "").strip()
        if not cleaned or "/" not in cleaned:
            return "", ""
        try:
            iface = ipaddress.ip_interface(cleaned)
            return str(iface.network), str(iface.ip)
        except ValueError:
            return "", ""

    def _fetch_v1_devices(self) -> list[dict[str, Any]]:
        headers = self._v1_headers()
        site_id = self._resolve_v1_site_id()
        devs_url = f"{self.config.base_url}/proxy/network/integration/v1/sites/{site_id}/devices"
        devs_resp = self._session.get(
            devs_url,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not devs_resp.ok:
            raise UniFiApiError(f"UniFi API HTTP {devs_resp.status_code} listing devices")

        raw_devices = devs_resp.json().get("data", [])
        if not isinstance(raw_devices, list):
            return []

        devices: list[dict[str, Any]] = []
        for raw in raw_devices:
            if not isinstance(raw, dict):
                continue
            dev_id = str(raw.get("id") or raw.get("macAddress") or "").strip()
            mac = str(raw.get("macAddress") or "").strip().lower()
            model = str(raw.get("model") or "").strip()
            features = raw.get("features") if isinstance(raw.get("features"), list) else []
            dev_type = _classify_device_type(model=model, features=features)
            interfaces = raw.get("interfaces")
            ports: list[dict[str, Any]] = []
            bonds: list[dict[str, Any]] = []
            jumbo_frames = _extract_jumbo_frames(raw)
            if isinstance(interfaces, dict) and isinstance(interfaces.get("ports"), list):
                ports = _normalize_v1_ports(interfaces["ports"])
                bonds = _extract_v1_bonds(interfaces["ports"])
            elif dev_id and dev_type in ("switch", "gateway"):
                # Fetch detailed device view if Integration API summary omitted per-port objects
                try:
                    detail_resp = self._session.get(
                        f"{devs_url}/{dev_id}",
                        headers=headers,
                        verify=self.config.verify_ssl,
                        timeout=self.config.timeout,
                    )
                    if detail_resp.ok:
                        detail = detail_resp.json()
                        if jumbo_frames is None and isinstance(detail, dict):
                            jumbo_frames = _extract_jumbo_frames(detail)
                        d_ifaces = detail.get("interfaces")
                        if isinstance(d_ifaces, dict):
                            ports = _normalize_v1_ports(d_ifaces.get("ports"))
                            bonds = _extract_v1_bonds(d_ifaces.get("ports"))
                except Exception:
                    pass

            state_raw = str(raw.get("state") or "UNKNOWN").upper()
            devices.append(
                {
                    "id": dev_id or mac or str(raw.get("name") or ""),
                    "mac": mac,
                    "name": str(raw.get("name") or model or dev_id or "UniFi Device").strip(),
                    "host": str(raw.get("ipAddress") or "").strip(),
                    "model": model,
                    "device_type": dev_type,
                    "state": state_raw,
                    "version": str(raw.get("firmwareVersion") or "").strip(),
                    "uptime": raw.get("uptimeSeconds") or 0,
                    "jumbo_frames": jumbo_frames,
                    "bonds": bonds,
                    "ports": ports,
                }
            )
        return devices

    def _fetch_classic_devices(self, use_api_key: bool = False) -> list[dict[str, Any]]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if use_api_key and self.config.api_key:
            headers["X-API-Key"] = self.config.api_key
        else:
            if not (self.config.username and self.config.password):
                raise UniFiApiError(
                    "Missing UniFi credentials (set UNIFI_API_KEY or UNIFI_USERNAME / UNIFI_PASSWORD)."
                )
            login_url = f"{self.config.base_url}/api/auth/login"
            login_resp = self._session.post(
                login_url,
                json={"username": self.config.username, "password": self.config.password},
                headers=headers,
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
            )
            if not login_resp.ok:
                raise UniFiApiError(f"UniFi login failed: HTTP {login_resp.status_code}")

        site = self.config.site.strip() or "default"
        stat_url = f"{self.config.base_url}/proxy/network/api/s/{site}/stat/device"
        resp = self._session.get(
            stat_url,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise UniFiApiError(f"UniFi API HTTP {resp.status_code} reading device stats")

        raw_devices = resp.json().get("data", [])
        if not isinstance(raw_devices, list):
            return []

        devices: list[dict[str, Any]] = []
        for raw in raw_devices:
            if not isinstance(raw, dict):
                continue
            mac = str(raw.get("mac") or "").strip().lower()
            model = str(raw.get("model") or "").strip()
            dev_type = _classify_device_type(model=model, raw_type=str(raw.get("type") or ""))
            raw_state = raw.get("state")
            state_str = "ONLINE" if raw_state == 1 else "OFFLINE"
            port_table = raw.get("port_table") if isinstance(raw.get("port_table"), list) else []
            devices.append(
                {
                    "id": str(raw.get("_id") or mac or raw.get("name") or "").strip(),
                    "mac": mac,
                    "name": str(raw.get("name") or model or mac or "UniFi Device").strip(),
                    "host": str(raw.get("ip") or "").strip(),
                    "model": model,
                    "device_type": dev_type,
                    "state": state_str,
                    "version": str(raw.get("version") or "").strip(),
                    "uptime": raw.get("uptime") or 0,
                    "jumbo_frames": _extract_jumbo_frames(raw),
                    "bonds": _extract_classic_bonds(raw),
                    "ports": _normalize_classic_ports(port_table),
                }
            )
        return devices

    def collect_devices(self) -> list[dict[str, Any]]:
        """Discover adopted UniFi devices and normalize metadata + port states."""
        if self.config.api_key:
            try:
                devices = self._fetch_v1_devices()
                # Enrich ports from classic endpoint if Integration API returned none and user/pass is configured
                if devices and all(not d.get("ports") for d in devices):
                    if self.config.username and self.config.password:
                        try:
                            classic = self._fetch_classic_devices(use_api_key=False)
                            by_mac = {c["mac"]: c for c in classic if c.get("mac")}
                            by_name = {c["name"].lower(): c for c in classic if c.get("name")}
                            for d in devices:
                                match = by_mac.get(d["mac"]) or by_name.get(d["name"].lower())
                                if match and match.get("ports"):
                                    d["ports"] = match["ports"]
                        except Exception:
                            pass
                return sorted(devices, key=lambda d: d.get("name", "").lower())
            except UniFiApiError:
                if self.config.username and self.config.password:
                    return sorted(
                        self._fetch_classic_devices(use_api_key=False),
                        key=lambda d: d.get("name", "").lower(),
                    )
                raise

        return sorted(
            self._fetch_classic_devices(use_api_key=False),
            key=lambda d: d.get("name", "").lower(),
        )

    def _fetch_v1_networks(self) -> list[dict[str, Any]]:
        headers = self._v1_headers()
        site_id = self._resolve_v1_site_id()
        url = f"{self.config.base_url}/proxy/network/integration/v1/sites/{site_id}/networks"
        resp = self._session.get(
            url,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise UniFiApiError(f"UniFi API HTTP {resp.status_code} listing networks")

        raw_nets = resp.json().get("data", [])
        if not isinstance(raw_nets, list):
            return []

        networks: list[dict[str, Any]] = []
        for raw in raw_nets:
            if not isinstance(raw, dict):
                continue
            ipv4 = raw.get("ipv4Configuration") if isinstance(raw.get("ipv4Configuration"), dict) else {}
            ip_subnet = str(ipv4.get("ipSubnet") or "").strip()
            if not ip_subnet and ipv4.get("hostIpAddress") and ipv4.get("prefixLength") is not None:
                ip_subnet = f"{str(ipv4.get('hostIpAddress')).strip()}/{ipv4.get('prefixLength')}"
            cidr, gw = self._parse_subnet(ip_subnet)
            dhcp = (
                ipv4.get("dhcpServerConfiguration")
                if isinstance(ipv4.get("dhcpServerConfiguration"), dict)
                else ipv4.get("dhcpConfiguration")
                if isinstance(ipv4.get("dhcpConfiguration"), dict)
                else {}
            )
            vlan_id = str(raw.get("vlanId") if raw.get("vlanId") is not None else "1").strip() or "1"
            networks.append(
                {
                    "id": str(raw.get("id") or raw.get("name") or ""),
                    "name": str(raw.get("name") or f"VLAN-{vlan_id}").strip(),
                    "vlan_id": vlan_id,
                    "ip_subnet": ip_subnet,
                    "cidr": cidr,
                    "gateway": gw,
                    "dhcp_start": str(dhcp.get("rangeStart") or dhcp.get("startIpAddress") or "").strip(),
                    "dhcp_stop": str(dhcp.get("rangeStop") or dhcp.get("stopIpAddress") or "").strip(),
                    "enabled": raw.get("enabled", True) is not False,
                }
            )
        return sorted(networks, key=lambda n: (int(n["vlan_id"]) if n["vlan_id"].isdigit() else 9999, n["name"].lower()))

    def _fetch_classic_networks(self) -> list[dict[str, Any]]:
        if not (self.config.username and self.config.password):
            raise UniFiApiError(
                "Missing UniFi credentials (set UNIFI_API_KEY or UNIFI_USERNAME / UNIFI_PASSWORD)."
            )
        headers: dict[str, str] = {"Accept": "application/json"}
        login_url = f"{self.config.base_url}/api/auth/login"
        login_resp = self._session.post(
            login_url,
            json={"username": self.config.username, "password": self.config.password},
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not login_resp.ok:
            raise UniFiApiError(f"UniFi login failed: HTTP {login_resp.status_code}")

        site = self.config.site.strip() or "default"
        url = f"{self.config.base_url}/proxy/network/api/s/{site}/rest/networkconf"
        resp = self._session.get(
            url,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            raise UniFiApiError(f"UniFi API HTTP {resp.status_code} reading networkconf")

        raw_nets = resp.json().get("data", [])
        if not isinstance(raw_nets, list):
            return []

        networks: list[dict[str, Any]] = []
        for raw in raw_nets:
            if not isinstance(raw, dict):
                continue
            purpose = str(raw.get("purpose") or "").lower()
            if purpose in ("wan", "remote-user-vpn"):
                continue
            vlan_enabled = raw.get("vlan_enabled")
            vlan_raw = raw.get("vlan") if (vlan_enabled is not False and raw.get("vlan") is not None) else "1"
            vlan_id = str(vlan_raw).strip() or "1"
            ip_subnet = str(raw.get("ip_subnet") or "").strip()
            cidr, gw = self._parse_subnet(ip_subnet)
            networks.append(
                {
                    "id": str(raw.get("_id") or raw.get("name") or ""),
                    "name": str(raw.get("name") or f"VLAN-{vlan_id}").strip(),
                    "vlan_id": vlan_id,
                    "ip_subnet": ip_subnet,
                    "cidr": cidr,
                    "gateway": gw,
                    "dhcp_start": str(raw.get("dhcpd_start") or "").strip(),
                    "dhcp_stop": str(raw.get("dhcpd_stop") or "").strip(),
                    "enabled": raw.get("enabled", True) is not False,
                }
            )
        return sorted(networks, key=lambda n: (int(n["vlan_id"]) if n["vlan_id"].isdigit() else 9999, n["name"].lower()))

    def collect_networks(self) -> list[dict[str, Any]]:
        """Discover UniFi networks (VLAN IDs, subnet CIDRs, and DHCP pools)."""
        if self.config.api_key:
            try:
                return self._fetch_v1_networks()
            except UniFiApiError:
                if self.config.username and self.config.password:
                    return self._fetch_classic_networks()
                raise
        return self._fetch_classic_networks()

    def _classic_login_headers(self) -> dict[str, str]:
        if not (self.config.username and self.config.password):
            raise UniFiApiError(
                "Missing UniFi credentials (set UNIFI_API_KEY or UNIFI_USERNAME / UNIFI_PASSWORD)."
            )
        headers: dict[str, str] = {"Accept": "application/json", "Content-Type": "application/json"}
        login_url = f"{self.config.base_url}/api/auth/login"
        login_resp = self._session.post(
            login_url,
            json={"username": self.config.username, "password": self.config.password},
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not login_resp.ok:
            raise UniFiApiError(f"UniFi login failed: HTTP {login_resp.status_code}")
        csrf = login_resp.headers.get("X-CSRF-Token") or login_resp.headers.get("x-csrf-token")
        if csrf:
            headers["X-CSRF-Token"] = csrf
        return headers

    def _resolve_v1_zone_id(self, site_id: str, preferred_name: str = "Internal") -> str:
        """Resolve the default firewall zoneId (e.g. 'Internal') required for GATEWAY networks on UniFi v1."""
        headers = self._v1_headers()
        # 1. Try Integration API firewall zones endpoint
        try:
            z_url = f"{self.config.base_url}/proxy/network/integration/v1/sites/{site_id}/firewall/zones"
            z_resp = self._session.get(
                z_url,
                headers=headers,
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
            )
            if z_resp.ok:
                zones = z_resp.json().get("data", [])
                if isinstance(zones, list) and zones:
                    for z in zones:
                        if isinstance(z, dict) and str(z.get("name") or "").strip().lower() == preferred_name.lower():
                            zid = str(z.get("id") or "").strip()
                            if zid:
                                return zid
                    for z in zones:
                        if isinstance(z, dict) and str(z.get("id") or "").strip():
                            return str(z["id"]).strip()
        except Exception:
            pass

        # 2. Fallback: borrow zoneId from an existing GATEWAY network on this site
        try:
            n_url = f"{self.config.base_url}/proxy/network/integration/v1/sites/{site_id}/networks"
            n_resp = self._session.get(
                n_url,
                headers=headers,
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
            )
            if n_resp.ok:
                nets = n_resp.json().get("data", [])
                if isinstance(nets, list):
                    for n in nets:
                        if isinstance(n, dict) and str(n.get("zoneId") or "").strip():
                            return str(n["zoneId"]).strip()
        except Exception:
            pass
        return ""

    def _create_v1_network(
        self,
        *,
        name: str,
        vlan_num: int,
        is_gateway: bool,
        gateway_ip: str,
        prefixlen: int,
        dhcp_enabled: bool,
        dhcp_start: str,
        dhcp_stop: str,
    ) -> dict[str, Any]:
        headers = {**self._v1_headers(), "Content-Type": "application/json"}
        site_id = self._resolve_v1_site_id()
        url = f"{self.config.base_url}/proxy/network/integration/v1/sites/{site_id}/networks"
        body: dict[str, Any] = {
            "name": name,
            "vlanId": vlan_num,
            "enabled": True,
            "management": "GATEWAY" if is_gateway else "SWITCH",
        }
        if is_gateway and gateway_ip and prefixlen:
            zone_id = self._resolve_v1_zone_id(site_id)
            if zone_id:
                body["zoneId"] = zone_id
            body["internetAccessEnabled"] = True
            body["isolationEnabled"] = False
            body["cellularBackupEnabled"] = False
            ipv4_cfg: dict[str, Any] = {
                "autoScaleEnabled": False,
                "hostIpAddress": gateway_ip,
                "prefixLength": prefixlen,
            }
            if dhcp_enabled and dhcp_start and dhcp_stop:
                ipv4_cfg["dhcpConfiguration"] = {
                    "mode": "SERVER",
                    "ipAddressRange": {"start": dhcp_start, "stop": dhcp_stop},
                    "leaseTimeSeconds": 86400,
                    "pingConflictDetectionEnabled": False,
                }
            body["ipv4Configuration"] = ipv4_cfg

        resp = self._session.post(
            url,
            json=body,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            detail = (resp.text or "").strip()[:800]
            raise UniFiApiError(f"UniFi API HTTP {resp.status_code} creating network: {detail}")
        return resp.json() if resp.content else {"ok": True}

    def _create_classic_network(
        self,
        *,
        name: str,
        vlan_num: int,
        is_gateway: bool,
        gateway_ip: str,
        prefixlen: int,
        dhcp_enabled: bool,
        dhcp_start: str,
        dhcp_stop: str,
    ) -> dict[str, Any]:
        headers = self._classic_login_headers()
        site = self.config.site.strip() or "default"
        url = f"{self.config.base_url}/proxy/network/api/s/{site}/rest/networkconf"
        if is_gateway and gateway_ip and prefixlen:
            body: dict[str, Any] = {
                "name": name,
                "purpose": "corporate",
                "networkgroup": "LAN",
                "vlan_enabled": True,
                "vlan": vlan_num,
                "ip_subnet": f"{gateway_ip}/{prefixlen}",
                "dhcpd_enabled": bool(dhcp_enabled and dhcp_start and dhcp_stop),
                "enabled": True,
            }
            if dhcp_enabled and dhcp_start and dhcp_stop:
                body["dhcpd_start"] = dhcp_start
                body["dhcpd_stop"] = dhcp_stop
        else:
            body = {
                "name": name,
                "purpose": "vlan-only",
                "vlan_enabled": True,
                "vlan": vlan_num,
                "enabled": True,
            }
        resp = self._session.post(
            url,
            json=body,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            detail = (resp.text or "").strip()[:240]
            raise UniFiApiError(f"UniFi API HTTP {resp.status_code} creating network: {detail}")
        return resp.json() if resp.content else {"ok": True}

    def create_network(
        self,
        *,
        name: str,
        vlan_id: str | int,
        cidr: str = "",
        gateway: str = "",
        purpose: str = "auto",
        dhcp_enabled: bool = False,
        dhcp_start: str = "",
        dhcp_stop: str = "",
    ) -> dict[str, Any]:
        """Create a VLAN network on UniFi (Gateway/Corporate L3 if CIDR given, or VLAN-Only L2)."""
        vid_str = str(vlan_id).strip()
        if not vid_str.isdigit() or not (2 <= int(vid_str) <= 4094):
            raise UniFiApiError("UniFi VLAN ID must be an integer between 2 and 4094 (VLAN 1 is Default LAN).")
        vlan_num = int(vid_str)
        clean_name = str(name or "").strip() or f"VLAN-{vlan_num}"
        clean_cidr = str(cidr or "").strip()
        clean_gw = str(gateway or "").strip()
        mode = str(purpose or "auto").strip().lower()

        is_gateway = mode in ("corporate", "gateway", "l3") or (mode == "auto" and bool(clean_cidr))
        gateway_ip = ""
        prefixlen = 0
        if is_gateway:
            if not clean_cidr:
                raise UniFiApiError(
                    f"CIDR subnet (e.g. 10.200.{vlan_num}.0/24) is required for Gateway/Corporate mode on VLAN {vlan_num}."
                )
            try:
                net = ipaddress.ip_network(clean_cidr, strict=False)
            except ValueError as exc:
                raise UniFiApiError(f"Invalid CIDR '{clean_cidr}': {exc}") from exc
            if net.version != 4:
                raise UniFiApiError("UniFi VLAN creation currently expects an IPv4 CIDR.")
            prefixlen = int(net.prefixlen)
            if clean_gw:
                try:
                    gw_obj = ipaddress.ip_address(clean_gw)
                except ValueError as exc:
                    raise UniFiApiError(f"Invalid gateway IP '{clean_gw}'.") from exc
                if gw_obj not in net:
                    raise UniFiApiError(f"Gateway {clean_gw} must be inside {net}.")
                gateway_ip = str(gw_obj)
            else:
                gateway_ip = str(net.network_address + 1)

        kwargs = {
            "name": clean_name,
            "vlan_num": vlan_num,
            "is_gateway": is_gateway,
            "gateway_ip": gateway_ip,
            "prefixlen": prefixlen,
            "dhcp_enabled": bool(dhcp_enabled),
            "dhcp_start": str(dhcp_start or "").strip(),
            "dhcp_stop": str(dhcp_stop or "").strip(),
        }
        if self.config.api_key:
            try:
                return self._create_v1_network(**kwargs)
            except UniFiApiError as v1_exc:
                # Only fall back to Classic REST if the v1 endpoint isn't supported (404/405/501);
                # do not fall back on 400 validation errors so we avoid /api/auth/login rate limits.
                err_msg = str(v1_exc)
                v1_unsupported = any(code in err_msg for code in ("HTTP 404", "HTTP 405", "HTTP 501"))
                if v1_unsupported and self.config.username and self.config.password:
                    try:
                        return self._create_classic_network(**kwargs)
                    except UniFiApiError as classic_exc:
                        raise UniFiApiError(
                            f"API Key (v1): {v1_exc} | Username/Password (classic): {classic_exc}"
                        ) from classic_exc
                raise
        return self._create_classic_network(**kwargs)

    def delete_network(self, *, vlan_id: str | int = "", network_id: str = "") -> dict[str, Any]:
        """Delete a UniFi VLAN network by network_id or vlan_id (protects VLAN 1)."""
        vid_str = str(vlan_id or "").strip()
        if vid_str == "1":
            raise UniFiApiError("Refusing to delete VLAN 1 (UniFi Default LAN).")

        target_id = str(network_id or "").strip()
        if not target_id:
            if not vid_str:
                raise UniFiApiError("Provide vlan_id or network_id to delete a UniFi network.")
            existing = self.collect_networks()
            matched = next((n for n in existing if str(n.get("vlan_id") or "") == vid_str), None)
            if not matched:
                return {"ok": True, "removed": 0}
            target_id = str(matched.get("id") or "").strip()
            if not target_id:
                raise UniFiApiError(f"Could not determine UniFi network ID for VLAN {vid_str}.")

        if self.config.api_key:
            try:
                headers = self._v1_headers()
                site_id = self._resolve_v1_site_id()
                url = f"{self.config.base_url}/proxy/network/integration/v1/sites/{site_id}/networks/{target_id}"
                resp = self._session.delete(
                    url,
                    headers=headers,
                    verify=self.config.verify_ssl,
                    timeout=self.config.timeout,
                )
                if not resp.ok:
                    detail = (resp.text or "").strip()[:240]
                    raise UniFiApiError(f"UniFi API HTTP {resp.status_code} deleting network: {detail}")
                return {"ok": True, "removed": 1}
            except UniFiApiError as v1_exc:
                if not (self.config.username and self.config.password):
                    raise
                try:
                    headers = self._classic_login_headers()
                except UniFiApiError as classic_exc:
                    raise UniFiApiError(
                        f"API Key (v1): {v1_exc} | Username/Password (classic): {classic_exc}"
                    ) from classic_exc
        else:
            headers = self._classic_login_headers()
        site = self.config.site.strip() or "default"
        url = f"{self.config.base_url}/proxy/network/api/s/{site}/rest/networkconf/{target_id}"
        resp = self._session.delete(
            url,
            headers=headers,
            verify=self.config.verify_ssl,
            timeout=self.config.timeout,
        )
        if not resp.ok:
            detail = (resp.text or "").strip()[:240]
            raise UniFiApiError(f"UniFi API HTTP {resp.status_code} deleting network: {detail}")
        return {"ok": True, "removed": 1}
