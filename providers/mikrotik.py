"""MikroTik RouterOS 7 REST API client and switch audit formatter."""

from dataclasses import dataclass
from typing import Any

import requests
import urllib3

BONDING_MODES = (
    "802.3ad",
    "balance-rr",
    "active-backup",
    "balance-xor",
    "broadcast",
    "balance-tlb",
    "balance-alb",
)

FRAME_TYPES = (
    "admit-all",
    "admit-only-vlan-tagged",
    "admit-only-untagged-and-priority-tagged",
)

LACP_RATES = ("30secs", "1sec")
HASH_POLICIES = ("layer-2", "layer-2-and-3", "layer-3-and-4")
BRIDGE_PROTOCOLS = ("rstp", "mstp", "stp", "none")
BGP_ROLES = ("ibgp", "ebgp", "ibgp-rr", "ibgp-client", "ebgp-customer", "ebgp-peer")
BGP_NEXTHOP_CHOICES = ("default", "force-self", "propagate")
NTP_MODES = ("unicast", "broadcast", "multicast", "manycast")


class MikroTikApiError(Exception):
    """Raised when RouterOS returns an HTTP or validation error."""


@dataclass(frozen=True)
class SwitchTarget:
    """Connection settings for a single MikroTik RouterOS 7 switch."""

    name: str
    host: str
    username: str
    password: str
    role: str = ""
    rack: str = ""
    port: int | None = None
    use_https: bool = True
    verify_ssl: bool = False
    timeout: float = 5.0

    @property
    def base_url(self) -> str:
        protocol = "https" if self.use_https else "http"
        host_part = f"{self.host}:{self.port}" if self.port is not None else self.host
        return f"{protocol}://{host_part}/rest"


def expand_vlan_ids(vlan_str: Any) -> list[str]:
    """Convert RouterOS VLAN strings like '10,20-22' into a clean list of strings."""
    if not vlan_str:
        return []
    result: list[str] = []
    for part in str(vlan_str).split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_str, end_str = part.split("-", 1)
            start, end = int(start_str), int(end_str)
            result.extend(str(v) for v in range(start, end + 1))
        else:
            result.append(part)
    return result


def _sort_vlan_key(vlan_id: str) -> tuple[int, int | str]:
    """Sort numeric VLAN IDs numerically while keeping non-numeric fallback safe."""
    return (0, int(vlan_id)) if vlan_id.isdigit() else (1, vlan_id)


def _split_csv(value: Any) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in str(value).split(",") if item.strip()]


def _join_csv(values: list[str] | str | None) -> str:
    if values is None:
        return ""
    if isinstance(values, str):
        return ",".join(_split_csv(values))
    return ",".join(str(v).strip() for v in values if str(v).strip())


def _nested_get(obj: dict[str, Any], *keys: str, default: Any = "") -> Any:
    """Read either dotted RouterOS keys ('remote.as') or nested dicts ({'remote': {'as': ...}})."""
    dotted = ".".join(keys)
    if dotted in obj and obj[dotted] not in (None, ""):
        return obj[dotted]
    cur: Any = obj
    for key in keys:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return default if cur is None else cur


def _extract_routeros_error(response: requests.Response) -> str:
    try:
        data = response.json()
        if isinstance(data, dict):
            detail = data.get("detail") or data.get("message") or data.get("error")
            if detail:
                return f"RouterOS HTTP {response.status_code}: {detail}"
    except ValueError:
        pass
    text = response.text.strip()
    if text:
        return f"RouterOS HTTP {response.status_code}: {text}"
    return f"RouterOS HTTP {response.status_code}"


class MikroTikClient:
    """Client for querying and configuring a RouterOS 7 switch over its REST API."""

    def __init__(self, target: SwitchTarget) -> None:
        self.target = target
        self._session = requests.Session()
        self._session.auth = (target.username, target.password)
        self._session.verify = target.verify_ssl
        if not target.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> "MikroTikClient":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _request(
        self,
        method: str,
        endpoint: str,
        json_body: dict[str, Any] | None = None,
    ) -> Any:
        url = f"{self.target.base_url}/{endpoint.lstrip('/')}"
        response = self._session.request(
            method=method,
            url=url,
            json=json_body,
            timeout=self.target.timeout,
        )
        if not response.ok:
            if response.status_code in (401, 403):
                response.raise_for_status()
            raise MikroTikApiError(_extract_routeros_error(response))
        if response.status_code == 204 or not response.content:
            return None
        return response.json()

    def get_endpoint(self, endpoint: str) -> list[dict[str, Any]]:
        """Fetch JSON data from a RouterOS 7 REST API endpoint."""
        url = f"{self.target.base_url}/{endpoint.lstrip('/')}"
        response = self._session.get(url, timeout=self.target.timeout)
        response.raise_for_status()
        data = response.json()
        return data if isinstance(data, list) else [data]

    def _safe_get_list(self, endpoint: str) -> list[dict[str, Any]]:
        try:
            return self.get_endpoint(endpoint)
        except requests.exceptions.HTTPError as exc:
            if exc.response is not None and exc.response.status_code in (400, 404):
                return []
            raise

    def _safe_get_object(self, endpoint: str) -> dict[str, Any]:
        items = self._safe_get_list(endpoint)
        return items[0] if items and isinstance(items[0], dict) else {}

    def _safe_monitor_ethernet(self, iface_names: list[str]) -> dict[str, str]:
        """Fetch live negotiated link speeds (e.g. '1Gbps', '10Gbps') for running ether ports."""
        cleaned = [n.strip() for n in iface_names if n and n.strip()]
        if not cleaned:
            return {}
        try:
            res = self._request(
                "POST",
                "interface/ethernet/monitor",
                {
                    "numbers": ",".join(cleaned),
                    "once": "",
                    ".proplist": "name,rate,status",
                },
            )
        except (MikroTikApiError, requests.exceptions.RequestException, ValueError, TypeError):
            return {}

        rows = [res] if isinstance(res, dict) else res
        if not isinstance(rows, list):
            return {}

        rates: dict[str, str] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            rname = row.get("name")
            rrate = row.get("rate")
            if isinstance(rname, str) and isinstance(rrate, str) and rname.strip() and rrate.strip():
                rates[rname.strip()] = rrate.strip()
        return rates

    def collect_state(self) -> dict[str, Any]:
        """Pull bridge, bonding, port/VLAN, and L3 VLAN state from the switch."""
        bridges = self.get_endpoint("interface/bridge")
        interfaces = self.get_endpoint("interface")
        bonds = self.get_endpoint("interface/bonding")
        bridge_ports = self.get_endpoint("interface/bridge/port")
        bridge_vlans = self.get_endpoint("interface/bridge/vlan")
        vlan_interfaces = self.get_endpoint("interface/vlan")
        ip_addresses = self.get_endpoint("ip/address")
        bgp_instances = self._safe_get_list("routing/bgp/instance")
        bgp_connections = self._safe_get_list("routing/bgp/connection")
        bgp_sessions = self._safe_get_list("routing/bgp/session")
        dns_cfg = self._safe_get_object("ip/dns")
        dhcp_relays = self._safe_get_list("ip/dhcp-relay")
        ntp_client = self._safe_get_object("system/ntp/client")
        system_clock = self._safe_get_object("system/clock")

        running_eth = [
            str(iface.get("name", "")).strip()
            for iface in interfaces
            if iface.get("type") == "ether"
            and iface.get("running") == "true"
            and iface.get("name")
        ]
        eth_rates = self._safe_monitor_ethernet(running_eth)
        bond_slaves_by_name = {
            str(b.get("name", "")).strip(): _split_csv(b.get("active-ports") or b.get("slaves") or "")
            for b in bonds
            if b.get("name")
        }

        port_map: dict[str, dict[str, Any]] = {}
        for bp in bridge_ports:
            iface = bp.get("interface")
            if not iface:
                continue
            port_map[iface] = {
                "bridge_port_id": bp.get(".id", ""),
                "bridge": bp.get("bridge", ""),
                "pvid": str(bp.get("pvid", "1")),
                "frame_types": bp.get("frame-types", "admit-all"),
                "ingress_filtering": str(bp.get("ingress-filtering", "false")),
                "tagged": [],
                "untagged": [],
            }

        normalized_bridge_vlans: list[dict[str, Any]] = []
        for bv in bridge_vlans:
            vids = expand_vlan_ids(bv.get("vlan-ids", ""))
            tagged_ports = _split_csv(bv.get("tagged", ""))
            untagged_ports = _split_csv(bv.get("untagged", ""))

            for port_name in tagged_ports:
                if port_name in port_map:
                    port_map[port_name]["tagged"].extend(vids)
            for port_name in untagged_ports:
                if port_name in port_map:
                    port_map[port_name]["untagged"].extend(vids)

            normalized_bridge_vlans.append(
                {
                    "id": bv.get(".id", ""),
                    "bridge": bv.get("bridge", ""),
                    "vlan_ids": str(bv.get("vlan-ids", "")),
                    "tagged": tagged_ports,
                    "untagged": untagged_ports,
                    "dynamic": str(bv.get("dynamic", "false")) == "true",
                }
            )

        ports: list[dict[str, Any]] = []
        for iface in interfaces:
            itype = iface.get("type")
            if itype not in ("ether", "bond"):
                continue

            name = iface.get("name", "")
            if iface.get("disabled") == "true":
                state = "DISABLED"
            elif iface.get("running") == "true":
                state = "UP"
            else:
                state = "DOWN"

            vinfo = port_map.get(name, {})
            tagged = sorted(set(vinfo.get("tagged", [])), key=_sort_vlan_key)
            untagged = sorted(set(vinfo.get("untagged", [])), key=_sort_vlan_key)
            port_speed = eth_rates.get(name, "")
            if not port_speed and itype == "bond":
                for slave in bond_slaves_by_name.get(name, []):
                    if eth_rates.get(slave):
                        port_speed = eth_rates[slave]
                        break
            ports.append(
                {
                    "id": iface.get(".id", ""),
                    "name": name,
                    "type": itype,
                    "state": state,
                    "speed": port_speed,
                    "in_bridge": bool(vinfo),
                    "bridge": vinfo.get("bridge", ""),
                    "bridge_port_id": vinfo.get("bridge_port_id", ""),
                    "pvid": vinfo.get("pvid", "-"),
                    "frame_types": vinfo.get("frame_types", "Not in bridge"),
                    "ingress_filtering": vinfo.get("ingress_filtering", "-"),
                    "mtu": str(iface.get("mtu", "")),
                    "actual_mtu": str(iface.get("actual-mtu", "")),
                    "l2mtu": str(iface.get("l2mtu", "")),
                    "max_l2mtu": str(iface.get("max-l2mtu", "")),
                    "tagged": tagged,
                    "untagged": untagged,
                }
            )

        ip_by_iface = {
            ip.get("interface"): ip.get("address")
            for ip in ip_addresses
            if ip.get("interface")
        }
        l3_vlans = [
            {
                "id": v_iface.get(".id", ""),
                "name": v_iface.get("name", ""),
                "vlan_id": str(v_iface.get("vlan-id", "")),
                "interface": v_iface.get("interface", ""),
                "address": ip_by_iface.get(v_iface.get("name"), "No IP assigned"),
            }
            for v_iface in vlan_interfaces
        ]

        inst_by_name = {
            str(inst.get("name", "")): inst
            for inst in bgp_instances
            if inst.get("name")
        }

        return {
            "switch": {
                "name": self.target.name,
                "host": self.target.host,
                "role": self.target.role,
                "rack": self.target.rack,
            },
            "bridges": [
                {
                    "id": b.get(".id", ""),
                    "name": b.get("name"),
                    "vlan_filtering": b.get("vlan-filtering", "false"),
                    "protocol_mode": b.get("protocol-mode", "none"),
                    "mtu": str(b.get("mtu", "auto")),
                    "actual_mtu": str(b.get("actual-mtu", "")),
                    "l2mtu": str(b.get("l2mtu", "")),
                }
                for b in bridges
            ],
            "bonds": [
                {
                    "id": bond.get(".id", ""),
                    "name": bond.get("name"),
                    "mode": bond.get("mode"),
                    "slaves": bond.get("slaves", "none"),
                    "active_ports": bond.get("active-ports", "none"),
                    "lacp_rate": bond.get("lacp-rate", "30secs"),
                    "transmit_hash_policy": bond.get("transmit-hash-policy", "layer-2"),
                    "mtu": str(bond.get("mtu", "")),
                }
                for bond in bonds
            ],
            "bridge_vlans": normalized_bridge_vlans,
            "ports": ports,
            "l3_vlans": l3_vlans,
            "bgp": {
                "connections": [
                    {
                        "id": conn.get(".id", ""),
                        "name": str(conn.get("name", "")),
                        "instance": str(conn.get("instance", "")),
                        "as": str(
                            conn.get("as")
                            or inst_by_name.get(str(conn.get("instance", "")), {}).get("as", "")
                        ),
                        "router_id": str(
                            conn.get("router-id")
                            or inst_by_name.get(str(conn.get("instance", "")), {}).get("router-id", "")
                        ),
                        "local_role": str(_nested_get(conn, "local", "role")),
                        "local_address": str(_nested_get(conn, "local", "address")),
                        "remote_address": str(_nested_get(conn, "remote", "address")),
                        "remote_as": str(_nested_get(conn, "remote", "as")),
                        "address_families": str(conn.get("afis") or conn.get("address-families") or "ip"),
                        "nexthop_choice": str(conn.get("nexthop-choice", "default")),
                        "multihop": str(conn.get("multihop", "false")) == "true",
                        "disabled": str(conn.get("disabled", "false")) == "true",
                    }
                    for conn in bgp_connections
                ],
                "sessions": [
                    {
                        "id": sess.get(".id", ""),
                        "name": str(sess.get("name", "")),
                        "established": str(sess.get("established", "false")).lower() == "true"
                        or sess.get("established") is True,
                        "remote_address": str(_nested_get(sess, "remote", "address")),
                        "remote_as": str(_nested_get(sess, "remote", "as")),
                        "remote_id": str(_nested_get(sess, "remote", "id")),
                        "local_address": str(_nested_get(sess, "local", "address")),
                        "local_as": str(_nested_get(sess, "local", "as")),
                        "messages": str(_nested_get(sess, "remote", "messages", default="0")),
                        "bytes": str(_nested_get(sess, "remote", "bytes", default="0")),
                        "uptime": str(sess.get("uptime", "")),
                        "prefix_count": str(sess.get("prefix-count", "")),
                    }
                    for sess in bgp_sessions
                ],
            },
            "services": {
                "dns": {
                    "servers": str(dns_cfg.get("servers", "")),
                    "dynamic_servers": str(dns_cfg.get("dynamic-servers", "")),
                    "allow_remote_requests": str(dns_cfg.get("allow-remote-requests", "false")) == "true",
                    "cache_size": str(dns_cfg.get("cache-size", "")),
                    "cache_used": str(dns_cfg.get("cache-used", "")),
                    "use_doh_server": str(dns_cfg.get("use-doh-server", "")),
                },
                "dhcp_relays": [
                    {
                        "id": relay.get(".id", ""),
                        "name": str(relay.get("name", "")),
                        "interface": str(relay.get("interface", "")),
                        "dhcp_server": str(relay.get("dhcp-server", "")),
                        "local_address": str(relay.get("local-address", "")),
                        "delay_threshold": str(relay.get("delay-threshold", "")),
                        "disabled": str(relay.get("disabled", "false")) == "true",
                    }
                    for relay in dhcp_relays
                ],
                "ntp": {
                    "enabled": str(ntp_client.get("enabled", "false")) == "true",
                    "mode": str(ntp_client.get("mode", "unicast")),
                    "servers": str(ntp_client.get("servers", "")),
                    "status": str(ntp_client.get("status", "")),
                    "synced_server": str(ntp_client.get("synced-server", "")),
                    "synced_stratum": str(ntp_client.get("synced-stratum", "")),
                    "system_offset": str(ntp_client.get("system-offset", "")),
                    "clock_time": str(system_clock.get("time", "")),
                    "clock_date": str(system_clock.get("date", "")),
                    "time_zone": str(system_clock.get("time-zone-name", "")),
                },
            },
        }

    def configure_bridge(
        self,
        bridge_id: str,
        vlan_filtering: bool | None = None,
        protocol_mode: str | None = None,
        mtu: int | str | None = None,
        l2mtu: int | str | None = None,
    ) -> Any:
        """Update bridge VLAN filtering, STP protocol mode, or bridge MTU/L2MTU."""
        if not bridge_id:
            raise MikroTikApiError("Bridge ID is required.")
        payload: dict[str, str] = {}
        if vlan_filtering is not None:
            payload["vlan-filtering"] = "yes" if vlan_filtering else "no"
        if protocol_mode is not None:
            if protocol_mode not in BRIDGE_PROTOCOLS:
                raise MikroTikApiError(f"Unsupported bridge protocol: {protocol_mode}")
            payload["protocol-mode"] = protocol_mode
        if mtu is not None and str(mtu).strip():
            payload["mtu"] = str(mtu).strip()
        if l2mtu is not None and str(l2mtu).strip():
            payload["l2mtu"] = str(l2mtu).strip()
        if not payload:
            raise MikroTikApiError("No bridge changes specified.")
        return self._request("PATCH", f"interface/bridge/{bridge_id}", payload)

    def configure_interface_mtu(
        self,
        interface: str,
        mtu: int | str | None = None,
        l2mtu: int | str | None = None,
    ) -> Any:
        """Update L3 MTU and/or L2MTU on an Ethernet or bonded interface."""
        if not interface:
            raise MikroTikApiError("Interface name is required.")

        mtu_str = str(mtu).strip() if mtu is not None else ""
        l2mtu_str = str(l2mtu).strip() if l2mtu is not None else ""
        if not mtu_str and not l2mtu_str:
            raise MikroTikApiError("Specify MTU and/or L2MTU to update.")

        for label, val in (("MTU", mtu_str), ("L2MTU", l2mtu_str)):
            if val:
                try:
                    num = int(val)
                except ValueError as exc:
                    raise MikroTikApiError(f"{label} must be an integer.") from exc
                if not 68 <= num <= 10218:
                    raise MikroTikApiError(f"{label} must be between 68 and 10218.")

        for eth in self.get_endpoint("interface/ethernet"):
            if eth.get("name") == interface and eth.get(".id"):
                payload: dict[str, str] = {}
                if mtu_str:
                    payload["mtu"] = mtu_str
                if l2mtu_str:
                    max_l2 = str(eth.get("max-l2mtu", "")).strip()
                    if max_l2.isdigit() and int(l2mtu_str) > int(max_l2):
                        raise MikroTikApiError(
                            f"{interface}: requested L2MTU {l2mtu_str} exceeds hardware max-l2mtu {max_l2}."
                        )
                    payload["l2mtu"] = l2mtu_str
                return self._request("PATCH", f"interface/ethernet/{eth['.id']}", payload)

        for bond in self.get_endpoint("interface/bonding"):
            if bond.get("name") == interface and bond.get(".id"):
                if not mtu_str:
                    raise MikroTikApiError(
                        f"Bond '{interface}' inherits L2MTU from its slave ports; specify L3 MTU or update slave ports."
                    )
                return self._request("PATCH", f"interface/bonding/{bond['.id']}", {"mtu": mtu_str})

        raise MikroTikApiError(f"Interface '{interface}' not found under ethernet or bonding.")

    def configure_port(
        self,
        interface: str,
        bridge: str,
        pvid: int | str | None = None,
        frame_types: str | None = None,
        ingress_filtering: bool | None = None,
        in_bridge: bool = True,
        bridge_port_id: str | None = None,
    ) -> Any:
        """Add, update, or remove a port on the switch bridge (including PVID / native VLAN)."""
        if not interface:
            raise MikroTikApiError("Interface name is required.")

        existing_id = (bridge_port_id or "").strip()
        if not existing_id:
            for bp in self.get_endpoint("interface/bridge/port"):
                if bp.get("interface") == interface:
                    existing_id = str(bp.get(".id", ""))
                    break

        if not in_bridge:
            if not existing_id:
                return None
            return self._request("DELETE", f"interface/bridge/port/{existing_id}")

        payload: dict[str, str] = {}
        if pvid is not None and str(pvid).strip():
            try:
                pvid_num = int(str(pvid).strip())
            except ValueError as exc:
                raise MikroTikApiError("PVID must be an integer between 1 and 4094.") from exc
            if not 1 <= pvid_num <= 4094:
                raise MikroTikApiError("PVID must be between 1 and 4094.")
            payload["pvid"] = str(pvid_num)

        if frame_types is not None:
            if frame_types not in FRAME_TYPES:
                raise MikroTikApiError(f"Unsupported frame-types: {frame_types}")
            payload["frame-types"] = frame_types

        if ingress_filtering is not None:
            payload["ingress-filtering"] = "yes" if ingress_filtering else "no"

        if existing_id:
            if bridge:
                payload["bridge"] = bridge
            return self._request("PATCH", f"interface/bridge/port/{existing_id}", payload)

        if not bridge:
            raise MikroTikApiError("Bridge name is required to add a port to the bridge.")
        payload["bridge"] = bridge
        payload["interface"] = interface
        return self._request("PUT", "interface/bridge/port", payload)

    def save_bridge_vlan(
        self,
        bridge: str,
        vlan_ids: str,
        tagged: list[str] | str | None = None,
        untagged: list[str] | str | None = None,
        vlan_entry_id: str | None = None,
    ) -> Any:
        """Create or update a bridge VLAN membership entry."""
        if not bridge:
            raise MikroTikApiError("Bridge name is required.")
        cleaned_vids = str(vlan_ids or "").strip()
        if not cleaned_vids:
            raise MikroTikApiError("VLAN ID(s) are required (e.g. '40' or '40,48').")

        payload: dict[str, str] = {
            "bridge": bridge,
            "vlan-ids": cleaned_vids,
            "tagged": _join_csv(tagged),
            "untagged": _join_csv(untagged),
        }
        entry_id = (vlan_entry_id or "").strip()
        if entry_id:
            return self._request("PATCH", f"interface/bridge/vlan/{entry_id}", payload)
        return self._request("PUT", "interface/bridge/vlan", payload)

    def delete_bridge_vlan(self, vlan_entry_id: str) -> Any:
        """Remove a bridge VLAN membership entry."""
        if not vlan_entry_id:
            raise MikroTikApiError("VLAN entry ID is required.")
        return self._request("DELETE", f"interface/bridge/vlan/{vlan_entry_id}")

    def save_vlan_interface(
        self,
        bridge: str,
        vlan_id: int | str,
        name: str,
    ) -> Any:
        """Create an L3/named VLAN interface (/interface/vlan) on the switch bridge."""
        if not bridge:
            raise MikroTikApiError("Bridge name is required.")
        try:
            vid = int(str(vlan_id).strip())
        except ValueError as exc:
            raise MikroTikApiError("VLAN ID must be an integer between 1 and 4094.") from exc
        if not 1 <= vid <= 4094:
            raise MikroTikApiError("VLAN ID must be between 1 and 4094.")
        cleaned_name = str(name or "").strip() or f"vlan{vid}"
        return self._request(
            "PUT",
            "interface/vlan",
            {
                "name": cleaned_name,
                "vlan-id": str(vid),
                "interface": bridge,
            },
        )

    def delete_vlan_interface(self, vlan_iface_id: str) -> Any:
        """Remove an L3/named VLAN interface (/interface/vlan)."""
        if not vlan_iface_id:
            raise MikroTikApiError("VLAN interface ID is required.")
        return self._request("DELETE", f"interface/vlan/{vlan_iface_id}")

    def ensure_l3_vlan_gateway(
        self,
        vlan_id: int | str,
        address_cidr: str,
        name: str = "",
        bridge: str = "bridge",
        mtu: int = 9218,
        l3_hw_offloading: bool = False,
    ) -> dict[str, Any]:
        """Idempotently ensure an L3 transit VLAN interface (with l3-hw-offloading=no for BGP/CPU) and IP gateway."""
        vid_str = str(vlan_id).strip()
        if not vid_str.isdigit():
            raise MikroTikApiError(f"Invalid VLAN ID for L3 gateway: {vlan_id}")
        cidr_clean = str(address_cidr or "").strip()
        if "/" not in cidr_clean:
            raise MikroTikApiError(f"L3 gateway address must be in CIDR format (e.g. 10.200.92.1/22), got '{cidr_clean}'.")
        iface_name = str(name or f"Tier-0-Route-VLAN-{vid_str}").strip()

        existing_vlans = self.get_endpoint("interface/vlan")
        matched = next(
            (v for v in existing_vlans if str(v.get("vlan-id", "")).strip() == vid_str),
            None,
        )
        vlan_payload: dict[str, Any] = {
            "mtu": str(mtu),
            "l3-hw-offloading": "yes" if l3_hw_offloading else "no",
        }
        if matched and matched.get(".id"):
            iface_name = str(matched.get("name") or iface_name)
            try:
                self._request("PATCH", f"interface/vlan/{matched['.id']}", vlan_payload)
            except MikroTikApiError:
                self._request("PATCH", f"interface/vlan/{matched['.id']}", {"mtu": str(mtu)})
            vlan_action = "updated"
        else:
            create_payload = {
                "name": iface_name,
                "interface": bridge or "bridge",
                "vlan-id": vid_str,
                **vlan_payload,
            }
            try:
                self._request("PUT", "interface/vlan", create_payload)
            except MikroTikApiError:
                create_payload.pop("l3-hw-offloading", None)
                self._request("PUT", "interface/vlan", create_payload)
            vlan_action = "created"

        existing_addrs = self.get_endpoint("ip/address")
        ip_bare = cidr_clean.split("/")[0].strip()
        matched_addr = next(
            (
                a
                for a in existing_addrs
                if str(a.get("address", "")).split("/")[0].strip() == ip_bare
                and str(a.get("interface", "")).strip() == iface_name
            ),
            None,
        )
        if matched_addr and matched_addr.get(".id"):
            if str(matched_addr.get("address", "")).strip() != cidr_clean:
                self._request("PATCH", f"ip/address/{matched_addr['.id']}", {"address": cidr_clean})
                ip_action = "updated"
            else:
                ip_action = "exists"
        else:
            self._request("PUT", "ip/address", {"address": cidr_clean, "interface": iface_name})
            ip_action = "created"

        return {
            "vlan_id": vid_str,
            "interface": iface_name,
            "address": cidr_clean,
            "vlan_action": vlan_action,
            "ip_action": ip_action,
        }

    def unconfigure_vlan(
        self,
        vlan_id: int | str,
        remove_l3_iface: bool = True,
        remove_bridge_vlan: bool = True,
        reset_pvid: bool = True,
    ) -> dict[str, int]:
        """Remove a VLAN ID from bridge VLANs, /interface/vlan, and/or port PVIDs."""
        try:
            vid_num = int(str(vlan_id).strip())
        except ValueError as exc:
            raise MikroTikApiError("VLAN ID must be an integer between 1 and 4094.") from exc
        if not 1 <= vid_num <= 4094:
            raise MikroTikApiError("VLAN ID must be between 1 and 4094.")
        vid = str(vid_num)

        removed = 0

        if reset_pvid and vid != "1":
            for bp in self.get_endpoint("interface/bridge/port"):
                if str(bp.get("pvid", "")).strip() == vid and bp.get(".id"):
                    self._request("PATCH", f"interface/bridge/port/{bp['.id']}", {"pvid": "1"})
                    removed += 1

        if remove_bridge_vlan:
            for bv in self.get_endpoint("interface/bridge/vlan"):
                if str(bv.get("dynamic", "false")) == "true" or not bv.get(".id"):
                    continue
                vids = expand_vlan_ids(bv.get("vlan-ids", ""))
                if vid not in vids:
                    continue
                remaining = [v for v in vids if v != vid]
                if not remaining:
                    self._request("DELETE", f"interface/bridge/vlan/{bv['.id']}")
                else:
                    self._request(
                        "PATCH",
                        f"interface/bridge/vlan/{bv['.id']}",
                        {"vlan-ids": ",".join(remaining)},
                    )
                removed += 1

        if remove_l3_iface:
            for v_iface in self.get_endpoint("interface/vlan"):
                if str(v_iface.get("vlan-id", "")).strip() == vid and v_iface.get(".id"):
                    self._request("DELETE", f"interface/vlan/{v_iface['.id']}")
                    removed += 1

        return {"removed": removed}

    def save_bond(
        self,
        name: str,
        mode: str,
        slaves: list[str] | str,
        lacp_rate: str | None = None,
        transmit_hash_policy: str | None = None,
        bond_id: str | None = None,
        add_to_bridge: str | None = None,
    ) -> Any:
        """Create or update a bonded (LAG/LACP) interface."""
        cleaned_name = str(name or "").strip()
        if not cleaned_name:
            raise MikroTikApiError("Bond interface name is required.")
        if mode not in BONDING_MODES:
            raise MikroTikApiError(f"Unsupported bonding mode: {mode}")
        slave_csv = _join_csv(slaves)
        if not slave_csv:
            raise MikroTikApiError("Select at least one member port for the bond.")

        payload: dict[str, str] = {
            "name": cleaned_name,
            "mode": mode,
            "slaves": slave_csv,
        }
        if lacp_rate:
            if lacp_rate not in LACP_RATES:
                raise MikroTikApiError(f"Unsupported LACP rate: {lacp_rate}")
            payload["lacp-rate"] = lacp_rate
        if transmit_hash_policy:
            if transmit_hash_policy not in HASH_POLICIES:
                raise MikroTikApiError(f"Unsupported transmit-hash-policy: {transmit_hash_policy}")
            payload["transmit-hash-policy"] = transmit_hash_policy

        # Member interfaces cannot stay directly in the bridge while enslaved to a bond.
        slave_set = set(_split_csv(slave_csv))
        bridge_ports = self.get_endpoint("interface/bridge/port")
        for bp in bridge_ports:
            if bp.get("interface") in slave_set and bp.get(".id"):
                self._request("DELETE", f"interface/bridge/port/{bp['.id']}")

        existing_id = (bond_id or "").strip()
        if existing_id:
            result = self._request("PATCH", f"interface/bonding/{existing_id}", payload)
        else:
            result = self._request("PUT", "interface/bonding", payload)

        if add_to_bridge:
            already_in_bridge = any(bp.get("interface") == cleaned_name for bp in bridge_ports)
            if not already_in_bridge:
                self._request(
                    "PUT",
                    "interface/bridge/port",
                    {"bridge": add_to_bridge, "interface": cleaned_name},
                )
        return result

    def delete_bond(self, bond_id: str, bond_name: str | None = None) -> Any:
        """Delete a bonded interface and clean up its bridge port entry if present."""
        if not bond_id:
            raise MikroTikApiError("Bond ID is required.")
        if bond_name:
            for bp in self.get_endpoint("interface/bridge/port"):
                if bp.get("interface") == bond_name and bp.get(".id"):
                    self._request("DELETE", f"interface/bridge/port/{bp['.id']}")
        return self._request("DELETE", f"interface/bonding/{bond_id}")

    def _ensure_bgp_instance(self, local_as: str, router_id: str) -> str | None:
        """Ensure a RouterOS 7.19+/7.20+ /routing/bgp/instance exists; return None on older 7.x."""
        try:
            instances = self.get_endpoint("routing/bgp/instance")
        except requests.exceptions.HTTPError as exc:
            if exc.response is not None and exc.response.status_code in (400, 404):
                return None
            raise

        for inst in instances:
            if str(inst.get("as", "")).strip() == local_as and inst.get("name"):
                inst_name = str(inst["name"])
                if router_id and not str(inst.get("router-id", "")).strip() and inst.get(".id"):
                    self._request(
                        "PATCH",
                        f"routing/bgp/instance/{inst['.id']}",
                        {"router-id": router_id},
                    )
                return inst_name

        inst_name = f"as{local_as}"
        # Avoid name collision if another AS already uses that name
        if any(str(inst.get("name", "")) == inst_name for inst in instances):
            inst_name = f"bgp-{local_as}-{len(instances) + 1}"

        inst_payload: dict[str, str] = {"name": inst_name, "as": local_as}
        if router_id:
            inst_payload["router-id"] = router_id
        self._request("PUT", "routing/bgp/instance", inst_payload)
        return inst_name

    def save_bgp_connection(
        self,
        name: str,
        local_as: str,
        remote_address: str,
        remote_as: str,
        local_role: str = "ibgp",
        router_id: str = "",
        local_address: str = "",
        address_families: str = "ip",
        nexthop_choice: str = "default",
        multihop: bool = False,
        disabled: bool = False,
        output_default_originate: str = "",
        connection_id: str | None = None,
    ) -> Any:
        """Create or update a RouterOS 7 BGP connection (/routing/bgp/connection)."""
        cleaned_name = str(name or "").strip()
        if not cleaned_name:
            raise MikroTikApiError("BGP connection name is required.")
        if not str(remote_address or "").strip():
            raise MikroTikApiError("Remote neighbor address is required.")
        for label, asn_val in (("Local AS", local_as), ("Remote AS", remote_as)):
            try:
                asn_num = int(str(asn_val).strip())
            except ValueError as exc:
                raise MikroTikApiError(f"{label} must be an integer AS number.") from exc
            if not 1 <= asn_num <= 4294967295:
                raise MikroTikApiError(f"{label} must be between 1 and 4294967295.")

        if local_role and local_role not in BGP_ROLES:
            raise MikroTikApiError(f"Unsupported BGP role: {local_role}")
        if nexthop_choice and nexthop_choice not in BGP_NEXTHOP_CHOICES:
            raise MikroTikApiError(f"Unsupported nexthop choice: {nexthop_choice}")

        cleaned_as = str(local_as).strip()
        cleaned_router_id = str(router_id or "").strip()
        instance_name = self._ensure_bgp_instance(cleaned_as, cleaned_router_id)

        payload: dict[str, Any] = {
            "name": cleaned_name,
            "remote.address": str(remote_address).strip(),
            "remote.as": str(remote_as).strip(),
            "local.role": local_role or "ibgp",
            "nexthop-choice": nexthop_choice or "default",
            "multihop": "yes" if multihop else "no",
            "disabled": "yes" if disabled else "no",
        }
        if instance_name:
            payload["instance"] = instance_name
        else:
            payload["as"] = cleaned_as
            if cleaned_router_id:
                payload["router-id"] = cleaned_router_id

        cleaned_afis = str(address_families or "").strip()
        if cleaned_afis and cleaned_afis.lower() != "ip":
            payload["afis"] = cleaned_afis
        if str(local_address or "").strip():
            payload["local.address"] = str(local_address).split("/")[0].strip()
        cleaned_def_orig = str(output_default_originate or "").strip().lower()
        if cleaned_def_orig in ("always", "if-installed", "never"):
            payload["output.default-originate"] = cleaned_def_orig

        existing_id = (connection_id or "").strip()
        method = "PATCH" if existing_id else "PUT"
        endpoint = f"routing/bgp/connection/{existing_id}" if existing_id else "routing/bgp/connection"

        for _ in range(3):
            try:
                return self._request(method, endpoint, payload)
            except MikroTikApiError as exc:
                msg = str(exc).lower()
                if "afis" in payload and "unknown parameter afis" in msg:
                    payload["address-families"] = payload.pop("afis")
                    continue
                if "router-id" in payload and "unknown parameter router-id" in msg:
                    payload.pop("router-id")
                    continue
                raise

    def delete_bgp_connection(self, connection_id: str) -> Any:
        """Delete a RouterOS 7 BGP connection."""
        if not connection_id:
            raise MikroTikApiError("BGP connection ID is required.")
        return self._request("DELETE", f"routing/bgp/connection/{connection_id}")

    def clear_bgp_sessions(self, session_id: str | None = None) -> Any:
        """Reset active BGP session(s) via /routing/bgp/session/clear."""
        payload = {".id": session_id.strip()} if session_id and session_id.strip() else {}
        return self._request("POST", "routing/bgp/session/clear", payload)

    def configure_dns(
        self,
        servers: list[str] | str,
        allow_remote_requests: bool | None = None,
        cache_size: str | int | None = None,
        use_doh_server: str | None = None,
    ) -> Any:
        """Update DNS settings (/ip/dns)."""
        payload: dict[str, Any] = {
            "servers": _join_csv(servers),
        }
        if allow_remote_requests is not None:
            payload["allow-remote-requests"] = "yes" if allow_remote_requests else "no"
        if cache_size is not None and str(cache_size).strip():
            payload["cache-size"] = str(cache_size).strip()
        if use_doh_server is not None:
            payload["use-doh-server"] = str(use_doh_server).strip()
        return self._request("POST", "ip/dns/set", payload)

    def save_dhcp_relay(
        self,
        name: str,
        interface: str,
        dhcp_server: list[str] | str,
        local_address: str = "",
        disabled: bool = False,
        relay_id: str | None = None,
    ) -> Any:
        """Create or update a DHCP relay entry (/ip/dhcp-relay)."""
        cleaned_name = str(name or "").strip()
        cleaned_iface = str(interface or "").strip()
        servers_csv = _join_csv(dhcp_server)
        if not cleaned_name:
            raise MikroTikApiError("DHCP relay name is required.")
        if not cleaned_iface:
            raise MikroTikApiError("DHCP relay interface is required.")
        if not servers_csv:
            raise MikroTikApiError("At least one DHCP server IP is required.")

        payload: dict[str, Any] = {
            "name": cleaned_name,
            "interface": cleaned_iface,
            "dhcp-server": servers_csv,
            "disabled": "yes" if disabled else "no",
        }
        if str(local_address or "").strip():
            payload["local-address"] = str(local_address).strip()

        existing_id = (relay_id or "").strip()
        if existing_id:
            return self._request("PATCH", f"ip/dhcp-relay/{existing_id}", payload)
        return self._request("PUT", "ip/dhcp-relay", payload)

    def delete_dhcp_relay(self, relay_id: str) -> Any:
        """Delete a DHCP relay entry (/ip/dhcp-relay)."""
        if not relay_id:
            raise MikroTikApiError("DHCP relay ID is required.")
        return self._request("DELETE", f"ip/dhcp-relay/{relay_id}")

    def configure_ntp(
        self,
        enabled: bool,
        servers: list[str] | str,
        mode: str = "unicast",
    ) -> Any:
        """Update RouterOS 7 NTP client settings (/system/ntp/client)."""
        if mode not in NTP_MODES:
            raise MikroTikApiError(f"Unsupported NTP mode: {mode}")
        payload = {
            "enabled": "yes" if enabled else "no",
            "mode": mode,
            "servers": _join_csv(servers),
        }
        return self._request("POST", "system/ntp/client/set", payload)


def format_switch_report(state: dict[str, Any]) -> str:
    """Format collected switch state as a human-readable report."""
    sw = state["switch"]
    tags = [part for part in (sw.get("role"), sw.get("rack")) if part]
    tag_suffix = f" [{' | '.join(tags)}]" if tags else ""
    banner = f"=== Switch: {sw['name']} ({sw['host']}){tag_suffix} ==="
    lines = ["=" * len(banner), banner, "=" * len(banner)]

    lines.append("=== 1. Bridge & VLAN Filtering Mode ===")
    for b in state["bridges"]:
        lines.append(
            f"Bridge: {b['name']} | "
            f"VLAN Filtering: {b['vlan_filtering']} | "
            f"Protocol: {b['protocol_mode']}"
        )

    lines.append("\n=== 2. Bonded Interfaces ===")
    if not state["bonds"]:
        lines.append("No bonded interfaces configured.")
    for bond in state["bonds"]:
        lines.append(
            f"Bond: {bond['name']} | Mode: {bond['mode']} | "
            f"Slaves: {bond['slaves']} | "
            f"Active: {bond['active_ports']}"
        )

    lines.append("\n=== 3. Switch Ports & VLANs ===")
    header = (
        f"{'Interface':<14} | {'Type':<6} | {'State':<8} | "
        f"{'PVID':<5} | {'Accepted Frames':<26} | {'Tagged VLANs'}"
    )
    lines.append(header)
    lines.append("-" * len(header))
    for port in state["ports"]:
        tagged_str = ",".join(port["tagged"]) or "None"
        lines.append(
            f"{port['name']:<14} | {port['type']:<6} | {port['state']:<8} | "
            f"{str(port['pvid']):<5} | {port['frame_types']:<26} | {tagged_str}"
        )

    lines.append("\n=== 4. L3 VLAN Interfaces & Routing ===")
    if not state["l3_vlans"]:
        lines.append("No L3 VLAN interfaces configured (pure L2 switch mode).")
    for v_iface in state["l3_vlans"]:
        lines.append(
            f"VLAN Interface: {v_iface['name']:<15} | "
            f"VLAN ID: {v_iface['vlan_id']:<5} | IP/Subnet: {v_iface['address']}"
        )

    return "\n".join(lines)
