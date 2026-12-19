"""NSX Manager Policy API client for BGP, IP Address Blocks, Transit Gateway & NSX VPC setup."""

from __future__ import annotations

import base64
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any


class NsxApiError(RuntimeError):
    """Raised when an NSX Manager Policy API request fails."""


@dataclass(frozen=True)
class NsxManagerConfig:
    host: str
    username: str
    password: str
    verify_ssl: bool = False
    timeout: int = 30


class NsxManagerClient:
    """Minimal zero-dependency HTTP client for the VMware NSX 9 Policy API."""

    def __init__(self, config: NsxManagerConfig) -> None:
        self.config = config
        raw_host = config.host.strip().rstrip("/")
        if not raw_host:
            raise NsxApiError("NSX Manager host/FQDN is required.")
        if raw_host.startswith("http://") or raw_host.startswith("https://"):
            self.base_url = raw_host
        else:
            self.base_url = f"https://{raw_host}"
        if not config.username or not config.password:
            raise NsxApiError("NSX Manager username and password are required.")
        token = base64.b64encode(f"{config.username}:{config.password}".encode("utf-8")).decode("ascii")
        self._auth_header = f"Basic {token}"
        self._ssl_ctx: ssl.SSLContext | None = None
        if self.base_url.startswith("https://") and not config.verify_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ssl_ctx = ctx

    def __enter__(self) -> "NsxManagerClient":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | list[Any] | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path if path.startswith('/') else '/' + path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Accept": "application/json",
            "Authorization": self._auth_header,
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout, context=self._ssl_ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
                if not raw:
                    return {}
                try:
                    parsed = json.loads(raw)
                    return parsed if isinstance(parsed, dict) else {"results": parsed}
                except json.JSONDecodeError:
                    return {"raw": raw}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            raise NsxApiError(f"NSX API HTTP {exc.code} on {method.upper()} {path}: {err_body[:800]}") from exc
        except urllib.error.URLError as exc:
            raise NsxApiError(f"Cannot reach NSX Manager at {self.base_url}: {exc.reason}") from exc

    # --- Connectivity & Tier-0 / BGP ---
    def list_tier0s(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/policy/api/v1/infra/tier-0s")
        return res.get("results") if isinstance(res.get("results"), list) else []

    def list_edge_clusters(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/policy/api/v1/infra/sites/default/enforcement-points/default/edge-clusters")
        return res.get("results") if isinstance(res.get("results"), list) else []

    def list_tier0_locale_services(self, t0_id: str) -> list[dict[str, Any]]:
        res = self._request("GET", f"/policy/api/v1/infra/tier-0s/{t0_id}/locale-services")
        return res.get("results") if isinstance(res.get("results"), list) else []

    def get_tier0_bgp_neighbors(self, t0_id: str, locale_id: str = "default") -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            f"/policy/api/v1/infra/tier-0s/{t0_id}/locale-services/{locale_id}/bgp/neighbors",
        )
        return res.get("results") if isinstance(res.get("results"), list) else []

    def get_tier0_bgp_status(self, t0_id: str, locale_id: str = "default") -> dict[str, Any]:
        return self._request(
            "GET",
            f"/policy/api/v1/infra/tier-0s/{t0_id}/locale-services/{locale_id}/bgp/neighbors/status",
        )

    def enable_tier0_vpc_redistribution(self, t0_id: str, locale_id: str = "default") -> dict[str, Any]:
        """Ensure BGP Route Redistribution is enabled for Tier-0 & Tier-1 / NSX VPC routes without duplicates."""
        path = f"/policy/api/v1/infra/tier-0s/{t0_id}/locale-services/{locale_id}"
        current = self._request("GET", path)
        rr = current.get("route_redistribution_config") if isinstance(current.get("route_redistribution_config"), dict) else {}
        rules = rr.get("redistribution_rules") if isinstance(rr.get("redistribution_rules"), list) else []
        already_enabled: set[str] = set()
        for r in rules:
            if isinstance(r, dict):
                for rt in r.get("route_redistribution_types") or []:
                    already_enabled.add(str(rt).upper())
        desired = [
            "TIER0_STATIC",
            "TIER0_CONNECTED",
            "TIER0_NAT",
            "TIER1_STATIC",
            "TIER1_CONNECTED",
            "TIER1_NAT",
            "TIER1_LB_VIP",
            "TIER1_LB_SNAT",
        ]
        # Skip TIER0_CONNECTED/TIER1_CONNECTED if their sub-types (SEGMENT/INTERFACE) are already enabled
        missing = []
        for rt in desired:
            if rt in already_enabled:
                continue
            if rt == "TIER0_CONNECTED" and ("TIER0_SEGMENT" in already_enabled or "TIER0_EXTERNAL_INTERFACE" in already_enabled):
                continue
            if rt == "TIER1_CONNECTED" and ("TIER1_SEGMENT" in already_enabled or "TIER1_SERVICE_INTERFACE" in already_enabled):
                continue
            missing.append(rt)
        if rr.get("bgp_enabled") and not missing:
            return {"already_enabled": True, "message": "Tier-0 BGP Route Redistribution is already configured for all VPC/Tier-1 route types."}
        if rules and isinstance(rules[0], dict):
            updated_rules = list(rules)
            existing_types = list(updated_rules[0].get("route_redistribution_types") or [])
            updated_rules[0] = {**updated_rules[0], "route_redistribution_types": existing_types + missing}
        else:
            updated_rules = [{"name": "vcf-vpc-bgp-redistribute", "route_redistribution_types": missing or desired}]
        payload: dict[str, Any] = {
            "route_redistribution_config": {
                "bgp_enabled": True,
                "redistribution_rules": updated_rules,
            }
        }
        if current.get("edge_cluster_path"):
            payload["edge_cluster_path"] = current["edge_cluster_path"]
        return self._request("PATCH", path, body=payload)

    # --- NSX IP Address Blocks & VPC ---
    def list_ip_blocks(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/policy/api/v1/infra/ip-blocks")
        return res.get("results") if isinstance(res.get("results"), list) else []

    def upsert_ip_block(self, block_id: str, display_name: str, cidr: str, visibility: str = "EXTERNAL") -> dict[str, Any]:
        vis = visibility.strip().upper()
        if vis not in ("EXTERNAL", "PRIVATE"):
            vis = "EXTERNAL"
        payload = {
            "display_name": display_name,
            "cidr": cidr.strip(),
            "visibility": vis,
        }
        return self._request("PATCH", f"/policy/api/v1/infra/ip-blocks/{block_id}", body=payload)

    def list_vpc_connectivity_profiles(self, project_id: str = "default") -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            f"/policy/api/v1/orgs/default/projects/{project_id}/vpc-connectivity-profiles",
        )
        return res.get("results") if isinstance(res.get("results"), list) else []

    def upsert_vpc_connectivity_profile(
        self,
        profile_id: str,
        display_name: str,
        transit_gateway_path: str,
        external_ip_blocks: list[str],
        private_tgw_ip_blocks: list[str],
        edge_cluster_paths: list[str] | None = None,
        project_id: str = "default",
    ) -> dict[str, Any]:
        svc_gw: dict[str, Any] = {
            "enable": True,
            "nat_config": {"enable_default_snat": True},
        }
        if edge_cluster_paths:
            svc_gw["edge_cluster_paths"] = edge_cluster_paths
        payload: dict[str, Any] = {
            "display_name": display_name,
            "transit_gateway_path": transit_gateway_path,
            "external_ip_blocks": external_ip_blocks,
            "private_tgw_ip_blocks": private_tgw_ip_blocks,
            "is_default": True,
            "service_gateway": svc_gw,
        }
        return self._request(
            "PATCH",
            f"/policy/api/v1/orgs/default/projects/{project_id}/vpc-connectivity-profiles/{profile_id}",
            body=payload,
        )

    def list_transit_gateways(self, project_id: str = "default") -> list[dict[str, Any]]:
        res = self._request("GET", f"/policy/api/v1/orgs/default/projects/{project_id}/transit-gateways")
        return res.get("results") if isinstance(res.get("results"), list) else []

    def list_gateway_connections(self) -> list[dict[str, Any]]:
        try:
            res = self._request("GET", "/policy/api/v1/infra/gateway-connections")
            return res.get("results") if isinstance(res.get("results"), list) else []
        except NsxApiError:
            return []

    def ensure_transit_gateway_tier0(
        self,
        tgw_path: str,
        tier0_path: str,
        conn_id: str = "wld01-t0-gw-conn",
        attachment_id: str = "wld01-t0-attachment",
    ) -> dict[str, Any]:
        """Create a GatewayConnection for Tier-0 and attach it to the Transit Gateway (NSX 9 Policy API)."""
        # 1. Reuse existing GatewayConnection for this Tier-0 if present, otherwise create it
        existing_conns = self.list_gateway_connections()
        gw_conn_path = ""
        for c in existing_conns:
            if isinstance(c, dict) and str(c.get("tier0_path") or "").strip() == tier0_path.strip():
                gw_conn_path = str(c.get("path") or "").strip()
                break
        if not gw_conn_path:
            self._request(
                "PATCH",
                f"/policy/api/v1/infra/gateway-connections/{conn_id}",
                body={
                    "display_name": conn_id,
                    "tier0_path": tier0_path,
                },
            )
            gw_conn_path = f"/infra/gateway-connections/{conn_id}"

        # 2. Attach GatewayConnection to the Transit Gateway
        rel_tgw = tgw_path if tgw_path.startswith("/policy/api/v1") else f"/policy/api/v1{tgw_path}"
        att_res = self._request(
            "PATCH",
            f"{rel_tgw}/attachments/{attachment_id}",
            body={
                "display_name": attachment_id,
                "connection_path": gw_conn_path,
            },
        )
        return {"gateway_connection_path": gw_conn_path, "attachment": att_res}

    def ensure_transit_gateway_public_advertise_rule(
        self,
        tgw_path: str,
        gw_conn_path: str,
        rule_id: str = "advertise-public",
    ) -> dict[str, Any]:
        """Ensure the Transit Gateway advertises Public (External IP Block) routes up to Tier-0."""
        rel_tgw = tgw_path if tgw_path.startswith("/policy/api/v1") else f"/policy/api/v1{tgw_path}"
        payload = {
            "display_name": "Advertise Public External Blocks",
            "advertise_rule_types": ["PUBLIC"],
            "gateway_connection_path": gw_conn_path,
        }
        return self._request(
            "PATCH",
            f"{rel_tgw}/advertise-rules/{rule_id}",
            body=payload,
        )

    def ensure_project_external_blocks(
        self,
        external_ip_blocks: list[str],
        tier0_path: str = "",
        project_id: str = "default",
    ) -> dict[str, Any]:
        """Ensure the NSX Project has external_ipv4_blocks (and tier_0s) attached so Transit Gateway advertises them to Tier-0."""
        path = f"/policy/api/v1/orgs/default/projects/{project_id}"
        current = self._request("GET", path)
        existing_blocks = list(current.get("external_ipv4_blocks") or [])
        merged_blocks = list(existing_blocks)
        for blk in external_ip_blocks:
            if blk and blk not in merged_blocks:
                merged_blocks.append(blk)
        payload: dict[str, Any] = {
            "display_name": current.get("display_name") or project_id,
            "external_ipv4_blocks": merged_blocks,
        }
        if tier0_path:
            existing_t0s = list(current.get("tier_0s") or [])
            if tier0_path not in existing_t0s:
                existing_t0s.append(tier0_path)
            payload["tier_0s"] = existing_t0s
        if current.get("site_infos"):
            payload["site_infos"] = current["site_infos"]
        return self._request("PATCH", path, body=payload)

    def ensure_tier0_tgw_redistribution(self, t0_id: str, locale_id: str = "default") -> dict[str, Any]:
        """Ensure Tier-0 BGP Route Redistribution includes TGW_STATIC (Transit Gateway Static) for NSX 9 VPCs."""
        path = f"/policy/api/v1/infra/tier-0s/{t0_id}/locale-services/{locale_id}"
        current = self._request("GET", path)
        rr = current.get("route_redistribution_config") if isinstance(current.get("route_redistribution_config"), dict) else {}
        rules = rr.get("redistribution_rules") if isinstance(rr.get("redistribution_rules"), list) else []
        already: set[str] = set()
        for r in rules:
            if isinstance(r, dict):
                for rt in r.get("route_redistribution_types") or []:
                    already.add(str(rt).upper())
        if rr.get("bgp_enabled") and "TGW_STATIC" in already:
            return {"already_enabled": True}
        if rules and isinstance(rules[0], dict):
            updated_rules = list(rules)
            existing_types = list(updated_rules[0].get("route_redistribution_types") or [])
            if "TGW_STATIC" not in existing_types:
                existing_types.append("TGW_STATIC")
            updated_rules[0] = {**updated_rules[0], "route_redistribution_types": existing_types}
        else:
            updated_rules = [{"name": "vcf-vpc-bgp-redistribute", "route_redistribution_types": ["TIER0_STATIC", "TGW_STATIC"]}]
        payload: dict[str, Any] = {
            "route_redistribution_config": {
                "bgp_enabled": True,
                "redistribution_rules": updated_rules,
            }
        }
        if current.get("edge_cluster_path"):
            payload["edge_cluster_path"] = current["edge_cluster_path"]
        return self._request("PATCH", path, body=payload)

    def attach_vpc_to_profile(
        self,
        vpc_id: str,
        profile_path: str,
        attachment_id: str = "default",
        project_id: str = "default",
    ) -> dict[str, Any]:
        """Bind a VPC to a VPC Connectivity Profile via its attachment sub-resource."""
        return self._request(
            "PATCH",
            f"/policy/api/v1/orgs/default/projects/{project_id}/vpcs/{vpc_id}/attachments/{attachment_id}",
            body={
                "display_name": attachment_id,
                "vpc_connectivity_profile": profile_path,
            },
        )

    def list_vpcs(self, project_id: str = "default") -> list[dict[str, Any]]:
        res = self._request("GET", f"/policy/api/v1/orgs/default/projects/{project_id}/vpcs")
        return res.get("results") if isinstance(res.get("results"), list) else []

    def upsert_vpc(
        self,
        vpc_id: str,
        display_name: str,
        private_ips: list[str],
        project_id: str = "default",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "display_name": display_name,
            "ip_address_type": "IPV4",
            "private_ips": private_ips,
            "load_balancer_vpc_endpoint": {"enabled": True},
        }
        return self._request(
            "PATCH",
            f"/policy/api/v1/orgs/default/projects/{project_id}/vpcs/{vpc_id}",
            body=payload,
        )

    def test_connection(self) -> dict[str, Any]:
        t0s = self.list_tier0s()
        blocks = self.list_ip_blocks()
        return {
            "ok": True,
            "host": self.base_url,
            "tier0_count": len(t0s),
            "ip_block_count": len(blocks),
            "message": f"Connected to NSX Manager ({self.base_url}) — {len(t0s)} Tier-0 gateway(s), {len(blocks)} IP block(s).",
        }

    def collect_vpc_and_bgp_state(self) -> dict[str, Any]:
        t0s = self.list_tier0s()
        edge_clusters = self.list_edge_clusters()
        ip_blocks = self.list_ip_blocks()
        try:
            tgws = self.list_transit_gateways()
        except NsxApiError:
            tgws = []
        try:
            profiles = self.list_vpc_connectivity_profiles()
        except NsxApiError:
            profiles = []
        try:
            vpcs = self.list_vpcs()
        except NsxApiError:
            vpcs = []

        bgp_neighbors: list[dict[str, Any]] = []
        bgp_status_rows: list[dict[str, Any]] = []
        for t0 in t0s:
            t0_id = str(t0.get("id") or "")
            if not t0_id:
                continue
            try:
                lss = self.list_tier0_locale_services(t0_id)
            except NsxApiError:
                lss = [{"id": "default"}]
            for ls in lss or [{"id": "default"}]:
                ls_id = str(ls.get("id") or "default")
                try:
                    for nb in self.get_tier0_bgp_neighbors(t0_id, ls_id):
                        bgp_neighbors.append(
                            {
                                "tier0_id": t0_id,
                                "locale_id": ls_id,
                                "neighbor_address": nb.get("neighbor_address", ""),
                                "remote_as_num": nb.get("remote_as_num", ""),
                                "source_addresses": nb.get("source_addresses") or [],
                                "display_name": nb.get("display_name", nb.get("id", "")),
                            }
                        )
                except NsxApiError:
                    pass
                try:
                    st = self.get_tier0_bgp_status(t0_id, ls_id)
                    for row in st.get("results") or []:
                        bgp_status_rows.append(
                            {
                                "tier0_id": t0_id,
                                "neighbor_address": row.get("neighbor_address", ""),
                                "remote_as_number": row.get("remote_as_number", ""),
                                "connection_state": row.get("connection_state", "UNKNOWN"),
                                "source_address": row.get("source_address", ""),
                                "total_in_prefix_count": row.get("total_in_prefix_count", 0),
                                "total_out_prefix_count": row.get("total_out_prefix_count", 0),
                                "time_since_established": row.get("time_since_established", 0),
                            }
                        )
                except NsxApiError:
                    pass

        return {
            "ok": True,
            "tier0s": [
                {"id": t.get("id", ""), "display_name": t.get("display_name", ""), "path": t.get("path", ""), "ha_mode": t.get("ha_mode", "")}
                for t in t0s
            ],
            "edge_clusters": [
                {"id": e.get("id", ""), "display_name": e.get("display_name", ""), "path": e.get("path", "")}
                for e in edge_clusters
            ],
            "ip_blocks": [
                {"id": b.get("id", ""), "display_name": b.get("display_name", ""), "cidr": b.get("cidr", ""), "visibility": b.get("visibility", ""), "path": b.get("path", "")}
                for b in ip_blocks
            ],
            "transit_gateways": [
                {"id": g.get("id", ""), "display_name": g.get("display_name", ""), "path": g.get("path", "")}
                for g in tgws
            ],
            "vpc_profiles": [
                {
                    "id": p.get("id", ""),
                    "display_name": p.get("display_name", ""),
                    "path": p.get("path", ""),
                    "transit_gateway_path": p.get("transit_gateway_path", ""),
                    "external_ip_blocks": p.get("external_ip_blocks") or [],
                    "private_tgw_ip_blocks": p.get("private_tgw_ip_blocks") or [],
                    "is_default": bool(p.get("is_default", False)),
                }
                for p in profiles
            ],
            "vpcs": [
                {
                    "id": v.get("id", ""),
                    "display_name": v.get("display_name", ""),
                    "path": v.get("path", ""),
                    "private_ips": v.get("private_ips") or [],
                }
                for v in vpcs
            ],
            "bgp_neighbors": bgp_neighbors,
            "bgp_status": bgp_status_rows,
        }
