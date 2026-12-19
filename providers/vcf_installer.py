"""VMware Cloud Foundation (VCF) 9.1.x Installer & SDDC Manager REST API client."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import requests
import urllib3


class VcfInstallerApiError(RuntimeError):
    """Raised when a VCF Installer or SDDC Manager API call fails."""


@dataclass(frozen=True)
class VcfInstallerConfig:
    host: str
    username: str
    password: str
    verify_ssl: bool = False
    timeout: float = 20.0

    @property
    def base_url(self) -> str:
        raw = self.host.strip().rstrip("/")
        if raw.startswith("http://") or raw.startswith("https://"):
            return raw
        return f"https://{raw}"


class VcfInstallerClient:
    """Client for VCF 9.1.x Installer (/v1/sddcs*) and SDDC Manager (/v1/domains*) APIs."""

    def __init__(self, config: VcfInstallerConfig) -> None:
        self.config = config
        self._session = requests.Session()
        self._token: str = ""
        if not config.verify_ssl:
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    def __enter__(self) -> "VcfInstallerClient":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def close(self) -> None:
        self._session.close()

    def authenticate(self) -> str:
        """Obtain a Bearer token from POST /v1/tokens."""
        if self._token:
            return self._token
        if not self.config.host.strip():
            raise VcfInstallerApiError("VCF Installer / SDDC Manager host is required.")
        if not self.config.username or not self.config.password:
            raise VcfInstallerApiError("VCF Installer / SDDC Manager username and password are required.")

        url = f"{self.config.base_url}/v1/tokens"
        try:
            resp = self._session.post(
                url,
                json={"username": self.config.username, "password": self.config.password},
                headers={"Accept": "application/json", "Content-Type": "application/json"},
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
            )
        except requests.exceptions.RequestException as exc:
            raise VcfInstallerApiError(f"Failed connecting to {self.config.base_url}: {exc}") from exc

        if not resp.ok:
            detail = (resp.text or "").strip()[:600]
            raise VcfInstallerApiError(f"VCF token auth failed (HTTP {resp.status_code}): {detail}")

        data = resp.json() if resp.content else {}
        token = str(data.get("accessToken") or data.get("token") or "").strip()
        if not token:
            raise VcfInstallerApiError("VCF /v1/tokens response did not include an accessToken or token.")
        self._token = token
        return token

    def _headers(self) -> dict[str, str]:
        token = self.authenticate()
        return {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.config.base_url}{path}"
        try:
            resp = self._session.request(
                method,
                url,
                json=body,
                headers=self._headers(),
                verify=self.config.verify_ssl,
                timeout=self.config.timeout,
            )
        except requests.exceptions.RequestException as exc:
            raise VcfInstallerApiError(f"VCF API request failed ({method} {path}): {exc}") from exc

        if not resp.ok:
            detail = (resp.text or "").strip()[:800]
            raise VcfInstallerApiError(f"VCF API HTTP {resp.status_code} on {method} {path}: {detail}")
        if not resp.content:
            return {"ok": True}
        parsed = resp.json()
        return parsed if isinstance(parsed, dict) else {"data": parsed}

    def test_connection(self, target: str = "management") -> dict[str, Any]:
        self.authenticate()
        probe_path = "/v1/domains" if target == "workload" else "/v1/sddcs"
        try:
            probe = self._request("GET", probe_path)
        except VcfInstallerApiError:
            probe = {"note": "Token acquired; list endpoint returned non-200."}
        return {
            "ok": True,
            "host": self.config.base_url,
            "target": target,
            "token_acquired": True,
            "probe": probe,
        }

    # --- Management Domain (VCF 9.1.x Installer API) ---
    def validate_management_domain(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/sddcs/validations", body=spec)

    def get_management_validation(self, validation_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/sddcs/validations/{validation_id.strip()}")

    def deploy_management_domain(self, spec: dict[str, Any], skip_validations: bool = False) -> dict[str, Any]:
        path = "/v1/sddcs?skipValidations=true" if skip_validations else "/v1/sddcs"
        return self._request("POST", path, body=spec)

    def get_management_deployment(self, sddc_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/sddcs/{sddc_id.strip()}")

    # --- Workload Domain (SDDC Manager API) ---
    def validate_workload_domain(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/domains/validations", body=spec)

    def get_workload_validation(self, validation_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/domains/validations/{validation_id.strip()}")

    def deploy_workload_domain(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/domains", body=spec)

    def get_task_status(self, task_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/tasks/{task_id.strip()}")

    # --- SDDC Manager Workload Domain Prep (Network Pools, Hosts, Personalities) ---
    def list_network_pools(self) -> dict[str, Any]:
        return self._request("GET", "/v1/network-pools")

    def create_network_pool(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/network-pools", body=spec)

    def list_hosts(self, status: str = "") -> dict[str, Any]:
        path = f"/v1/hosts?status={status.strip()}" if status.strip() else "/v1/hosts"
        return self._request("GET", path)

    def validate_hosts_commission(self, host_specs: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request("POST", "/v1/hosts/validations", body=host_specs)  # type: ignore[arg-type]

    def get_hosts_validation_status(self, validation_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/hosts/validations/{validation_id.strip()}")

    def commission_hosts(self, host_specs: list[dict[str, Any]]) -> dict[str, Any]:
        return self._request("POST", "/v1/hosts", body=host_specs)  # type: ignore[arg-type]

    def list_personalities(self) -> dict[str, Any]:
        return self._request("GET", "/v1/personalities")

    def list_domains(self) -> dict[str, Any]:
        return self._request("GET", "/v1/domains")

    def list_clusters(self) -> dict[str, Any]:
        return self._request("GET", "/v1/clusters")

    # --- SDDC Manager NSX Edge Clusters ---
    def list_edge_clusters(self) -> dict[str, Any]:
        return self._request("GET", "/v1/edge-clusters")

    def validate_edge_cluster(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/edge-clusters/validations", body=spec)

    def get_edge_cluster_validation_status(self, validation_id: str) -> dict[str, Any]:
        return self._request("GET", f"/v1/edge-clusters/validations/{validation_id.strip()}")

    def create_edge_cluster(self, spec: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/v1/edge-clusters", body=spec)

    # --- VCF 9.1.x Online Software Depot (Pre-Bring-Up Installer) ---
    @staticmethod
    def _extract_installer_id(depot_data: dict[str, Any], appliance_data: dict[str, Any] | None = None) -> str:
        """Search common VCF 9.x depot/appliance payloads for the Installer / Depot ID."""
        candidate_keys = (
            "installerId",
            "downloadServiceId",
            "depotId",
            "softwareDepotId",
            "instanceId",
            "applianceId",
            "id",
        )

        def _search(obj: Any) -> str:
            if isinstance(obj, dict):
                for key in candidate_keys:
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        return val.strip()
                for v in obj.values():
                    if isinstance(v, (dict, list)):
                        found = _search(v)
                        if found:
                            return found
            elif isinstance(obj, list):
                for item in obj:
                    found = _search(item)
                    if found:
                        return found
            return ""

        return _search(depot_data) or _search(appliance_data or {})

    def get_depot_settings(self) -> dict[str, Any]:
        """Fetch current depot configuration, sync status, and Installer ID."""
        depot = self._request("GET", "/v1/system/settings/depot")
        sync_info: dict[str, Any] = {}
        try:
            sync_info = self._request("GET", "/v1/system/settings/depot/depot-sync-info")
        except VcfInstallerApiError as exc:
            sync_info = {"note": str(exc)}

        appliance_info: dict[str, Any] = {}
        installer_id = self._extract_installer_id(depot)
        if not installer_id:
            for probe_path in ("/v1/system", "/v1/sddc-manager", "/v1/depot-settings"):
                try:
                    probe = self._request("GET", probe_path)
                    appliance_info[probe_path] = probe
                    installer_id = self._extract_installer_id(probe)
                    if installer_id:
                        break
                except VcfInstallerApiError:
                    continue

        return {
            "ok": True,
            "host": self.config.base_url,
            "installer_id": installer_id,
            "depot_settings": depot,
            "sync_info": sync_info,
            "appliance_probe": appliance_info,
        }

    def activate_online_depot(
        self,
        key_pattern: str = "",
        auth_mode: str = "activation_code",
        custom_payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Submit the Broadcom Online Depot Activation Code / Download Token to VCF Installer."""
        if isinstance(custom_payload, dict) and custom_payload:
            body = custom_payload
        else:
            token = key_pattern.strip()
            if not token:
                raise VcfInstallerApiError("Broadcom Activation Code / keypattern is required.")
            mode = auth_mode.strip().lower()
            if mode == "download_token":
                body = {"vmwareAccount": {"downloadToken": token}}
            elif mode == "depot_account":
                body = {"depotAccount": {"activationCode": token}}
            else:
                # Default VCF 9.1.x Online Depot activation code payload
                body = {"vmwareAccount": {"activationCode": token}}

        result = self._request("PUT", "/v1/system/settings/depot", body=body)
        return {"ok": True, "request_payload_keys": list(body.keys()), "result": result}

    def trigger_depot_sync(self) -> dict[str, Any]:
        """Trigger Online Depot manifest & metadata synchronization."""
        result = self._request("PATCH", "/v1/system/settings/depot/depot-sync-info", body={})
        return {"ok": True, "sync_result": result}

    def list_depot_bundles(self) -> dict[str, Any]:
        """List available VCF releases and downloadable component bundles."""
        raw_bundles = self._request("GET", "/v1/bundles")
        elements = raw_bundles.get("elements") if isinstance(raw_bundles.get("elements"), list) else []
        if not elements and isinstance(raw_bundles.get("data"), list):
            elements = raw_bundles["data"]

        raw_releases: dict[str, Any] = {}
        release_versions: set[str] = set()
        try:
            raw_releases = self._request("GET", "/v1/releases")
            rel_list = raw_releases.get("elements") if isinstance(raw_releases.get("elements"), list) else raw_releases.get("data", [])
            if isinstance(rel_list, list):
                for rel in rel_list:
                    if isinstance(rel, dict):
                        v = str(rel.get("version") or rel.get("releaseVersion") or "").strip()
                        if v:
                            release_versions.add(v)
        except VcfInstallerApiError:
            pass

        bundles: list[dict[str, Any]] = []
        for item in elements:
            if not isinstance(item, dict):
                continue
            bid = str(item.get("id") or item.get("bundleId") or "").strip()
            version = str(item.get("version") or item.get("vcfVersion") or item.get("releaseVersion") or "").strip()
            if version:
                release_versions.add(version)
            comps = item.get("components") if isinstance(item.get("components"), list) else []
            comp_summary = ", ".join(
                f"{c.get('type') or c.get('name') or 'Component'} {c.get('toVersion') or c.get('version') or ''}".strip()
                for c in comps
                if isinstance(c, dict)
            )
            size_mb = item.get("sizeMB")
            if size_mb is None and isinstance(item.get("size"), (int, float)):
                size_mb = round(float(item["size"]) / (1024 * 1024), 1)
            bundles.append(
                {
                    "id": bid,
                    "version": version,
                    "type": str(item.get("type") or item.get("bundleType") or "INSTALL").strip(),
                    "description": str(item.get("description") or comp_summary or bid).strip(),
                    "components": comp_summary,
                    "download_status": str(item.get("downloadStatus") or item.get("status") or "AVAILABLE").strip(),
                    "size_mb": size_mb,
                    "is_cumulative": bool(item.get("isCumulative")),
                }
            )

        sorted_versions = sorted(release_versions, reverse=True)
        return {
            "ok": True,
            "versions": sorted_versions,
            "bundles": bundles,
            "raw_bundles_count": len(elements),
        }

    def download_bundle(self, bundle_id: str) -> dict[str, Any]:
        """Trigger immediate download of a single VCF bundle ID."""
        bid = bundle_id.strip()
        if not bid:
            raise VcfInstallerApiError("bundle_id is required.")
        return self._request(
            "PATCH",
            f"/v1/bundles/{bid}",
            body={"bundleDownloadSpec": {"downloadNow": True}},
        )
