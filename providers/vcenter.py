"""vCenter Server 9 REST API client for VKS (vSphere Kubernetes Service) Supervisor & Namespaces."""

from __future__ import annotations

import base64
import json
import re
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as xml_escape


class VCenterApiError(RuntimeError):
    """Raised when a vCenter Server REST API call fails."""


@dataclass(frozen=True)
class VCenterConfig:
    host: str
    username: str
    password: str
    verify_ssl: bool = False
    timeout: int = 30


class VCenterClient:
    """Minimal zero-dependency HTTP client for vCenter 8/9 REST APIs."""

    def __init__(self, config: VCenterConfig) -> None:
        self.config = config
        raw_host = config.host.strip().rstrip("/")
        if not raw_host:
            raise VCenterApiError("vCenter Server host/FQDN is required.")
        if raw_host.startswith("http://") or raw_host.startswith("https://"):
            self.base_url = raw_host
        else:
            self.base_url = f"https://{raw_host}"
        if not config.username or not config.password:
            raise VCenterApiError("vCenter Server username and password are required.")
        self._session_id: str = ""
        self._ssl_ctx: ssl.SSLContext | None = None
        if self.base_url.startswith("https://") and not config.verify_ssl:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ssl_ctx = ctx

    def __enter__(self) -> "VCenterClient":
        self.login()
        return self

    def __exit__(self, *args: object) -> None:
        self.logout()

    def login(self) -> str:
        token = base64.b64encode(f"{self.config.username}:{self.config.password}".encode("utf-8")).decode("ascii")
        req = urllib.request.Request(
            f"{self.base_url}/api/session",
            data=b"",
            headers={"Authorization": f"Basic {token}", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout, context=self._ssl_ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
                parsed = json.loads(raw) if raw else ""
                if not isinstance(parsed, str) or not parsed:
                    raise VCenterApiError(f"Unexpected vCenter session response: {raw[:200]}")
                self._session_id = parsed
                return parsed
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            raise VCenterApiError(f"vCenter login failed (HTTP {exc.code}): {err_body[:600]}") from exc
        except urllib.error.URLError as exc:
            raise VCenterApiError(f"Cannot reach vCenter at {self.base_url}: {exc.reason}") from exc

    def logout(self) -> None:
        if not self._session_id:
            return
        try:
            req = urllib.request.Request(
                f"{self.base_url}/api/session",
                headers={"vmware-api-session-id": self._session_id},
                method="DELETE",
            )
            with urllib.request.urlopen(req, timeout=10, context=self._ssl_ctx):
                pass
        except Exception:
            pass
        finally:
            self._session_id = ""

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | list[Any] | None = None,
    ) -> Any:
        if not self._session_id:
            self.login()
        url = f"{self.base_url}{path if path.startswith('/') else '/' + path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {
            "Accept": "application/json",
            "vmware-api-session-id": self._session_id,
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
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return {"raw": raw}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            raise VCenterApiError(f"vCenter API HTTP {exc.code} on {method.upper()} {path}: {err_body[:800]}") from exc
        except urllib.error.URLError as exc:
            raise VCenterApiError(f"Cannot reach vCenter at {self.base_url}: {exc.reason}") from exc

    def list_clusters(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/api/vcenter/cluster")
        return res if isinstance(res, list) else []

    def list_networks(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/api/vcenter/network")
        return res if isinstance(res, list) else []

    def list_storage_policies(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/api/vcenter/storage/policies")
        return res if isinstance(res, list) else []

    def list_datastores(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/api/vcenter/datastore")
        return res if isinstance(res, list) else []

    def check_policy_compatibility(self, policy_id: str, datastore_ids: list[str]) -> list[str]:
        """Return list of datastore MoRefs compatible with the given VM Storage Policy."""
        if not policy_id.strip() or not datastore_ids:
            return []
        try:
            res = self._request(
                "POST",
                f"/api/vcenter/storage/policies/{policy_id.strip()}?action=check-compatibility",
                body={"datastores": datastore_ids},
            )
            items = res.get("compatible_datastores") if isinstance(res, dict) else []
            if not isinstance(items, list):
                return []
            out: list[str] = []
            for x in items:
                if isinstance(x, str) and x.strip():
                    out.append(x.strip())
                elif isinstance(x, dict) and x.get("datastore"):
                    out.append(str(x["datastore"]))
            return out
        except VCenterApiError:
            return []

    def list_content_libraries(self) -> list[dict[str, Any]]:
        ids = self._request("GET", "/api/content/library")
        if not isinstance(ids, list):
            return []
        libs: list[dict[str, Any]] = []
        for lid in ids[:25]:
            if not isinstance(lid, str):
                continue
            try:
                detail = self._request("GET", f"/api/content/library/{lid}")
                if isinstance(detail, dict):
                    libs.append({"id": lid, "name": detail.get("name", lid), "type": detail.get("type", "")})
            except VCenterApiError:
                libs.append({"id": lid, "name": lid, "type": ""})
        return libs

    def list_supervisors(self) -> list[dict[str, Any]]:
        raw_items: list[dict[str, Any]] = []
        try:
            res = self._request("GET", "/api/vcenter/namespace-management/supervisors/summaries")
            if isinstance(res, dict) and isinstance(res.get("items"), list):
                raw_items = [x for x in res["items"] if isinstance(x, dict)]
            elif isinstance(res, list):
                raw_items = [x for x in res if isinstance(x, dict)]
        except VCenterApiError:
            pass

        # Also fetch legacy/cluster namespace-management details which carry api_server_cluster_endpoint directly
        cluster_endpoints: list[dict[str, Any]] = []
        try:
            cl_list = self._request("GET", "/api/vcenter/namespace-management/clusters")
            if isinstance(cl_list, list):
                for cl in cl_list:
                    if not isinstance(cl, dict):
                        continue
                    cid = str(cl.get("cluster") or "").strip()
                    cl_detail = dict(cl)
                    if cid:
                        try:
                            d = self._request("GET", f"/api/vcenter/namespace-management/clusters/{cid}")
                            if isinstance(d, dict):
                                cl_detail.update(d)
                        except VCenterApiError:
                            pass
                    cluster_endpoints.append(cl_detail)
        except VCenterApiError:
            pass

        def _extract_endpoint(obj: dict[str, Any]) -> str:
            for key in ("api_server_cluster_endpoint", "control_plane_api_endpoint", "api_server_endpoint"):
                val = obj.get(key)
                if isinstance(val, str) and val.strip():
                    return val.strip()
            eps = obj.get("api_server_cluster_endpoints")
            if isinstance(eps, list) and eps:
                parts: list[str] = []
                for e in eps:
                    if isinstance(e, str) and e.strip():
                        parts.append(e.strip())
                    elif isinstance(e, dict):
                        ip = str(e.get("ip_address") or e.get("address") or e.get("host") or "").strip()
                        if ip:
                            parts.append(ip)
                if parts:
                    return ", ".join(parts)
            cp = obj.get("control_plane") if isinstance(obj.get("control_plane"), dict) else {}
            cp_net = cp.get("network") if isinstance(cp.get("network"), dict) else {}
            fl = str(cp_net.get("floating_IP_address") or "").strip()
            if fl:
                return fl
            return ""

        if raw_items:
            normalized: list[dict[str, Any]] = []
            for idx, item in enumerate(raw_items):
                sup_id = str(item.get("supervisor") or item.get("id") or "").strip()
                info = item.get("info") if isinstance(item.get("info"), dict) else {}
                merged: dict[str, Any] = {**info, **item}
                if sup_id:
                    merged["supervisor"] = sup_id
                    try:
                        detail = self._request("GET", f"/api/vcenter/namespace-management/supervisors/{sup_id}")
                        if isinstance(detail, dict):
                            merged.update(detail)
                    except VCenterApiError:
                        pass
                ep = _extract_endpoint(merged)
                if not ep and cluster_endpoints:
                    matched_cl = cluster_endpoints[idx] if idx < len(cluster_endpoints) else cluster_endpoints[0]
                    ep = _extract_endpoint(matched_cl)
                    if not merged.get("kubernetes_status") and matched_cl.get("kubernetes_status"):
                        merged["kubernetes_status"] = matched_cl["kubernetes_status"]
                if ep:
                    merged["api_server_cluster_endpoint"] = ep
                normalized.append(merged)
            return normalized
        return cluster_endpoints

    def list_namespaces(self) -> list[dict[str, Any]]:
        try:
            res = self._request("GET", "/api/vcenter/namespaces/instances")
            return res if isinstance(res, list) else []
        except VCenterApiError:
            return []

    def enable_supervisor(self, cluster_id: str, spec: dict[str, Any]) -> dict[str, Any]:
        res = self._request(
            "POST",
            f"/api/vcenter/namespace-management/supervisors/{cluster_id.strip()}?action=enable_on_compute_cluster",
            body=spec,
        )
        return res if isinstance(res, dict) else {"result": res}

    def disable_supervisor(self, supervisor_id: str, cluster_id: str = "") -> dict[str, Any]:
        targets: list[tuple[str, str]] = []
        sup_clean = supervisor_id.strip()
        cl_clean = cluster_id.strip()
        if sup_clean:
            targets.append(("POST", f"/api/vcenter/namespace-management/supervisors/{sup_clean}?action=disable"))
        if cl_clean and cl_clean != sup_clean:
            targets.append(("POST", f"/api/vcenter/namespace-management/supervisors/{cl_clean}?action=disable"))
            targets.append(("POST", f"/api/vcenter/namespace-management/clusters/{cl_clean}?action=disable"))
        if not targets:
            raise VCenterApiError("Supervisor ID or Cluster ID is required to disable a Supervisor.")
        last_err: Exception | None = None
        for method, path in targets:
            try:
                res = self._request(method, path)
                return {"ok": True, "endpoint": path, "result": res}
            except VCenterApiError as exc:
                last_err = exc
        raise VCenterApiError(str(last_err))

    def _soap_post(self, path: str, xml_body: str, cookie: str = "", soap_action: str = "") -> tuple[str, str]:
        url = f"{self.base_url}{path}"
        headers = {"Content-Type": "text/xml; charset=utf-8"}
        if cookie:
            headers["Cookie"] = cookie
        if soap_action:
            headers["SOAPAction"] = soap_action
        req = urllib.request.Request(url, data=xml_body.encode("utf-8"), headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout, context=self._ssl_ctx) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
                set_cookie = resp.headers.get("Set-Cookie", "")
                return raw, set_cookie
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace").strip()
            fault_match = re.search(r"<faultstring[^>]*>(.*?)</faultstring>", err_body, re.DOTALL | re.IGNORECASE)
            detail = fault_match.group(1).strip() if fault_match else err_body[:600]
            raise VCenterApiError(f"vCenter SOAP HTTP {exc.code} on {path}: {detail}") from exc
        except urllib.error.URLError as exc:
            raise VCenterApiError(f"Cannot reach vCenter SOAP endpoint {url}: {exc.reason}") from exc

    def _create_spbm_tag_policy_soap(self, policy_name: str, category_name: str, tag_name: str) -> str:
        login_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
            "<soapenv:Body>"
            "<vim:Login>"
            '<vim:_this type="SessionManager">SessionManager</vim:_this>'
            f"<vim:userName>{xml_escape(self.config.username)}</vim:userName>"
            f"<vim:password>{xml_escape(self.config.password)}</vim:password>"
            "</vim:Login>"
            "</soapenv:Body>"
            "</soapenv:Envelope>"
        )
        _, set_cookie = self._soap_post("/sdk", login_xml, soap_action='"urn:vim25/8.0"')
        cookie_match = re.search(r"(vmware_soap_session=[^;]+)", set_cookie)
        if not cookie_match:
            raise VCenterApiError("vCenter /sdk Login did not return a vmware_soap_session cookie.")
        soap_cookie = cookie_match.group(1)

        try:
            prop_id = f"com.vmware.storage.tag.{category_name}.property"
            pbm_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
                'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
                'xmlns:pbm="urn:pbm">'
                "<soapenv:Body>"
                "<pbm:PbmCreate>"
                '<pbm:_this type="PbmProfileManager">profileManager</pbm:_this>'
                "<pbm:createSpec>"
                f"<pbm:name>{xml_escape(policy_name)}</pbm:name>"
                f"<pbm:description>Tag-based NFS storage policy ({xml_escape(category_name)}:{xml_escape(tag_name)})</pbm:description>"
                "<pbm:resourceType><pbm:resourceType>STORAGE</pbm:resourceType></pbm:resourceType>"
                '<pbm:constraints xsi:type="pbm:PbmCapabilitySubProfileConstraints">'
                "<pbm:subProfiles>"
                "<pbm:name>Tag-based placement</pbm:name>"
                "<pbm:capability>"
                "<pbm:id>"
                "<pbm:namespace>http://www.vmware.com/storage/tag</pbm:namespace>"
                f"<pbm:id>{xml_escape(category_name)}</pbm:id>"
                "</pbm:id>"
                "<pbm:constraint>"
                "<pbm:propertyInstance>"
                f"<pbm:id>{xml_escape(prop_id)}</pbm:id>"
                '<pbm:value xsi:type="pbm:PbmCapabilityDiscreteSet">'
                f'<pbm:values xsi:type="xsd:string">{xml_escape(tag_name)}</pbm:values>'
                "</pbm:value>"
                "</pbm:propertyInstance>"
                "</pbm:constraint>"
                "</pbm:capability>"
                "</pbm:subProfiles>"
                "</pbm:constraints>"
                "</pbm:createSpec>"
                "</pbm:PbmCreate>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = self._soap_post("/pbm", pbm_xml, cookie=soap_cookie, soap_action='"urn:pbm/2.0"')
            uid_match = re.search(r"<uniqueId[^>]*>([^<]+)</uniqueId>", resp_xml)
            return uid_match.group(1).strip() if uid_match else ""
        finally:
            try:
                logout_xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                    "<soapenv:Body><vim:Logout>"
                    '<vim:_this type="SessionManager">SessionManager</vim:_this>'
                    "</vim:Logout></soapenv:Body></soapenv:Envelope>"
                )
                self._soap_post("/sdk", logout_xml, cookie=soap_cookie, soap_action='"urn:vim25/8.0"')
            except Exception:
                pass

    def ensure_datastore_tag_and_policy(
        self,
        datastore_id: str = "",
        category_name: str = "Storage",
        tag_name: str = "",
        policy_name: str = "",
    ) -> dict[str, Any]:
        """Idempotently tag a non-vSAN datastore (NFS or VMFS/iSCSI/FC) and create a tag-based VM Storage Policy for VKS."""
        datastores = self.list_datastores()
        target_ds: dict[str, Any] | None = None
        if datastore_id.strip():
            target_ds = next((d for d in datastores if str(d.get("datastore") or "") == datastore_id.strip()), None)
        if target_ds is None:
            # Prefer shared NFS or VMFS (iSCSI/FC) datastores, then vSAN, then first available
            target_ds = (
                next((d for d in datastores if str(d.get("type") or "").upper() in ("NFS", "NFS41")), None)
                or next((d for d in datastores if str(d.get("type") or "").upper() == "VMFS"), None)
                or next((d for d in datastores if str(d.get("type") or "").upper() == "VSAN"), None)
                or (datastores[0] if datastores else None)
            )
        if target_ds is None:
            raise VCenterApiError("No datastores found on vCenter.")
        ds_id = str(target_ds.get("datastore") or "").strip()
        ds_name = str(target_ds.get("name") or ds_id).strip()
        ds_type = str(target_ds.get("type") or "VMFS").strip().upper()
        type_label = (
            "NFS"
            if ds_type in ("NFS", "NFS41")
            else ("VMFS (iSCSI / FC)" if ds_type == "VMFS" else ("vSAN" if ds_type == "VSAN" else ds_type))
        )
        slug = "nfs" if ds_type in ("NFS", "NFS41") else ("vmfs" if ds_type == "VMFS" else ds_type.lower())

        # On vSAN, vSAN Default Storage Policy works natively without tagging
        if ds_type == "VSAN" and not policy_name.strip():
            policies = self.list_storage_policies()
            vsan_pol = next(
                (p for p in policies if "vsan default" in str(p.get("name") or "").lower()),
                None,
            )
            if vsan_pol and vsan_pol.get("policy"):
                return {
                    "ok": True,
                    "datastore_id": ds_id,
                    "datastore_name": ds_name,
                    "datastore_type": ds_type,
                    "storage_label": type_label,
                    "policy_name": str(vsan_pol.get("name") or "vSAN Default Storage Policy"),
                    "policy_id": str(vsan_pol["policy"]),
                    "created_policy": False,
                    "note": "vSAN uses built-in vSAN Default Storage Policy — no tag-based policy required.",
                }

        resolved_tag = tag_name.strip() or f"wld01-{slug}"
        resolved_policy = policy_name.strip() or f"wld01-{slug}-policy"

        # 1. Ensure Tag Category exists
        cat_ids = self._request("GET", "/api/cis/tagging/category")
        cat_id = ""
        if isinstance(cat_ids, list):
            for cid in cat_ids:
                try:
                    info = self._request("GET", f"/api/cis/tagging/category/{cid}")
                    if isinstance(info, dict) and str(info.get("name") or "").strip().lower() == category_name.lower():
                        cat_id = str(cid)
                        break
                except VCenterApiError:
                    continue
        if not cat_id:
            created_cat = self._request(
                "POST",
                "/api/cis/tagging/category",
                body={
                    "name": category_name,
                    "description": f"Storage placement category for VKS {type_label} datastores",
                    "cardinality": "SINGLE",
                    "associable_types": ["Datastore"],
                },
            )
            cat_id = str(created_cat.get("raw") if isinstance(created_cat, dict) else created_cat).strip().strip('"')

        # 2. Ensure Tag exists in category
        tag_ids = self._request("GET", "/api/cis/tagging/tag")
        tag_id = ""
        if isinstance(tag_ids, list):
            for tid in tag_ids:
                try:
                    tinfo = self._request("GET", f"/api/cis/tagging/tag/{tid}")
                    if (
                        isinstance(tinfo, dict)
                        and str(tinfo.get("name") or "").strip().lower() == resolved_tag.lower()
                        and (not cat_id or str(tinfo.get("category_id") or "") == cat_id)
                    ):
                        tag_id = str(tid)
                        break
                except VCenterApiError:
                    continue
        if not tag_id:
            created_tag = self._request(
                "POST",
                "/api/cis/tagging/tag",
                body={
                    "name": resolved_tag,
                    "description": f"{type_label} datastore tag for VKS Supervisor",
                    "category_id": cat_id,
                },
            )
            tag_id = str(created_tag.get("raw") if isinstance(created_tag, dict) else created_tag).strip().strip('"')

        # 3. Attach Tag to Datastore (idempotent)
        self._request(
            "POST",
            f"/api/cis/tagging/tag-association/{tag_id}?action=attach",
            body={"object_id": {"id": ds_id, "type": "Datastore"}},
        )

        # 4. Ensure Tag-based VM Storage Policy exists
        policies = self.list_storage_policies()
        existing = next(
            (p for p in policies if str(p.get("name") or "").strip().lower() == resolved_policy.lower()),
            None,
        )
        policy_id = str(existing.get("policy") or "").strip() if existing else ""
        created_now = False
        if not policy_id:
            policy_id = self._create_spbm_tag_policy_soap(resolved_policy, category_name, resolved_tag)
            created_now = True
            if not policy_id:
                refreshed = self.list_storage_policies()
                found = next(
                    (p for p in refreshed if str(p.get("name") or "").strip().lower() == resolved_policy.lower()),
                    None,
                )
                policy_id = str(found.get("policy") or "").strip() if found else ""

        return {
            "ok": True,
            "datastore_id": ds_id,
            "datastore_name": ds_name,
            "datastore_type": ds_type,
            "storage_label": type_label,
            "category_name": category_name,
            "category_id": cat_id,
            "tag_name": resolved_tag,
            "tag_id": tag_id,
            "policy_name": resolved_policy,
            "policy_id": policy_id,
            "created_policy": created_now,
        }

    def ensure_nfs_tag_and_policy(
        self,
        datastore_id: str = "",
        category_name: str = "Storage",
        tag_name: str = "",
        policy_name: str = "",
    ) -> dict[str, Any]:
        """Backwards-compatible alias for ensure_datastore_tag_and_policy()."""
        return self.ensure_datastore_tag_and_policy(
            datastore_id=datastore_id,
            category_name=category_name,
            tag_name=tag_name,
            policy_name=policy_name,
        )

    def create_namespace(self, spec: dict[str, Any]) -> dict[str, Any]:
        res = self._request("POST", "/api/vcenter/namespaces/instances", body=spec)
        return res if isinstance(res, dict) else {"result": res}

    def ensure_namespace_vm_classes(
        self,
        namespace_name: str,
        vm_classes: list[str] | None = None,
    ) -> dict[str, Any]:
        """Attach default VM Classes (e.g. best-effort-medium) to a vSphere Namespace if not already bound."""
        ns = namespace_name.strip()
        if not ns:
            return {"ok": False}
        desired = vm_classes or ["best-effort-small", "best-effort-medium", "best-effort-large"]
        current: list[str] = []
        try:
            info = self._request("GET", f"/api/vcenter/namespaces/instances/{ns}")
            if isinstance(info, dict):
                vss = info.get("vm_service_spec") if isinstance(info.get("vm_service_spec"), dict) else {}
                if isinstance(vss.get("vm_classes"), list):
                    current = [str(c) for c in vss["vm_classes"] if c]
        except VCenterApiError:
            pass
        merged = list(current)
        for cls in desired:
            if cls not in merged:
                merged.append(cls)
        if set(merged) == set(current) and current:
            return {"ok": True, "vm_classes": current, "updated": False}
        self._request(
            "PATCH",
            f"/api/vcenter/namespaces/instances/{ns}",
            body={"vm_service_spec": {"vm_classes": merged}},
        )
        return {"ok": True, "vm_classes": merged, "updated": True}

    def list_vms(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/api/vcenter/vm")
        return res if isinstance(res, list) else []

    def get_vm_guest_ip(self, vm_id: str) -> str:
        """Best-effort guest IPv4 address from VMware Tools via /api/vcenter/vm/{vm}/guest/identity (no DNS needed)."""
        vid = str(vm_id or "").strip()
        if not vid:
            return ""
        try:
            res = self._request("GET", f"/api/vcenter/vm/{vid}/guest/identity")
            if isinstance(res, dict):
                return str(res.get("ip_address") or "").strip()
        except VCenterApiError:
            pass
        return ""

    def list_hosts(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/api/vcenter/host")
        return res if isinstance(res, list) else []

    def get_hosts_maintenance_state(self) -> dict[str, bool]:
        """Return {host_name_lower: in_maintenance_mode_bool} for all hosts in this vCenter via one SOAP RetrievePropertiesEx call."""
        hosts = self.list_hosts()
        moref_to_name: dict[str, str] = {}
        for h in hosts:
            if isinstance(h, dict) and h.get("host"):
                moref_to_name[str(h["host"]).strip()] = str(h.get("name") or h["host"]).strip()
        if not moref_to_name:
            return {}
        cookie = self._soap_login()
        try:
            obj_sets = "".join(
                f'<vim:objectSet><vim:obj type="HostSystem">{xml_escape(m)}</vim:obj></vim:objectSet>'
                for m in moref_to_name
            )
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:RetrievePropertiesEx>"
                '<vim:_this type="PropertyCollector">propertyCollector</vim:_this>'
                "<vim:specSet>"
                "<vim:propSet>"
                "<vim:type>HostSystem</vim:type>"
                "<vim:pathSet>runtime.inMaintenanceMode</vim:pathSet>"
                "</vim:propSet>"
                f"{obj_sets}"
                "</vim:specSet>"
                "<vim:options/>"
                "</vim:RetrievePropertiesEx>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = self._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            root = ET.fromstring(resp_xml)
            out: dict[str, bool] = {}
            for obj_el in root.iter():
                if not obj_el.tag.endswith("objects"):
                    continue
                h_moref = ""
                in_maint: bool | None = None
                for child in obj_el:
                    if child.tag.endswith("obj") and child.text:
                        h_moref = child.text.strip()
                    elif child.tag.endswith("propSet"):
                        pname = ""
                        pval = ""
                        for p in child:
                            if p.tag.endswith("name") and p.text:
                                pname = p.text.strip()
                            elif p.tag.endswith("val") and p.text:
                                pval = p.text.strip()
                        if pname == "runtime.inMaintenanceMode":
                            in_maint = pval.lower() == "true"
                if h_moref in moref_to_name and in_maint is not None:
                    hname = moref_to_name[h_moref].lower()
                    out[hname] = in_maint
                    out[hname.split(".")[0]] = in_maint
            return out
        finally:
            self._soap_logout(cookie)

    def find_host_for_vm_names(self, candidate_names: set[str]) -> dict[str, Any] | None:
        """Find which ESXi host currently runs a VM matching any of candidate_names (case-insensitive)."""
        clean_cands = {c.strip().lower() for c in candidate_names if c and c.strip()}
        if not clean_cands:
            return None
        hosts = self.list_hosts()
        for h in hosts:
            if not isinstance(h, dict) or not h.get("host"):
                continue
            h_moref = str(h["host"]).strip()
            h_name = str(h.get("name") or h_moref).strip()
            try:
                vms = self._request("GET", f"/api/vcenter/vm?hosts={urllib.parse.quote(h_moref, safe='')}")
            except VCenterApiError:
                continue
            if not isinstance(vms, list):
                continue
            for v in vms:
                if not isinstance(v, dict):
                    continue
                vname = str(v.get("name") or "").strip().lower()
                vshort = vname.split(".")[0] if vname else ""
                if (
                    vname in clean_cands
                    or vshort in clean_cands
                    or any(len(c) >= 5 and c in vname for c in clean_cands)
                ):
                    return {
                        "host_moref": h_moref,
                        "host_name": h_name,
                        "vm_id": str(v.get("vm") or ""),
                        "vm_name": str(v.get("name") or ""),
                        "power_state": str(v.get("power_state") or "").upper(),
                    }
        return None

    def list_vms_on_host(self, host_moref: str) -> list[dict[str, Any]]:
        """List all VMs currently registered on a specific ESXi host MoRef."""
        res = self._request("GET", f"/api/vcenter/vm?hosts={urllib.parse.quote(host_moref.strip(), safe='')}")
        return res if isinstance(res, list) else []

    def _wait_soap_task(self, cookie: str, task_moref: str, timeout: float = 20.0) -> None:
        """Poll a vCenter /sdk SOAP Task until success or raise VCenterApiError with the real fault message."""
        import time as _time

        deadline = _time.monotonic() + timeout
        while _time.monotonic() < deadline:
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:RetrievePropertiesEx>"
                '<vim:_this type="PropertyCollector">propertyCollector</vim:_this>'
                "<vim:specSet>"
                "<vim:propSet>"
                "<vim:type>Task</vim:type>"
                "<vim:pathSet>info.state</vim:pathSet>"
                "<vim:pathSet>info.error</vim:pathSet>"
                "</vim:propSet>"
                "<vim:objectSet>"
                f'<vim:obj type="Task">{xml_escape(task_moref)}</vim:obj>'
                "</vim:objectSet>"
                "</vim:specSet>"
                "<vim:options/>"
                "</vim:RetrievePropertiesEx>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = self._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            state_m = re.search(r"<val[^>]*>(queued|running|success|error)</val>", resp_xml, re.IGNORECASE)
            state = state_m.group(1).lower() if state_m else ""
            if state == "success":
                return
            if state == "error":
                msg_m = re.search(r"<localizedMessage>([^<]+)</localizedMessage>", resp_xml)
                detail = msg_m.group(1).strip() if msg_m else "Task failed in vCenter."
                raise VCenterApiError(detail)
            _time.sleep(1.0)

    def migrate_vm_to_host(self, vm_moref: str, target_host_moref: str, power_state: str = "") -> dict[str, Any]:
        """Migrate a running or powered-off VM to target_host_moref via vCenter /sdk SOAP MigrateVM_Task and verify task completion."""
        cookie = self._soap_login()
        try:
            is_on = str(power_state or "").upper() == "POWERED_ON"
            state_tag = "" if is_on else "<vim:state>poweredOff</vim:state>"
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:MigrateVM_Task>"
                f'<vim:_this type="VirtualMachine">{xml_escape(vm_moref)}</vim:_this>'
                f'<vim:host type="HostSystem">{xml_escape(target_host_moref)}</vim:host>'
                "<vim:priority>defaultPriority</vim:priority>"
                f"{state_tag}"
                "</vim:MigrateVM_Task>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = self._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            task_m = re.search(r"<returnval[^>]*>([^<]+)</returnval>", resp_xml)
            if task_m:
                self._wait_soap_task(cookie, task_m.group(1).strip(), timeout=20.0)
            return {"ok": True, "vm": vm_moref, "target_host": target_host_moref, "method": "MigrateVM_Task"}
        finally:
            self._soap_logout(cookie)

    def _soap_login(
        self,
        host_url: str | None = None,
        username: str | None = None,
        password: str | None = None,
        is_esxi: bool = False,
    ) -> str:
        """Authenticate to vCenter or ESXi /sdk SOAP endpoint and return the vmware_soap_session cookie."""
        user = username if username is not None else self.config.username
        pwd = password if password is not None else self.config.password
        session_mgr = "ha-sessionmgr" if is_esxi else "SessionManager"
        login_xml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
            "<soapenv:Body>"
            "<vim:Login>"
            f'<vim:_this type="SessionManager">{session_mgr}</vim:_this>'
            f"<vim:userName>{xml_escape(user)}</vim:userName>"
            f"<vim:password>{xml_escape(pwd)}</vim:password>"
            "</vim:Login>"
            "</soapenv:Body>"
            "</soapenv:Envelope>"
        )
        orig_base = self.base_url
        if host_url:
            self.base_url = host_url.rstrip("/")
        try:
            _, set_cookie = self._soap_post("/sdk", login_xml, soap_action='"urn:vim25/8.0"')
        finally:
            self.base_url = orig_base
        cookie_match = re.search(r"(vmware_soap_session=[^;]+)", set_cookie)
        if not cookie_match:
            raise VCenterApiError("SOAP /sdk Login did not return a vmware_soap_session cookie.")
        return cookie_match.group(1)

    def _soap_logout(self, cookie: str, host_url: str | None = None, is_esxi: bool = False) -> None:
        orig_base = self.base_url
        if host_url:
            self.base_url = host_url.rstrip("/")
        session_mgr = "ha-sessionmgr" if is_esxi else "SessionManager"
        try:
            logout_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body><vim:Logout>"
                f'<vim:_this type="SessionManager">{session_mgr}</vim:_this>'
                "</vim:Logout></soapenv:Body></soapenv:Envelope>"
            )
            self._soap_post("/sdk", logout_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
        except Exception:
            pass
        finally:
            self.base_url = orig_base

    def enter_host_maintenance_mode(
        self,
        host_moref: str,
        vsan_mode: str = "",
        timeout: int = 0,
    ) -> dict[str, Any]:
        """Place an ESXi host into Maintenance Mode via vCenter /sdk SOAP EnterMaintenanceMode_Task."""
        cookie = self._soap_login()
        try:
            maint_spec = ""
            if vsan_mode:
                maint_spec = (
                    "<vim:maintenanceSpec>"
                    "<vim:vsanMode>"
                    f"<vim:objectAction>{xml_escape(vsan_mode)}</vim:objectAction>"
                    "</vim:vsanMode>"
                    "</vim:maintenanceSpec>"
                )
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:EnterMaintenanceMode_Task>"
                f'<vim:_this type="HostSystem">{xml_escape(host_moref)}</vim:_this>'
                f"<vim:timeout>{int(timeout)}</vim:timeout>"
                "<vim:evacuatePoweredOffVms>true</vim:evacuatePoweredOffVms>"
                f"{maint_spec}"
                "</vim:EnterMaintenanceMode_Task>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            self._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            return {"ok": True, "host": host_moref, "action": "enter_maintenance_mode", "vsan_mode": vsan_mode}
        finally:
            self._soap_logout(cookie)

    def exit_host_maintenance_mode(self, host_moref: str, timeout: int = 0) -> dict[str, Any]:
        """Exit Maintenance Mode on an ESXi host via vCenter /sdk SOAP ExitMaintenanceMode_Task."""
        cookie = self._soap_login()
        try:
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:ExitMaintenanceMode_Task>"
                f'<vim:_this type="HostSystem">{xml_escape(host_moref)}</vim:_this>'
                f"<vim:timeout>{int(timeout)}</vim:timeout>"
                "</vim:ExitMaintenanceMode_Task>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            body, _ = self._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            task_m = re.search(r"<returnval[^>]*>([^<]+)</returnval>", body)
            if task_m:
                self._wait_soap_task(cookie, task_m.group(1), timeout=60.0)
            return {"ok": True, "host": host_moref, "action": "exit_maintenance_mode"}
        finally:
            self._soap_logout(cookie)

    def shutdown_host(self, host_moref: str, force: bool = True) -> dict[str, Any]:
        """Gracefully shut down an ESXi host via vCenter /sdk SOAP ShutdownHost_Task."""
        cookie = self._soap_login()
        try:
            xml_body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:ShutdownHost_Task>"
                f'<vim:_this type="HostSystem">{xml_escape(host_moref)}</vim:_this>'
                f"<vim:force>{'true' if force else 'false'}</vim:force>"
                "</vim:ShutdownHost_Task>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            self._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            return {"ok": True, "host": host_moref, "action": "shutdown_host"}
        finally:
            self._soap_logout(cookie)

    @staticmethod
    def esxi_direct_host_action(
        host_addr: str,
        root_password: str,
        action: str = "enter_maintenance",
        vsan_mode: str = "",
    ) -> dict[str, Any]:
        """Connect directly to an ESXi host's /sdk SOAP API (used when vCenter is already shut down)."""
        if not host_addr.strip() or not root_password:
            raise VCenterApiError("ESXi host address and root password are required for direct ESXi shutdown.")
        client = VCenterClient(VCenterConfig(host=host_addr.strip(), username="root", password=root_password, verify_ssl=False, timeout=15))
        cookie = client._soap_login(username="root", password=root_password, is_esxi=True)
        try:
            if action == "enter_maintenance":
                maint_spec = (
                    f"<vim:maintenanceSpec><vim:vsanMode><vim:objectAction>{xml_escape(vsan_mode)}</vim:objectAction></vim:vsanMode></vim:maintenanceSpec>"
                    if vsan_mode
                    else ""
                )
                xml_body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                    "<soapenv:Body>"
                    "<vim:EnterMaintenanceMode_Task>"
                    '<vim:_this type="HostSystem">ha-host</vim:_this>'
                    "<vim:timeout>0</vim:timeout>"
                    "<vim:evacuatePoweredOffVms>true</vim:evacuatePoweredOffVms>"
                    f"{maint_spec}"
                    "</vim:EnterMaintenanceMode_Task>"
                    "</soapenv:Body>"
                    "</soapenv:Envelope>"
                )
            elif action == "exit_maintenance":
                xml_body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                    "<soapenv:Body>"
                    "<vim:ExitMaintenanceMode_Task>"
                    '<vim:_this type="HostSystem">ha-host</vim:_this>'
                    "<vim:timeout>0</vim:timeout>"
                    "</vim:ExitMaintenanceMode_Task>"
                    "</soapenv:Body>"
                    "</soapenv:Envelope>"
                )
            elif action == "shutdown":
                xml_body = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                    "<soapenv:Body>"
                    "<vim:ShutdownHost_Task>"
                    '<vim:_this type="HostSystem">ha-host</vim:_this>'
                    "<vim:force>true</vim:force>"
                    "</vim:ShutdownHost_Task>"
                    "</soapenv:Body>"
                    "</soapenv:Envelope>"
                )
            else:
                raise VCenterApiError(f"Unsupported direct ESXi action: {action}")
            client._soap_post("/sdk", xml_body, cookie=cookie, soap_action='"urn:vim25/8.0"')
            return {"ok": True, "host": host_addr, "action": action, "via": "esxi_direct"}
        finally:
            client._soap_logout(cookie, is_esxi=True)

    @staticmethod
    def esxi_direct_shutdown_vms_by_substring(
        host_addr: str,
        root_password: str,
        name_substring: str = "supervisorcontrolplanevm",
        force_power_off: bool = False,
        wait_seconds_before_poweroff: int = 8,
    ) -> list[dict[str, Any]]:
        """Connect directly to an ESXi host /sdk SOAP API, try Guest OS Shutdown first, and force Power Off if still running."""
        import time as _time

        if not host_addr.strip() or not root_password:
            raise VCenterApiError("ESXi host address and root password are required for direct ESXi VM shutdown.")
        needle = name_substring.strip().lower()
        client = VCenterClient(VCenterConfig(host=host_addr.strip(), username="root", password=root_password, verify_ssl=False, timeout=15))
        cookie = client._soap_login(username="root", password=root_password, is_esxi=True)
        results: list[dict[str, Any]] = []

        def _query_host_vms() -> list[tuple[str, str, str]]:
            query_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                'xmlns:vim="urn:vim25" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                "<soapenv:Body>"
                "<vim:RetrievePropertiesEx>"
                '<vim:_this type="PropertyCollector">ha-property-collector</vim:_this>'
                "<vim:specSet>"
                "<vim:propSet>"
                "<vim:type>VirtualMachine</vim:type>"
                "<vim:pathSet>name</vim:pathSet>"
                "<vim:pathSet>runtime.powerState</vim:pathSet>"
                "</vim:propSet>"
                "<vim:objectSet>"
                '<vim:obj type="HostSystem">ha-host</vim:obj>'
                "<vim:skip>true</vim:skip>"
                '<vim:selectSet xsi:type="vim:TraversalSpec">'
                "<vim:name>hostToVm</vim:name>"
                "<vim:type>HostSystem</vim:type>"
                "<vim:path>vm</vim:path>"
                "<vim:skip>false</vim:skip>"
                "</vim:selectSet>"
                "</vim:objectSet>"
                "</vim:specSet>"
                "<vim:options/>"
                "</vim:RetrievePropertiesEx>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = client._soap_post("/sdk", query_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
            root = ET.fromstring(resp_xml)
            found: list[tuple[str, str, str]] = []
            for obj_el in root.iter():
                if not obj_el.tag.endswith("objects"):
                    continue
                vm_id = ""
                vm_name = ""
                pwr_state = ""
                for child in obj_el:
                    if child.tag.endswith("obj") and child.text:
                        vm_id = child.text.strip()
                    elif child.tag.endswith("propSet"):
                        pname = ""
                        pval = ""
                        for p in child:
                            if p.tag.endswith("name") and p.text:
                                pname = p.text.strip()
                            elif p.tag.endswith("val") and p.text:
                                pval = p.text.strip()
                        if pname == "name":
                            vm_name = pval
                        elif pname == "runtime.powerState":
                            pwr_state = pval
                if vm_id and vm_name:
                    found.append((vm_id, vm_name, pwr_state))
            return found

        def _send_power_off(vm_id: str) -> None:
            off_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:PowerOffVM_Task>"
                f'<vim:_this type="VirtualMachine">{xml_escape(vm_id)}</vim:_this>'
                "</vim:PowerOffVM_Task>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            client._soap_post("/sdk", off_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')

        try:
            matching = [(vid, vname, pwr) for (vid, vname, pwr) in _query_host_vms() if needle in vname.lower()]
            pending_guest: list[tuple[str, str]] = []
            for vm_id, vm_name, pwr_state in matching:
                if pwr_state.lower() != "poweredon":
                    results.append({"host": host_addr, "vm_id": vm_id, "vm_name": vm_name, "status": "already_off"})
                    continue
                if force_power_off:
                    _send_power_off(vm_id)
                    results.append({"host": host_addr, "vm_id": vm_id, "vm_name": vm_name, "status": "ok", "method": "PowerOffVM_Task", "via": "esxi_direct"})
                else:
                    try:
                        shut_xml = (
                            '<?xml version="1.0" encoding="UTF-8"?>'
                            '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                            "<soapenv:Body>"
                            "<vim:ShutdownGuest>"
                            f'<vim:_this type="VirtualMachine">{xml_escape(vm_id)}</vim:_this>'
                            "</vim:ShutdownGuest>"
                            "</soapenv:Body>"
                            "</soapenv:Envelope>"
                        )
                        client._soap_post("/sdk", shut_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
                        pending_guest.append((vm_id, vm_name))
                    except VCenterApiError:
                        _send_power_off(vm_id)
                        results.append({"host": host_addr, "vm_id": vm_id, "vm_name": vm_name, "status": "ok", "method": "PowerOffVM_Task (Tools unavailable)", "via": "esxi_direct"})

            # Wait briefly to verify if ShutdownGuest actually powered off the VM; if still poweredOn, force PowerOffVM_Task
            if pending_guest:
                deadline = _time.monotonic() + max(2, int(wait_seconds_before_poweroff))
                still_on = {vid: vname for vid, vname in pending_guest}
                while still_on and _time.monotonic() < deadline:
                    _time.sleep(2.0)
                    current = {vid: pwr.lower() for (vid, _, pwr) in _query_host_vms()}
                    for vid in list(still_on.keys()):
                        if current.get(vid, "") != "poweredon":
                            vname = still_on.pop(vid)
                            results.append({"host": host_addr, "vm_id": vid, "vm_name": vname, "status": "ok", "method": "ShutdownGuest", "via": "esxi_direct"})
                for vid, vname in still_on.items():
                    _send_power_off(vid)
                    results.append({"host": host_addr, "vm_id": vid, "vm_name": vname, "status": "ok", "method": "ShutdownGuest -> PowerOffVM_Task", "via": "esxi_direct"})
            return results
        finally:
            client._soap_logout(cookie, is_esxi=True)

    @staticmethod
    def esxi_direct_enable_vm_autostart(
        host_addr: str,
        root_password: str,
        vm_name_substring: str,
        start_delay: int = 30,
    ) -> dict[str, Any]:
        """Configure ESXi HostAutoStartManager (ha-autostart-manager) so a VM (e.g. vCenter) automatically powers on when the ESXi host boots."""
        if not host_addr.strip() or not root_password or not vm_name_substring.strip():
            raise VCenterApiError("ESXi host address, root password, and VM name are required for AutoStart configuration.")
        needle = vm_name_substring.strip().lower()
        client = VCenterClient(VCenterConfig(host=host_addr.strip(), username="root", password=root_password, verify_ssl=False, timeout=15))
        cookie = client._soap_login(username="root", password=root_password, is_esxi=True)
        try:
            query_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                'xmlns:vim="urn:vim25" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                "<soapenv:Body>"
                "<vim:RetrievePropertiesEx>"
                '<vim:_this type="PropertyCollector">ha-property-collector</vim:_this>'
                "<vim:specSet>"
                "<vim:propSet>"
                "<vim:type>VirtualMachine</vim:type>"
                "<vim:pathSet>name</vim:pathSet>"
                "</vim:propSet>"
                "<vim:objectSet>"
                '<vim:obj type="HostSystem">ha-host</vim:obj>'
                "<vim:skip>true</vim:skip>"
                '<vim:selectSet xsi:type="vim:TraversalSpec">'
                "<vim:name>hostToVm</vim:name>"
                "<vim:type>HostSystem</vim:type>"
                "<vim:path>vm</vim:path>"
                "<vim:skip>false</vim:skip>"
                "</vim:selectSet>"
                "</vim:objectSet>"
                "</vim:specSet>"
                "<vim:options/>"
                "</vim:RetrievePropertiesEx>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = client._soap_post("/sdk", query_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
            root = ET.fromstring(resp_xml)
            matched_id = ""
            matched_name = ""
            for obj_el in root.iter():
                if not obj_el.tag.endswith("objects"):
                    continue
                vid = ""
                vname = ""
                for child in obj_el:
                    if child.tag.endswith("obj") and child.text:
                        vid = child.text.strip()
                    elif child.tag.endswith("propSet"):
                        pname = ""
                        pval = ""
                        for p in child:
                            if p.tag.endswith("name") and p.text:
                                pname = p.text.strip()
                            elif p.tag.endswith("val") and p.text:
                                pval = p.text.strip()
                        if pname == "name":
                            vname = pval
                if vid and vname and needle in vname.lower():
                    matched_id = vid
                    matched_name = vname
                    break
            if not matched_id:
                raise VCenterApiError(f"VM matching '{vm_name_substring}' was not found on ESXi host {host_addr}.")

            autostart_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                "<soapenv:Body>"
                "<vim:ReconfigureAutostart>"
                '<vim:_this type="HostAutoStartManager">ha-autostart-manager</vim:_this>'
                "<vim:spec>"
                "<vim:defaults>"
                "<vim:enabled>true</vim:enabled>"
                f"<vim:startDelay>{int(start_delay)}</vim:startDelay>"
                "<vim:stopDelay>60</vim:stopDelay>"
                "<vim:waitForHeartbeat>false</vim:waitForHeartbeat>"
                "<vim:stopAction>guestShutdown</vim:stopAction>"
                "</vim:defaults>"
                "<vim:powerInfo>"
                f'<vim:key type="VirtualMachine">{xml_escape(matched_id)}</vim:key>'
                "<vim:startOrder>1</vim:startOrder>"
                f"<vim:startDelay>{int(start_delay)}</vim:startDelay>"
                "<vim:waitForHeartbeat>systemDefault</vim:waitForHeartbeat>"
                "<vim:startAction>powerOn</vim:startAction>"
                "<vim:stopDelay>-1</vim:stopDelay>"
                "<vim:stopAction>systemDefault</vim:stopAction>"
                "</vim:powerInfo>"
                "</vim:spec>"
                "</vim:ReconfigureAutostart>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            client._soap_post("/sdk", autostart_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
            return {
                "ok": True,
                "host": host_addr,
                "vm_id": matched_id,
                "vm_name": matched_name,
                "start_order": 1,
                "start_action": "powerOn",
                "via": "esxi_direct",
            }
        finally:
            client._soap_logout(cookie, is_esxi=True)

    @staticmethod
    def esxi_direct_power_on_vms_by_substring(
        host_addr: str,
        root_password: str,
        name_substring: str,
    ) -> list[dict[str, Any]]:
        """Connect directly to an ESXi host /sdk SOAP API and power on matching powered-off VMs (used for vCenter & EAM-locked Supervisor VMs on startup)."""
        if not host_addr.strip() or not root_password or not name_substring.strip():
            raise VCenterApiError("ESXi host address, root password, and VM name are required for direct ESXi VM power-on.")
        needle = name_substring.strip().lower()
        client = VCenterClient(VCenterConfig(host=host_addr.strip(), username="root", password=root_password, verify_ssl=False, timeout=15))
        cookie = client._soap_login(username="root", password=root_password, is_esxi=True)
        results: list[dict[str, Any]] = []
        try:
            query_xml = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
                'xmlns:vim="urn:vim25" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
                "<soapenv:Body>"
                "<vim:RetrievePropertiesEx>"
                '<vim:_this type="PropertyCollector">ha-property-collector</vim:_this>'
                "<vim:specSet>"
                "<vim:propSet>"
                "<vim:type>VirtualMachine</vim:type>"
                "<vim:pathSet>name</vim:pathSet>"
                "<vim:pathSet>runtime.powerState</vim:pathSet>"
                "</vim:propSet>"
                "<vim:objectSet>"
                '<vim:obj type="HostSystem">ha-host</vim:obj>'
                "<vim:skip>true</vim:skip>"
                '<vim:selectSet xsi:type="vim:TraversalSpec">'
                "<vim:name>hostToVm</vim:name>"
                "<vim:type>HostSystem</vim:type>"
                "<vim:path>vm</vim:path>"
                "<vim:skip>false</vim:skip>"
                "</vim:selectSet>"
                "</vim:objectSet>"
                "</vim:specSet>"
                "<vim:options/>"
                "</vim:RetrievePropertiesEx>"
                "</soapenv:Body>"
                "</soapenv:Envelope>"
            )
            resp_xml, _ = client._soap_post("/sdk", query_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
            root = ET.fromstring(resp_xml)
            for obj_el in root.iter():
                if not obj_el.tag.endswith("objects"):
                    continue
                vid = ""
                vname = ""
                pwr = ""
                for child in obj_el:
                    if child.tag.endswith("obj") and child.text:
                        vid = child.text.strip()
                    elif child.tag.endswith("propSet"):
                        pname = ""
                        pval = ""
                        for p in child:
                            if p.tag.endswith("name") and p.text:
                                pname = p.text.strip()
                            elif p.tag.endswith("val") and p.text:
                                pval = p.text.strip()
                        if pname == "name":
                            vname = pval
                        elif pname == "runtime.powerState":
                            pwr = pval
                if not vid or not vname or needle not in vname.lower():
                    continue
                if pwr.lower() == "poweredon":
                    results.append({"host": host_addr, "vm_id": vid, "vm_name": vname, "status": "already_on"})
                    continue
                on_xml = (
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25">'
                    "<soapenv:Body>"
                    "<vim:PowerOnVM_Task>"
                    f'<vim:_this type="VirtualMachine">{xml_escape(vid)}</vim:_this>'
                    "</vim:PowerOnVM_Task>"
                    "</soapenv:Body>"
                    "</soapenv:Envelope>"
                )
                client._soap_post("/sdk", on_xml, cookie=cookie, soap_action='"urn:vim25/8.0"')
                results.append({"host": host_addr, "vm_id": vid, "vm_name": vname, "status": "ok", "method": "PowerOnVM_Task", "via": "esxi_direct"})
            return results
        finally:
            client._soap_logout(cookie, is_esxi=True)

    def shutdown_vm_guest_only(self, vm_id: str) -> dict[str, Any]:
        """Trigger Guest OS Shutdown strictly (no hard power-off fallback)."""
        vid = vm_id.strip()
        if not vid:
            raise VCenterApiError("VM ID is required.")
        self._request("POST", f"/api/vcenter/vm/{vid}/guest/power?action=shutdown")
        return {"ok": True, "vm": vid, "method": "guest_shutdown"}

    def shutdown_vm_graceful(self, vm_id: str) -> dict[str, Any]:
        """Attempt Guest OS shutdown first; fall back to hard power stop if VMware Tools is unavailable."""
        vid = vm_id.strip()
        if not vid:
            raise VCenterApiError("VM ID is required.")
        try:
            self._request("POST", f"/api/vcenter/vm/{vid}/guest/power?action=shutdown")
            return {"ok": True, "vm": vid, "method": "guest_shutdown"}
        except VCenterApiError:
            self._request("POST", f"/api/vcenter/vm/{vid}/power?action=stop")
            return {"ok": True, "vm": vid, "method": "power_stop"}

    def power_on_vm(self, vm_id: str) -> dict[str, Any]:
        vid = vm_id.strip()
        if not vid:
            raise VCenterApiError("VM ID is required.")
        self._request("POST", f"/api/vcenter/vm/{vid}/power?action=start")
        return {"ok": True, "vm": vid, "method": "power_start"}

    def get_vmon_service_state(self, service_name: str = "wcp") -> str:
        """Return vMon service state ('STARTED', 'STOPPED', etc.) or '' if unavailable."""
        try:
            res = self._request("GET", f"/api/appliance/vmon/service/{service_name.strip()}")
            if isinstance(res, dict):
                return str(res.get("state") or "").upper()
        except VCenterApiError:
            pass
        return ""

    def stop_vmon_service(self, service_name: str = "wcp") -> dict[str, Any]:
        """Stop a vCenter Appliance service (e.g. 'wcp') via the official vmon REST API."""
        self._request("POST", f"/api/appliance/vmon/service/{service_name.strip()}/stop")
        return {"ok": True, "service": service_name, "action": "stop"}

    def start_vmon_service(self, service_name: str = "wcp") -> dict[str, Any]:
        """Start a vCenter Appliance service (e.g. 'wcp') via the official vmon REST API."""
        self._request("POST", f"/api/appliance/vmon/service/{service_name.strip()}/start")
        return {"ok": True, "service": service_name, "action": "start"}

    def test_connection(self) -> dict[str, Any]:
        clusters = self.list_clusters()
        names = [str(c.get("name") or c.get("cluster") or "") for c in clusters]
        return {
            "ok": True,
            "host": self.base_url,
            "cluster_count": len(clusters),
            "clusters": names,
            "message": f"Authenticated to vCenter ({self.base_url}) — {len(clusters)} cluster(s): {', '.join(names) or 'none'}.",
        }

    def collect_vks_state(self) -> dict[str, Any]:
        clusters = self.list_clusters()
        networks = self.list_networks()
        datastores = self.list_datastores()
        ds_ids = [str(d.get("datastore") or "") for d in datastores if d.get("datastore")]
        policies = self.list_storage_policies()
        libraries = self.list_content_libraries()
        supervisors = self.list_supervisors()
        namespaces = self.list_namespaces()
        enriched_policies: list[dict[str, Any]] = []
        for p in policies:
            pid = str(p.get("policy") or "")
            compat = self.check_policy_compatibility(pid, ds_ids) if pid and ds_ids else []
            enriched_policies.append(
                {
                    "policy": pid,
                    "name": p.get("name", ""),
                    "description": p.get("description", ""),
                    "compatible_datastores": compat,
                    "compatible_count": len(compat),
                }
            )
        ds_types = sorted({str(d.get("type") or "").upper() for d in datastores if d.get("type")})
        primary_type = (
            "NFS"
            if any(t in ("NFS", "NFS41") for t in ds_types)
            else ("VSAN" if "VSAN" in ds_types else ("VMFS" if "VMFS" in ds_types else (ds_types[0] if ds_types else "")))
        )
        primary_label = (
            "NFS"
            if primary_type == "NFS"
            else ("VMFS (iSCSI / FC)" if primary_type == "VMFS" else ("vSAN" if primary_type == "VSAN" else (primary_type or "Storage")))
        )
        return {
            "ok": True,
            "clusters": clusters,
            "datastores": [
                {"datastore": d.get("datastore", ""), "name": d.get("name", ""), "type": d.get("type", "")}
                for d in datastores
            ],
            "storage_summary": {
                "types": ds_types,
                "primary_type": primary_type,
                "primary_label": primary_label,
                "needs_tag_policy": primary_type in ("NFS", "VMFS"),
            },
            "networks": [
                {"network": n.get("network", ""), "name": n.get("name", ""), "type": n.get("type", "")}
                for n in networks
            ],
            "storage_policies": enriched_policies,
            "content_libraries": libraries,
            "supervisors": supervisors,
            "namespaces": namespaces,
        }
