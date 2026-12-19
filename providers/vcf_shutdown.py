"""VCF 9.1.x Shutdown Order discovery & live status probing per Management/Workload Domain."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import platform
import re
import socket
import ssl
import subprocess
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from config import (
    load_vcf_edge_spec,
    load_vcf_spec,
    load_vcf_wld_spec,
    load_vks_supervisor_config,
)
from providers.host_power import HostPowerError, power_on_esxi_host
from providers.vcenter import VCenterApiError, VCenterClient, VCenterConfig
from providers.vcf_automation_ops import (
    VcfOpsAutomationError,
    check_vsan_datastore_readiness,
    run_vmsp_shutdown_via_sddc_ssh,
    send_webhook_notification,
    vcf_ops_set_cluster_online_state,
)
from providers.vcf_installer import VcfInstallerApiError, VcfInstallerClient, VcfInstallerConfig
from providers.vks_demo import list_vks_clusters, set_vks_cluster_power_state


# Official VCF 9.1.x TechDocs shutdown order ranks (lower = shut down FIRST)
# Reference: Broadcom VCF 9.x TechDocs — "Shut Down and Start Up VMware Cloud Foundation"
#   1. Shut down ALL VI Workload Domains completely before touching the Management Domain.
#   2. Inside each VI Workload Domain:
#        VKS Workload Clusters -> VKS Supervisor -> NSX Edge Nodes -> NSX Manager Nodes
#        -> Workload vCenter Server -> Workload ESXi Hosts
#   3. Inside the Management Domain:
#        VCF Automation -> VCF Operations for Networks -> VCF Operations Collectors
#        -> VCF Operations Cluster -> VCF Operations Fleet Management -> VCF Operations for Logs
#        -> Mgmt NSX Edge Nodes -> Mgmt NSX Manager Nodes -> SDDC Manager
#        -> Management vCenter Server -> Management ESXi Hosts
WLD_RANK: dict[str, tuple[int, str]] = {
    "nsx_edge": (30, "Shut down NSX Edge nodes before NSX Managers."),
    "nsx_manager": (40, "Shut down NSX Manager cluster nodes before Workload vCenter."),
    "vcenter": (50, "Shut down Workload Domain vCenter Server after NSX is off."),
    "esxi_host": (60, "Place ESXi hosts in Maintenance Mode, then power off last."),
    "vsan_witness": (70, "Shut down vSAN Witness Appliance AFTER all cluster ESXi hosts are powered off (starts FIRST before cluster hosts)."),
}

VKS_RANK: dict[str, tuple[int, str]] = {
    "vks_cluster": (10, "Shut down VKS workload clusters & tenant Kubernetes apps first."),
    "vks_namespace": (20, "Verify vSphere Namespaces have no running workloads before Supervisor shutdown."),
    "vks_supervisor": (30, "Shut down vSphere Supervisor Control Plane after workload clusters are off."),
}

MGMT_RANK: dict[str, tuple[int, str]] = {
    "vcf_ops_fleet": (4, "Hosted inside VCF Services Runtime (VMSP) pods — stopped automatically by vcf_services_runtime_shutdown.sh; monitored for availability only."),
    "vmsp_hosted_service": (4, "Hosted inside VCF Services Runtime (VMSP) pods — stopped automatically by vcf_services_runtime_shutdown.sh; monitored for availability only."),
    "vcf_services_runtime": (5, "Run /opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh on SDDC Manager as root (KB 454795) — powers off all VSP/VMSP VMs."),
    "vcf_automation": (10, "Shut down VCF Automation / upper-layer cloud services first."),
    "vcf_ops_networks": (20, "Shut down VCF Operations for Networks & collectors."),
    "vcf_ops_collector": (30, "Shut down VCF Operations Cloud Proxies / Collectors before Operations cluster."),
    "vcf_license": (35, "Shut down VCF Licensing appliance before VCF Operations."),
    "vcf_ops_node": (40, "Take VCF Operations Analytics cluster offline, then shut down nodes."),
    "vcf_logs": (60, "Shut down VCF Operations for Logs late to retain shutdown logs."),
    "sddc_manager": (70, "Shut down SDDC Manager after saving credentials; before NSX & vCenter."),
    "nsx_edge": (80, "Shut down Management NSX Edge nodes next-to-last (before NSX Managers & vCenter)."),
    "nsx_manager": (90, "Shut down Management NSX Manager nodes next-to-last (right before Mgmt vCenter)."),
    "vcenter": (100, "Shut down Management vCenter Server LAST after migrating all VMs to the lowest-order ESXi host & placing other hosts in Maint. Mode."),
    "esxi_host": (110, "Shut down ESXi hosts from highest-order DNS name down to lowest-order host last."),
    "vsan_witness": (120, "Shut down vSAN Witness Appliance AFTER all cluster ESXi hosts are powered off (starts FIRST before cluster hosts)."),
}

# Services that run as containers/pods inside VCF Services Runtime (VMSP / mgmt-vsp01-*),
# rather than as standalone VMs in vCenter. They do not get VM power-on/power-off actions;
# instead they are monitored for HTTPS availability after VMSP recovers.
VMSP_HOSTED_SERVICE_CATEGORIES: set[str] = {
    "vcf_ops_fleet",
    "vmsp_hosted_service",
}


def is_vmsp_hosted_service(item: dict[str, Any]) -> bool:
    """Return True if this VCF component runs as a pod/container inside VMSP (monitor-only, not a standalone VM)."""
    if not isinstance(item, dict):
        return False
    if item.get("runtime_hosted") is True or item.get("monitor_only") is True:
        return True
    return str(item.get("category_key") or "").strip().lower() in VMSP_HOSTED_SERVICE_CATEGORIES


def _natural_sort_key(text: str) -> list[Any]:
    """Natural sort key for DNS hostnames (e.g. esx06 < esx07 < esx10)."""
    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", str(text or "").strip())]

CATEGORY_LABELS: dict[str, str] = {
    "vks_cluster": "VKS Workload Cluster",
    "vks_namespace": "vSphere Namespace",
    "vks_supervisor": "vSphere Supervisor",
    "vcf_services_runtime": "VCF Services Runtime (VSP)",
    "vcf_automation": "VCF Automation (Experimental)",
    "vsan_witness": "vSAN Witness Appliance",
    "vcf_ops_networks": "VCF Operations for Networks",
    "vcf_ops_collector": "VCF Operations Collector",
    "vcf_license": "VCF Licensing",
    "vcf_ops_node": "VCF Operations Node",
    "vcf_ops_fleet": "VCF Operations Fleet Mgmt (VMSP Pod)",
    "vmsp_hosted_service": "VCF Services Runtime Pod",
    "vcf_logs": "VCF Operations for Logs",
    "nsx_edge": "NSX Edge Node",
    "nsx_manager": "NSX Manager Node",
    "sddc_manager": "SDDC Manager",
    "vcenter": "vCenter Server",
    "esxi_host": "ESXi Host",
}

ERROR_API_STATES = {
    "ERROR",
    "FAILED",
    "DEGRADED",
    "UNHEALTHY",
    "CRITICAL",
    "DISCONNECTED",
    "NOT_RESPONDING",
    "PARTIALLY_ACTIVE",
}
STOPPED_API_STATES = {
    "STOPPED",
    "POWERED_OFF",
    "OFF",
    "INACTIVE",
    "MAINTENANCE",
    "SHUTDOWN",
}


def _icmp_ping(host: str, timeout_ms: int = 600) -> tuple[bool, str]:
    """Fast single-packet ICMP ping returning (reachable, detail) to detect booting ESXi hosts & vCenters before port 443 opens."""
    target = str(host or "").strip()
    if not target:
        return False, "No host"
    is_win = platform.system().lower() == "windows"
    cmd = ["ping", "-n", "1", "-w", str(int(timeout_ms)), target] if is_win else ["ping", "-c", "1", "-W", "1", target]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(2.0, timeout_ms / 1000.0 + 1.0))
        if proc.returncode == 0:
            ms = int((time.monotonic() - t0) * 1000)
            return True, f"Ping OK ({ms} ms)"
        return False, "No ping reply"
    except Exception:
        return False, "Ping failed"


def _tcp_probe(host: str, port: int = 443, timeout: float = 1.0) -> tuple[str, str]:
    """Return ('running' | 'not_running' | 'error', detail) for a TCP target."""
    target = str(host or "").strip()
    if not target:
        return "error", "No hostname or IP configured"
    t0 = time.monotonic()
    try:
        resolved = socket.gethostbyname(target)
    except socket.gaierror as exc:
        return "error", f"DNS resolution failed for {target}: {exc}"
    try:
        with socket.create_connection((resolved, int(port)), timeout=timeout):
            ms = int((time.monotonic() - t0) * 1000)
            return "running", f"TCP {port} reachable ({ms} ms)"
    except (TimeoutError, socket.timeout):
        return "not_running", f"Port {port} unreachable / timed out (powered off)"
    except ConnectionRefusedError:
        return "not_running", f"Port {port} connection refused (service stopped)"
    except OSError as exc:
        return "not_running", f"Port {port} unreachable ({exc.strerror or exc})"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return 3xx responses directly so login redirects count as healthy without chasing external SSO hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _https_health_probe(host: str, port: int = 443, timeout: float = 3.0) -> tuple[str, str, str]:
    """Perform an HTTPS GET health check for VMSP-hosted services (returns status, status_label, detail)."""
    target = str(host or "").strip()
    if not target:
        return "error", "Error", "No hostname or IP configured"
    url = f"https://{target}/" if int(port) == 443 else f"https://{target}:{int(port)}/"
    ctx = ssl._create_unverified_context()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirectHandler())
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "NetworkManager-VCFHealth/1.0"})
    t0 = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            code = int(getattr(resp, "status", 200) or 200)
            ms = int((time.monotonic() - t0) * 1000)
            if code in (502, 503, 504):
                return "shutting_down", "Recovering", f"HTTPS {code} ({ms} ms) · VMSP ingress up, waiting for service pod"
            return "running", "Running", f"HTTPS {code} OK ({ms} ms) · Service UI reachable"
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        ms = int((time.monotonic() - t0) * 1000)
        if code in (502, 503, 504):
            return "shutting_down", "Recovering", f"HTTPS {code} ({ms} ms) · VMSP ingress up, waiting for service pod"
        if 200 <= code < 500:
            return "running", "Running", f"HTTPS {code} ({ms} ms) · Service UI reachable"
        return "shutting_down", "Recovering", f"HTTPS {code} ({ms} ms) · Service initializing"
    except Exception as exc:
        return "shutting_down", "Recovering", f"Port {port} open · HTTPS handshake/response pending ({exc})"


def _probe_item(item: dict[str, Any]) -> dict[str, Any]:
    """Compute final Running (green) / Not Running (blue) / Error (red) status for one VCF item."""
    api_state = str(item.get("api_state") or "").strip().upper()
    target = str(item.get("ip") or item.get("fqdn") or item.get("name") or "").strip()
    sni_host = str(item.get("fqdn") or item.get("name") or item.get("ip") or "").strip()
    port = int(item.get("port") or 443)
    custom_label: str | None = None

    if item.get("skip_tcp_probe"):
        if api_state in ERROR_API_STATES:
            status, detail = "error", f"API status: {api_state}"
        elif api_state in STOPPED_API_STATES or not api_state:
            status, detail = "not_running", f"API status: {api_state or 'Not Running'}"
        else:
            status, detail = "running", f"API status: {api_state}"
    elif is_vmsp_hosted_service(item):
        # VMSP-hosted pod services (e.g. Fleet Manager): HTTPS health check with ICMP ping fallback
        tcp_status, tcp_detail = _tcp_probe(target, port=port, timeout=1.5)
        if tcp_status == "error":
            status, detail = "error", tcp_detail
        elif tcp_status == "running":
            status, custom_label, detail = _https_health_probe(sni_host or target, port=port, timeout=3.0)
        else:
            ping_ok, ping_detail = _icmp_ping(target)
            if ping_ok:
                status = "shutting_down"
                custom_label = "Recovering"
                detail = f"ICMP {ping_detail} · waiting for HTTPS :{port}"
            else:
                status = "not_running"
                detail = f"{tcp_detail} · Ping unreachable (waiting for VMSP pods)"
    else:
        tcp_status, tcp_detail = _tcp_probe(target, port=port)
        if api_state in ERROR_API_STATES:
            status = "error"
            detail = f"API status: {api_state} · {tcp_detail}"
        elif tcp_status == "error":
            status = "error"
            detail = tcp_detail
        elif tcp_status == "not_running":
            # NSX Edge appliances disable SSH (port 22) by default in VCF 9.x; fall back to ICMP ping.
            if str(item.get("category_key") or "").strip().lower() == "nsx_edge" and target:
                ping_ok, ping_detail = _icmp_ping(target)
                if ping_ok:
                    status = "running"
                    detail = f"ICMP Ping OK ({ping_detail}; SSH port {port} disabled)"
                else:
                    status = "not_running"
                    detail = tcp_detail if not api_state else f"{tcp_detail} (last API: {api_state})"
            else:
                status = "not_running"
                detail = tcp_detail if not api_state else f"{tcp_detail} (last API: {api_state})"
        else:
            status = "running"
            detail = f"{tcp_detail} · API: {api_state}" if api_state else tcp_detail

    label_map = {"running": "Running", "not_running": "Not Running", "shutting_down": "Recovering", "error": "Error"}
    return {
        **item,
        "status": status,
        "status_label": custom_label or label_map.get(status, "Error"),
        "detail": detail,
    }


def _dedupe_key(item: dict[str, Any]) -> str:
    cat = str(item.get("category_key") or "").lower()
    ident = str(item.get("fqdn") or item.get("ip") or item.get("name") or "").strip().lower()
    return f"{cat}:{ident}"


def _build_domain_items_from_inventory(
    inventory: dict[str, Any],
    domain_type: str,
    domain_name: str,
) -> list[dict[str, Any]]:
    """Extract deployed VCF components from inventory.json specs (works even when SDDC Manager is powered off)."""
    items: list[dict[str, Any]] = []
    if domain_type == "MANAGEMENT":
        spec = load_vcf_spec(inventory) or {}
        if not spec:
            return items
        dns_domain = str((spec.get("dnsSpec") or {}).get("subdomain") or "example.local").strip()

        def _fq(h: str) -> str:
            h = str(h or "").strip()
            if not h:
                return ""
            return h if "." in h else f"{h}.{dns_domain}"

        # VCF Operations Collector
        coll = spec.get("vcfOperationsCollectorSpec") if isinstance(spec.get("vcfOperationsCollectorSpec"), dict) else {}
        if coll.get("hostname"):
            items.append(
                {
                    "category_key": "vcf_ops_collector",
                    "name": str(coll["hostname"]).strip(),
                    "fqdn": _fq(coll["hostname"]),
                    "ip": str(coll.get("ipAddress") or "").strip(),
                    "port": 443,
                }
            )

        # VCF Operations Analytics Cluster nodes
        ops = spec.get("vcfOperationsSpec") if isinstance(spec.get("vcfOperationsSpec"), dict) else {}
        for node in (ops.get("nodes") or []) if isinstance(ops.get("nodes"), list) else []:
            if isinstance(node, dict) and node.get("hostname"):
                items.append(
                    {
                        "category_key": "vcf_ops_node",
                        "name": str(node["hostname"]).strip(),
                        "fqdn": _fq(node["hostname"]),
                        "ip": str(node.get("ipAddress") or "").strip(),
                        "port": 443,
                    }
                )

        # VCF Operations Fleet Management (runs as a pod inside VCF Services Runtime / VMSP — monitor only)
        fleet = spec.get("vcfOperationsFleetManagementSpec") if isinstance(spec.get("vcfOperationsFleetManagementSpec"), dict) else {}
        if fleet.get("hostname"):
            items.append(
                {
                    "category_key": "vcf_ops_fleet",
                    "name": str(fleet["hostname"]).strip(),
                    "fqdn": _fq(fleet["hostname"]),
                    "ip": str(fleet.get("ipAddress") or "").strip(),
                    "port": 443,
                    "runtime_hosted": True,
                    "monitor_only": True,
                }
            )

        # Optional additional VMSP / Runtime-hosted services configured in inventory.json or vcf spec
        extra_runtime_services: list[Any] = []
        if isinstance(inventory.get("vcf_runtime_services"), list):
            extra_runtime_services.extend(inventory["vcf_runtime_services"])
        if isinstance(spec.get("vmspHostedServices"), list):
            extra_runtime_services.extend(spec["vmspHostedServices"])
        for svc in extra_runtime_services:
            if not isinstance(svc, dict):
                continue
            h_raw = str(svc.get("fqdn") or svc.get("hostname") or svc.get("name") or "").strip()
            if not h_raw:
                continue
            items.append(
                {
                    "category_key": str(svc.get("category_key") or "vmsp_hosted_service").strip() or "vmsp_hosted_service",
                    "category_label": str(svc.get("category") or svc.get("label") or "").strip(),
                    "name": str(svc.get("name") or h_raw).strip(),
                    "fqdn": _fq(str(svc.get("fqdn") or svc.get("hostname") or h_raw)),
                    "ip": str(svc.get("ip") or svc.get("ipAddress") or "").strip(),
                    "port": int(svc.get("port") or 443),
                    "runtime_hosted": True,
                    "monitor_only": True,
                }
            )

        # Management NSX Manager nodes
        nsx = spec.get("nsxtSpec") if isinstance(spec.get("nsxtSpec"), dict) else {}
        for m in (nsx.get("nsxtManagers") or []) if isinstance(nsx.get("nsxtManagers"), list) else []:
            if isinstance(m, dict) and m.get("hostname"):
                items.append(
                    {
                        "category_key": "nsx_manager",
                        "name": str(m["hostname"]).strip(),
                        "fqdn": _fq(m["hostname"]),
                        "ip": str(m.get("ip") or m.get("ipAddress") or "").strip(),
                        "port": 443,
                    }
                )

        # SDDC Manager
        sddc = spec.get("sddcManagerSpec") if isinstance(spec.get("sddcManagerSpec"), dict) else {}
        if sddc.get("hostname"):
            items.append(
                {
                    "category_key": "sddc_manager",
                    "name": str(sddc["hostname"]).strip(),
                    "fqdn": _fq(sddc["hostname"]),
                    "ip": str(sddc.get("ipAddress") or "").strip(),
                    "port": 443,
                }
            )

        # Management vCenter Server
        vc = spec.get("vcenterSpec") if isinstance(spec.get("vcenterSpec"), dict) else {}
        if vc.get("vcenterHostname"):
            items.append(
                {
                    "category_key": "vcenter",
                    "name": str(vc["vcenterHostname"]).strip(),
                    "fqdn": _fq(vc["vcenterHostname"]),
                    "ip": str(vc.get("vcenterIp") or "").strip(),
                    "port": 443,
                }
            )

        # Management ESXi Hosts
        for h in (spec.get("hostSpecs") or []) if isinstance(spec.get("hostSpecs"), list) else []:
            if isinstance(h, dict) and h.get("hostname"):
                items.append(
                    {
                        "category_key": "esxi_host",
                        "name": str(h["hostname"]).strip(),
                        "fqdn": _fq(h["hostname"]),
                        "ip": str(h.get("ipAddress") or "").strip(),
                        "port": 443,
                    }
                )
        return items

    # VI Workload Domain from inventory.json
    wld = load_vcf_wld_spec(inventory) or {}
    wld_name = str(wld.get("domainName") or "").strip()
    if wld and (not domain_name or not wld_name or wld_name.lower() == domain_name.lower()):
        # NSX Edge nodes from saved Edge Cluster spec
        edge = load_vcf_edge_spec(inventory) or {}
        for node in (edge.get("edgeNodeSpecs") or []) if isinstance(edge.get("edgeNodeSpecs"), list) else []:
            if isinstance(node, dict) and node.get("edgeNodeName"):
                ip_clean = str(node.get("managementIP") or "").split("/")[0].strip()
                items.append(
                    {
                        "category_key": "nsx_edge",
                        "name": str(node["edgeNodeName"]).strip(),
                        "fqdn": str(node["edgeNodeName"]).strip(),
                        "ip": ip_clean,
                        "port": 22,
                    }
                )

        # Workload NSX Manager nodes
        nsxt = wld.get("nsxTSpec") if isinstance(wld.get("nsxTSpec"), dict) else {}
        for m in (nsxt.get("nsxManagerSpecs") or []) if isinstance(nsxt.get("nsxManagerSpecs"), list) else []:
            if isinstance(m, dict) and (m.get("name") or m.get("hostname")):
                fq = str(m.get("name") or m.get("hostname") or "").strip()
                ip_clean = str((m.get("networkDetailsSpec") or {}).get("ipAddress") or m.get("ipAddress") or "").strip()
                items.append(
                    {
                        "category_key": "nsx_manager",
                        "name": fq,
                        "fqdn": fq,
                        "ip": ip_clean,
                        "port": 443,
                    }
                )

        # Workload vCenter
        vc = wld.get("vcenterSpec") if isinstance(wld.get("vcenterSpec"), dict) else {}
        vc_net = vc.get("networkDetailsSpec") if isinstance(vc.get("networkDetailsSpec"), dict) else {}
        vc_fq = str(vc_net.get("dnsName") or vc.get("name") or "").strip()
        if vc_fq:
            items.append(
                {
                    "category_key": "vcenter",
                    "name": vc_fq,
                    "fqdn": vc_fq,
                    "ip": str(vc_net.get("ipAddress") or "").strip(),
                    "port": 443,
                }
            )

        # Workload ESXi Hosts
        for cl in ((wld.get("computeSpec") or {}).get("clusterSpecs") or []):
            if not isinstance(cl, dict):
                continue
            for h in (cl.get("hostSpecs") or []):
                if isinstance(h, dict) and (h.get("hostName") or h.get("hostname")):
                    fq = str(h.get("hostName") or h.get("hostname") or "").strip()
                    items.append(
                        {
                            "category_key": "esxi_host",
                            "name": fq,
                            "fqdn": fq,
                            "ip": str(h.get("ipAddress") or "").strip(),
                            "port": 443,
                        }
                    )
    return items


def _load_shutdown_progress(state_path: Path | None) -> dict[str, Any]:
    if not state_path or not state_path.is_file():
        return {}
    try:
        data = json.loads(state_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_shutdown_progress(state_path: Path | None, progress: dict[str, Any]) -> None:
    if not state_path:
        return
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(progress, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def mark_shutdown_in_progress(state_path: Path | None, stage_key: str, active: bool = True) -> None:
    """Persist active shutdown stage marker to disk so gui.py restarts / browser reloads resume status."""
    prog = _load_shutdown_progress(state_path)
    stages = prog.get("active_stages") if isinstance(prog.get("active_stages"), dict) else {}
    if active:
        stages[stage_key] = {"started_at": int(time.time())}
    else:
        stages.pop(stage_key, None)
    prog["active_stages"] = stages
    _save_shutdown_progress(state_path, prog)


def record_host_step_status(
    state_path: Path | None,
    domain_name: str,
    step_key: str,
    status: str,
    detail: str = "",
) -> None:
    """Persist progress for Steps A, B0, B1, B2, B3, C per domain so UI updates live and survives restarts."""
    prog = _load_shutdown_progress(state_path)
    steps_map = prog.get("host_steps") if isinstance(prog.get("host_steps"), dict) else {}
    dom_steps = steps_map.get(domain_name) if isinstance(steps_map.get(domain_name), dict) else {}
    dom_steps[step_key] = {
        "status": status,
        "detail": detail,
        "updated_at": int(time.time()),
    }
    steps_map[domain_name] = dom_steps
    prog["host_steps"] = steps_map
    _save_shutdown_progress(state_path, prog)


def collect_vcf_shutdown_state(
    inventory: dict[str, Any],
    sddc_cfg: VcfInstallerConfig | None = None,
    wld_vc_cfg: VCenterConfig | None = None,
    mgmt_vc_cfg: VCenterConfig | None = None,
    progress_path: Path | None = None,
) -> dict[str, Any]:
    """Discover all created Management & Workload Domains, sort items in VCF 9.1.x TechDocs shutdown order, and probe live status."""
    sddc_domains: list[dict[str, Any]] = []
    sddc_vcenters: dict[str, dict[str, Any]] = {}
    sddc_nsx: dict[str, dict[str, Any]] = {}
    sddc_edges: list[dict[str, Any]] = []
    sddc_hosts: list[dict[str, Any]] = []
    sddc_managers: list[dict[str, Any]] = []
    sddc_reachable = False
    sddc_note = ""

    vks_cfg = load_vks_supervisor_config(inventory)
    live_vks_sups: list[dict[str, Any]] = []
    live_vks_namespaces: list[dict[str, Any]] = []
    live_vc_vms: list[dict[str, Any]] = []
    live_wld_datastores: list[dict[str, Any]] = []
    live_wld_vc_host_info: dict[str, Any] | None = None
    live_hosts_maint: dict[str, bool] = {}
    wcp_service_state = ""
    live_vks_clusters: list[dict[str, Any]] = []
    live_mgmt_vc_vms: list[dict[str, Any]] = []
    live_mgmt_datastores: list[dict[str, Any]] = []
    live_mgmt_vc_host_info: dict[str, Any] | None = None

    def _query_sddc() -> dict[str, Any]:
        out: dict[str, Any] = {
            "domains": [],
            "vcenters": {},
            "nsx": {},
            "edges": [],
            "hosts": [],
            "managers": [],
            "reachable": False,
            "note": "",
        }
        if not (sddc_cfg and sddc_cfg.host and sddc_cfg.password):
            return out
        # Fast 1s TCP pre-check so powered-off SDDC Manager doesn't stall for 30s
        if _tcp_probe(sddc_cfg.host, 443, timeout=1.0)[0] != "running":
            out["note"] = f"SDDC Manager ({sddc_cfg.host}) is powered off — using saved inventory cache."
            return out
        try:
            with VcfInstallerClient(sddc_cfg) as client:
                out["domains"] = client.list_domains()
                for vc in client.list_vcenters():
                    if isinstance(vc, dict) and vc.get("id"):
                        out["vcenters"][str(vc["id"])] = vc
                try:
                    nsx_res = client._request("GET", "/v1/nsxt-clusters")
                    for n in (nsx_res.get("elements") if isinstance(nsx_res, dict) else nsx_res) or []:
                        if isinstance(n, dict) and n.get("id"):
                            out["nsx"][str(n["id"])] = n
                except VcfInstallerApiError:
                    pass
                try:
                    out["edges"] = client.list_edge_clusters()
                except VcfInstallerApiError:
                    pass
                try:
                    out["hosts"] = client.list_hosts()
                except VcfInstallerApiError:
                    pass
                try:
                    sm_res = client._request("GET", "/v1/sddc-managers")
                    out["managers"] = (sm_res.get("elements") if isinstance(sm_res, dict) else sm_res) or []
                except VcfInstallerApiError:
                    pass
                out["reachable"] = True
        except VcfInstallerApiError as exc:
            out["note"] = f"SDDC Manager unreachable ({exc}) — using saved inventory cache."
        return out

    def _query_wld_vc() -> dict[str, Any]:
        out: dict[str, Any] = {"wcp": "", "sups": [], "ns": [], "vms": [], "ds": [], "vc_host": None, "maint": {}, "up": False}
        if not (wld_vc_cfg and wld_vc_cfg.host and wld_vc_cfg.password):
            return out
        if _tcp_probe(wld_vc_cfg.host, 443, timeout=1.0)[0] != "running":
            return out
        out["up"] = True
        try:
            with VCenterClient(wld_vc_cfg) as vc_client:
                out["wcp"] = vc_client.get_vmon_service_state("wcp")
                out["sups"] = vc_client.list_supervisors()
                out["ns"] = vc_client.list_namespaces()
                try:
                    out["vms"] = vc_client.list_vms()
                except VCenterApiError:
                    pass
                try:
                    out["ds"] = vc_client.list_datastores()
                except VCenterApiError:
                    pass
                try:
                    wld_host_short = wld_vc_cfg.host.split(".")[0].strip()
                    out["vc_host"] = vc_client.find_host_for_vm_names({wld_vc_cfg.host, wld_host_short})
                except VCenterApiError:
                    pass
                try:
                    out["maint"] = vc_client.get_hosts_maintenance_state()
                except VCenterApiError:
                    pass
        except VCenterApiError:
            pass
        return out

    def _query_mgmt_vc() -> dict[str, Any]:
        out: dict[str, Any] = {"vms": [], "ds": [], "vc_host": None, "maint": {}}
        if not (mgmt_vc_cfg and mgmt_vc_cfg.host and mgmt_vc_cfg.password):
            return out
        if _tcp_probe(mgmt_vc_cfg.host, 443, timeout=1.0)[0] != "running":
            return out
        try:
            with VCenterClient(mgmt_vc_cfg) as mgmt_client:
                out["vms"] = mgmt_client.list_vms()
                try:
                    out["ds"] = mgmt_client.list_datastores()
                except VCenterApiError:
                    pass
                try:
                    mgmt_host_short = mgmt_vc_cfg.host.split(".")[0].strip()
                    out["vc_host"] = mgmt_client.find_host_for_vm_names({mgmt_vc_cfg.host, mgmt_host_short})
                except VCenterApiError:
                    pass
                try:
                    out["maint"] = mgmt_client.get_hosts_maintenance_state()
                except VCenterApiError:
                    pass
        except VCenterApiError:
            pass
        return out

    def _query_vks_kubectl() -> list[dict[str, Any]]:
        # Only run kubectl if Workload vCenter is online (avoids 12s timeout when VKS/Workload domain is off)
        if wld_vc_cfg and wld_vc_cfg.host and _tcp_probe(wld_vc_cfg.host, 443, timeout=1.0)[0] != "running":
            return []
        return list_vks_clusters(str(vks_cfg.get("namespace_name") or "wld01-vks-ns01"))

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_sddc = pool.submit(_query_sddc)
        f_wld = pool.submit(_query_wld_vc)
        f_mgmt = pool.submit(_query_mgmt_vc)
        f_vks = pool.submit(_query_vks_kubectl)
        sddc_res = f_sddc.result()
        wld_res = f_wld.result()
        mgmt_res = f_mgmt.result()
        live_vks_clusters = f_vks.result()

    sddc_domains = sddc_res["domains"]
    sddc_vcenters = sddc_res["vcenters"]
    sddc_nsx = sddc_res["nsx"]
    sddc_edges = sddc_res["edges"]
    sddc_hosts = sddc_res["hosts"]
    sddc_managers = sddc_res["managers"]
    sddc_reachable = sddc_res["reachable"]
    sddc_note = sddc_res["note"]

    wcp_service_state = wld_res["wcp"]
    live_vks_sups = wld_res["sups"]
    live_vks_namespaces = wld_res["ns"]
    live_vc_vms = wld_res["vms"]
    live_wld_datastores = wld_res["ds"]
    live_wld_vc_host_info = wld_res["vc_host"]
    live_hosts_maint.update(wld_res["maint"])

    live_mgmt_vc_vms = mgmt_res["vms"]
    live_mgmt_datastores = mgmt_res["ds"]
    live_mgmt_vc_host_info = mgmt_res["vc_host"]
    live_hosts_maint.update(mgmt_res["maint"])

    # Build domain shells from SDDC Manager if online, else from inventory specs
    domain_records: list[dict[str, Any]] = []
    if sddc_domains:
        for d in sddc_domains:
            if not isinstance(d, dict):
                continue
            dtype = str(d.get("type") or "VI").strip().upper()
            norm_type = "MANAGEMENT" if dtype == "MANAGEMENT" else "WORKLOAD"
            domain_records.append(
                {
                    "id": str(d.get("id") or d.get("name") or ""),
                    "name": str(d.get("name") or d.get("id") or "domain"),
                    "type": norm_type,
                    "sddc_status": str(d.get("status") or "").upper(),
                    "raw": d,
                    "source": "SDDC Manager + Inventory",
                }
            )
    else:
        wld_spec = load_vcf_wld_spec(inventory) or {}
        if wld_spec.get("domainName"):
            domain_records.append(
                {
                    "id": str(wld_spec["domainName"]),
                    "name": str(wld_spec["domainName"]),
                    "type": "WORKLOAD",
                    "sddc_status": "",
                    "raw": {},
                    "source": "Inventory Cache",
                }
            )
        mgmt_spec = load_vcf_spec(inventory) or {}
        if mgmt_spec.get("sddcId") or (mgmt_spec.get("vcenterSpec") or {}).get("vcenterHostname"):
            domain_records.append(
                {
                    "id": str(mgmt_spec.get("sddcId") or "mgmt-domain"),
                    "name": str(mgmt_spec.get("sddcId") or "vcf-m01"),
                    "type": "MANAGEMENT",
                    "sddc_status": "",
                    "raw": {},
                    "source": "Inventory Cache",
                }
            )

    # Sort domains: ALL VI Workload Domains FIRST, Management Domain LAST (per VCF 9.1.x TechDocs)
    domain_records.sort(key=lambda d: (1 if d["type"] == "MANAGEMENT" else 0, d["name"].lower()))

    def _vks_vm_power_summary(prefix: str) -> tuple[int, int]:
        matched = [v for v in live_vc_vms if str(v.get("name") or "").lower().startswith(prefix.lower())]
        on_cnt = sum(1 for v in matched if str(v.get("power_state") or "").upper() == "POWERED_ON")
        return on_cnt, len(matched)

    # Prepend dedicated VKS box at the very top (Stage #1 — Shut Down FIRST) when VKS items exist
    if live_vks_clusters or live_vks_namespaces or live_vks_sups or vks_cfg.get("cluster_id"):
        domain_records.insert(
            0,
            {
                "id": "vks-supervisors",
                "name": "VKS Supervisors, Namespaces & Clusters",
                "type": "VKS",
                "sddc_status": "",
                "raw": {},
                "source": "Workload vCenter + VKS",
            },
        )

    all_probe_items: list[tuple[int, dict[str, Any]]] = []
    prepared_domains: list[dict[str, Any]] = []

    for dom_idx, dom in enumerate(domain_records):
        d_type = dom["type"]
        d_name = dom["name"]
        d_id = dom["id"]
        raw = dom.get("raw") or {}
        merged_by_key: dict[str, dict[str, Any]] = {}

        def _add_item(entry: dict[str, Any]) -> None:
            key = _dedupe_key(entry)
            if not key or key.endswith(":"):
                return
            if key in merged_by_key:
                # Merge richer IP / api_state if missing
                existing = merged_by_key[key]
                if not existing.get("ip") and entry.get("ip"):
                    existing["ip"] = entry["ip"]
                if not existing.get("api_state") and entry.get("api_state"):
                    existing["api_state"] = entry["api_state"]
                return
            merged_by_key[key] = entry

        # 1. Seed from inventory.json first (for MANAGEMENT and WORKLOAD domains)
        if d_type in ("MANAGEMENT", "WORKLOAD"):
            for inv_item in _build_domain_items_from_inventory(inventory, d_type, d_name):
                _add_item(inv_item)

        # 2. Overlay live SDDC Manager inventory for this domain
        if raw:
            # vCenters
            for vc_ref in (raw.get("vcenters") or []) if isinstance(raw.get("vcenters"), list) else []:
                vc_id = str(vc_ref.get("id") or "") if isinstance(vc_ref, dict) else ""
                vc_obj = sddc_vcenters.get(vc_id, vc_ref if isinstance(vc_ref, dict) else {})
                fq = str(vc_obj.get("fqdn") or "").strip()
                if fq:
                    _add_item(
                        {
                            "category_key": "vcenter",
                            "name": fq,
                            "fqdn": fq,
                            "ip": str(vc_obj.get("ipAddress") or "").strip(),
                            "port": 443,
                            "api_state": str(vc_obj.get("status") or dom.get("sddc_status") or "").upper(),
                        }
                    )
            # NSX Manager Cluster
            nsx_ref = raw.get("nsxtCluster") if isinstance(raw.get("nsxtCluster"), dict) else {}
            nsx_obj = sddc_nsx.get(str(nsx_ref.get("id") or ""), nsx_ref)
            nsx_nodes = nsx_obj.get("nodes") if isinstance(nsx_obj.get("nodes"), list) else []
            for n in nsx_nodes:
                if isinstance(n, dict) and (n.get("fqdn") or n.get("ipAddress")):
                    fq = str(n.get("fqdn") or n.get("ipAddress") or "").strip()
                    _add_item(
                        {
                            "category_key": "nsx_manager",
                            "name": fq,
                            "fqdn": fq,
                            "ip": str(n.get("ipAddress") or "").strip(),
                            "port": 443,
                            "api_state": str(nsx_obj.get("status") or "").upper(),
                        }
                    )
            # Edge Clusters belonging to this domain
            for ec in sddc_edges:
                if not isinstance(ec, dict):
                    continue
                ec_dom = str(ec.get("domainId") or (ec.get("domain") or {}).get("id") or "").strip()
                if ec_dom and ec_dom != d_id:
                    continue
                if not ec_dom and d_type == "MANAGEMENT":
                    continue
                for en in (ec.get("edgeNodes") or []) if isinstance(ec.get("edgeNodes"), list) else []:
                    if isinstance(en, dict) and (en.get("name") or en.get("fqdn")):
                        fq = str(en.get("fqdn") or en.get("name") or "").strip()
                        ip = str(en.get("managementIpAddress") or "").split("/")[0].strip()
                        _add_item(
                            {
                                "category_key": "nsx_edge",
                                "name": fq,
                                "fqdn": fq,
                                "ip": ip,
                                "port": 22,
                                "api_state": str(ec.get("status") or "").upper(),
                            }
                        )
            # Hosts belonging to this domain
            for h in sddc_hosts:
                if not isinstance(h, dict):
                    continue
                h_dom = str((h.get("domain") or {}).get("id") or "").strip()
                if h_dom != d_id:
                    continue
                fq = str(h.get("fqdn") or "").strip()
                if fq:
                    _add_item(
                        {
                            "category_key": "esxi_host",
                            "name": fq,
                            "fqdn": fq,
                            "ip": str(h.get("ipAddress") or "").strip(),
                            "port": 443,
                            "api_state": str(h.get("status") or "").upper(),
                        }
                    )
            # SDDC Manager (Management Domain only)
            if d_type == "MANAGEMENT":
                for sm in sddc_managers:
                    if isinstance(sm, dict) and sm.get("fqdn"):
                        _add_item(
                            {
                                "category_key": "sddc_manager",
                                "name": str(sm["fqdn"]).strip(),
                                "fqdn": str(sm["fqdn"]).strip(),
                                "ip": str(sm.get("ipAddress") or "").strip(),
                                "port": 443,
                                "api_state": str(sm.get("status") or "ACTIVE").upper(),
                            }
                        )

        # 2b. Discover VCF 9.1.x Management VMs deployed on mgmt-vcenter that aren't in VCF Installer JSON
        #     (e.g. VCF Licensing 'mgmt-license*' and VCF Services Runtime / Platform 'mgmt-vsp01-*')
        if d_type == "MANAGEMENT" and live_mgmt_vc_vms:
            sr_vm_tokens = ("-vsp", "vsp01-", "services-runtime", "services_runtime", "vcf-runtime", "vcfsr", "vsr-", "fleet-runtime")
            for vm in live_mgmt_vc_vms:
                if not isinstance(vm, dict):
                    continue
                vname = str(vm.get("name") or "").strip()
                vlow = vname.lower()
                if not vname:
                    continue
                pwr = str(vm.get("power_state") or "POWERED_OFF").upper()
                api_st = "ACTIVE" if pwr == "POWERED_ON" else "POWERED_OFF"
                if any(tok in vlow for tok in sr_vm_tokens):
                    _add_item(
                        {
                            "category_key": "vcf_services_runtime",
                            "name": vname,
                            "fqdn": vname,
                            "ip": "",
                            "port": 443,
                            "api_state": api_st,
                            "skip_tcp_probe": True,
                        }
                    )
                elif "license" in vlow and ("mgmt" in vlow or "vcf" in vlow):
                    _add_item(
                        {
                            "category_key": "vcf_license",
                            "name": vname,
                            "fqdn": vname,
                            "ip": "",
                            "port": 443,
                            "api_state": api_st,
                            "skip_tcp_probe": True,
                        }
                    )

        # 3. For the dedicated VKS box, attach VKS Workload Clusters, vSphere Namespaces, & VKS Supervisors
        if d_type == "VKS":
            for vc_cl in live_vks_clusters:
                cname = str(vc_cl.get("name") or "")
                ph = str(vc_cl.get("phase") or "Pending")
                ep = str(vc_cl.get("endpoint") or "").strip()
                on_cnt, tot_cnt = _vks_vm_power_summary(f"{cname}-") if cname else (0, 0)
                if tot_cnt > 0 and on_cnt == 0:
                    api_st = "POWERED_OFF"
                    skip_tcp = True
                else:
                    api_st = "ACTIVE" if (ph == "Provisioned" and vc_cl.get("control_plane_ready")) else ph.upper()
                    skip_tcp = not bool(ep)
                _add_item(
                    {
                        "category_key": "vks_cluster",
                        "name": f"{cname} ({vc_cl.get('namespace')})" + (f" [{on_cnt}/{tot_cnt} VMs On]" if tot_cnt else ""),
                        "fqdn": ep or cname,
                        "ip": ep,
                        "port": 6443,
                        "api_state": api_st,
                        "skip_tcp_probe": skip_tcp,
                    }
                )
            sup_on, sup_tot = _vks_vm_power_summary("SupervisorControlPlaneVM")
            for ns in live_vks_namespaces:
                if not isinstance(ns, dict) or not ns.get("namespace"):
                    continue
                ns_name = str(ns["namespace"]).strip()
                ns_st = "POWERED_OFF" if (sup_tot > 0 and sup_on == 0) else str(ns.get("config_status") or "RUNNING").upper()
                _add_item(
                    {
                        "category_key": "vks_namespace",
                        "name": ns_name,
                        "fqdn": ns_name,
                        "ip": "",
                        "port": 443,
                        "api_state": ns_st,
                        "skip_tcp_probe": True,
                    }
                )
            for sup in live_vks_sups:
                ep = str(sup.get("api_server_cluster_endpoint") or sup.get("control_plane_api_endpoint") or "").split(",")[0].strip()
                sname = str(sup.get("name") or sup.get("supervisor") or "VKS Supervisor")
                if sup_tot > 0 and sup_on == 0:
                    st = "POWERED_OFF"
                    skip_tcp = True
                else:
                    st = str(sup.get("config_status") or sup.get("status") or "").upper()
                    skip_tcp = not bool(ep)
                _add_item(
                    {
                        "category_key": "vks_supervisor",
                        "name": sname + (f" [{sup_on}/{sup_tot} CP VMs On]" if sup_tot else ""),
                        "fqdn": ep or sname,
                        "ip": ep,
                        "port": 443,
                        "api_state": st,
                        "skip_tcp_probe": skip_tcp,
                    }
                )

        rank_map = VKS_RANK if d_type == "VKS" else (MGMT_RANK if d_type == "MANAGEMENT" else WLD_RANK)
        raw_items = list(merged_by_key.values())
        non_host_items = [it for it in raw_items if str(it.get("category_key") or "") != "esxi_host"]
        host_items = [it for it in raw_items if str(it.get("category_key") or "") == "esxi_host"]
        non_host_items.sort(
            key=lambda it: (
                rank_map.get(str(it.get("category_key") or ""), (999, ""))[0],
                _natural_sort_key(str(it.get("name") or "")),
            )
        )
        # Sort ESXi hosts in DESCENDING DNS order (highest-order shuts down first, lowest-order anchor host shuts down LAST)
        host_items.sort(key=lambda it: _natural_sort_key(str(it.get("fqdn") or it.get("name") or "")), reverse=True)
        raw_items = non_host_items + host_items

        enriched_items: list[dict[str, Any]] = []
        for idx, it in enumerate(raw_items, start=1):
            ck = str(it.get("category_key") or "")
            rank_num, note = rank_map.get(ck, (999, ""))
            hosted_flag = is_vmsp_hosted_service(it)
            cat_label = str(it.get("category_label") or "").strip() or CATEGORY_LABELS.get(ck, ck)
            enriched = {
                **it,
                "order": idx,
                "rank": rank_num,
                "category": cat_label,
                "shutdown_note": note,
                "runtime_hosted": hosted_flag,
                "monitor_only": hosted_flag,
            }
            enriched_items.append(enriched)
            all_probe_items.append((dom_idx, enriched))

        prepared_domains.append(
            {
                "id": d_id,
                "name": d_name,
                "type": d_type,
                "shutdown_priority": dom_idx + 1,
                "source": dom["source"],
                "items": [],
            }
        )

    # Probe all items concurrently so the whole fleet refreshes in ~2 seconds
    if all_probe_items:
        max_workers = max(1, min(len(all_probe_items), 20))
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            probed_results = list(pool.map(lambda pair: (pair[0], _probe_item(pair[1])), all_probe_items))
        for dom_idx, probed in probed_results:
            prepared_domains[dom_idx]["items"].append(probed)

    prog_data = _load_shutdown_progress(progress_path)
    active_stages = prog_data.get("active_stages") if isinstance(prog_data.get("active_stages"), dict) else {}
    cached_vc_hosts = prog_data.get("vcenter_esxi_hosts") if isinstance(prog_data.get("vcenter_esxi_hosts"), dict) else {}
    host_steps_all = prog_data.get("host_steps") if isinstance(prog_data.get("host_steps"), dict) else {}
    prog_dirty = False

    # Overlay authoritative vCenter VM power_state onto non-ESXi domain appliances when reachable
    all_live_vms = [v for v in (live_vc_vms + live_mgmt_vc_vms) if isinstance(v, dict)]
    if all_live_vms:
        for dom in prepared_domains:
            if dom["type"] == "VKS":
                continue
            dom_shutting_down = bool(
                active_stages.get(dom["name"])
                or active_stages.get(f"{dom['name']}:nsx")
                or active_stages.get(f"{dom['name']}:vc")
            )
            for it in dom["items"]:
                if it.get("category_key") == "esxi_host" or is_vmsp_hosted_service(it):
                    continue
                matched_vm = _match_vm_for_item(all_live_vms, it)
                if not matched_vm:
                    continue
                vm_pwr = str(matched_vm.get("power_state") or "").upper()
                if vm_pwr == "POWERED_OFF":
                    it["status"] = "not_running"
                    it["status_label"] = "Not Running"
                    it["detail"] = f"vCenter VM '{matched_vm.get('name', '')}': POWERED_OFF"
                elif vm_pwr == "POWERED_ON" and it.get("status") == "not_running":
                    if dom_shutting_down:
                        # Service port closed while VM guest OS is still powering down
                        it["status"] = "shutting_down"
                        it["status_label"] = "Shutting Down"
                        it["detail"] = f"Port closed · vCenter VM '{matched_vm.get('name', '')}' still POWERED_ON (shutting down)"
                    else:
                        # VM is powered on (e.g. during Startup) while service port is still coming up
                        it["status"] = "shutting_down"
                        it["status_label"] = "Booting"
                        it["detail"] = f"Port closed · vCenter VM '{matched_vm.get('name', '')}' POWERED_ON (booting / service starting)"

    # Overlay live ESXi Maintenance Mode status onto ESXi host items
    if live_hosts_maint:
        for dom in prepared_domains:
            if dom["type"] == "VKS":
                continue
            for it in dom["items"]:
                if it.get("category_key") != "esxi_host":
                    continue
                h_fq = str(it.get("fqdn") or it.get("name") or "").strip().lower()
                h_sh = h_fq.split(".")[0] if h_fq else ""
                in_maint = live_hosts_maint.get(h_fq) if h_fq in live_hosts_maint else live_hosts_maint.get(h_sh)
                if in_maint:
                    it["in_maintenance_mode"] = True
                    if it.get("status") == "running":
                        it["status"] = "maintenance"
                        it["status_label"] = "Maintenance Mode"
                        it["detail"] = f"In Maintenance Mode · {it.get('detail') or 'ESXi online'}"
                elif in_maint is False:
                    it["in_maintenance_mode"] = False

    def _match_esxi_item(dom_items: list[dict[str, Any]], host_name: str) -> dict[str, Any] | None:
        hn = str(host_name or "").strip().lower()
        if not hn:
            return None
        hs = hn.split(".")[0]
        for item in dom_items:
            if str(item.get("category_key") or "") != "esxi_host":
                continue
            cands = {
                v
                for v in (
                    str(item.get("fqdn") or "").strip().lower(),
                    str(item.get("name") or "").strip().lower(),
                    str(item.get("ip") or "").strip().lower(),
                )
                if v
            }
            cands |= {c.split(".")[0] for c in list(cands) if c and not c[0].isdigit()}
            if hn in cands or hs in cands:
                return item
        return None

    for dom in prepared_domains:
        dom["items"].sort(key=lambda x: int(x.get("order") or 0))

        # Resolve which ESXi host (if any inside this domain) hosts this domain's vCenter Server
        live_vc_host_info = (
            live_mgmt_vc_host_info
            if dom["type"] == "MANAGEMENT"
            else (live_wld_vc_host_info if dom["type"] == "WORKLOAD" else None)
        )
        vc_esxi_host: dict[str, Any] | None = None
        if live_vc_host_info and live_vc_host_info.get("host_name"):
            matched_host = _match_esxi_item(dom["items"], str(live_vc_host_info["host_name"]))
            if matched_host:
                vc_esxi_host = {
                    "name": str(matched_host.get("name") or live_vc_host_info["host_name"]),
                    "fqdn": str(matched_host.get("fqdn") or live_vc_host_info["host_name"]),
                    "ip": str(matched_host.get("ip") or ""),
                    "host_moref": str(live_vc_host_info.get("host_moref") or ""),
                    "vm_name": str(live_vc_host_info.get("vm_name") or ""),
                    "live": True,
                }
                if cached_vc_hosts.get(dom["name"]) != vc_esxi_host:
                    cached_vc_hosts[dom["name"]] = vc_esxi_host
                    prog_dirty = True
        elif dom["name"] in cached_vc_hosts and isinstance(cached_vc_hosts[dom["name"]], dict):
            vc_esxi_host = {**cached_vc_hosts[dom["name"]], "live": False}

        self_hosted_vc = bool(dom["type"] == "MANAGEMENT" or vc_esxi_host is not None)
        dom["self_hosted_vcenter"] = self_hosted_vc
        dom["vcenter_esxi_host"] = vc_esxi_host

        # Identify the lowest-order ESXi host by DNS name (Anchor / Last Host where all VMs are consolidated)
        esxi_items = [it for it in dom["items"] if str(it.get("category_key") or "") == "esxi_host"]
        esxi_asc = sorted(esxi_items, key=lambda it: _natural_sort_key(str(it.get("fqdn") or it.get("name") or "")))
        anchor_item = esxi_asc[0] if esxi_asc else None
        anchor_host_obj = (
            {
                "name": str(anchor_item.get("name") or ""),
                "fqdn": str(anchor_item.get("fqdn") or anchor_item.get("name") or ""),
                "ip": str(anchor_item.get("ip") or ""),
            }
            if anchor_item
            else None
        )
        dom["anchor_esxi_host"] = anchor_host_obj
        dom["host_shutdown_order"] = [str(it.get("fqdn") or it.get("name") or "") for it in reversed(esxi_asc)]
        if anchor_item:
            anchor_item["is_anchor_host"] = True
            anchor_item["shutdown_note"] = (
                "Lowest-order ESXi host (Anchor / Last Host) — migrate all VMs here (Step B0), keep out of Maint. Mode "
                "until vCenter is shut down (Step B2), then enter Maint. Mode (Step B3) and shut down LAST."
            )
        if vc_esxi_host:
            matched_host = _match_esxi_item(dom["items"], str(vc_esxi_host.get("fqdn") or vc_esxi_host.get("name") or ""))
            if matched_host:
                matched_host["hosts_vcenter"] = True
                matched_host["vcenter_vm_name"] = str(vc_esxi_host.get("vm_name") or "")
                if not matched_host.get("is_anchor_host"):
                    matched_host["shutdown_note"] = (
                        f"Currently hosts {vc_esxi_host.get('vm_name') or 'vCenter'} — Step B0 will migrate it to "
                        f"{anchor_host_obj['fqdn'] if anchor_host_obj else 'the lowest-order host'} before Maintenance Mode."
                    )

        counts = {
            "running": 0,
            "maintenance": 0,
            "shutting_down": 0,
            "pending_host_shutdown": 0,
            "not_running": 0,
            "error": 0,
            "total": len(dom["items"]),
        }
        stage_key = "VKS" if dom["type"] == "VKS" else str(dom["name"])
        was_active = stage_key in active_stages

        # For VKS: when 'wcp' is STOPPED (or VKS shutdown was triggered and workload clusters are off),
        # EAM-locked Supervisor CP VMs & their Namespaces remain up until ESXi Host Shutdown.
        if dom["type"] == "VKS":
            vks_clusters_running = any(
                it.get("category_key") == "vks_cluster" and it.get("status") == "running"
                for it in dom["items"]
            )
            wcp_stopped = wcp_service_state == "STOPPED"
            if wcp_stopped or (was_active and not vks_clusters_running):
                for it in dom["items"]:
                    if it.get("category_key") in ("vks_supervisor", "vks_namespace") and it.get("status") != "not_running":
                        it["status"] = "pending_host_shutdown"
                        it["status_label"] = "Pending Host Shutdown"
                        it["detail"] = (
                            f"wcp={wcp_service_state or 'STOPPED'} · EAM-locked in vCenter; shuts down via ESXi Host Client before host power-off."
                        )

        for it in dom["items"]:
            st = str(it.get("status") or "error")
            if st in counts:
                counts[st] += 1

        nsx_cats = {"nsx_edge", "nsx_manager"}
        has_non_nsx_apps = any(
            it.get("category_key") not in ("esxi_host", "vcenter", "nsx_edge", "nsx_manager")
            for it in dom["items"]
        )
        nsx_stage_key = f"{dom['name']}:nsx"
        vc_stage_key = f"{dom['name']}:vcenter"
        hosts_stage_key = f"{dom['name']}:hosts"
        nsx_active = nsx_stage_key in active_stages
        vc_active = vc_stage_key in active_stages
        hosts_active = hosts_stage_key in active_stages

        if dom["type"] == "VKS":
            relevant_running = counts["running"]
        elif has_non_nsx_apps:
            # Management domain Step 1 shuts down non-NSX, non-vCenter appliances only
            relevant_running = sum(
                1 for it in dom["items"]
                if it.get("category_key") not in ("esxi_host", "vcenter", "nsx_edge", "nsx_manager")
                and it.get("status") == "running"
            )
        else:
            # Workload domain Step 1 shuts down NSX appliances, keeping vCenter online until Step B2
            relevant_running = sum(
                1 for it in dom["items"]
                if it.get("category_key") not in ("esxi_host", "vcenter") and it.get("status") == "running"
            )

        nsx_running = sum(1 for it in dom["items"] if it.get("category_key") in nsx_cats and it.get("status") == "running")
        vc_running = sum(1 for it in dom["items"] if it.get("category_key") == "vcenter" and it.get("status") == "running")
        hosts_running = sum(1 for it in dom["items"] if it.get("category_key") == "esxi_host" and it.get("status") in ("running", "maintenance"))

        partial_vks_shutdown = dom["type"] == "VKS" and counts["running"] > 0 and counts["not_running"] > 0
        is_shutting_down = (was_active and relevant_running > 0) or partial_vks_shutdown
        is_nsx_shutting_down = nsx_active and nsx_running > 0
        is_vc_shutting_down = vc_active and vc_running > 0
        is_hosts_shutting_down = hosts_active and hosts_running > 0

        if was_active and relevant_running == 0:
            active_stages.pop(stage_key, None)
            prog_dirty = True
        if nsx_active and nsx_running == 0:
            active_stages.pop(nsx_stage_key, None)
            prog_dirty = True
        if vc_active and vc_running == 0:
            active_stages.pop(vc_stage_key, None)
            prog_dirty = True
        if hosts_active and hosts_running == 0:
            active_stages.pop(hosts_stage_key, None)
            prog_dirty = True

        dom["shutting_down"] = is_shutting_down
        dom["nsx_shutting_down"] = is_nsx_shutting_down
        dom["vcenter_shutting_down"] = is_vc_shutting_down
        dom["hosts_shutting_down"] = is_hosts_shutting_down

        for it in dom["items"]:
            prev_st = str(it.get("status") or "")
            if prev_st not in ("running", "maintenance"):
                continue
            ck = str(it.get("category_key") or "")
            mark_amber = False
            if dom["type"] == "VKS" and is_shutting_down and prev_st == "running":
                mark_amber = True
            elif dom["type"] != "VKS":
                if prev_st == "running" and is_shutting_down and ck not in ("esxi_host", "vcenter") and (not has_non_nsx_apps or ck not in nsx_cats):
                    mark_amber = True
                elif prev_st == "running" and is_nsx_shutting_down and ck in nsx_cats:
                    mark_amber = True
                elif prev_st == "running" and is_vc_shutting_down and ck == "vcenter":
                    mark_amber = True
                elif is_hosts_shutting_down and ck == "esxi_host":
                    mark_amber = True
            if mark_amber:
                it["status"] = "shutting_down"
                it["status_label"] = "Shutting Down"
                if prev_st in counts and counts[prev_st] > 0:
                    counts[prev_st] -= 1
                counts["shutting_down"] += 1
        dom["summary"] = counts

    if prog_dirty:
        prog_data["active_stages"] = active_stages
        prog_data["vcenter_esxi_hosts"] = cached_vc_hosts
        _save_shutdown_progress(progress_path, prog_data)

    # Identify any non-VCF / unmanaged VMs on Workload & Management vCenters not already tracked in VCF domains
    known_vcf_items: list[dict[str, Any]] = []
    for dom in prepared_domains:
        known_vcf_items.extend(dom.get("items") or [])
    vks_cl_prefix = f"{str(vks_cfg.get('vks_cluster_name') or 'vks-cl01').strip().lower()}-"

    def _is_known_vcf_or_system_vm(vm_obj: dict[str, Any]) -> bool:
        vname = str(vm_obj.get("name") or "").strip().lower()
        if not vname:
            return True
        if (
            vname.startswith("vcls-")
            or "supervisorcontrolplanevm" in vname
            or vname.startswith(vks_cl_prefix)
            or vname.startswith("cci-ns-controller-manager-")
        ):
            return True
        for item in known_vcf_items:
            if _match_vm_for_item([vm_obj], item) is not None:
                return True
        return False

    def _build_other_vm_rows(vms: list[dict[str, Any]], vc_host: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for vm in vms:
            if not isinstance(vm, dict) or _is_known_vcf_or_system_vm(vm):
                continue
            pwr = str(vm.get("power_state") or "POWERED_OFF").upper()
            is_on = pwr == "POWERED_ON"
            rows.append(
                {
                    "vm_id": str(vm.get("vm") or ""),
                    "name": str(vm.get("name") or vm.get("vm") or ""),
                    "vcenter_host": vc_host,
                    "power_state": pwr,
                    "status": "running" if is_on else "not_running",
                    "status_label": "Running" if is_on else "Not Running",
                    "cpu_count": int(vm.get("cpu_count") or 0),
                    "memory_mib": int(vm.get("memory_size_MiB") or 0),
                }
            )
        rows.sort(key=lambda r: (0 if r["status"] == "running" else 1, r["name"].lower()))
        return rows

    wld_vc_host = wld_vc_cfg.host if wld_vc_cfg else ""
    mgmt_vc_host = mgmt_vc_cfg.host if mgmt_vc_cfg else ""
    wld_ds_types = sorted({str(d.get("type") or "").upper() for d in live_wld_datastores if d.get("type")})
    mgmt_ds_types = sorted({str(d.get("type") or "").upper() for d in live_mgmt_datastores if d.get("type")})
    for dom in prepared_domains:
        if dom["type"] == "WORKLOAD":
            dom["other_vms"] = _build_other_vm_rows(live_vc_vms, wld_vc_host)
            dom["vcenter_host"] = wld_vc_host
            dom["storage_types"] = wld_ds_types
            dom["vsan_enabled"] = "VSAN" in wld_ds_types
        elif dom["type"] == "MANAGEMENT":
            dom["other_vms"] = _build_other_vm_rows(live_mgmt_vc_vms, mgmt_vc_host)
            dom["vcenter_host"] = mgmt_vc_host
            dom["storage_types"] = mgmt_ds_types
            dom["vsan_enabled"] = "VSAN" in mgmt_ds_types
            sr_tokens = ("-vsp", "vsp01-", "services-runtime", "services_runtime", "vcf-runtime", "vcfsr", "vsr-", "fleet-runtime")
            sr_vms = [
                {
                    "vm_id": str(v.get("vm") or ""),
                    "name": str(v.get("name") or ""),
                    "power_state": str(v.get("power_state") or "POWERED_OFF").upper(),
                }
                for v in live_mgmt_vc_vms
                if isinstance(v, dict) and any(tok in str(v.get("name") or "").lower() for tok in sr_tokens)
            ]
            dom["services_runtime"] = {
                "detected": len(sr_vms) > 0,
                "vms": sr_vms,
                "running_count": sum(1 for v in sr_vms if v["power_state"] == "POWERED_ON"),
                "kb": "KB 454795",
                "script": "/opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh",
            }
        else:
            dom["other_vms"] = []
            dom["storage_types"] = []
            dom["vsan_enabled"] = False

        # Compute live step statuses for Steps A, B0, B1, B2, B3, C
        if dom["type"] != "VKS":
            saved_steps = host_steps_all.get(dom["name"]) if isinstance(host_steps_all.get(dom["name"]), dict) else {}
            dom_esxi = [it for it in dom["items"] if it.get("category_key") == "esxi_host"]
            dom_vc = next((it for it in dom["items"] if it.get("category_key") == "vcenter"), None)
            hosts_tot = len(dom_esxi)
            hosts_off = sum(1 for h in dom_esxi if h.get("status") == "not_running")
            hosts_on = sum(1 for h in dom_esxi if h.get("status") in ("running", "maintenance", "shutting_down"))
            vc_st = str((dom_vc or {}).get("status") or "not_running")
            anchor_item_live = next((h for h in dom_esxi if h.get("is_anchor_host")), dom_esxi[-1] if dom_esxi else None)
            anchor_off = bool(anchor_item_live and anchor_item_live.get("status") == "not_running")

            def _saved(k: str) -> dict[str, Any]:
                v = saved_steps.get(k)
                return v if isinstance(v, dict) else {}

            # Step A: vSAN
            if not dom["vsan_enabled"]:
                st_a = {"status": "skipped", "label": "Skipped (Non-vSAN)", "detail": ""}
            elif _saved("vsan_shutdown").get("status") == "done":
                st_a = {"status": "done", "label": "Done", "detail": str(_saved("vsan_shutdown").get("detail") or "")}
            elif _saved("vsan_shutdown").get("status") == "error":
                st_a = {"status": "error", "label": "Error", "detail": str(_saved("vsan_shutdown").get("detail") or "")}
            else:
                st_a = {"status": "pending", "label": "Pending", "detail": ""}

            # Step B0: Migrate VMs to Lowest Host
            b0_saved = _saved("migrate_to_lowest_host")
            if b0_saved.get("status") == "done":
                st_b0 = {"status": "done", "label": "Done", "detail": str(b0_saved.get("detail") or "")}
            elif b0_saved.get("status") == "error":
                st_b0 = {"status": "error", "label": "Error", "detail": str(b0_saved.get("detail") or "")}
            elif vc_st == "not_running":
                st_b0 = {"status": "skipped", "label": "vCenter Offline", "detail": ""}
            else:
                st_b0 = {"status": "pending", "label": "Pending", "detail": ""}

            # Step B1: Maintenance Mode (Other Hosts)
            b1_saved = _saved("maintenance_mode")
            other_esxi = [h for h in dom_esxi if not h.get("is_anchor_host")]
            other_in_maint = sum(1 for h in other_esxi if h.get("in_maintenance_mode") or h.get("status") == "not_running")
            if hosts_tot > 0 and hosts_on == 0:
                st_b1 = {"status": "done", "label": "Done", "detail": "All hosts powered off"}
            elif other_esxi and other_in_maint == len(other_esxi):
                st_b1 = {"status": "done", "label": f"Done ({other_in_maint}/{len(other_esxi)} in Maint.)", "detail": ""}
            elif other_in_maint > 0:
                st_b1 = {"status": "in_progress", "label": f"In Maint. ({other_in_maint}/{len(other_esxi)})", "detail": ""}
            elif b1_saved.get("status") == "done":
                st_b1 = {"status": "in_progress", "label": "Entering Maint...", "detail": str(b1_saved.get("detail") or "")}
            elif b1_saved.get("status") == "error":
                st_b1 = {"status": "error", "label": "Error", "detail": str(b1_saved.get("detail") or "")}
            else:
                st_b1 = {"status": "pending", "label": "Pending", "detail": ""}

            # Step B2: Shut Down vCenter
            if vc_st == "not_running":
                st_b2 = {"status": "done", "label": "Done (Off)", "detail": ""}
            elif vc_st == "shutting_down" or dom.get("vcenter_shutting_down"):
                st_b2 = {"status": "in_progress", "label": "Shutting Down...", "detail": ""}
            elif _saved("shutdown_vcenter").get("status") == "error":
                st_b2 = {"status": "error", "label": "Error", "detail": str(_saved("shutdown_vcenter").get("detail") or "")}
            else:
                st_b2 = {"status": "pending", "label": "Pending", "detail": ""}

            # Step B3: Maintenance Mode (Last Host)
            b3_saved = _saved("maintenance_mode_last_host")
            if anchor_off or (hosts_tot > 0 and hosts_on == 0):
                st_b3 = {"status": "done", "label": "Done", "detail": "Host powered off"}
            elif b3_saved.get("status") == "done":
                st_b3 = {"status": "done", "label": "Done", "detail": str(b3_saved.get("detail") or "")}
            elif b3_saved.get("status") == "error":
                st_b3 = {"status": "error", "label": "Error", "detail": str(b3_saved.get("detail") or "")}
            elif dom.get("self_hosted_vcenter") and vc_st in ("running", "shutting_down"):
                st_b3 = {"status": "pending", "label": "Waiting for B2", "detail": ""}
            else:
                st_b3 = {"status": "pending", "label": "Pending", "detail": ""}

            # Step C: Power Off Hosts (Highest -> Lowest)
            c_saved = _saved("shutdown_hosts")
            if hosts_tot > 0 and hosts_on == 0:
                st_c = {"status": "done", "label": f"Done ({hosts_off}/{hosts_tot} Off)", "detail": ""}
            elif dom.get("hosts_shutting_down") or (hosts_off > 0 and hosts_on > 0):
                st_c = {"status": "in_progress", "label": f"Shutting Down ({hosts_off}/{hosts_tot} Off)", "detail": ""}
            elif c_saved.get("status") == "error":
                st_c = {"status": "error", "label": "Error", "detail": str(c_saved.get("detail") or "")}
            else:
                st_c = {"status": "pending", "label": "Pending", "detail": ""}

            dom["step_statuses"] = {
                "vsan_shutdown": st_a,
                "migrate_to_lowest_host": st_b0,
                "maintenance_mode": st_b1,
                "shutdown_vcenter": st_b2,
                "maintenance_mode_last_host": st_b3,
                "shutdown_hosts": st_c,
            }

    return {
        "ok": True,
        "sddc_reachable": sddc_reachable,
        "sddc_note": sddc_note,
        "any_shutting_down": any(
            bool(d.get("shutting_down") or d.get("nsx_shutting_down") or d.get("vcenter_shutting_down") or d.get("hosts_shutting_down"))
            for d in prepared_domains
        ),
        "reference": "Broadcom VCF 9.1.x TechDocs — Shut Down VI Workload Domains First, Management Domain Last",
        "domains": prepared_domains,
    }


def collect_vcf_shutdown_state_from_catalog(
    catalog: dict[str, Any],
    resolve_vc_config_fn: Callable[[str, str, str], VCenterConfig | None],
    progress_path: Path | None = None,
) -> dict[str, Any]:
    """Build live VCF 9.1.x Shutdown state generically from standalone `vcf-catalog.json`.

    Works with ANY number of Management Domains, ANY number of VI Workload Domains (linked via
    parent_mgmt_domain), and ANY VKS Supervisors/Namespaces/Clusters — with zero dependency on
    legacy inventory.json or hardcoded lab names.
    """
    raw_domains = [d for d in (catalog.get("domains") or []) if isinstance(d, dict)]
    raw_items = [it for it in (catalog.get("items") or []) if isinstance(it, dict)]

    if not raw_domains and not raw_items:
        return {
            "ok": True,
            "catalog_empty": True,
            "sddc_reachable": False,
            "sddc_note": "No VCF domains or systems in catalog yet. Import an Installer JSON or add vCenters on the Import & Classify tab.",
            "any_shutting_down": False,
            "reference": "Broadcom VCF 9.1.x TechDocs — Shut Down VKS First, VI Workload Domains Second, Management Domains Last",
            "domains": [],
            "host_readiness": {"mgmt_hosts": [], "wld_hosts": [], "vcenters": []},
        }

    # Index domain records by lowercase id/name
    dom_by_key: dict[str, dict[str, Any]] = {}
    mgmt_doms_meta: list[dict[str, Any]] = []
    wld_doms_meta: list[dict[str, Any]] = []
    for d in raw_domains:
        did = str(d.get("id") or d.get("name") or "").strip().lower()
        dname = str(d.get("name") or did).strip()
        dtype = str(d.get("type") or "WORKLOAD").strip().upper()
        if not dname:
            continue
        rec = {
            "id": did or dname.lower(),
            "name": dname,
            "type": "MANAGEMENT" if dtype == "MANAGEMENT" else "WORKLOAD",
            "parent_mgmt_domain": str(d.get("parent_mgmt_domain") or "").strip().lower(),
            "vcenter_host": str(d.get("vcenter_host") or "").strip(),
        }
        dom_by_key[rec["id"]] = rec
        dom_by_key[dname.lower()] = rec
        if rec["type"] == "MANAGEMENT":
            mgmt_doms_meta.append(rec)
        else:
            wld_doms_meta.append(rec)

    mgmt_doms_meta.sort(key=lambda d: _natural_sort_key(d["name"]))
    wld_doms_meta.sort(key=lambda d: (_natural_sort_key(d.get("parent_mgmt_domain") or ""), _natural_sort_key(d["name"])))

    # 1. Query every unique vCenter in the catalog concurrently (fast 1.0s TCP pre-check)
    vc_targets: dict[str, tuple[str, str]] = {}  # vc_host_low -> (d_type, d_name)
    for d in mgmt_doms_meta + wld_doms_meta:
        vh = str(d.get("vcenter_host") or "").strip()
        if vh and vh.lower() not in vc_targets:
            vc_targets[vh.lower()] = (d["type"], d["name"])
    for it in raw_items:
        if str(it.get("system_type") or "") == "vcenter":
            vh = str(it.get("fqdn") or it.get("ip_address") or it.get("hostname") or "").strip()
            if vh and vh.lower() not in vc_targets:
                vc_targets[vh.lower()] = (str(it.get("domain_type") or "WORKLOAD").upper(), str(it.get("domain_name") or ""))

    def _query_one_vc(vc_host: str, d_type: str, d_name: str) -> tuple[str, dict[str, Any]]:
        out: dict[str, Any] = {"host": vc_host, "up": False, "vms": [], "ds": [], "maint": {}, "vc_host": None, "sups": [], "ns": []}
        cfg = resolve_vc_config_fn(vc_host, d_type, d_name)
        if not (cfg and cfg.host and cfg.password):
            return vc_host.lower(), out
        if _tcp_probe(cfg.host, 443, timeout=1.0)[0] != "running":
            return vc_host.lower(), out
        out["up"] = True
        try:
            with VCenterClient(cfg) as client:
                try:
                    out["vms"] = client.list_vms()
                except VCenterApiError:
                    pass
                try:
                    out["ds"] = client.list_datastores()
                except VCenterApiError:
                    pass
                try:
                    out["maint"] = client.get_hosts_maintenance_state()
                except VCenterApiError:
                    pass
                try:
                    vc_short = cfg.host.split(".")[0].strip()
                    out["vc_host"] = client.find_host_for_vm_names({cfg.host, vc_short})
                except VCenterApiError:
                    pass
                if d_type != "MANAGEMENT":
                    try:
                        out["sups"] = client.list_supervisors()
                    except VCenterApiError:
                        pass
                    try:
                        out["ns"] = client.list_namespaces()
                    except VCenterApiError:
                        pass
        except VCenterApiError:
            pass
        return vc_host.lower(), out

    vc_live: dict[str, dict[str, Any]] = {}
    if vc_targets:
        with ThreadPoolExecutor(max_workers=min(len(vc_targets), 8)) as pool:
            futs = [pool.submit(_query_one_vc, vh, dt, dn) for vh, (dt, dn) in vc_targets.items()]
            for f in futs:
                k, v = f.result()
                vc_live[k] = v

    all_live_vms: list[dict[str, Any]] = []
    live_hosts_maint: dict[str, bool] = {}
    for vdata in vc_live.values():
        all_live_vms.extend([v for v in (vdata.get("vms") or []) if isinstance(v, dict)])
        for hk, hv in (vdata.get("maint") or {}).items():
            live_hosts_maint[str(hk).lower()] = bool(hv)

    # 2. Group catalog items into VKS box(es), Workload Domains, and Management Domains
    sys_to_cat = {
        "vks_cluster_vm": "vks_cluster",
        "vks_supervisor_vm": "vks_supervisor",
    }

    def _catalog_item_to_probe_entry(it: dict[str, Any], rank_map: dict[str, tuple[int, str]]) -> dict[str, Any]:
        raw_st = str(it.get("system_type") or "other_vm").strip().lower()
        ck = sys_to_cat.get(raw_st, raw_st)
        rank_num, note = rank_map.get(ck, (50, ""))
        hosted = is_vmsp_hosted_service({"category_key": ck, "runtime_hosted": it.get("monitor_only")})
        skip_tcp = ck in ("vcf_services_runtime", "vks_namespace", "vks_cluster", "vcf_license") or raw_st in ("vks_supervisor_vm", "vks_cluster_vm")
        if ck == "nsx_edge":
            port = 22
        elif ck == "vks_supervisor" and raw_st == "vks_supervisor":
            port = 443
            skip_tcp = not bool(str(it.get("ip_address") or "").strip())
        else:
            port = 443
        cat_label = str(it.get("system_type_label") or "").strip() or CATEGORY_LABELS.get(ck, ck)
        return {
            "category_key": ck,
            "catalog_system_type": raw_st,
            "name": str(it.get("hostname") or it.get("fqdn") or "").strip(),
            "fqdn": str(it.get("fqdn") or it.get("hostname") or "").strip(),
            "ip": str(it.get("ip_address") or "").strip(),
            "port": port,
            "skip_tcp_probe": skip_tcp,
            "api_state": "ACTIVE" if it.get("live_status") == "online" else ("POWERED_OFF" if it.get("live_status") == "offline" else ""),
            "rank": rank_num,
            "category": cat_label,
            "shutdown_note": note,
            "runtime_hosted": hosted,
            "monitor_only": hosted,
            "vm_id": str(it.get("vm_id") or "").strip(),
            "vcenter_host": str(it.get("vcenter_host") or "").strip(),
            "power_on_method": str(it.get("power_on_method") or "").strip().lower(),
            "mac_address": str(it.get("mac_address") or "").strip(),
            "bmc_host": str(it.get("bmc_host") or "").strip(),
            "bmc_username": str(it.get("bmc_username") or "").strip(),
            "power_on_cmd": str(it.get("power_on_cmd") or "").strip(),
        }

    # Build ordered list of domain buckets: VKS FIRST -> Workload Domains SECOND -> Management Domains LAST
    domain_buckets: list[dict[str, Any]] = []
    vks_items_all = [it for it in raw_items if str(it.get("domain_type") or "").upper() == "VKS"]
    if vks_items_all:
        domain_buckets.append(
            {
                "id": "vks-supervisors",
                "name": "VKS Supervisors, Namespaces & Clusters",
                "type": "VKS",
                "source": "Catalog · VKS (Shut Down First / Start Last)",
                "vcenter_host": str(vks_items_all[0].get("vcenter_host") or ""),
                "parent_mgmt_domain": "",
                "raw_items": vks_items_all,
            }
        )

    for d in wld_doms_meta:
        parent_rec = dom_by_key.get(d.get("parent_mgmt_domain") or "")
        parent_lbl = f" · Linked to Mgmt: {parent_rec['name']}" if parent_rec else ""
        dom_items = [
            it
            for it in raw_items
            if str(it.get("domain_type") or "").upper() == "WORKLOAD"
            and str(it.get("domain_name") or "").strip().lower() in (d["name"].lower(), d["id"].lower())
        ]
        domain_buckets.append(
            {
                "id": d["id"],
                "name": d["name"],
                "type": "WORKLOAD",
                "source": f"Catalog · Workload Domain{parent_lbl}",
                "vcenter_host": d.get("vcenter_host") or "",
                "parent_mgmt_domain": parent_rec["name"] if parent_rec else "",
                "raw_items": dom_items,
            }
        )

    for d in mgmt_doms_meta:
        dom_items = [
            it
            for it in raw_items
            if str(it.get("domain_type") or "").upper() == "MANAGEMENT"
            and str(it.get("domain_name") or "").strip().lower() in (d["name"].lower(), d["id"].lower())
        ]
        domain_buckets.append(
            {
                "id": d["id"],
                "name": d["name"],
                "type": "MANAGEMENT",
                "source": "Catalog · Management Domain",
                "vcenter_host": d.get("vcenter_host") or "",
                "parent_mgmt_domain": "",
                "raw_items": dom_items,
            }
        )

    # 3. Prepare items & probe concurrently
    prepared_domains: list[dict[str, Any]] = []
    all_probe_pairs: list[tuple[int, dict[str, Any]]] = []
    other_vms_by_dom: dict[int, list[dict[str, Any]]] = {}

    for dom_idx, b in enumerate(domain_buckets):
        d_type = b["type"]
        rank_map = VKS_RANK if d_type == "VKS" else (MGMT_RANK if d_type == "MANAGEMENT" else WLD_RANK)
        vcf_entries: list[dict[str, Any]] = []
        other_entries: list[dict[str, Any]] = []
        for it in b["raw_items"]:
            st = str(it.get("system_type") or "other_vm").strip().lower()
            if st in ("other_vm", "unknown") and d_type != "VKS":
                other_entries.append(it)
            else:
                vcf_entries.append(_catalog_item_to_probe_entry(it, rank_map))

        non_hosts = [e for e in vcf_entries if e["category_key"] not in ("esxi_host", "vsan_witness")]
        hosts = [e for e in vcf_entries if e["category_key"] == "esxi_host"]
        witnesses = [e for e in vcf_entries if e["category_key"] == "vsan_witness"]
        non_hosts.sort(key=lambda e: (e["rank"], _natural_sort_key(e["name"])))
        hosts.sort(key=lambda e: _natural_sort_key(e["fqdn"] or e["name"]), reverse=True)
        witnesses.sort(key=lambda e: _natural_sort_key(e["fqdn"] or e["name"]), reverse=True)
        ordered = non_hosts + hosts + witnesses
        for idx, e in enumerate(ordered, start=1):
            e["order"] = idx
            all_probe_pairs.append((dom_idx, e))

        other_vms_by_dom[dom_idx] = other_entries
        prepared_domains.append(
            {
                "id": b["id"],
                "name": b["name"],
                "type": d_type,
                "shutdown_priority": dom_idx + 1,
                "source": b["source"],
                "vcenter_host": b["vcenter_host"],
                "parent_mgmt_domain": b["parent_mgmt_domain"],
                "items": [],
            }
        )

    if all_probe_pairs:
        with ThreadPoolExecutor(max_workers=min(len(all_probe_pairs), 20)) as pool:
            probed = list(pool.map(lambda pair: (pair[0], _probe_item(pair[1])), all_probe_pairs))
        for dom_idx, p_item in probed:
            prepared_domains[dom_idx]["items"].append(p_item)

    prog_data = _load_shutdown_progress(progress_path)
    active_stages = prog_data.get("active_stages") if isinstance(prog_data.get("active_stages"), dict) else {}
    cached_vc_hosts = prog_data.get("vcenter_esxi_hosts") if isinstance(prog_data.get("vcenter_esxi_hosts"), dict) else {}
    host_steps_all = prog_data.get("host_steps") if isinstance(prog_data.get("host_steps"), dict) else {}
    prog_dirty = False

    # 4. Overlay live vCenter VM power states & ESXi Maintenance Mode
    for dom in prepared_domains:
        dom_shutting_down = bool(
            active_stages.get(dom["name"])
            or active_stages.get(f"{dom['name']}:nsx")
            or active_stages.get(f"{dom['name']}:vc")
        )
        for it in dom["items"]:
            ck = str(it.get("category_key") or "")
            if ck == "esxi_host":
                h_fq = str(it.get("fqdn") or it.get("name") or "").strip().lower()
                h_sh = h_fq.split(".")[0] if h_fq else ""
                in_maint = live_hosts_maint.get(h_fq) if h_fq in live_hosts_maint else live_hosts_maint.get(h_sh)
                if in_maint:
                    it["in_maintenance_mode"] = True
                    if it.get("status") == "running":
                        it["status"] = "maintenance"
                        it["status_label"] = "Maintenance Mode"
                        it["detail"] = f"In Maintenance Mode · {it.get('detail') or 'ESXi online'}"
                elif in_maint is False:
                    it["in_maintenance_mode"] = False
                continue

            if is_vmsp_hosted_service(it) or ck == "vks_namespace":
                continue

            if all_live_vms:
                matched_vm = None
                vid_hint = str(it.get("vm_id") or "").strip()
                it_vc = str(it.get("vcenter_host") or "").strip().lower()
                if vid_hint and it_vc:
                    # vm_id (e.g. 'vm-43') is only unique within its own vCenter — never match across vCenters!
                    vc_vms = (vc_live.get(it_vc) or {}).get("vms") or []
                    matched_vm = next((v for v in vc_vms if isinstance(v, dict) and str(v.get("vm") or "") == vid_hint), None)
                if not matched_vm and not it_vc:
                    matched_vm = _match_vm_for_item(all_live_vms, it)
                elif not matched_vm and it_vc and (vc_live.get(it_vc) or {}).get("up"):
                    matched_vm = _match_vm_for_item((vc_live.get(it_vc) or {}).get("vms") or [], it)
                if matched_vm:
                    vm_pwr = str(matched_vm.get("power_state") or "").upper()
                    if vm_pwr == "POWERED_OFF":
                        it["status"] = "not_running"
                        it["status_label"] = "Not Running"
                        it["detail"] = f"vCenter VM '{matched_vm.get('name', '')}': POWERED_OFF"
                    elif vm_pwr == "POWERED_ON":
                        if it.get("skip_tcp_probe"):
                            it["status"] = "running"
                            it["status_label"] = "Running"
                            it["detail"] = f"vCenter VM '{matched_vm.get('name', '')}': POWERED_ON"
                        elif it.get("status") == "not_running":
                            if dom_shutting_down:
                                it["status"] = "shutting_down"
                                it["status_label"] = "Shutting Down"
                                it["detail"] = f"Port closed · vCenter VM '{matched_vm.get('name', '')}' still POWERED_ON (shutting down)"
                            else:
                                it["status"] = "shutting_down"
                                it["status_label"] = "Booting"
                                it["detail"] = f"Port closed · vCenter VM '{matched_vm.get('name', '')}' POWERED_ON (booting / service starting)"

    # 5. Anchor ESXi host (lowest-order DNS), summaries, other_vms, services_runtime, and Steps A/B0/B1/B2/B3/C
    for dom_idx, dom in enumerate(prepared_domains):
        d_type = dom["type"]
        items = dom["items"]
        esxi_items = [it for it in items if it.get("category_key") == "esxi_host"]
        anchor_esxi = esxi_items[-1] if esxi_items else None
        if anchor_esxi:
            anchor_esxi["is_anchor_host"] = True
            dom["anchor_esxi_host"] = {
                "name": anchor_esxi.get("name", ""),
                "fqdn": anchor_esxi.get("fqdn", ""),
                "ip": anchor_esxi.get("ip", ""),
            }
        else:
            dom["anchor_esxi_host"] = None

        # Locate vCenter ESXi host placement
        vc_host_key = str(dom.get("vcenter_host") or "").strip().lower()
        vc_data = vc_live.get(vc_host_key) or {}
        live_vc_placement = vc_data.get("vc_host")
        if isinstance(live_vc_placement, dict) and live_vc_placement.get("host_name"):
            cached_vc_hosts[dom["name"]] = live_vc_placement
            prog_dirty = True
            dom["vcenter_esxi_host"] = {
                "name": live_vc_placement["host_name"],
                "fqdn": live_vc_placement["host_name"],
                "ip": "",
                "host_moref": live_vc_placement.get("host_moref", ""),
                "vm_name": live_vc_placement.get("vm_name", ""),
                "live": True,
            }
        elif isinstance(cached_vc_hosts.get(dom["name"]), dict):
            c_h = cached_vc_hosts[dom["name"]]
            dom["vcenter_esxi_host"] = {
                "name": c_h.get("host_name", ""),
                "fqdn": c_h.get("host_name", ""),
                "ip": "",
                "host_moref": c_h.get("host_moref", ""),
                "vm_name": c_h.get("vm_name", ""),
                "live": False,
            }
        else:
            dom["vcenter_esxi_host"] = None

        # Mark hosts_vcenter on matching ESXi row
        vc_h_name = str((dom.get("vcenter_esxi_host") or {}).get("fqdn") or "").strip().lower()
        if vc_h_name:
            for eh in esxi_items:
                if vc_h_name in (str(eh.get("fqdn") or "").lower(), str(eh.get("name") or "").lower()):
                    eh["hosts_vcenter"] = True

        # Storage / vSAN detection
        ds_types = sorted({str(ds.get("type") or "").upper() for ds in (vc_data.get("ds") or []) if isinstance(ds, dict) and ds.get("type")})
        dom["storage_types"] = ds_types
        dom["vsan_enabled"] = "VSAN" in ds_types

        # Other / Non-VCF VMs from catalog (with live vCenter power state)
        other_rows: list[dict[str, Any]] = []
        for o_it in other_vms_by_dom.get(dom_idx) or []:
            vid = str(o_it.get("vm_id") or "")
            vname = str(o_it.get("hostname") or o_it.get("fqdn") or vid)
            o_vc = str(o_it.get("vcenter_host") or dom.get("vcenter_host") or "").strip().lower()
            o_vc_vms = (vc_live.get(o_vc) or {}).get("vms") or [] if o_vc else all_live_vms
            matched = (
                next((v for v in o_vc_vms if isinstance(v, dict) and vid and str(v.get("vm") or "") == vid), None)
                or _match_vm_for_item(o_vc_vms, {"name": vname, "fqdn": vname})
            )
            if o_vc and not (vc_live.get(o_vc) or {}).get("up"):
                pwr = "POWERED_OFF"
            else:
                pwr = str((matched or {}).get("power_state") or ("POWERED_ON" if o_it.get("live_status") == "online" else "POWERED_OFF")).upper()
            is_on = pwr == "POWERED_ON"
            other_rows.append(
                {
                    "vm_id": str((matched or {}).get("vm") or vid),
                    "name": vname,
                    "vcenter_host": str(o_it.get("vcenter_host") or dom.get("vcenter_host") or ""),
                    "power_state": pwr,
                    "status": "running" if is_on else "not_running",
                    "status_label": "Running" if is_on else "Not Running",
                    "cpu_count": int((matched or {}).get("cpu_count") or 0),
                    "memory_mib": int((matched or {}).get("memory_size_MiB") or 0),
                }
            )
        other_rows.sort(key=lambda r: (0 if r["status"] == "running" else 1, r["name"].lower()))
        dom["other_vms"] = other_rows

        # Management Domain Services Runtime (VMSP) summary
        if d_type == "MANAGEMENT":
            sr_items = [it for it in items if it.get("category_key") == "vcf_services_runtime"]
            dom["services_runtime"] = {
                "detected": len(sr_items) > 0,
                "vms": [
                    {
                        "vm_id": str(s.get("vm_id") or ""),
                        "name": str(s.get("name") or ""),
                        "power_state": "POWERED_ON" if s.get("status") == "running" else "POWERED_OFF",
                    }
                    for s in sr_items
                ],
                "running_count": sum(1 for s in sr_items if s.get("status") == "running"),
                "kb": "KB 454795",
                "script": "/opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh",
            }

        # Summary counts
        dom["summary"] = {
            "total": len(items),
            "running": sum(1 for i in items if i.get("status") == "running"),
            "maintenance": sum(1 for i in items if i.get("status") == "maintenance"),
            "shutting_down": sum(1 for i in items if i.get("status") == "shutting_down"),
            "pending_host_shutdown": sum(1 for i in items if i.get("status") == "pending_host_shutdown"),
            "not_running": sum(1 for i in items if i.get("status") == "not_running"),
            "error": sum(1 for i in items if i.get("status") == "error"),
        }

        # Active shutdown flags
        dom["shutting_down"] = bool(active_stages.get(dom["name"]))
        dom["nsx_shutting_down"] = bool(active_stages.get(f"{dom['name']}:nsx"))
        dom["vcenter_shutting_down"] = bool(active_stages.get(f"{dom['name']}:vc"))
        dom["hosts_shutting_down"] = bool(active_stages.get(f"{dom['name']}:hosts"))

        # Steps A, B0, B1, B2, B3, C
        if d_type != "VKS":
            saved_steps = host_steps_all.get(dom["name"]) if isinstance(host_steps_all.get(dom["name"]), dict) else {}
            dom_vc = next((it for it in items if it.get("category_key") == "vcenter"), None)
            hosts_tot = len(esxi_items)
            hosts_off = sum(1 for h in esxi_items if h.get("status") == "not_running")
            hosts_on = sum(1 for h in esxi_items if h.get("status") in ("running", "maintenance", "shutting_down"))
            vc_st = str((dom_vc or {}).get("status") or "not_running")
            anchor_off = bool(anchor_esxi and anchor_esxi.get("status") == "not_running")

            def _saved(k: str) -> dict[str, Any]:
                v = saved_steps.get(k)
                return v if isinstance(v, dict) else {}

            st_a = {"status": "skipped", "label": "Skipped (Non-vSAN)", "detail": ""} if not dom["vsan_enabled"] else (
                {"status": _saved("vsan_shutdown").get("status", "pending"), "label": _saved("vsan_shutdown").get("status", "Pending").title(), "detail": str(_saved("vsan_shutdown").get("detail") or "")}
            )
            b0_s = _saved("migrate_to_lowest_host")
            st_b0 = {"status": b0_s.get("status", "pending"), "label": "Done" if b0_s.get("status") == "done" else ("Error" if b0_s.get("status") == "error" else "Pending"), "detail": str(b0_s.get("detail") or "")}

            non_anchor_esxi = [h for h in esxi_items if not h.get("is_anchor_host")]
            na_maint = sum(1 for h in non_anchor_esxi if h.get("status") in ("maintenance", "not_running"))
            b1_s = _saved("maintenance_mode")
            if non_anchor_esxi and na_maint == len(non_anchor_esxi):
                st_b1 = {"status": "done", "label": f"Done ({na_maint}/{len(non_anchor_esxi)})", "detail": str(b1_s.get("detail") or "")}
            elif b1_s.get("status") == "done":
                st_b1 = {"status": "done", "label": "Done", "detail": str(b1_s.get("detail") or "")}
            elif b1_s.get("status") == "error":
                st_b1 = {"status": "error", "label": "Error", "detail": str(b1_s.get("detail") or "")}
            else:
                st_b1 = {"status": "pending", "label": "Pending", "detail": ""}

            if vc_st == "not_running":
                st_b2 = {"status": "done", "label": "Done (Off)", "detail": ""}
            elif vc_st == "shutting_down" or dom.get("vcenter_shutting_down"):
                st_b2 = {"status": "in_progress", "label": "Shutting Down", "detail": ""}
            else:
                st_b2 = {"status": "pending", "label": "Pending", "detail": ""}

            b3_s = _saved("maintenance_mode_last_host")
            if anchor_off or (anchor_esxi and anchor_esxi.get("status") == "maintenance") or b3_s.get("status") == "done":
                st_b3 = {"status": "done", "label": "Done", "detail": str(b3_s.get("detail") or "")}
            elif b3_s.get("status") == "error":
                st_b3 = {"status": "error", "label": "Error", "detail": str(b3_s.get("detail") or "")}
            else:
                st_b3 = {"status": "pending", "label": "Pending", "detail": ""}

            if hosts_tot > 0 and hosts_on == 0:
                st_c = {"status": "done", "label": f"Done ({hosts_off}/{hosts_tot} Off)", "detail": ""}
            elif dom.get("hosts_shutting_down") or (hosts_off > 0 and hosts_on > 0):
                st_c = {"status": "in_progress", "label": f"Shutting Down ({hosts_off}/{hosts_tot} Off)", "detail": ""}
            else:
                st_c = {"status": "pending", "label": "Pending", "detail": ""}

            dom["step_statuses"] = {
                "vsan_shutdown": st_a,
                "migrate_to_lowest_host": st_b0,
                "maintenance_mode": st_b1,
                "shutdown_vcenter": st_b2,
                "maintenance_mode_last_host": st_b3,
                "shutdown_hosts": st_c,
            }

    if prog_dirty and progress_path is not None:
        prog_data["vcenter_esxi_hosts"] = cached_vc_hosts
        _save_shutdown_progress(progress_path, prog_data)

    # 6. Build Live Host & vCenter Readiness summary for VCF Startup page
    rdy_mgmt: list[dict[str, Any]] = []
    rdy_wld: list[dict[str, Any]] = []
    rdy_vcs: list[dict[str, Any]] = []
    for dom in prepared_domains:
        if dom["type"] == "VKS":
            continue
        for it in dom["items"]:
            ck = it.get("category_key")
            if ck == "esxi_host":
                entry = {
                    "name": it.get("name", ""),
                    "fqdn": it.get("fqdn", ""),
                    "ip": it.get("ip", ""),
                    "domain": dom["name"],
                    "status": "maintenance" if it.get("status") == "maintenance" else ("ready" if it.get("status") == "running" else "offline"),
                    "label": "Maint. Mode" if it.get("status") == "maintenance" else ("Ready" if it.get("status") == "running" else "Offline"),
                }
                if dom["type"] == "MANAGEMENT":
                    rdy_mgmt.append(entry)
                else:
                    rdy_wld.append(entry)
            elif ck == "vcenter":
                rdy_vcs.append(
                    {
                        "name": it.get("name", ""),
                        "fqdn": it.get("fqdn", ""),
                        "ip": it.get("ip", ""),
                        "domain": dom["name"],
                        "status": "ready" if it.get("status") == "running" else ("booting" if it.get("status") == "shutting_down" else "offline"),
                        "label": "Ready" if it.get("status") == "running" else ("Booting" if it.get("status") == "shutting_down" else "Offline"),
                    }
                )
    rdy_mgmt.sort(key=lambda x: _natural_sort_key(x["name"]))
    rdy_wld.sort(key=lambda x: _natural_sort_key(x["name"]))

    return {
        "ok": True,
        "catalog_empty": False,
        "sddc_reachable": any(v.get("up") for v in vc_live.values()),
        "sddc_note": f"Loaded {len(prepared_domains)} stage(s) directly from vcf-catalog.json ({len(mgmt_doms_meta)} Mgmt, {len(wld_doms_meta)} Workload).",
        "any_shutting_down": any(
            bool(d.get("shutting_down") or d.get("nsx_shutting_down") or d.get("vcenter_shutting_down") or d.get("hosts_shutting_down"))
            for d in prepared_domains
        ),
        "reference": "Broadcom VCF 9.1.x TechDocs — Shut Down VKS First, VI Workload Domains Second, Management Domains Last",
        "domains": prepared_domains,
        "host_readiness": {
            "mgmt_hosts": rdy_mgmt,
            "wld_hosts": rdy_wld,
            "vcenters": rdy_vcs,
        },
    }


def build_vcf_startup_state(shutdown_state: dict[str, Any], save_path: Path | None = None) -> dict[str, Any]:
    """Reverse the VCF 9.1.x shutdown breakdown into the exact Startup Order + exportable Startup Plan JSON."""
    raw_domains = shutdown_state.get("domains") if isinstance(shutdown_state.get("domains"), list) else []
    reversed_domains: list[dict[str, Any]] = []
    for stage_idx, dom in enumerate(reversed(raw_domains), start=1):
        items = list(reversed(dom.get("items") or []))
        reordered_items: list[dict[str, Any]] = []
        for idx, it in enumerate(items, start=1):
            hosted = is_vmsp_hosted_service(it)
            it_status = str(it.get("status") or "")
            it_label = str(it.get("status_label") or "")
            it_detail = str(it.get("detail") or "")
            if it_status == "shutting_down":
                if not it_label or it_label.lower() == "shutting down":
                    it_label = "Booting"
                if "shutting down" in it_detail.lower() or "still powered_on" in it_detail.lower():
                    it_detail = it_detail.replace("still POWERED_ON (shutting down)", "POWERED_ON (booting / service starting)")
                    it_detail = it_detail.replace("(shutting down)", "(booting / service starting)")
            reordered_items.append(
                {
                    **it,
                    "order": idx,
                    "status_label": it_label,
                    "detail": it_detail,
                    "runtime_hosted": hosted,
                    "monitor_only": hosted,
                    "startup_note": (
                        "Hosted inside VCF Services Runtime (VMSP) pods — starts automatically after VMSP recovers; monitored for availability only (no VM power-on)."
                        if hosted
                        else f"Start in order #{idx} for {dom.get('name', 'domain')} (reverse of shutdown)."
                    ),
                }
            )

        startup_steps: dict[str, dict[str, Any]] = {}
        if dom.get("type") != "VKS":
            esxi_list = [it for it in reordered_items if it.get("category_key") == "esxi_host"]
            vc_item = next((it for it in reordered_items if it.get("category_key") == "vcenter"), None)
            nsx_list = [it for it in reordered_items if it.get("category_key") in ("nsx_manager", "nsx_edge")]
            vmsp_list = [it for it in reordered_items if it.get("category_key") == "vcf_services_runtime"]
            vmsp_services_list = [it for it in reordered_items if is_vmsp_hosted_service(it)]
            core_list = [
                it
                for it in reordered_items
                if it.get("category_key") not in ("esxi_host", "vcenter", "nsx_manager", "nsx_edge", "vcf_services_runtime")
                and not is_vmsp_hosted_service(it)
            ]

            hosts_tot = len(esxi_list)
            hosts_active = sum(1 for h in esxi_list if h.get("status") == "running")
            hosts_maint = sum(1 for h in esxi_list if h.get("status") == "maintenance")
            if hosts_tot > 0 and hosts_active == hosts_tot:
                s1 = {"status": "done", "label": f"Done ({hosts_active}/{hosts_tot} Active)"}
            elif hosts_maint > 0:
                s1 = {"status": "in_progress", "label": f"{hosts_maint}/{hosts_tot} in Maint. Mode"}
            elif hosts_active > 0:
                s1 = {"status": "in_progress", "label": f"{hosts_active}/{hosts_tot} Online"}
            else:
                s1 = {"status": "pending", "label": "Waiting for Hosts"}

            vc_on = bool(vc_item and vc_item.get("status") == "running")
            vc_booting = bool(vc_item and vc_item.get("status") == "shutting_down")
            if vc_on:
                s2 = {"status": "done", "label": "Done (Running)"}
            elif vc_booting:
                s2 = {"status": "in_progress", "label": "Booting..."}
            else:
                s2 = {"status": "pending", "label": "Pending"}

            nsx_on = sum(1 for n in nsx_list if n.get("status") == "running")
            nsx_boot = sum(1 for n in nsx_list if n.get("status") == "shutting_down")
            if not nsx_list:
                s3 = {"status": "skipped", "label": "No NSX"}
            elif nsx_on == len(nsx_list):
                s3 = {"status": "done", "label": f"Done ({nsx_on}/{len(nsx_list)} Running)"}
            elif nsx_on > 0 or nsx_boot > 0:
                s3 = {"status": "in_progress", "label": f"Booting ({nsx_on}/{len(nsx_list)} Running)"}
            else:
                s3 = {"status": "pending", "label": "Pending"}

            core_on = sum(1 for c in core_list if c.get("status") == "running")
            core_boot = sum(1 for c in core_list if c.get("status") == "shutting_down")
            if not core_list:
                s4 = {"status": "skipped", "label": "None"}
            elif core_on == len(core_list):
                s4 = {"status": "done", "label": f"Done ({core_on}/{len(core_list)} Running)"}
            elif core_on > 0 or core_boot > 0:
                s4 = {"status": "in_progress", "label": f"Booting ({core_on}/{len(core_list)} Running)"}
            else:
                s4 = {"status": "pending", "label": "Pending"}

            vmsp_on = sum(1 for v in vmsp_list if v.get("status") == "running")
            vmsp_boot = sum(1 for v in vmsp_list if v.get("status") == "shutting_down")
            if not vmsp_list:
                s5 = {"status": "skipped", "label": "None"}
            elif vmsp_on == len(vmsp_list):
                s5 = {"status": "done", "label": f"Done ({vmsp_on}/{len(vmsp_list)} Running)"}
            elif vmsp_on > 0 or vmsp_boot > 0:
                s5 = {"status": "in_progress", "label": f"Booting ({vmsp_on}/{len(vmsp_list)} Running)"}
            else:
                s5 = {"status": "pending", "label": "Pending"}

            vmsp_svc_on = sum(1 for v in vmsp_services_list if v.get("status") == "running")
            vmsp_svc_rec = sum(1 for v in vmsp_services_list if v.get("status") == "shutting_down")
            if not vmsp_services_list:
                s6 = {"status": "skipped", "label": "None"}
            elif vmsp_svc_on == len(vmsp_services_list):
                s6 = {"status": "done", "label": f"Available ({vmsp_svc_on}/{len(vmsp_services_list)} Online)"}
            elif vmsp_svc_on > 0 or vmsp_svc_rec > 0:
                s6 = {"status": "in_progress", "label": f"Recovering ({vmsp_svc_on}/{len(vmsp_services_list)} Online)"}
            elif vmsp_on > 0:
                s6 = {"status": "in_progress", "label": f"Waiting for VMSP Pods (0/{len(vmsp_services_list)})"}
            else:
                s6 = {"status": "pending", "label": "Pending VMSP Startup"}

            startup_steps = {
                "exit_maintenance": s1,
                "start_vcenter": s2,
                "start_nsx": s3,
                "start_core_appliances": s4,
                "start_vmsp": s5,
                "monitor_vmsp_services": s6,
            }

        reversed_domains.append(
            {
                **dom,
                "startup_priority": stage_idx,
                "items": reordered_items,
                "startup_step_statuses": startup_steps,
            }
        )

    plan_json_obj = {
        "schema": "vcf-9.1-startup-plan/v1",
        "reference": "Broadcom VCF 9.1.x TechDocs — Start Management Domain FIRST, VI Workload Domains SECOND, VKS LAST",
        "stages": [
            {
                "stage": d["startup_priority"],
                "domain": d["name"],
                "type": d["type"],
                "anchor_esxi_host": d.get("anchor_esxi_host"),
                "vcenter_esxi_host": d.get("vcenter_esxi_host"),
                "items": [
                    {
                        "order": it["order"],
                        "category": it.get("category", ""),
                        "name": it.get("name", ""),
                        "fqdn": it.get("fqdn", ""),
                        "ip": it.get("ip", ""),
                        "port": it.get("port", 443),
                        "runtime_hosted": bool(it.get("runtime_hosted")),
                        "monitor_only": bool(it.get("monitor_only")),
                        "last_status": it.get("status_label", ""),
                    }
                    for it in d["items"]
                ],
            }
            for d in reversed_domains
        ],
    }
    saved_file = ""
    if save_path is not None:
        save_path.parent.mkdir(parents=True, exist_ok=True)
        save_path.write_text(json.dumps(plan_json_obj, indent=2) + "\n", encoding="utf-8")
        saved_file = str(save_path)

    # Live ICMP ping + TCP 443 readiness check across ALL Management ESXi hosts, Workload ESXi hosts, and vCenters
    ping_targets: list[tuple[dict[str, Any], str, str]] = []
    for d in reversed_domains:
        if d.get("type") == "VKS":
            continue
        for it in d.get("items") or []:
            ck = str(it.get("category_key") or "")
            if ck in ("esxi_host", "vcenter"):
                target = str(it.get("ip") or it.get("fqdn") or it.get("name") or "").strip()
                ping_targets.append((it, str(d.get("type") or ""), str(d.get("name") or "")))

    if ping_targets:
        def _check_one(triple: tuple[dict[str, Any], str, str]) -> tuple[dict[str, Any], str, str, bool, str]:
            it_obj, dtype, dname = triple
            tgt = str(it_obj.get("ip") or it_obj.get("fqdn") or it_obj.get("name") or "").strip()
            if it_obj.get("status") in ("running", "maintenance"):
                return it_obj, dtype, dname, True, "Online (TCP 443)"
            ok, pdetail = _icmp_ping(tgt, timeout_ms=600)
            return it_obj, dtype, dname, ok, pdetail

        with ThreadPoolExecutor(max_workers=max(1, min(len(ping_targets), 16))) as pool:
            ping_results = list(pool.map(_check_one, ping_targets))
    else:
        ping_results = []

    mgmt_hosts_ready: list[dict[str, Any]] = []
    wld_hosts_ready: list[dict[str, Any]] = []
    vcenters_ready: list[dict[str, Any]] = []
    for it_obj, dtype, dname, ping_ok, pdetail in ping_results:
        ck = str(it_obj.get("category_key") or "")
        tcp_ok = it_obj.get("status") in ("running", "maintenance")
        in_maint = it_obj.get("status") == "maintenance"
        if not tcp_ok and ping_ok:
            it_obj["status"] = "shutting_down"
            it_obj["status_label"] = "Booting (Ping OK)"
            it_obj["detail"] = f"{pdetail} · Waiting for HTTPS 443..."
        entry = {
            "domain": dname,
            "name": str(it_obj.get("name") or it_obj.get("fqdn") or ""),
            "ip": str(it_obj.get("ip") or ""),
            "ping_ok": ping_ok,
            "tcp_ok": tcp_ok,
            "in_maint": in_maint,
            "status": "maintenance" if in_maint else ("running" if tcp_ok else ("booting" if ping_ok else "offline")),
            "status_label": "Maint. Mode" if in_maint else ("Ready" if tcp_ok else ("Booting (Ping OK)" if ping_ok else "Offline")),
            "detail": pdetail if not tcp_ok else str(it_obj.get("detail") or "Ready"),
        }
        if ck == "vcenter":
            vcenters_ready.append(entry)
        elif dtype == "MANAGEMENT":
            mgmt_hosts_ready.append(entry)
        else:
            wld_hosts_ready.append(entry)

    all_hosts = mgmt_hosts_ready + wld_hosts_ready
    readiness = {
        "mgmt_hosts": mgmt_hosts_ready,
        "wld_hosts": wld_hosts_ready,
        "vcenters": vcenters_ready,
        "hosts_online": sum(1 for h in all_hosts if h["tcp_ok"]),
        "hosts_total": len(all_hosts),
        "vcenters_online": sum(1 for v in vcenters_ready if v["tcp_ok"]),
        "vcenters_total": len(vcenters_ready),
        "all_hosts_online": len(all_hosts) > 0 and all(h["tcp_ok"] for h in all_hosts),
        "all_vcenters_online": len(vcenters_ready) > 0 and all(v["tcp_ok"] for v in vcenters_ready),
    }

    return {
        "ok": True,
        "sddc_reachable": bool(shutdown_state.get("sddc_reachable")),
        "sddc_note": str(shutdown_state.get("sddc_note") or ""),
        "reference": "Broadcom VCF 9.1.x TechDocs — Start Management Domain FIRST, VI Workload Domains SECOND, VKS LAST",
        "domains": reversed_domains,
        "readiness": readiness,
        "startup_plan": plan_json_obj,
        "startup_plan_path": saved_file,
    }


def shutdown_vks_gracefully(
    inventory: dict[str, Any],
    wld_vc_cfg: VCenterConfig,
    log_fn: Callable[[str, str, str], None] | None = None,
    esxi_root_password: str = "",
) -> dict[str, Any]:
    """Gracefully shut down VKS workload cluster VMs first, then Supervisor Control Plane VMs via Workload vCenter API."""
    def _log(level: str, title: str, msg: str) -> None:
        if log_fn:
            log_fn(level, title, msg)

    vks_cfg = load_vks_supervisor_config(inventory)
    cl_name = str(vks_cfg.get("vks_cluster_name") or "vks-cl01").strip().lower()
    ns_name = str(vks_cfg.get("namespace_name") or "wld01-vks-ns01").strip()
    actions: list[dict[str, Any]] = []
    errors: list[str] = []

    _log("info", "VCF Shutdown — VKS Started", f"Beginning graceful VKS shutdown (cluster={cl_name}, namespace={ns_name})")

    # 0a. Pause Cluster API reconciliation & set VM Operator spec.powerState=PoweredOff BEFORE shutting down VMs
    # Otherwise SupervisorControlPlaneVM's VM Operator controller immediately powers the VKS VMs right back on!
    try:
        k8s_res = set_vks_cluster_power_state(ns_name, cl_name, power_on=False)
        if k8s_res.get("ok"):
            actions.append({"phase": "vks_k8s_pause", "vm": f"{cl_name} (CAPI + VM Operator)", "status": "ok", "detail": k8s_res.get("detail", "")})
            _log(
                "info",
                "VCF Shutdown — VKS Paused in Supervisor",
                f"Paused Cluster '{cl_name}' and set {len(k8s_res.get('patched_vms') or [])} VirtualMachine(s) to spec.powerState=PoweredOff ({k8s_res.get('detail', '')}).",
            )
        else:
            _log("warning", "VCF Shutdown — VKS Pause Skipped", str(k8s_res.get("detail") or "Could not pause VKS cluster via kubectl."))
    except Exception as exc:
        _log("warning", "VCF Shutdown — VKS Pause Warning", f"Could not patch VKS Cluster/VMs via kubectl ({exc}); continuing vCenter shutdown.")

    with VCenterClient(wld_vc_cfg) as client:
        # 0. Stop vCenter WCP (Workload Control Plane) service first so it doesn't fight shutdown or auto-restart VKS VMs
        try:
            client.stop_vmon_service("wcp")
            actions.append({"phase": "wcp_service", "vm": "wcp (vCenter service)", "status": "ok", "method": "vmon_stop"})
            _log("info", "VCF Shutdown — WCP Service", f"Stopped 'wcp' service on {wld_vc_cfg.host} via vmon API.")
        except VCenterApiError as exc:
            _log("warning", "VCF Shutdown — WCP Service", f"Could not stop 'wcp' via API ({exc}); continuing VM shutdown.")

        vms = client.list_vms()
        # 1. Workload cluster worker & control-plane VMs first (e.g. vks-cl01-*)
        wl_vms = [
            v
            for v in vms
            if str(v.get("name") or "").lower().startswith(f"{cl_name}-")
            and str(v.get("power_state") or "").upper() == "POWERED_ON"
        ]
        # Workers first, then cluster control plane
        wl_vms.sort(key=lambda v: (0 if "worker" in str(v.get("name") or "").lower() else 1, str(v.get("name") or "").lower()))

        for vm in wl_vms:
            vid = str(vm.get("vm") or "")
            vname = str(vm.get("name") or vid)
            try:
                res = client.shutdown_vm_graceful(vid)
                actions.append({"phase": "vks_cluster_vm", "vm": vname, "id": vid, "method": res["method"], "status": "ok"})
                _log("info", "VCF Shutdown — VKS Cluster VM", f"Initiated {res['method']} on {vname} ({vid})")
            except VCenterApiError as exc:
                err = f"{vname}: {exc}"
                errors.append(err)
                actions.append({"phase": "vks_cluster_vm", "vm": vname, "id": vid, "status": "error", "error": str(exc)})
                _log("error", "VCF Shutdown — VKS Cluster VM Failed", err)

        # 2. Supervisor Control Plane VMs (SupervisorControlPlaneVM*)
        sup_vms = [
            v
            for v in vms
            if "supervisorcontrolplanevm" in str(v.get("name") or "").lower()
            and str(v.get("power_state") or "").upper() == "POWERED_ON"
        ]
        sup_vms.sort(key=lambda v: str(v.get("name") or "").lower())
        eam_locked = 0
        direct_sup_stopped = 0
        wld_esxi_hosts: list[str] = []
        if sup_vms:
            try:
                for h in client.list_hosts():
                    if isinstance(h, dict) and h.get("name"):
                        wld_esxi_hosts.append(str(h["name"]).strip())
            except VCenterApiError:
                pass

        for vm in sup_vms:
            vid = str(vm.get("vm") or "")
            vname = str(vm.get("name") or vid)
            try:
                res = client.shutdown_vm_graceful(vid)
                actions.append({"phase": "supervisor_cp_vm", "vm": vname, "id": vid, "method": res["method"], "status": "ok"})
                _log("info", "VCF Shutdown — Supervisor CP VM", f"Initiated {res['method']} on {vname} ({vid})")
            except VCenterApiError as exc:
                if "NoPermission" in str(exc) or "HTTP 403" in str(exc):
                    eam_locked += 1
                else:
                    err = f"{vname}: {exc}"
                    errors.append(err)
                    actions.append({"phase": "supervisor_cp_vm", "vm": vname, "id": vid, "status": "error", "error": str(exc)})
                    _log("error", "VCF Shutdown — Supervisor CP VM Failed", err)

        # 2b. Bypass vCenter EAM lock automatically by shutting down SupervisorControlPlaneVM(s) directly via ESXi /sdk SOAP
        if eam_locked > 0 and esxi_root_password and wld_esxi_hosts:
            _log(
                "info",
                "VCF Shutdown — Direct ESXi Supervisor Shutdown",
                f"{eam_locked} SupervisorControlPlaneVM(s) are EAM-locked in vCenter — shutting them down directly via ESXi /sdk SOAP across {len(wld_esxi_hosts)} host(s).",
            )
            for h_addr in wld_esxi_hosts:
                try:
                    direct_res = VCenterClient.esxi_direct_shutdown_vms_by_substring(
                        h_addr,
                        esxi_root_password,
                        name_substring="supervisorcontrolplanevm",
                    )
                    for item in direct_res:
                        if item.get("status") == "ok":
                            direct_sup_stopped += 1
                            actions.append(
                                {
                                    "phase": "supervisor_cp_vm_esxi_direct",
                                    "vm": item.get("vm_name"),
                                    "host": h_addr,
                                    "method": item.get("method"),
                                    "status": "ok",
                                }
                            )
                            _log(
                                "info",
                                "VCF Shutdown — Supervisor CP VM (Direct ESXi)",
                                f"Initiated {item.get('method')} on '{item.get('vm_name')}' directly on ESXi host {h_addr}",
                            )
                except VCenterApiError as exc:
                    err = f"Direct ESXi ({h_addr}): {exc}"
                    errors.append(err)
                    _log("error", "VCF Shutdown — Direct ESXi Failed", err)
            if direct_sup_stopped >= eam_locked:
                eam_locked = 0
        elif eam_locked > 0:
            note = f"{eam_locked} SupervisorControlPlaneVM(s) are EAM-locked in vCenter and ESXI_ROOT_PASSWORD is not set in .env for direct ESXi shutdown."
            _log("warning", "VCF Shutdown — Supervisor CP VM EAM-Locked", note)

    extra_note = (
        f" Directly shut down {direct_sup_stopped} EAM-locked SupervisorControlPlaneVM(s) via ESXi API."
        if direct_sup_stopped
        else (
            f" Note: {eam_locked} SupervisorControlPlaneVM(s) are EAM-locked in vCenter — set ESXI_ROOT_PASSWORD in .env or power off from ESXi Host Client."
            if eam_locked
            else ""
        )
    )
    _log(
        "warning" if (errors or eam_locked) else "info",
        "VCF Shutdown — VKS Submitted",
        f"Submitted shutdown for {len(wl_vms)} VKS cluster VM(s) and {direct_sup_stopped} Supervisor CP VM(s) via direct ESXi; remaining EAM-locked={eam_locked}; errors={len(errors)}",
    )
    return {
        "ok": len(errors) == 0,
        "actions": actions,
        "errors": errors,
        "eam_locked": eam_locked,
        "direct_sup_stopped": direct_sup_stopped,
        "summary": f"Initiated shutdown for {len(wl_vms)} VKS cluster VM(s).{extra_note}",
    }


def startup_vks_gracefully(
    inventory: dict[str, Any],
    wld_vc_cfg: VCenterConfig,
    log_fn: Callable[[str, str, str], None] | None = None,
    esxi_root_password: str = "",
) -> dict[str, Any]:
    """Power on Supervisor Control Plane VMs first, then VKS Workload Cluster VMs (reverse of shutdown)."""
    def _log(level: str, title: str, msg: str) -> None:
        if log_fn:
            log_fn(level, title, msg)

    vks_cfg = load_vks_supervisor_config(inventory)
    cl_name = str(vks_cfg.get("vks_cluster_name") or "vks-cl01").strip().lower()
    ns_name = str(vks_cfg.get("namespace_name") or "wld01-vks-ns01").strip()
    actions: list[dict[str, Any]] = []
    errors: list[str] = []

    _log("info", "VCF Startup — VKS Started", f"Beginning VKS power-on sequence (Supervisor CP -> {cl_name})")

    # Restore VM Operator spec.powerState=PoweredOn and unpause Cluster API reconciliation
    try:
        k8s_res = set_vks_cluster_power_state(ns_name, cl_name, power_on=True)
        if k8s_res.get("ok"):
            actions.append({"phase": "vks_k8s_unpause", "vm": f"{cl_name} (CAPI + VM Operator)", "status": "ok", "detail": k8s_res.get("detail", "")})
            _log("info", "VCF Startup — VKS Unpaused", f"Restored VM Operator PoweredOn & unpaused '{cl_name}' ({k8s_res.get('detail', '')}).")
    except Exception as exc:
        _log("warning", "VCF Startup — VKS Unpause Warning", f"Could not unpause VKS Cluster via kubectl ({exc}); continuing vCenter power-on.")

    with VCenterClient(wld_vc_cfg) as client:
        # 0. Start vCenter WCP service first so Supervisor & VKS controllers resume cleanly
        try:
            client.start_vmon_service("wcp")
            actions.append({"phase": "wcp_service", "vm": "wcp (vCenter service)", "status": "ok", "method": "vmon_start"})
            _log("info", "VCF Startup — WCP Service", f"Started 'wcp' service on {wld_vc_cfg.host} via vmon API.")
        except VCenterApiError as exc:
            _log("warning", "VCF Startup — WCP Service", f"Could not start 'wcp' via API ({exc}); continuing VM power-on.")

        vms = client.list_vms()
        # 1. Supervisor Control Plane VMs FIRST
        sup_vms = [
            v
            for v in vms
            if "supervisorcontrolplanevm" in str(v.get("name") or "").lower()
            and str(v.get("power_state") or "").upper() != "POWERED_ON"
        ]
        sup_vms.sort(key=lambda v: str(v.get("name") or "").lower())
        for vm in sup_vms:
            vid = str(vm.get("vm") or "")
            vname = str(vm.get("name") or vid)
            try:
                client.power_on_vm(vid)
                actions.append({"phase": "supervisor_cp_vm", "vm": vname, "id": vid, "status": "ok"})
                _log("info", "VCF Startup — Supervisor CP VM", f"Powered on {vname} ({vid})")
            except VCenterApiError as exc:
                if ("NoPermission" in str(exc) or "HTTP 403" in str(exc)) and esxi_root_password:
                    powered_direct = False
                    try:
                        for h in client.list_hosts():
                            h_addr = str((h or {}).get("name") or "").strip()
                            if not h_addr:
                                continue
                            try:
                                d_res = VCenterClient.esxi_direct_power_on_vms_by_substring(h_addr, esxi_root_password, vname)
                                if any(r.get("status") in ("ok", "already_on") for r in d_res):
                                    powered_direct = True
                                    actions.append({"phase": "supervisor_cp_vm_esxi_direct", "vm": vname, "host": h_addr, "status": "ok"})
                                    _log("info", "VCF Startup — Supervisor CP VM (Direct ESXi)", f"Powered on '{vname}' directly on ESXi host {h_addr}")
                                    break
                            except VCenterApiError:
                                continue
                    except VCenterApiError:
                        pass
                    if not powered_direct:
                        err = f"{vname}: {exc}"
                        errors.append(err)
                        actions.append({"phase": "supervisor_cp_vm", "vm": vname, "id": vid, "status": "error", "error": str(exc)})
                        _log("error", "VCF Startup — Supervisor CP VM Failed", err)
                else:
                    err = f"{vname}: {exc}"
                    errors.append(err)
                    actions.append({"phase": "supervisor_cp_vm", "vm": vname, "id": vid, "status": "error", "error": str(exc)})
                    _log("error", "VCF Startup — Supervisor CP VM Failed", err)

        # 2. VKS Workload Cluster Control Plane then Workers
        wl_vms = [
            v
            for v in vms
            if str(v.get("name") or "").lower().startswith(f"{cl_name}-")
            and str(v.get("power_state") or "").upper() != "POWERED_ON"
        ]
        wl_vms.sort(key=lambda v: (1 if "worker" in str(v.get("name") or "").lower() else 0, str(v.get("name") or "").lower()))
        for vm in wl_vms:
            vid = str(vm.get("vm") or "")
            vname = str(vm.get("name") or vid)
            try:
                client.power_on_vm(vid)
                actions.append({"phase": "vks_cluster_vm", "vm": vname, "id": vid, "status": "ok"})
                _log("info", "VCF Startup — VKS Cluster VM", f"Powered on {vname} ({vid})")
            except VCenterApiError as exc:
                err = f"{vname}: {exc}"
                errors.append(err)
                actions.append({"phase": "vks_cluster_vm", "vm": vname, "id": vid, "status": "error", "error": str(exc)})
                _log("error", "VCF Startup — VKS Cluster VM Failed", err)

    _log(
        "warning" if errors else "info",
        "VCF Startup — VKS Submitted",
        f"Powered on {len(sup_vms)} Supervisor CP VM(s) and {len(wl_vms)} VKS cluster VM(s); errors={len(errors)}",
    )
    return {
        "ok": len(errors) == 0,
        "actions": actions,
        "errors": errors,
        "summary": f"Powered on {len(sup_vms)} Supervisor CP VM(s) and {len(wl_vms)} VKS cluster VM(s).",
    }


def _match_vm_for_item(vms: list[dict[str, Any]], item: dict[str, Any]) -> dict[str, Any] | None:
    """Find a vCenter VM matching a VCF component by exact name, short hostname, or FQDN."""
    raw_name = str(item.get("name") or "").strip().lower()
    raw_fqdn = str(item.get("fqdn") or "").strip().lower()
    short_name = raw_name.split(".")[0] if raw_name else ""
    short_fqdn = raw_fqdn.split(".")[0] if raw_fqdn else ""
    candidates = {x for x in (raw_name, raw_fqdn, short_name, short_fqdn) if x}
    if not candidates:
        return None
    for v in vms:
        vname = str(v.get("name") or "").strip().lower()
        vshort = vname.split(".")[0]
        if vname in candidates or vshort in candidates:
            return v
    # Substring fallback (e.g. VM display name contains hostname)
    for v in vms:
        vname = str(v.get("name") or "").strip().lower()
        if any(len(c) >= 5 and c in vname for c in candidates):
            return v
    return None


def shutdown_domain_appliances(
    domain_record: dict[str, Any],
    vc_configs: list[VCenterConfig],
    log_fn: Callable[[str, str, str], None] | None = None,
    exclude_vcenter: bool = False,
    only_vcenter: bool = False,
    exclude_nsx: bool = False,
    only_nsx: bool = False,
) -> dict[str, Any]:
    """Gracefully shut down VCF appliance VMs for a Workload or Management domain in VCF 9.1.x TechDocs order."""
    def _log(level: str, title: str, msg: str) -> None:
        if log_fn:
            log_fn(level, title, msg)

    dom_name = str(domain_record.get("name") or "domain")
    nsx_cats = {"nsx_edge", "nsx_manager"}
    items = [
        it
        for it in (domain_record.get("items") or [])
        if str(it.get("category_key") or "") != "esxi_host"
        and not is_vmsp_hosted_service(it)
        and (not exclude_vcenter or str(it.get("category_key") or "") != "vcenter")
        and (not only_vcenter or str(it.get("category_key") or "") == "vcenter")
        and (not exclude_nsx or str(it.get("category_key") or "") not in nsx_cats)
        and (not only_nsx or str(it.get("category_key") or "") in nsx_cats)
    ]
    actions: list[dict[str, Any]] = []
    errors: list[str] = []

    if only_nsx:
        _log("info", f"VCF Shutdown — {dom_name} NSX", f"Beginning graceful shutdown of {len(items)} NSX component(s) (next-to-last before vCenter)")
    elif only_vcenter:
        _log("info", f"VCF Shutdown — {dom_name} vCenter", f"Beginning graceful shutdown of vCenter Server for '{dom_name}'")
    elif exclude_nsx and exclude_vcenter:
        _log(
            "info",
            f"VCF Shutdown — {dom_name} Started",
            f"Beginning ordered appliance shutdown ({len(items)} component(s); leaving NSX for next-to-last and vCenter for last)",
        )
    elif exclude_vcenter:
        _log(
            "info",
            f"VCF Shutdown — {dom_name} Started",
            f"Beginning ordered appliance shutdown ({len(items)} component(s); keeping vCenter Server online until Step B2)",
        )
    else:
        _log("info", f"VCF Shutdown — {dom_name} Started", f"Beginning ordered appliance shutdown ({len(items)} component(s), excluding ESXi hosts)")

    # Build VM catalog across all reachable vCenters (fast 1.0s TCP pre-check skips already-off vCenters)
    vc_clients: list[tuple[VCenterConfig, list[dict[str, Any]]]] = []
    for cfg in vc_configs:
        if not (cfg.host and cfg.password):
            continue
        if _tcp_probe(cfg.host, 443, timeout=1.0)[0] != "running":
            _log("info", f"VCF Shutdown — vCenter Offline ({cfg.host})", f"{cfg.host} HTTPS 443 already unreachable — skipping vCenter API lookup.")
            continue
        try:
            with VCenterClient(cfg) as client:
                vc_clients.append((cfg, client.list_vms()))
        except VCenterApiError as exc:
            _log("warning", f"VCF Shutdown — vCenter Lookup ({cfg.host})", str(exc))

    for it in items:
        comp_name = str(it.get("name") or it.get("fqdn") or "")
        cat = str(it.get("category") or it.get("category_key") or "")
        matched_pair: tuple[VCenterConfig, dict[str, Any]] | None = None
        for cfg, vms in vc_clients:
            vm = _match_vm_for_item(vms, it)
            if vm:
                matched_pair = (cfg, vm)
                break
        if not matched_pair:
            msg = f"{comp_name} ({cat}): VM not found on connected vCenter(s) — may already be off or hosted elsewhere."
            actions.append({"item": comp_name, "category": cat, "status": "skipped", "detail": msg})
            _log("warning", f"VCF Shutdown — {dom_name}", msg)
            continue

        cfg, vm = matched_pair
        vid = str(vm.get("vm") or "")
        vname = str(vm.get("name") or comp_name)
        pwr = str(vm.get("power_state") or "").upper()
        if pwr == "POWERED_OFF":
            actions.append({"item": vname, "category": cat, "status": "already_off", "detail": "Already POWERED_OFF"})
            _log("info", f"VCF Shutdown — {dom_name}", f"{vname} ({cat}) is already powered off.")
            continue

        try:
            with VCenterClient(cfg) as client:
                res = client.shutdown_vm_graceful(vid)
            actions.append({"item": vname, "category": cat, "vm_id": vid, "method": res["method"], "status": "ok"})
            _log("info", f"VCF Shutdown — {dom_name}", f"Initiated {res['method']} on {vname} ({cat}) via {cfg.host}")
        except VCenterApiError as exc:
            err = f"{vname} ({cat}): {exc}"
            errors.append(err)
            actions.append({"item": vname, "category": cat, "status": "error", "error": str(exc)})
            _log("error", f"VCF Shutdown — {dom_name} Failed", err)

    submitted = sum(1 for a in actions if a.get("status") == "ok")
    _log(
        "warning" if errors else "info",
        f"VCF Shutdown — {dom_name} Submitted",
        f"Submitted shutdown for {submitted} appliance(s); skipped/off={len(actions) - submitted - len(errors)}; errors={len(errors)}",
    )
    extra_msg = (
        " NSX kept online for next-to-last and vCenter kept online until Step B2."
        if (exclude_nsx and exclude_vcenter)
        else (
            " Next: migrate all VMs to the lowest-order ESXi host (Step B0) and enter Maintenance Mode on other hosts (Step B1)."
            if only_nsx
            else (
                " vCenter Server kept online until Step B2 (after VM migration & other hosts enter Maintenance Mode)."
                if exclude_vcenter
                else (" Proceed to Step B3 (Last Host Maintenance Mode) once vCenter turns Blue." if only_vcenter else " (ESXi hosts left online until appliances turn Blue).")
            )
        )
    )
    return {
        "ok": len(errors) == 0,
        "domain": dom_name,
        "actions": actions,
        "errors": errors,
        "summary": f"Initiated graceful shutdown for {submitted} appliance(s) in '{dom_name}'.{extra_msg}",
    }


def _scan_esxi_hosts_and_start_vm(
    domain_record: dict[str, Any],
    vm_name_hint: str,
    esxi_root_password: str,
    log_fn: Callable[[str, str, str], None] | None = None,
    extra_hosts: list[dict[str, Any]] | None = None,
) -> tuple[str, dict[str, Any]] | None:
    """Scan ALL reachable ESXi hosts in a domain (lowest-order anchor first, then every other host)
    via direct ESXi /sdk SOAP to locate and power on a VM (e.g. vCenter) even if it moved hosts."""
    if not esxi_root_password or not vm_name_hint:
        return None
    dom_name = str(domain_record.get("name") or "domain")
    anchor_host = domain_record.get("anchor_esxi_host") if isinstance(domain_record.get("anchor_esxi_host"), dict) else None
    vc_esxi_host = domain_record.get("vcenter_esxi_host") if isinstance(domain_record.get("vcenter_esxi_host"), dict) else None
    esxi_items = [it for it in (domain_record.get("items") or []) if it.get("category_key") == "esxi_host"]
    esxi_items.sort(key=lambda h: _natural_sort_key(str(h.get("fqdn") or h.get("name") or "")))

    candidates: list[str] = []
    for h_obj in [anchor_host, vc_esxi_host, *esxi_items, *(extra_hosts or [])]:
        if not isinstance(h_obj, dict):
            continue
        addr = str(h_obj.get("ip") or h_obj.get("fqdn") or h_obj.get("name") or "").strip()
        if addr and addr not in candidates:
            candidates.append(addr)

    if log_fn:
        log_fn(
            "info",
            f"VCF Startup — {dom_name} Host Scan",
            f"Scanning {len(candidates)} ESXi host(s) for '{vm_name_hint}' ({', '.join(candidates)})...",
        )
    for h_addr in candidates:
        if _tcp_probe(h_addr, 443, timeout=1.5)[0] != "running":
            continue
        try:
            d_res = VCenterClient.esxi_direct_power_on_vms_by_substring(h_addr, esxi_root_password, vm_name_hint)
            if d_res:
                return h_addr, d_res[0]
        except VCenterApiError as exc:
            if log_fn:
                log_fn("warning", f"VCF Startup — ESXi Probe ({h_addr})", str(exc))
    return None


def startup_domain_appliances(
    domain_record: dict[str, Any],
    vc_configs: list[VCenterConfig],
    log_fn: Callable[[str, str, str], None] | None = None,
    only_vcenter: bool = False,
    only_nsx: bool = False,
    exclude_vcenter: bool = False,
    exclude_nsx: bool = False,
    exclude_vmsp: bool = False,
    esxi_root_password: str = "",
) -> dict[str, Any]:
    """Power on VCF appliance VMs for a Workload or Management domain in reverse VCF 9.1.x startup order."""
    def _log(level: str, title: str, msg: str) -> None:
        if log_fn:
            log_fn(level, title, msg)

    dom_name = str(domain_record.get("name") or "domain")
    nsx_cats = {"nsx_edge", "nsx_manager"}
    skipped_vmsp_hosted = [
        str(it.get("name") or it.get("fqdn") or "")
        for it in (domain_record.get("items") or [])
        if is_vmsp_hosted_service(it)
    ]
    items = [
        it
        for it in (domain_record.get("items") or [])
        if str(it.get("category_key") or "") != "esxi_host"
        and not is_vmsp_hosted_service(it)
        and (not only_vcenter or str(it.get("category_key") or "") == "vcenter")
        and (not only_nsx or str(it.get("category_key") or "") in nsx_cats)
        and (not exclude_vcenter or str(it.get("category_key") or "") != "vcenter")
        and (not exclude_nsx or str(it.get("category_key") or "") not in nsx_cats)
        and (not exclude_vmsp or str(it.get("category_key") or "") != "vcf_services_runtime")
    ]
    actions: list[dict[str, Any]] = []
    errors: list[str] = []

    if skipped_vmsp_hosted and not only_vcenter and not only_nsx:
        _log(
            "info",
            f"VCF Startup — {dom_name} VMSP-Hosted Services",
            f"Skipping VM power-on for VMSP container/pod service(s): {', '.join(skipped_vmsp_hosted)} — monitored for availability automatically after VMSP starts.",
        )

    _log("info", f"VCF Startup — {dom_name} Started", f"Beginning ordered appliance power-on ({len(items)} component(s))")

    vc_clients: list[tuple[VCenterConfig, list[dict[str, Any]]]] = []
    for cfg in vc_configs:
        if not (cfg.host and cfg.password):
            continue
        if _tcp_probe(cfg.host, 443, timeout=1.0)[0] != "running":
            _log("info", f"VCF Startup — vCenter Offline ({cfg.host})", f"{cfg.host} HTTPS 443 not reachable yet — skipping vCenter API lookup.")
            continue
        try:
            with VCenterClient(cfg) as client:
                vc_clients.append((cfg, client.list_vms()))
        except VCenterApiError as exc:
            _log("warning", f"VCF Startup — vCenter Lookup ({cfg.host})", str(exc))

    for it in items:
        comp_name = str(it.get("name") or it.get("fqdn") or "")
        cat = str(it.get("category") or it.get("category_key") or "")
        matched_pair: tuple[VCenterConfig, dict[str, Any]] | None = None
        for cfg, vms in vc_clients:
            vm = _match_vm_for_item(vms, it)
            if vm:
                matched_pair = (cfg, vm)
                break
        if not matched_pair:
            # If this is a vCenter Server VM and no vCenter API found it (e.g. self-hosted Mgmt vCenter is off or moved),
            # scan ALL ESXi hosts in this domain directly via ESXi /sdk SOAP to locate & power it on!
            if str(it.get("category_key") or "") == "vcenter" and esxi_root_password:
                vc_short = comp_name.split(".")[0].strip()
                found = _scan_esxi_hosts_and_start_vm(domain_record, vc_short, esxi_root_password, log_fn=log_fn)
                if found:
                    h_addr, vm_found = found
                    actions.append({"item": vm_found.get("vm_name", comp_name), "category": cat, "via": h_addr, "status": "ok"})
                    _log("info", f"VCF Startup — {dom_name} (Direct ESXi)", f"Found & powered on '{vm_found.get('vm_name')}' directly on ESXi host {h_addr} ({vm_found.get('status')}).")
                    continue
            msg = f"{comp_name} ({cat}): VM not found on connected vCenter(s)."
            actions.append({"item": comp_name, "category": cat, "status": "skipped", "detail": msg})
            _log("warning", f"VCF Startup — {dom_name}", msg)
            continue

        cfg, vm = matched_pair
        vid = str(vm.get("vm") or "")
        vname = str(vm.get("name") or comp_name)
        pwr = str(vm.get("power_state") or "").upper()
        if pwr == "POWERED_ON":
            actions.append({"item": vname, "category": cat, "status": "already_on", "detail": "Already POWERED_ON"})
            continue

        try:
            with VCenterClient(cfg) as client:
                client.power_on_vm(vid)
            actions.append({"item": vname, "category": cat, "vm_id": vid, "status": "ok"})
            _log("info", f"VCF Startup — {dom_name}", f"Powered on {vname} ({cat}) via {cfg.host}")
        except VCenterApiError as exc:
            err = f"{vname} ({cat}): {exc}"
            errors.append(err)
            actions.append({"item": vname, "category": cat, "status": "error", "error": str(exc)})
            _log("error", f"VCF Startup — {dom_name} Failed", err)

    started = sum(1 for a in actions if a.get("status") == "ok")
    already_on = sum(1 for a in actions if a.get("status") == "already_on")
    _log(
        "warning" if errors else "info",
        f"VCF Startup — {dom_name} Submitted",
        f"Powered on {started} appliance(s) in '{dom_name}' ({already_on} already running); errors={len(errors)}",
    )
    return {
        "ok": len(errors) == 0,
        "domain": dom_name,
        "actions": actions,
        "errors": errors,
        "summary": f"Powered on {started} appliance(s) in '{dom_name}' ({already_on} already running).",
    }


def shutdown_single_vm_guest(
    vc_cfg: VCenterConfig,
    vm_id: str,
    vm_name: str = "",
    action: str = "guest_shutdown",
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Shut down a single non-VCF VM via Guest OS Shutdown (default) or hard Power Off when VMware Tools is unavailable."""
    label = vm_name.strip() or vm_id.strip()
    act = (action or "guest_shutdown").strip().lower()
    with VCenterClient(vc_cfg) as client:
        if act == "power_off":
            client._request("POST", f"/api/vcenter/vm/{vm_id.strip()}/power?action=stop")
            res = {"ok": True, "vm": vm_id.strip(), "method": "power_stop"}
        else:
            res = client.shutdown_vm_guest_only(vm_id)
    if log_fn:
        if act == "power_off":
            log_fn("warning", "VCF Shutdown — Power Off VM", f"Initiated Power Off (hard stop) for '{label}' ({vm_id}) on {vc_cfg.host}")
        else:
            log_fn("info", "VCF Shutdown — Guest OS VM", f"Initiated Guest OS Shutdown for '{label}' ({vm_id}) on {vc_cfg.host}")
    return {"ok": True, "vm_id": vm_id, "vm_name": label, "vcenter_host": vc_cfg.host, "action": act, "result": res}


def run_domain_host_step(
    domain_record: dict[str, Any],
    step: str,
    vc_configs: list[VCenterConfig],
    esxi_root_password: str = "",
    log_fn: Callable[[str, str, str], None] | None = None,
    auto_shutdown_hosts: bool = False,
) -> dict[str, Any]:
    """Execute vSAN shutdown (A), Migrate All VMs to Lowest Host (B0), Maint. Mode Other Hosts (B1), vCenter Shutdown (B2), Last Host Maint. Mode (B3), or Descending Host Shutdown (C)."""
    def _log(level: str, title: str, msg: str) -> None:
        if log_fn:
            log_fn(level, title, msg)

    dom_name = str(domain_record.get("name") or "domain")
    step_clean = step.strip().lower()
    if step_clean not in (
        "vsan_shutdown",
        "migrate_to_lowest_host",
        "maintenance_mode",
        "shutdown_vcenter",
        "maintenance_mode_last_host",
        "shutdown_hosts",
        "enable_vcenter_autostart",
    ):
        raise ValueError(f"Unsupported host shutdown step: {step}")

    # Step B2: Shut down domain vCenter cleanly after VMs are consolidated & other hosts are in Maintenance Mode
    if step_clean == "shutdown_vcenter":
        res = shutdown_domain_appliances(
            domain_record,
            vc_configs,
            log_fn=log_fn,
            only_vcenter=True,
        )
        # Fallback for self-hosted Management vCenter: if vCenter failed to shut itself down via API,
        # shut it down directly via ESXi /sdk SOAP on the host running vCenter (or anchor host).
        if not res.get("ok") and esxi_root_password:
            vc_host_info = domain_record.get("vcenter_esxi_host") or domain_record.get("anchor_esxi_host") or {}
            vc_esxi_addr = str(vc_host_info.get("ip") or vc_host_info.get("fqdn") or vc_host_info.get("name") or "").strip()
            vc_item_obj = next((it for it in (domain_record.get("items") or []) if str(it.get("category_key") or "") == "vcenter"), None)
            vc_vm_name = str(vc_host_info.get("vm_name") or (vc_item_obj or {}).get("name") or "").split(".")[0].strip()
            if vc_esxi_addr and vc_vm_name:
                try:
                    _log("warning", f"VCF Shutdown — {dom_name} vCenter Direct ESXi Fallback", f"Shutting down '{vc_vm_name}' directly via ESXi host {vc_esxi_addr}.")
                    d_res = VCenterClient.esxi_direct_shutdown_vms_by_substring(
                        vc_esxi_addr,
                        esxi_root_password,
                        name_substring=vc_vm_name,
                        force_power_off=False,
                        wait_seconds_before_poweroff=15,
                    )
                    if any(r.get("status") in ("ok", "already_off") for r in d_res):
                        return {
                            "ok": True,
                            "domain": dom_name,
                            "actions": d_res,
                            "errors": [],
                            "summary": f"Initiated shutdown for '{vc_vm_name}' directly via ESXi host {vc_esxi_addr}. Proceed to Step B3 once vCenter turns Blue.",
                        }
                except VCenterApiError as exc:
                    _log("error", f"VCF Shutdown — {dom_name} vCenter Direct ESXi Failed", str(exc))
        return res

    hosts_raw = [it for it in (domain_record.get("items") or []) if str(it.get("category_key") or "") == "esxi_host"]
    if not hosts_raw:
        raise ValueError(f"No ESXi hosts found for domain '{dom_name}'.")

    # Sort hosts naturally: ascending (lowest -> highest) and descending (highest -> lowest)
    hosts_asc = sorted(hosts_raw, key=lambda h: _natural_sort_key(str(h.get("fqdn") or h.get("name") or "")))
    hosts_desc = list(reversed(hosts_asc))
    anchor_host = hosts_asc[0]
    anchor_fqdn = str(anchor_host.get("fqdn") or anchor_host.get("name") or "").strip()

    self_hosted_vc = bool(domain_record.get("self_hosted_vcenter"))
    vc_esxi_host = domain_record.get("vcenter_esxi_host") if isinstance(domain_record.get("vcenter_esxi_host"), dict) else None
    vc_item = next((it for it in (domain_record.get("items") or []) if str(it.get("category_key") or "") == "vcenter"), None)
    vc_is_running = bool(vc_item and str(vc_item.get("status") or "") in ("running", "shutting_down"))

    def _host_keys(h_item: dict[str, Any]) -> set[str]:
        raw_vals = (
            str(h_item.get("fqdn") or "").strip().lower(),
            str(h_item.get("name") or "").strip().lower(),
            str(h_item.get("ip") or "").strip().lower(),
        )
        keys = {v for v in raw_vals if v}
        return keys | {k.split(".")[0] for k in list(keys) if k and not k[0].isdigit()}

    def _is_anchor_host(h_item: dict[str, Any]) -> bool:
        return bool(_host_keys(h_item) & _host_keys(anchor_host))

    def _is_vcenter_host(h_item: dict[str, Any]) -> bool:
        if h_item.get("hosts_vcenter"):
            return True
        if not vc_esxi_host:
            return False
        vc_raw = (
            str(vc_esxi_host.get("fqdn") or "").strip().lower(),
            str(vc_esxi_host.get("name") or "").strip().lower(),
            str(vc_esxi_host.get("ip") or "").strip().lower(),
        )
        vc_keys = {v for v in vc_raw if v}
        vc_keys |= {k.split(".")[0] for k in list(vc_keys) if k and not k[0].isdigit()}
        return bool(vc_keys & _host_keys(h_item))

    # Optional standalone step: Enable ESXi VM AutoStart for vCenter on the lowest-order host
    if step_clean == "enable_vcenter_autostart":
        if not esxi_root_password:
            raise ValueError("ESXI_ROOT_PASSWORD is required in .env to configure ESXi VM AutoStart.")
        vc_vm_short = str((vc_esxi_host or {}).get("vm_name") or (vc_item or {}).get("name") or "").split(".")[0].strip()
        if not vc_vm_short:
            raise ValueError(f"Could not determine vCenter VM name for '{dom_name}'.")
        anchor_target = str(anchor_host.get("ip") or anchor_host.get("fqdn") or anchor_host.get("name") or "").strip()
        auto_res = VCenterClient.esxi_direct_enable_vm_autostart(anchor_target, esxi_root_password, vc_vm_short)
        _log(
            "info",
            f"VCF Shutdown — {dom_name} AutoStart Enabled",
            f"Configured ESXi AutoStart on {anchor_fqdn}: '{auto_res['vm_name']}' (startOrder=1, startAction=powerOn).",
        )
        return {
            "ok": True,
            "domain": dom_name,
            "step": step_clean,
            "result": auto_res,
            "summary": f"Marked '{auto_res['vm_name']}' to Auto-Start on lowest-order host '{anchor_fqdn}' when it boots.",
        }

    # Build map of host FQDN/IP -> (VCenterConfig, host_moref) from any reachable vCenter (skip for direct last-host step)
    vc_host_map: dict[str, tuple[VCenterConfig, str]] = {}
    if step_clean != "maintenance_mode_last_host":
        for cfg in vc_configs:
            if not (cfg.host and cfg.password):
                continue
            try:
                with VCenterClient(cfg) as client:
                    for h in client.list_hosts():
                        if not isinstance(h, dict) or not h.get("host"):
                            continue
                        hname = str(h.get("name") or "").strip().lower()
                        if hname:
                            vc_host_map[hname] = (cfg, str(h["host"]))
                            vc_host_map[hname.split(".")[0]] = (cfg, str(h["host"]))
            except VCenterApiError:
                pass

    # Step B0: Migrate ALL powered-off & running VMs (skipping vCLS) onto the lowest-order ESXi host by DNS name
    if step_clean == "migrate_to_lowest_host":
        anchor_match = next((vc_host_map[k] for k in _host_keys(anchor_host) if k in vc_host_map), None)
        if not anchor_match:
            raise ValueError(
                f"Cannot reach vCenter managing lowest-order host '{anchor_fqdn}' to migrate VMs. "
                "Ensure the domain's vCenter Server is still running before running Step B0."
            )
        vc_cfg, anchor_moref = anchor_match
        actions: list[dict[str, Any]] = []
        errors: list[str] = []
        migrated_count = 0
        skipped_already = 0
        _log(
            "info",
            f"VCF Shutdown — {dom_name} (Step B0 Migrate VMs)",
            f"Consolidating all powered-off & running VMs onto lowest-order host '{anchor_fqdn}' ({anchor_moref}) via {vc_cfg.host}",
        )
        with VCenterClient(vc_cfg) as client:
            for h in hosts_desc:
                h_fqdn = str(h.get("fqdn") or h.get("name") or "").strip()
                h_match = next((vc_host_map[k] for k in _host_keys(h) if k in vc_host_map), None)
                if not h_match:
                    continue
                _, h_moref = h_match
                try:
                    host_vms = client.list_vms_on_host(h_moref)
                except VCenterApiError as exc:
                    err = f"Failed to list VMs on {h_fqdn}: {exc}"
                    errors.append(err)
                    _log("error", f"VCF Shutdown — {dom_name} Migrate Failed", err)
                    continue
                if h_moref == anchor_moref:
                    skipped_already += sum(1 for v in host_vms if not str(v.get("name") or "").lower().startswith("vcls-"))
                    continue
                for vm in host_vms:
                    if not isinstance(vm, dict) or not vm.get("vm"):
                        continue
                    vid = str(vm["vm"])
                    vname = str(vm.get("name") or vid)
                    vlow = vname.lower()
                    if vlow.startswith("vcls-") or "supervisorcontrolplanevm" in vlow or vlow.startswith("cci-ns-controller-manager-"):
                        _log("info", f"VCF Shutdown — {dom_name} Migrate Skipped", f"Skipped EAM/Supervisor system VM '{vname}' on {h_fqdn} (locked by vSphere Supervisor).")
                        continue
                    pwr = str(vm.get("power_state") or "POWERED_OFF").upper()
                    try:
                        res = client.migrate_vm_to_host(vid, anchor_moref, power_state=pwr)
                        migrated_count += 1
                        actions.append({"vm": vname, "from_host": h_fqdn, "to_host": anchor_fqdn, "power_state": pwr, "status": "ok", "method": res["method"]})
                        _log("info", f"VCF Shutdown — {dom_name} Migrated VM", f"Migrated '{vname}' ({pwr}) from {h_fqdn} -> {anchor_fqdn} ({res['method']})")
                    except VCenterApiError as exc:
                        err = f"{vname} ({h_fqdn} -> {anchor_fqdn}): {exc}"
                        errors.append(err)
                        actions.append({"vm": vname, "from_host": h_fqdn, "to_host": anchor_fqdn, "status": "error", "error": str(exc)})
                        _log("error", f"VCF Shutdown — {dom_name} Migrate Failed", err)
        _log(
            "warning" if errors else "info",
            f"VCF Shutdown — {dom_name} (Step B0 Done)",
            f"Migrated {migrated_count} VM(s) to '{anchor_fqdn}' ({skipped_already} already on {anchor_fqdn}); errors={len(errors)}",
        )
        return {
            "ok": len(errors) == 0,
            "domain": dom_name,
            "step": step_clean,
            "target_host": anchor_fqdn,
            "migrated_count": migrated_count,
            "already_on_target": skipped_already,
            "actions": actions,
            "errors": errors,
            "summary": f"Migrated {migrated_count} VM(s) onto lowest-order host '{anchor_fqdn}' ({skipped_already} already there). Proceed to Step B1.",
        }

    # Safety guards for self-hosted / Management vCenter domains
    if self_hosted_vc and vc_is_running and step_clean in ("maintenance_mode_last_host", "shutdown_hosts"):
        vc_name = str((vc_item or {}).get("name") or "vCenter Server")
        raise ValueError(
            f"{vc_name} is still Running on this domain. Complete Step B2 (Shut Down vCenter) "
            f"and wait until it turns Blue before running '{step_clean}'."
        )

    # Choose target hosts in descending DNS order (highest -> lowest)
    target_hosts = list(hosts_desc)
    skipped_host_names: list[str] = []
    if step_clean == "maintenance_mode":
        # Keep the lowest-order anchor host (and any host still running vCenter) OUT of Maintenance Mode in Step B1
        kept_hosts = [h for h in hosts_desc if _is_anchor_host(h) or (self_hosted_vc and _is_vcenter_host(h))]
        other_hosts = [h for h in hosts_desc if h not in kept_hosts]
        skipped_host_names = [str(h.get("fqdn") or h.get("name") or "") for h in kept_hosts]
        target_hosts = other_hosts
        _log(
            "info",
            f"VCF Shutdown — {dom_name} (Step B1 Guard)",
            f"Keeping {', '.join(skipped_host_names)} OUT of Maintenance Mode (lowest-order anchor / vCenter host). Entering Maintenance Mode on {len(target_hosts)} other host(s) (highest -> lowest).",
        )
    elif step_clean == "maintenance_mode_last_host":
        # Target the lowest-order anchor host (and any vCenter host if different) directly via ESXi API
        last_hosts = [h for h in hosts_desc if _is_anchor_host(h) or (self_hosted_vc and _is_vcenter_host(h))]
        target_hosts = last_hosts or [anchor_host]

    step_label = {
        "vsan_shutdown": "vSAN Cluster Maintenance / Shutdown",
        "maintenance_mode": f"Enter ESXi Maintenance Mode (All Except {anchor_fqdn})",
        "maintenance_mode_last_host": f"Enter ESXi Maintenance Mode (Last Host: {anchor_fqdn} — Direct ESXi)",
        "shutdown_hosts": "Shut Down ESXi Hosts (Highest -> Lowest)",
    }[step_clean]
    _log(
        "info",
        f"VCF Shutdown — {dom_name} ({step_label})",
        f"Starting {step_label} for {len(target_hosts)} ESXi host(s): {', '.join(str(h.get('fqdn') or h.get('name') or '') for h in target_hosts)}",
    )

    vsan_mode = "noAction" if step_clean == "vsan_shutdown" else ("ensureObjectAccessibility" if domain_record.get("vsan_enabled") else "")
    actions = []
    errors = []

    anchor_match = next((vc_host_map[k] for k in _host_keys(anchor_host) if k in vc_host_map), None)
    anchor_moref = anchor_match[1] if anchor_match else ""

    def _process_single_host(h: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
        h_fqdn = str(h.get("fqdn") or h.get("name") or "").strip()
        h_ip = str(h.get("ip") or "").strip()
        h_target = h_ip or h_fqdn
        if step_clean == "shutdown_hosts" and str(h.get("status") or "") == "not_running":
            _log("info", f"VCF Shutdown — {dom_name} Host", f"{h_fqdn or h_target} is already powered off (Not Running).")
            return {"host": h_fqdn or h_target, "status": "already_off", "detail": "Already powered off"}, None
        lookup_keys = [k.lower() for k in (h_fqdn, h_fqdn.split(".")[0], h_ip) if k]
        vc_match = next((vc_host_map[k] for k in lookup_keys if k in vc_host_map), None)

        try:
            if vc_match and step_clean != "maintenance_mode_last_host":
                cfg, moref = vc_match
                with VCenterClient(cfg) as client:
                    if step_clean in ("vsan_shutdown", "maintenance_mode"):
                        # Pre-flight stuck-VM / VKS / Supervisor check before entering Maintenance Mode on this host:
                        # 1) Shut down any running non-vCLS VM (Guest OS first -> 8s wait -> Power Off fallback, incl. direct ESXi for EAM-locked VMs)
                        # 2) Migrate them to the lowest-order anchor host
                        # 3) Enter Maintenance Mode (with 15s direct ESXi fallback + auto-shutdown)
                        try:
                            host_vms = client.list_vms_on_host(moref)
                        except VCenterApiError:
                            host_vms = []
                        vc_self_short = str((vc_esxi_host or {}).get("vm_name") or (vc_item or {}).get("name") or "").split(".")[0].strip().lower()
                        stuck_vms_on_host = [
                            v for v in host_vms
                            if isinstance(v, dict)
                            and not str(v.get("name") or "").lower().startswith("vcls-")
                            and not (vc_self_short and vc_self_short in str(v.get("name") or "").lower())
                        ]
                        for v in stuck_vms_on_host:
                            vid = str(v.get("vm") or "")
                            vname = str(v.get("name") or vid)
                            vlow = vname.lower()
                            pwr = str(v.get("power_state") or "").upper()
                            if pwr == "POWERED_ON":
                                if "supervisorcontrolplanevm" in vlow:
                                    if esxi_root_password and h_target:
                                        _log("info", f"VCF Shutdown — Pre-Maint VM Check ({h_fqdn})", f"Found running '{vname}' on {h_fqdn} — trying Guest OS Shutdown first, then Power Off via ESXi API.")
                                        d_res = VCenterClient.esxi_direct_shutdown_vms_by_substring(
                                            h_target,
                                            esxi_root_password,
                                            name_substring=vname,
                                            force_power_off=False,
                                            wait_seconds_before_poweroff=8,
                                        )
                                        for item in d_res:
                                            _log("info", f"VCF Shutdown — Pre-Maint VM Stopped ({h_fqdn})", f"'{item.get('vm_name')}' stopped via {item.get('method') or item.get('status')}")
                                else:
                                    try:
                                        s_res = client.shutdown_vm_graceful(vid)
                                        _log("info", f"VCF Shutdown — Pre-Maint VM Stopped ({h_fqdn})", f"Stopped running VM '{vname}' via {s_res['method']}")
                                    except VCenterApiError as v_exc:
                                        if esxi_root_password and h_target:
                                            _log("warning", f"VCF Shutdown — Pre-Maint Direct ESXi ({h_fqdn})", f"vCenter could not stop '{vname}' ({v_exc}) — trying Guest OS Shutdown -> Power Off via ESXi API.")
                                            try:
                                                d_res = VCenterClient.esxi_direct_shutdown_vms_by_substring(
                                                    h_target,
                                                    esxi_root_password,
                                                    name_substring=vname,
                                                    force_power_off=False,
                                                    wait_seconds_before_poweroff=8,
                                                )
                                                for item in d_res:
                                                    _log("info", f"VCF Shutdown — Pre-Maint VM Stopped ({h_fqdn})", f"'{item.get('vm_name')}' stopped via {item.get('method') or item.get('status')}")
                                            except VCenterApiError as d_exc:
                                                _log("warning", f"VCF Shutdown — Pre-Maint VM ({h_fqdn})", f"Could not stop '{vname}' via ESXi: {d_exc}")
                                        else:
                                            _log("warning", f"VCF Shutdown — Pre-Maint VM ({h_fqdn})", f"Could not stop '{vname}': {v_exc}")
                            # Migrate the stopped VM to the lowest-order anchor host if possible
                            if anchor_moref and anchor_moref != moref and vid:
                                try:
                                    m_res = client.migrate_vm_to_host(vid, anchor_moref, power_state="POWERED_OFF")
                                    _log("info", f"VCF Shutdown — Pre-Maint Migrate ({h_fqdn})", f"Migrated '{vname}' -> {anchor_fqdn} ({m_res['method']})")
                                except VCenterApiError as m_exc:
                                    _log("info", f"VCF Shutdown — Pre-Maint Migrate Skipped ({h_fqdn})", f"Skipped migrating '{vname}' to {anchor_fqdn} ({m_exc}); VM is powered off so Maint. Mode can proceed.")

                        res = client.enter_host_maintenance_mode(moref, vsan_mode=vsan_mode)
                        # After issuing Maintenance Mode via vCenter, poll up to 15s; if WCP/Supervisor blocks vCenter's task,
                        # fall back directly to ESXi /sdk SOAP (ha-host) so Maintenance Mode + Host Shutdown succeed immediately.
                        if step_clean == "maintenance_mode":
                            h_key_fq = h_fqdn.lower()
                            h_key_sh = h_key_fq.split(".")[0] if h_key_fq and not h_key_fq[0].isdigit() else ""
                            deadline = time.monotonic() + 15.0
                            in_maint = False
                            while time.monotonic() < deadline:
                                try:
                                    m_map = client.get_hosts_maintenance_state()
                                    if m_map.get(h_key_fq) or (h_key_sh and m_map.get(h_key_sh)):
                                        in_maint = True
                                        break
                                except VCenterApiError:
                                    break
                                time.sleep(3.0)
                            if in_maint:
                                if auto_shutdown_hosts:
                                    shut_res = client.shutdown_host(moref, force=True)
                                    res = {**res, "auto_shutdown": True, "shutdown_result": shut_res}
                                    _log("info", f"VCF Shutdown — {dom_name} Host Auto-Shutdown", f"{h_fqdn or h_target} entered Maintenance Mode -> initiated host shutdown via {cfg.host}")
                                else:
                                    _log("info", f"VCF Shutdown — {dom_name} Host Maint. Ready", f"{h_fqdn or h_target} is now in Maintenance Mode (auto-shutdown unchecked).")
                            elif esxi_root_password and h_target:
                                _log(
                                    "warning",
                                    f"VCF Shutdown — Direct ESXi Maint. Fallback ({h_fqdn or h_target})",
                                    f"vCenter Maintenance Mode did not complete within 15s — entering Maintenance Mode directly via ESXi {h_target}.",
                                )
                                VCenterClient.esxi_direct_host_action(h_target, esxi_root_password, action="enter_maintenance", vsan_mode=vsan_mode)
                                if auto_shutdown_hosts:
                                    time.sleep(4.0)
                                    shut_res = VCenterClient.esxi_direct_host_action(h_target, esxi_root_password, action="shutdown")
                                    res = {**res, "auto_shutdown": True, "via": "esxi_direct_fallback", "shutdown_result": shut_res}
                                    _log("info", f"VCF Shutdown — {dom_name} Host Auto-Shutdown (Direct ESXi)", f"{h_fqdn or h_target} entered Maintenance Mode & initiated shutdown directly via ESXi API.")
                                else:
                                    res = {**res, "via": "esxi_direct_fallback"}
                                    _log("info", f"VCF Shutdown — {dom_name} Host Maint. Ready (Direct ESXi)", f"{h_fqdn or h_target} entered Maintenance Mode directly via ESXi API.")
                            else:
                                _log("info", f"VCF Shutdown — {dom_name} Host Maint. Pending", f"{h_fqdn or h_target} still entering Maintenance Mode after 15s — run Step C once it turns Cyan.")
                    else:
                        res = client.shutdown_host(moref, force=True)
                _log("info", f"VCF Shutdown — {dom_name} Host", f"{step_label} submitted for {h_fqdn or h_target} via {cfg.host}")
                return {"host": h_fqdn or h_target, "via": cfg.host, "status": "ok", "result": res}, None
            if esxi_root_password and h_target:
                direct_act = "shutdown" if step_clean == "shutdown_hosts" else "enter_maintenance"
                if direct_act == "enter_maintenance":
                    # On Management / self-hosted vCenter domains, Step B3 configures ESXi VM AutoStart for vCenter
                    # and intentionally keeps the lowest-order host OUT of Maintenance Mode so vCenter auto-starts on boot!
                    if step_clean == "maintenance_mode_last_host" and self_hosted_vc:
                        vc_vm_short = str((vc_esxi_host or {}).get("vm_name") or (vc_item or {}).get("name") or "").split(".")[0].strip()
                        if not vc_vm_short:
                            raise VCenterApiError(f"Could not determine vCenter VM name for '{dom_name}' AutoStart.")
                        a_res = VCenterClient.esxi_direct_enable_vm_autostart(h_target, esxi_root_password, vc_vm_short)
                        _log(
                            "info",
                            f"VCF Shutdown — AutoStart Configured ({h_fqdn or h_target})",
                            f"Marked '{a_res['vm_name']}' for ESXi Auto-Start (startOrder=1, powerOn) on {h_fqdn or h_target} and kept host OUT of Maintenance Mode so vCenter boots automatically on restart.",
                        )
                        return {"host": h_fqdn or h_target, "via": "esxi_direct", "status": "ok", "result": a_res}, None
                    # Pre-flight VKS/Supervisor/stuck VM check on the last host directly via ESXi API before Maintenance Mode
                    for vks_pat in ("supervisorcontrolplanevm", "vks-", "cci-ns-controller-manager-"):
                        try:
                            d_res = VCenterClient.esxi_direct_shutdown_vms_by_substring(
                                h_target,
                                esxi_root_password,
                                name_substring=vks_pat,
                                force_power_off=False,
                                wait_seconds_before_poweroff=8,
                            )
                            for item in d_res:
                                if item.get("status") == "ok":
                                    _log(
                                        "info",
                                        f"VCF Shutdown — Pre-Maint VKS VM ({h_fqdn or h_target})",
                                        f"Stopped '{item.get('vm_name')}' directly on {h_fqdn or h_target} via {item.get('method')} before Maintenance Mode.",
                                    )
                        except VCenterApiError as v_exc:
                            _log("warning", f"VCF Shutdown — Pre-Maint VKS Check ({h_fqdn or h_target})", str(v_exc))
                res = VCenterClient.esxi_direct_host_action(h_target, esxi_root_password, action=direct_act, vsan_mode=vsan_mode)
                _log("info", f"VCF Shutdown — {dom_name} Host (Direct ESXi)", f"{step_label} submitted directly to {h_fqdn or h_target}")
                return {"host": h_fqdn or h_target, "via": "esxi_direct", "status": "ok", "result": res}, None
            msg = f"{h_fqdn or h_target}: vCenter is offline and no ESXI_ROOT_PASSWORD is set in .env for direct ESXi shutdown."
            _log("error", f"VCF Shutdown — {dom_name} Host Failed", msg)
            return {"host": h_fqdn or h_target, "status": "error", "error": msg}, msg
        except VCenterApiError as exc:
            err = f"{h_fqdn or h_target}: {exc}"
            _log("error", f"VCF Shutdown — {dom_name} Host Failed", err)
            return {"host": h_fqdn or h_target, "status": "error", "error": str(exc)}, err

    # Run Maintenance Mode / vSAN steps in PARALLEL across all target hosts; run Step C (shutdown_hosts) sequentially highest -> lowest
    if step_clean in ("maintenance_mode", "vsan_shutdown") and len(target_hosts) > 1:
        with ThreadPoolExecutor(max_workers=min(len(target_hosts), 8)) as pool:
            host_results = list(pool.map(_process_single_host, target_hosts))
    else:
        host_results = [_process_single_host(h) for h in target_hosts]

    for act_obj, err_msg in host_results:
        actions.append(act_obj)
        if err_msg:
            errors.append(err_msg)

    ok_cnt = sum(1 for a in actions if a.get("status") == "ok")
    _log(
        "warning" if errors else "info",
        f"VCF Shutdown — {dom_name} ({step_label}) Done",
        f"Submitted for {ok_cnt}/{len(target_hosts)} host(s); errors={len(errors)}",
    )
    skip_note = f" (Kept {', '.join(skipped_host_names)} online — proceed to Step B2 next.)" if skipped_host_names else ""
    return {
        "ok": len(errors) == 0,
        "domain": dom_name,
        "step": step_clean,
        "actions": actions,
        "errors": errors,
        "skipped_hosts": skipped_host_names,
        "summary": f"{step_label}: submitted for {ok_cnt}/{len(target_hosts)} host(s) in '{dom_name}'.{skip_note}",
    }


def run_domain_startup_step(
    domain_record: dict[str, Any],
    step: str,
    vc_configs: list[VCenterConfig],
    esxi_root_password: str = "",
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Execute one ordered VCF 9.1.x startup step: S1 exit_maintenance, S2 start_vcenter, S3 start_nsx, S4 start_core_appliances, S5a start_vmsp_cp, S5b start_vmsp_workers."""
    def _log(level: str, title: str, msg: str) -> None:
        if log_fn:
            log_fn(level, title, msg)

    dom_name = str(domain_record.get("name") or "domain")
    step_clean = step.strip().lower()
    if step_clean not in (
        "exit_maintenance",
        "start_vcenter",
        "start_nsx",
        "start_core_appliances",
        "start_vmsp_cp",
        "start_vmsp_workers",
    ):
        raise ValueError(f"Unsupported startup step: {step}")

    items = domain_record.get("items") or []
    hosts_raw = [it for it in items if str(it.get("category_key") or "") == "esxi_host"]
    hosts_asc = sorted(hosts_raw, key=lambda h: _natural_sort_key(str(h.get("fqdn") or h.get("name") or "")))
    vc_item = next((it for it in items if str(it.get("category_key") or "") == "vcenter"), None)
    anchor_host = hosts_asc[0] if hosts_asc else None
    vc_esxi_host = domain_record.get("vcenter_esxi_host") if isinstance(domain_record.get("vcenter_esxi_host"), dict) else None
    self_hosted_vc = bool(domain_record.get("self_hosted_vcenter"))

    # Step S1: Exit Maintenance Mode on all ESXi hosts (lowest -> highest, in parallel)
    if step_clean == "exit_maintenance":
        if not hosts_asc:
            raise ValueError(f"No ESXi hosts found for domain '{dom_name}'.")
        _log("info", f"VCF Startup — {dom_name} (Step S1 Exit Maint. Mode)", f"Exiting Maintenance Mode on {len(hosts_asc)} ESXi host(s) in parallel (lowest -> highest).")

        # Build vCenter host map if any vCenter is already reachable
        vc_host_map: dict[str, tuple[VCenterConfig, str]] = {}
        for cfg in vc_configs:
            if not (cfg.host and cfg.password):
                continue
            if _tcp_probe(cfg.host, 443, timeout=1.0)[0] != "running":
                continue
            try:
                with VCenterClient(cfg) as client:
                    for h in client.list_hosts():
                        if isinstance(h, dict) and h.get("host") and h.get("name"):
                            hn = str(h["name"]).strip().lower()
                            vc_host_map[hn] = (cfg, str(h["host"]))
                            if not hn[0].isdigit():
                                vc_host_map[hn.split(".")[0]] = (cfg, str(h["host"]))
            except VCenterApiError:
                pass

        def _exit_one(h: dict[str, Any]) -> tuple[dict[str, Any], str | None]:
            h_fqdn = str(h.get("fqdn") or h.get("name") or "").strip()
            h_ip = str(h.get("ip") or "").strip()
            h_target = h_ip or h_fqdn
            keys = [k.lower() for k in (h_fqdn, h_fqdn.split(".")[0] if h_fqdn and not h_fqdn[0].isdigit() else "", h_ip) if k]
            vc_match = next((vc_host_map[k] for k in keys if k in vc_host_map), None)
            try:
                if vc_match:
                    cfg, moref = vc_match
                    with VCenterClient(cfg) as client:
                        res = client.exit_host_maintenance_mode(moref)
                    _log("info", f"VCF Startup — {dom_name} Host", f"Exited Maintenance Mode on {h_fqdn or h_target} via {cfg.host}")
                    return {"host": h_fqdn or h_target, "via": cfg.host, "status": "ok", "result": res}, None
                if esxi_root_password and h_target:
                    res = VCenterClient.esxi_direct_host_action(h_target, esxi_root_password, action="exit_maintenance")
                    _log("info", f"VCF Startup — {dom_name} Host (Direct ESXi)", f"Exited Maintenance Mode directly on {h_fqdn or h_target}")
                    return {"host": h_fqdn or h_target, "via": "esxi_direct", "status": "ok", "result": res}, None
                msg = f"{h_fqdn or h_target}: vCenter is offline and no ESXI_ROOT_PASSWORD is set in .env."
                _log("error", f"VCF Startup — {dom_name} Host Failed", msg)
                return {"host": h_fqdn or h_target, "status": "error", "error": msg}, msg
            except VCenterApiError as exc:
                if "not allowed in the current state" in str(exc).lower():
                    _log("info", f"VCF Startup — {dom_name} Host", f"{h_fqdn or h_target} is already active (not in Maintenance Mode).")
                    return {"host": h_fqdn or h_target, "status": "ok", "result": "already_active"}, None
                err = f"{h_fqdn or h_target}: {exc}"
                _log("error", f"VCF Startup — {dom_name} Host Failed", err)
                return {"host": h_fqdn or h_target, "status": "error", "error": str(exc)}, err

        with ThreadPoolExecutor(max_workers=max(1, min(len(hosts_asc), 8))) as pool:
            results = list(pool.map(_exit_one, hosts_asc))
        actions = [r[0] for r in results]
        errors = [r[1] for r in results if r[1]]
        ok_cnt = sum(1 for a in actions if a.get("status") == "ok")
        return {
            "ok": len(errors) == 0,
            "domain": dom_name,
            "step": step_clean,
            "actions": actions,
            "errors": errors,
            "summary": f"Exit Maintenance Mode submitted for {ok_cnt}/{len(hosts_asc)} ESXi host(s) in '{dom_name}'.",
        }

    # Step S2: Start Domain vCenter Server (scans ALL domain ESXi hosts directly if self-hosted or if parent vCenter can't find it)
    if step_clean == "start_vcenter":
        if vc_item and vc_item.get("status") == "running":
            return {"ok": True, "domain": dom_name, "step": step_clean, "summary": f"vCenter '{vc_item.get('name')}' is already Running."}
        if not self_hosted_vc:
            # Workload vCenter runs on Management Domain — try via Management vCenter first, with direct ESXi host scan fallback
            return startup_domain_appliances(
                domain_record,
                vc_configs,
                log_fn=log_fn,
                only_vcenter=True,
                esxi_root_password=esxi_root_password,
            )
        # Self-hosted Management vCenter: scan ALL reachable ESXi hosts in this domain (lowest-order anchor first, then all others in case it moved!)
        if not esxi_root_password:
            raise ValueError("ESXI_ROOT_PASSWORD is required in .env to power on Management vCenter directly from ESXi.")
        vc_vm_short = str((vc_esxi_host or {}).get("vm_name") or (vc_item or {}).get("name") or "").split(".")[0].strip()
        if not vc_vm_short:
            raise ValueError(f"Could not determine vCenter VM name for '{dom_name}'.")
        found = _scan_esxi_hosts_and_start_vm(domain_record, vc_vm_short, esxi_root_password, log_fn=log_fn)
        if found:
            h_addr, vm_found = found
            _log("info", f"VCF Startup — {dom_name} vCenter (Direct ESXi)", f"Found & powered on '{vm_found.get('vm_name')}' directly on ESXi host {h_addr} ({vm_found.get('status')}).")
            return {
                "ok": True,
                "domain": dom_name,
                "step": step_clean,
                "actions": [vm_found],
                "errors": [],
                "summary": f"Found & powered on '{vm_found.get('vm_name')}' on {h_addr} — wait for vCenter to turn Green before Step S3.",
            }
        raise ValueError(f"Could not find VM '{vc_vm_short}' on any reachable ESXi host in '{dom_name}'.")

    # Step S3: Start NSX Managers -> NSX Edges via vCenter
    if step_clean == "start_nsx":
        return startup_domain_appliances(domain_record, vc_configs, log_fn=log_fn, only_nsx=True)

    # Step S4: Start Core Management Appliances (standalone VMs only: SDDC Manager -> VCF Ops -> Licensing -> Collector -> Automation; excludes VMSP & VMSP-hosted pod services)
    if step_clean == "start_core_appliances":
        return startup_domain_appliances(
            domain_record,
            vc_configs,
            log_fn=log_fn,
            exclude_vcenter=True,
            exclude_nsx=True,
            exclude_vmsp=True,
        )

    # Step S5a / S5b: Start VCF Services Runtime (VMSP / mgmt-vsp01-*) — Control Plane VMs first (less CPU/RAM), then Worker VMs after 5 min
    if step_clean in ("start_vmsp_cp", "start_vmsp_workers"):
        sr_tokens = ("-vsp", "vsp01-", "services-runtime", "services_runtime", "vcf-runtime", "vcfsr", "vsr-", "fleet-runtime")
        matched_vc: VCenterConfig | None = None
        vmsp_vms: list[dict[str, Any]] = []
        for cfg in vc_configs:
            if not (cfg.host and cfg.password):
                continue
            if _tcp_probe(cfg.host, 443, timeout=1.0)[0] != "running":
                continue
            try:
                with VCenterClient(cfg) as client:
                    vms = client.list_vms()
                    found = [v for v in vms if isinstance(v, dict) and any(t in str(v.get("name") or "").lower() for t in sr_tokens)]
                    if found:
                        matched_vc = cfg
                        vmsp_vms = found
                        break
            except VCenterApiError:
                continue
        if not matched_vc or not vmsp_vms:
            raise ValueError(f"No VCF Services Runtime (VMSP / mgmt-vsp01-*) VMs found on reachable vCenter(s) for '{dom_name}'.")

        # Per Broadcom TechDocs: Control Plane VMs have LESS CPU and Memory than Worker VMs
        sizes = sorted({(int(v.get("cpu_count") or 0), int(v.get("memory_size_MiB") or 0)) for v in vmsp_vms})
        min_size = sizes[0]
        cp_vms = [v for v in vmsp_vms if (int(v.get("cpu_count") or 0), int(v.get("memory_size_MiB") or 0)) == min_size]
        worker_vms = [v for v in vmsp_vms if v not in cp_vms]
        chosen = cp_vms if step_clean == "start_vmsp_cp" else (worker_vms or vmsp_vms)
        chosen.sort(key=lambda v: _natural_sort_key(str(v.get("name") or "")))
        role_label = "Control Plane" if step_clean == "start_vmsp_cp" else "Worker Node"

        actions = []
        errors = []
        with VCenterClient(matched_vc) as client:
            for vm in chosen:
                vid = str(vm.get("vm") or "")
                vname = str(vm.get("name") or vid)
                if str(vm.get("power_state") or "").upper() == "POWERED_ON":
                    actions.append({"vm": vname, "role": role_label, "status": "already_on"})
                    continue
                try:
                    client.power_on_vm(vid)
                    actions.append({"vm": vname, "role": role_label, "status": "ok"})
                    _log("info", f"VCF Startup — VMSP {role_label}", f"Powered on '{vname}' ({vm.get('cpu_count', 0)} vCPU / {int(vm.get('memory_size_MiB') or 0) // 1024} GB) via {matched_vc.host}")
                except VCenterApiError as exc:
                    err = f"{vname}: {exc}"
                    errors.append(err)
                    actions.append({"vm": vname, "role": role_label, "status": "error", "error": str(exc)})
                    _log("error", f"VCF Startup — VMSP {role_label} Failed", err)

        started = sum(1 for a in actions if a.get("status") == "ok")
        next_hint = " Wait 5 minutes, then click S5b (Worker VMs)." if step_clean == "start_vmsp_cp" else " Allow 15-20 minutes for service-startup.service recovery."
        return {
            "ok": len(errors) == 0,
            "domain": dom_name,
            "step": step_clean,
            "actions": actions,
            "errors": errors,
            "summary": f"Powered on {started}/{len(chosen)} VMSP {role_label} VM(s) in '{dom_name}'.{next_hint}",
        }

    raise ValueError(f"Unhandled startup step: {step}")


class VcfFullShutdownOrchestrator:
    """Hands-free background orchestrator ('Magic Button') that shuts down VKS -> Workload Domains -> Management Domain in strict VCF 9.1.x order."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_path: Path | None = None
        self._state: dict[str, Any] = {
            "running": False,
            "cancel_requested": False,
            "phase": "idle",
            "current_action": "",
            "step_index": 0,
            "total_steps": 0,
            "started_at": 0,
            "finished_at": 0,
            "outcome": "",
            "error": "",
            "history": [],
        }

    def _persist_locked(self) -> None:
        if self._state_path is None:
            return
        try:
            data = _load_shutdown_progress(self._state_path)
            data["full_shutdown"] = {**self._state, "history": list(self._state["history"])}
            _save_shutdown_progress(self._state_path, data)
        except Exception:
            pass

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {**self._state, "history": list(self._state["history"])}

    def request_cancel(self) -> dict[str, Any]:
        with self._lock:
            self._cancel.set()
            if self._state["running"]:
                if not self._thread or not self._thread.is_alive():
                    self._state["running"] = False
                    self._state["cancel_requested"] = False
                    self._state["phase"] = "cancelled"
                    self._state["outcome"] = "cancelled"
                    self._state["finished_at"] = int(time.time())
                    self._state["current_action"] = "Cancelled (cleared stale state)."
                else:
                    self._state["cancel_requested"] = True
                    self._state["current_action"] = "Cancellation requested — stopping after current step..."
                self._persist_locked()
            return {**self._state, "history": list(self._state["history"])}

    def reset(self, state_path: Path | None = None) -> dict[str, Any]:
        """Cancel any active run and reset Magic Shutdown state & history back to idle."""
        with self._lock:
            self._cancel.set()
            if state_path is not None:
                self._state_path = state_path
            self._state = {
                "running": False,
                "cancel_requested": False,
                "phase": "idle",
                "current_action": "",
                "step_index": 0,
                "total_steps": 0,
                "started_at": 0,
                "finished_at": 0,
                "outcome": "",
                "error": "",
                "history": [],
            }
            if self._state_path is not None:
                try:
                    data = _load_shutdown_progress(self._state_path)
                    data.pop("full_shutdown", None)
                    data["active_stages"] = {}
                    data["host_steps"] = {}
                    _save_shutdown_progress(self._state_path, data)
                except Exception:
                    pass
            return {**self._state, "history": []}

    def _update(self, **kwargs: Any) -> None:
        with self._lock:
            self._state.update(kwargs)
            self._persist_locked()

    def _record_step(self, msg: str, level: str = "info", log_fn: Callable[[str, str, str], None] | None = None) -> None:
        ts = time.strftime("%H:%M:%S")
        with self._lock:
            self._state["history"].append({"ts": ts, "level": level, "message": msg})
            self._state["history"] = self._state["history"][-60:]
            self._state["current_action"] = msg
            self._persist_locked()
        if log_fn:
            log_fn(level, "VCF Magic Shutdown", msg)

    def _wait_until(
        self,
        check_fn: Callable[[], bool],
        timeout_sec: float,
        poll_sec: float = 5.0,
        label: str = "",
    ) -> bool:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if self._cancel.is_set():
                return False
            try:
                if check_fn():
                    return True
            except Exception:
                pass
            # Sleep in 1s slices so cancel responds immediately
            for _ in range(int(poll_sec)):
                if self._cancel.is_set() or time.monotonic() >= deadline:
                    break
                time.sleep(1.0)
        return False

    def start(
        self,
        get_state_fn: Callable[[], dict[str, Any]],
        save_startup_plan_fn: Callable[[dict[str, Any]], None],
        inventory: dict[str, Any],
        wld_vc_cfg: VCenterConfig | None,
        vc_configs: list[VCenterConfig],
        esxi_root_password: str,
        state_path: Path,
        log_fn: Callable[[str, str, str], None] | None = None,
        resumed: bool = False,
        prior_history: list[dict[str, Any]] | None = None,
        prior_started_at: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            if self._state["running"]:
                raise ValueError("Full VCF Fleet Shutdown is already running.")
            self._cancel.clear()
            self._state_path = state_path
            self._state = {
                "running": True,
                "cancel_requested": False,
                "phase": "resuming" if resumed else "starting",
                "current_action": (
                    "Resuming Full VCF Fleet Shutdown after gui.py restart — checking live state..."
                    if resumed
                    else "Snapshotting live VCF state & Startup Plan JSON..."
                ),
                "step_index": 0,
                "total_steps": 12,
                "started_at": int(prior_started_at or time.time()),
                "finished_at": 0,
                "outcome": "running",
                "error": "",
                "history": list(prior_history or [])[-60:],
            }
            self._persist_locked()
            # Clear any stale previous full_startup record so Startup starts fresh after this shutdown
            try:
                _d = _load_shutdown_progress(state_path)
                if "full_startup" in _d:
                    _d.pop("full_startup", None)
                    _save_shutdown_progress(state_path, _d)
            except Exception:
                pass
            FULL_STARTUP_ORCHESTRATOR.reset(None)

        def _worker() -> None:
            if resumed:
                self._record_step(
                    "gui.py restarted mid-shutdown — gracefully resuming Full VCF Fleet Shutdown from live state (skipping already powered-off items).",
                    "warning",
                    log_fn,
                )
            step_no = 0

            def _next_step(phase: str, msg: str) -> bool:
                nonlocal step_no
                if self._cancel.is_set():
                    self._record_step("Aborted by user.", "warning", log_fn)
                    self._update(running=False, phase="cancelled", outcome="cancelled", finished_at=int(time.time()))
                    return False
                step_no += 1
                self._update(phase=phase, step_index=step_no)
                self._record_step(msg, "info", log_fn)
                return True

            try:
                state = get_state_fn()
                try:
                    save_startup_plan_fn(state)
                except Exception:
                    pass
                domains = list(state.get("domains") or [])
                has_vks = any(d.get("type") == "VKS" for d in domains)
                wld_doms = [d for d in domains if d.get("type") == "WORKLOAD"]
                mgmt_doms = [d for d in domains if d.get("type") == "MANAGEMENT"]
                total = (1 if has_vks else 0) + len(wld_doms) * 6 + len(mgmt_doms) * 7
                self._update(total_steps=max(1, total))

                # 1. VKS Stage (if present and not already powered off)
                vks_items_now = [it for d in domains if d.get("type") == "VKS" for it in (d.get("items") or [])]
                vks_all_off = bool(vks_items_now) and all(it.get("status") in ("not_running", "pending_host_shutdown") for it in vks_items_now)
                if has_vks and wld_vc_cfg and not vks_all_off:
                    if not _next_step("vks", "Stage 1: Shutting down VKS Workload Clusters & Supervisor Control Plane VMs..."):
                        return
                    mark_shutdown_in_progress(state_path, "VKS", active=True)
                    try:
                        vks_res = shutdown_vks_gracefully(inventory, wld_vc_cfg, log_fn=log_fn, esxi_root_password=esxi_root_password)
                        self._record_step(str(vks_res.get("summary") or "VKS shutdown submitted."), "info", log_fn)
                    except Exception as exc:
                        self._record_step(f"VKS shutdown warning: {exc}", "warning", log_fn)
                    self._wait_until(
                        lambda: all(
                            it.get("status") in ("not_running", "pending_host_shutdown")
                            for d in (get_state_fn().get("domains") or [])
                            if d.get("type") == "VKS"
                            for it in (d.get("items") or [])
                        ),
                        timeout_sec=75.0,
                        poll_sec=5.0,
                    )

                # Helper to shut down a Workload or Management domain end-to-end
                def _run_domain(dom_name: str, is_mgmt: bool) -> bool:
                    def _fresh_dom() -> dict[str, Any] | None:
                        st_now = get_state_fn()
                        return next((d for d in (st_now.get("domains") or []) if str(d.get("name") or "").lower() == dom_name.lower()), None)

                    dom = _fresh_dom()
                    if not dom:
                        return True
                    # If every item & ESXi host in this domain is already Not Running, skip cleanly (critical for fast resume after restart!)
                    dom_items_live = dom.get("items") or []
                    if dom_items_live and all(it.get("status") == "not_running" for it in dom_items_live):
                        self._record_step(f"{dom_name}: All {len(dom_items_live)} component(s) & ESXi host(s) are already powered off — skipping.", "info", log_fn)
                        return True

                    # a) Non-VCF / Other VMs first
                    running_other = [v for v in (dom.get("other_vms") or []) if v.get("status") == "running"]
                    if running_other:
                        self._record_step(f"{dom_name}: Shutting down {len(running_other)} non-VCF VM(s)...", "info", log_fn)
                        for vm in running_other:
                            if self._cancel.is_set():
                                return False
                            vc_h = str(vm.get("vcenter_host") or "").lower()
                            target_vc = next((c for c in vc_configs if c.host.lower() == vc_h), None) or (vc_configs[0] if vc_configs else None)
                            if not target_vc:
                                continue
                            try:
                                shutdown_single_vm_guest(target_vc, str(vm["vm_id"]), str(vm.get("name") or ""), action="guest_shutdown", log_fn=log_fn)
                            except Exception:
                                try:
                                    shutdown_single_vm_guest(target_vc, str(vm["vm_id"]), str(vm.get("name") or ""), action="power_off", log_fn=log_fn)
                                except Exception as p_exc:
                                    self._record_step(f"{dom_name}: Could not stop non-VCF VM {vm.get('name')}: {p_exc}", "warning", log_fn)

                    # b) Step 1 Appliances (for Mgmt: non-NSX/non-vCenter; for WLD: NSX)
                    dom = _fresh_dom() or dom
                    if is_mgmt:
                        # Optional Section 2a: Automated VMSP KB 454795 Shutdown via SDDC Manager SSH
                        import os as _os
                        if str(_os.getenv("AUTO_VMSP_SHUTDOWN") or "").strip().lower() in ("1", "true", "yes"):
                            sddc_item = next((it for it in (dom.get("items") or []) if it.get("category_key") == "sddc_manager"), None)
                            sddc_host = str((sddc_item or {}).get("fqdn") or (sddc_item or {}).get("ip") or "").strip()
                            if sddc_host and _os.getenv("SDDC_SSH_PASSWORD"):
                                try:
                                    self._record_step(f"{dom_name}: Running Broadcom KB 454795 VMSP shutdown script on {sddc_host} via SSH...", "info", log_fn)
                                    vmsp_res = run_vmsp_shutdown_via_sddc_ssh(
                                        sddc_host,
                                        vcf_user=str(_os.getenv("SDDC_SSH_USERNAME") or "vcf").strip(),
                                        vcf_password=str(_os.getenv("SDDC_SSH_PASSWORD") or ""),
                                        root_password=str(_os.getenv("SDDC_ROOT_PASSWORD") or ""),
                                        log_fn=log_fn,
                                    )
                                    self._record_step(str(vmsp_res.get("detail") or "VMSP shutdown script completed."), "info", log_fn)
                                except Exception as vmsp_exc:
                                    self._record_step(f"{dom_name}: Automated VMSP KB 454795 warning (continuing): {vmsp_exc}", "warning", log_fn)
                        # Optional Section 2b: Take VCF Operations cluster OFFLINE via CaSA REST API
                        if str(_os.getenv("AUTO_VCF_OPS_CASA") or "").strip().lower() in ("1", "true", "yes"):
                            ops_item = next((it for it in (dom.get("items") or []) if it.get("category_key") == "vcf_ops_node"), None)
                            ops_host = str((ops_item or {}).get("fqdn") or (ops_item or {}).get("ip") or "").strip()
                            if ops_host and _os.getenv("VCF_OPS_PASSWORD"):
                                try:
                                    ops_res = vcf_ops_set_cluster_online_state(
                                        ops_host,
                                        online=False,
                                        username=str(_os.getenv("VCF_OPS_USERNAME") or "admin").strip(),
                                        password=str(_os.getenv("VCF_OPS_PASSWORD") or ""),
                                        log_fn=log_fn,
                                    )
                                    self._record_step(str(ops_res.get("detail") or "VCF Operations taken offline."), "info", log_fn)
                                except Exception as ops_exc:
                                    self._record_step(f"{dom_name}: VCF Ops CaSA Offline warning (continuing): {ops_exc}", "warning", log_fn)

                        mgmt_apps = [
                            it
                            for it in (dom.get("items") or [])
                            if it.get("category_key") not in ("esxi_host", "vcenter", "nsx_edge", "nsx_manager")
                            and not is_vmsp_hosted_service(it)
                        ]
                        if mgmt_apps and all(it.get("status") == "not_running" for it in mgmt_apps):
                            self._record_step(f"{dom_name}: Management appliances already powered off — moving forward.", "info", log_fn)
                        elif mgmt_apps:
                            if not _next_step(f"{dom_name}:appliances", f"{dom_name}: Shutting down Management appliances (keeping NSX & vCenter)..."):
                                return False
                            mark_shutdown_in_progress(state_path, dom_name, active=True)
                            shutdown_domain_appliances(dom, vc_configs, log_fn=log_fn, exclude_vcenter=True, exclude_nsx=True)
                            self._wait_until(
                                lambda: all(
                                    it.get("status") == "not_running"
                                    for it in ((_fresh_dom() or {}).get("items") or [])
                                    if it.get("category_key") not in ("esxi_host", "vcenter", "nsx_edge", "nsx_manager")
                                    and not is_vmsp_hosted_service(it)
                                ),
                                timeout_sec=150.0,
                                poll_sec=6.0,
                            )
                        # Step 2 NSX (next-to-last)
                        dom = _fresh_dom() or dom
                        mgmt_nsx = [it for it in (dom.get("items") or []) if it.get("category_key") in ("nsx_edge", "nsx_manager")]
                        if mgmt_nsx and all(it.get("status") == "not_running" for it in mgmt_nsx):
                            self._record_step(f"{dom_name}: Management NSX already powered off — moving forward.", "info", log_fn)
                        elif mgmt_nsx:
                            if not _next_step(f"{dom_name}:nsx", f"{dom_name}: Shutting down Management NSX Managers (next-to-last)..."):
                                return False
                            mark_shutdown_in_progress(state_path, f"{dom_name}:nsx", active=True)
                            shutdown_domain_appliances(dom, vc_configs, log_fn=log_fn, only_nsx=True)
                            self._wait_until(
                                lambda: all(
                                    it.get("status") == "not_running"
                                    for it in ((_fresh_dom() or {}).get("items") or [])
                                    if it.get("category_key") in ("nsx_edge", "nsx_manager")
                                ),
                                timeout_sec=120.0,
                                poll_sec=6.0,
                            )
                    else:
                        wld_apps = [
                            it
                            for it in (dom.get("items") or [])
                            if it.get("category_key") not in ("esxi_host", "vcenter")
                            and not is_vmsp_hosted_service(it)
                        ]
                        if wld_apps and all(it.get("status") == "not_running" for it in wld_apps):
                            self._record_step(f"{dom_name}: Workload NSX & appliances already powered off — moving forward.", "info", log_fn)
                        elif wld_apps:
                            if not _next_step(f"{dom_name}:nsx", f"{dom_name}: Shutting down Workload NSX Edges & Managers (keeping vCenter)..."):
                                return False
                            mark_shutdown_in_progress(state_path, dom_name, active=True)
                            shutdown_domain_appliances(dom, vc_configs, log_fn=log_fn, exclude_vcenter=True)
                            self._wait_until(
                                lambda: all(
                                    it.get("status") == "not_running"
                                    for it in ((_fresh_dom() or {}).get("items") or [])
                                    if it.get("category_key") not in ("esxi_host", "vcenter")
                                    and not is_vmsp_hosted_service(it)
                                ),
                                timeout_sec=120.0,
                                poll_sec=6.0,
                            )

                    # c) Step A (vSAN if enabled)
                    dom = _fresh_dom() or dom
                    st_map = dom.get("step_statuses") or {}
                    if dom.get("vsan_enabled") and (st_map.get("vsan_shutdown") or {}).get("status") != "done":
                        self._record_step(f"{dom_name}: Step A — Shutting down vSAN cluster...", "info", log_fn)
                        run_domain_host_step(dom, "vsan_shutdown", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)

                    # d) Step B0: Migrate all VMs to lowest-order host (skip if already done or vCenter already off)
                    dom = _fresh_dom() or dom
                    st_map = dom.get("step_statuses") or {}
                    vc_is_off = all(it.get("status") == "not_running" for it in (dom.get("items") or []) if it.get("category_key") == "vcenter")
                    if vc_is_off or (st_map.get("migrate_to_lowest_host") or {}).get("status") == "done":
                        self._record_step(f"{dom_name}: Step B0 already completed (or vCenter already off) — moving forward.", "info", log_fn)
                    else:
                        if not _next_step(f"{dom_name}:b0", f"{dom_name}: Step B0 — Consolidating all VMs onto lowest-order host..."):
                            return False
                        try:
                            b0_res = run_domain_host_step(dom, "migrate_to_lowest_host", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                            record_host_step_status(state_path, dom_name, "migrate_to_lowest_host", "done" if b0_res.get("ok") else "error", str(b0_res.get("summary") or ""))
                            self._record_step(str(b0_res.get("summary") or "Step B0 complete."), "info", log_fn)
                        except Exception as exc:
                            self._record_step(f"{dom_name}: Step B0 warning: {exc}", "warning", log_fn)

                    # e) Step B1: Maint. Mode + Auto-Shutdown on all other hosts (in parallel)
                    dom = _fresh_dom() or dom
                    non_anchor_hosts = [it for it in (dom.get("items") or []) if it.get("category_key") == "esxi_host" and not it.get("is_anchor_host")]
                    if non_anchor_hosts and all(it.get("status") == "not_running" for it in non_anchor_hosts):
                        self._record_step(f"{dom_name}: Step B1 non-anchor hosts already powered off — moving forward.", "info", log_fn)
                    elif non_anchor_hosts:
                        if not _next_step(f"{dom_name}:b1", f"{dom_name}: Step B1 — Placing non-anchor hosts in Maint. Mode (parallel) & powering them off..."):
                            return False
                        b1_res = run_domain_host_step(
                            dom,
                            "maintenance_mode",
                            vc_configs,
                            esxi_root_password=esxi_root_password,
                            log_fn=log_fn,
                            auto_shutdown_hosts=True,
                        )
                        record_host_step_status(state_path, dom_name, "maintenance_mode", "done" if b1_res.get("ok") else "error", str(b1_res.get("summary") or ""))

                    # f) Final Pre-vCenter-Shutdown Verification + Step B2: Shut down domain vCenter
                    st_pre_vc = get_state_fn()
                    dom = next((d for d in (st_pre_vc.get("domains") or []) if str(d.get("name") or "").lower() == dom_name.lower()), dom)
                    vc_items = [it for it in (dom.get("items") or []) if it.get("category_key") == "vcenter"]
                    if vc_items and all(it.get("status") == "not_running" for it in vc_items):
                        self._record_step(f"{dom_name}: Step B2 vCenter already powered off — moving forward.", "info", log_fn)
                    elif vc_items:
                        # Re-save vcf-startup-plan.json right BEFORE shutting down vCenter so it captures the exact post-migration ESXi host!
                        try:
                            save_startup_plan_fn(st_pre_vc)
                            vc_loc = (dom.get("vcenter_esxi_host") or {}).get("fqdn") or (dom.get("anchor_esxi_host") or {}).get("fqdn") or "unknown"
                            self._record_step(
                                f"{dom_name}: Final pre-vCenter verification saved to vcf-startup-plan.json (vCenter verified on '{vc_loc}').",
                                "info",
                                log_fn,
                            )
                        except Exception as snap_exc:
                            self._record_step(f"{dom_name}: Could not refresh startup plan before vCenter shutdown: {snap_exc}", "warning", log_fn)
                        if not _next_step(f"{dom_name}:b2", f"{dom_name}: Step B2 — Shutting down vCenter Server..."):
                            return False
                        mark_shutdown_in_progress(state_path, f"{dom_name}:vcenter", active=True)
                        b2_res = run_domain_host_step(dom, "shutdown_vcenter", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        record_host_step_status(state_path, dom_name, "shutdown_vcenter", "in_progress" if b2_res.get("ok") else "error", str(b2_res.get("summary") or ""))
                        self._wait_until(
                            lambda: all(
                                it.get("status") == "not_running"
                                for it in ((_fresh_dom() or {}).get("items") or [])
                                if it.get("category_key") == "vcenter"
                            ),
                            timeout_sec=150.0,
                            poll_sec=5.0,
                        )

                    # g) Step B3: AutoStart vCenter on lowest host + Maint. Mode on last host (direct ESXi)
                    dom = _fresh_dom() or dom
                    st_map = dom.get("step_statuses") or {}
                    anchor_items = [it for it in (dom.get("items") or []) if it.get("category_key") == "esxi_host" and it.get("is_anchor_host")]
                    anchor_done = bool(anchor_items and all(it.get("status") in ("not_running", "maintenance") for it in anchor_items))
                    if anchor_done or (st_map.get("maintenance_mode_last_host") or {}).get("status") == "done":
                        self._record_step(f"{dom_name}: Step B3 already completed — moving forward.", "info", log_fn)
                    else:
                        if not _next_step(f"{dom_name}:b3", f"{dom_name}: Step B3 — Configuring vCenter Auto-Start & placing lowest-order host in Maint. Mode..."):
                            return False
                        b3_res = run_domain_host_step(dom, "maintenance_mode_last_host", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        record_host_step_status(state_path, dom_name, "maintenance_mode_last_host", "done" if b3_res.get("ok") else "error", str(b3_res.get("summary") or ""))
                        time.sleep(5.0)

                    # h) Step C: Power off remaining ESXi host(s) (highest -> lowest)
                    dom = _fresh_dom() or dom
                    esxi_all = [it for it in (dom.get("items") or []) if it.get("category_key") == "esxi_host"]
                    if esxi_all and all(it.get("status") == "not_running" for it in esxi_all):
                        self._record_step(f"{dom_name}: Step C all ESXi hosts already powered off — moving forward.", "info", log_fn)
                    elif esxi_all:
                        if not _next_step(f"{dom_name}:c", f"{dom_name}: Step C — Powering off remaining ESXi host(s) (highest -> lowest)..."):
                            return False
                        mark_shutdown_in_progress(state_path, f"{dom_name}:hosts", active=True)
                        c_res = run_domain_host_step(dom, "shutdown_hosts", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        record_host_step_status(state_path, dom_name, "shutdown_hosts", "in_progress" if c_res.get("ok") else "error", str(c_res.get("summary") or ""))
                        self._wait_until(
                            lambda: all(
                                it.get("status") == "not_running"
                                for it in ((_fresh_dom() or {}).get("items") or [])
                                if it.get("category_key") == "esxi_host"
                            ),
                            timeout_sec=120.0,
                            poll_sec=5.0,
                        )
                    return True

                for d in wld_doms:
                    if not _run_domain(str(d["name"]), is_mgmt=False):
                        return
                for d in mgmt_doms:
                    if not _run_domain(str(d["name"]), is_mgmt=True):
                        return

                self._record_step("Full VCF Fleet Graceful Shutdown complete! All domains & ESXi hosts powered off.", "info", log_fn)
                final_total = max(step_no, int(self._state.get("total_steps") or step_no or 1))
                finished_ts = int(time.time())
                self._update(running=False, phase="completed", outcome="completed", step_index=final_total, total_steps=final_total, finished_at=finished_ts)
                try:
                    import os as _os
                    wh_url = str(_os.getenv("WEBHOOK_URL") or "").strip()
                    if wh_url:
                        send_webhook_notification(
                            wh_url,
                            title="VCF Fleet Shutdown Complete",
                            message="All VCF domains and ESXi hosts have been gracefully shut down.",
                            level="info",
                            elapsed_sec=max(0, finished_ts - int(self._state.get("started_at") or finished_ts)),
                        )
                except Exception:
                    pass
            except Exception as exc:
                self._record_step(f"Full VCF Fleet Shutdown failed: {exc}", "error", log_fn)
                finished_ts = int(time.time())
                self._update(running=False, phase="error", outcome="error", error=str(exc), finished_at=finished_ts)
                try:
                    import os as _os
                    wh_url = str(_os.getenv("WEBHOOK_URL") or "").strip()
                    if wh_url:
                        send_webhook_notification(
                            wh_url,
                            title="VCF Fleet Shutdown Failed",
                            message=f"Shutdown encountered an error: {exc}",
                            level="error",
                            elapsed_sec=max(0, finished_ts - int(self._state.get("started_at") or finished_ts)),
                        )
                except Exception:
                    pass

        self._thread = threading.Thread(target=_worker, name="vcf-full-shutdown", daemon=True)
        self._thread.start()
        return self.get_status()

    def maybe_resume_from_disk(
        self,
        get_state_fn: Callable[[], dict[str, Any]],
        save_startup_plan_fn: Callable[[dict[str, Any]], None],
        inventory: dict[str, Any],
        wld_vc_cfg: VCenterConfig | None,
        vc_configs: list[VCenterConfig],
        esxi_root_password: str,
        state_path: Path,
        log_fn: Callable[[str, str, str], None] | None = None,
    ) -> dict[str, Any] | None:
        """If gui.py was restarted while Magic Shutdown was running, automatically resume gracefully from live state."""
        data = _load_shutdown_progress(state_path)
        saved = data.get("full_shutdown") if isinstance(data.get("full_shutdown"), dict) else None
        if not saved:
            return None
        with self._lock:
            self._state_path = state_path
            if not saved.get("running") or saved.get("cancel_requested"):
                # Restore last completed/cancelled timeline into memory without re-starting
                self._state.update({k: v for k, v in saved.items() if k in self._state})
                self._state["running"] = False
                return None
        return self.start(
            get_state_fn=get_state_fn,
            save_startup_plan_fn=save_startup_plan_fn,
            inventory=inventory,
            wld_vc_cfg=wld_vc_cfg,
            vc_configs=vc_configs,
            esxi_root_password=esxi_root_password,
            state_path=state_path,
            log_fn=log_fn,
            resumed=True,
            prior_history=saved.get("history") if isinstance(saved.get("history"), list) else [],
            prior_started_at=int(saved.get("started_at") or 0),
        )


FULL_SHUTDOWN_ORCHESTRATOR = VcfFullShutdownOrchestrator()


class VcfFullStartupOrchestrator:
    """Hands-free background orchestrator ('Magic Start') that waits for ESXi hosts, exits Maint. Mode, starts Mgmt vCenter on lowest host, and starts VCF 9.1.x in strict TechDocs order."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel = threading.Event()
        self._thread: threading.Thread | None = None
        self._state_path: Path | None = None
        self._state: dict[str, Any] = {
            "running": False,
            "cancel_requested": False,
            "phase": "idle",
            "current_action": "",
            "step_index": 0,
            "total_steps": 0,
            "started_at": 0,
            "finished_at": 0,
            "outcome": "",
            "error": "",
            "history": [],
        }

    def _persist_locked(self) -> None:
        if self._state_path is None:
            return
        try:
            data = _load_shutdown_progress(self._state_path)
            data["full_startup"] = {**self._state, "history": list(self._state["history"])}
            _save_shutdown_progress(self._state_path, data)
        except Exception:
            pass

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            return {**self._state, "history": list(self._state["history"])}

    def request_cancel(self) -> dict[str, Any]:
        with self._lock:
            self._cancel.set()
            if self._state["running"]:
                if not self._thread or not self._thread.is_alive():
                    self._state["running"] = False
                    self._state["cancel_requested"] = False
                    self._state["phase"] = "cancelled"
                    self._state["outcome"] = "cancelled"
                    self._state["finished_at"] = int(time.time())
                    self._state["current_action"] = "Cancelled (cleared stale state)."
                else:
                    self._state["cancel_requested"] = True
                    self._state["current_action"] = "Cancellation requested — stopping after current step..."
                self._persist_locked()
            return {**self._state, "history": list(self._state["history"])}

    def reset(self, state_path: Path | None = None) -> dict[str, Any]:
        """Cancel any active run and reset Magic Start state & history back to idle."""
        with self._lock:
            self._cancel.set()
            if state_path is not None:
                self._state_path = state_path
            self._state = {
                "running": False,
                "cancel_requested": False,
                "phase": "idle",
                "current_action": "",
                "step_index": 0,
                "total_steps": 0,
                "started_at": 0,
                "finished_at": 0,
                "outcome": "",
                "error": "",
                "history": [],
            }
            if self._state_path is not None:
                try:
                    data = _load_shutdown_progress(self._state_path)
                    data.pop("full_startup", None)
                    _save_shutdown_progress(self._state_path, data)
                except Exception:
                    pass
            return {**self._state, "history": []}

    def _update(self, **kwargs: Any) -> None:
        with self._lock:
            self._state.update(kwargs)
            self._persist_locked()

    def _record_step(self, msg: str, level: str = "info", log_fn: Callable[[str, str, str], None] | None = None) -> None:
        ts = time.strftime("%H:%M:%S")
        with self._lock:
            self._state["history"].append({"ts": ts, "level": level, "message": msg})
            self._state["history"] = self._state["history"][-60:]
            self._state["current_action"] = msg
            self._persist_locked()
        if log_fn:
            log_fn(level, "VCF Magic Start", msg)

    def _sleep_cancelable(self, seconds: float, status_prefix: str = "") -> bool:
        """Sleep up to `seconds`, returning False if cancelled."""
        remaining = int(seconds)
        while remaining > 0:
            if self._cancel.is_set():
                return False
            if status_prefix and remaining % 10 == 0:
                self._update(current_action=f"{status_prefix} ({remaining}s remaining)...")
            time.sleep(1.0)
            remaining -= 1
        return not self._cancel.is_set()

    def _wait_until(self, check_fn: Callable[[], bool], timeout_sec: float, poll_sec: float = 6.0) -> bool:
        deadline = time.monotonic() + timeout_sec
        while time.monotonic() < deadline:
            if self._cancel.is_set():
                return False
            try:
                if check_fn():
                    return True
            except Exception:
                pass
            for _ in range(int(poll_sec)):
                if self._cancel.is_set() or time.monotonic() >= deadline:
                    break
                time.sleep(1.0)
        return False

    def start(
        self,
        get_startup_state_fn: Callable[[], dict[str, Any]],
        inventory: dict[str, Any],
        wld_vc_cfg: VCenterConfig | None,
        vc_configs: list[VCenterConfig],
        esxi_root_password: str,
        state_path: Path,
        log_fn: Callable[[str, str, str], None] | None = None,
        resumed: bool = False,
        prior_history: list[dict[str, Any]] | None = None,
        prior_started_at: int = 0,
    ) -> dict[str, Any]:
        with self._lock:
            if self._state["running"]:
                raise ValueError("Full VCF Fleet Startup is already running.")
            self._cancel.clear()
            self._state_path = state_path
            self._state = {
                "running": True,
                "cancel_requested": False,
                "phase": "resuming" if resumed else "starting",
                "current_action": (
                    "Resuming Full VCF Fleet Startup after gui.py restart — checking live state..."
                    if resumed
                    else "Checking ESXi hosts & vCenter readiness..."
                ),
                "step_index": 0,
                "total_steps": 12,
                "started_at": int(prior_started_at or time.time()),
                "finished_at": 0,
                "outcome": "running",
                "error": "",
                "history": list(prior_history or [])[-60:],
            }
            if not resumed:
                try:
                    data = _load_shutdown_progress(state_path)
                    changed = False
                    if "full_shutdown" in data:
                        data.pop("full_shutdown", None)
                        changed = True
                    if data.get("active_stages"):
                        data["active_stages"] = {}
                        changed = True
                    if changed:
                        _save_shutdown_progress(state_path, data)
                except Exception:
                    pass
                FULL_SHUTDOWN_ORCHESTRATOR.reset(None)
            self._persist_locked()

        def _worker() -> None:
            if resumed:
                self._record_step(
                    "gui.py restarted mid-startup — gracefully resuming Full VCF Fleet Startup from live state (skipping already running items).",
                    "warning",
                    log_fn,
                )
            step_no = 0

            def _next_step(phase: str, msg: str) -> bool:
                nonlocal step_no
                if self._cancel.is_set():
                    self._record_step("Aborted by user.", "warning", log_fn)
                    self._update(running=False, phase="cancelled", outcome="cancelled", finished_at=int(time.time()))
                    return False
                step_no += 1
                self._update(phase=phase, step_index=step_no)
                self._record_step(msg, "info", log_fn)
                return True

            def _skip_step(msg: str) -> None:
                nonlocal step_no
                step_no += 1
                self._update(step_index=step_no)
                self._record_step(msg, "info", log_fn)

            try:
                state = get_startup_state_fn()
                domains = list(state.get("domains") or [])
                mgmt_doms = [d for d in domains if d.get("type") == "MANAGEMENT"]
                wld_doms = [d for d in domains if d.get("type") == "WORKLOAD"]
                has_vks = any(d.get("type") == "VKS" for d in domains)
                total = len(mgmt_doms) * 6 + len(wld_doms) * 3 + (1 if has_vks else 0)
                self._update(total_steps=max(1, total))

                def _fresh_dom(dom_name: str) -> dict[str, Any] | None:
                    st_now = get_startup_state_fn()
                    return next((d for d in (st_now.get("domains") or []) if str(d.get("name") or "").lower() == dom_name.lower()), None)

                # 1. Management Domain(s) FIRST (Broadcom VCF 9.1.x TechDocs order)
                for d in mgmt_doms:
                    dom_name = str(d["name"])
                    anchor_info = d.get("anchor_esxi_host") if isinstance(d.get("anchor_esxi_host"), dict) else None
                    anchor_addr = str((anchor_info or {}).get("ip") or (anchor_info or {}).get("fqdn") or (anchor_info or {}).get("name") or "").strip()
                    anchor_label = str((anchor_info or {}).get("fqdn") or (anchor_info or {}).get("name") or anchor_addr or "lowest-order host")

                    if not _next_step(f"{dom_name}:wait_hosts", f"{dom_name}: Waiting for lowest-order host '{anchor_label}' to come online (HTTPS 443)..."):
                        return
                    # Optional Section 1 (Experimental): Power on any offline ESXi hosts with WoL / Redfish / Custom Cmd hooks
                    import os as _os
                    for h_it in (d.get("items") or []):
                        if h_it.get("category_key") == "esxi_host" and h_it.get("status") == "not_running" and h_it.get("power_on_method"):
                            try:
                                p_res = power_on_esxi_host(h_it, env_map=dict(_os.environ), log_fn=log_fn)
                                if not p_res.get("skipped"):
                                    self._record_step(f"{dom_name}: {p_res.get('detail')}", "info", log_fn)
                            except HostPowerError as p_exc:
                                self._record_step(f"{dom_name}: Host power-on warning for {h_it.get('name')}: {p_exc}", "warning", log_fn)
                    self._wait_until(
                        lambda: (
                            _tcp_probe(anchor_addr, 443, timeout=1.0)[0] == "running"
                            if anchor_addr
                            else any(
                                it.get("status") in ("running", "maintenance")
                                for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                if it.get("category_key") == "esxi_host"
                            )
                        ),
                        timeout_sec=600.0,
                        poll_sec=5.0,
                    )
                    if self._cancel.is_set():
                        return

                    # Step S1: Exit Maintenance Mode in PARALLEL across all Management ESXi hosts.
                    # Only skip if Management vCenter is already online AND confirms 0 hosts are in Maintenance Mode
                    # (when vCenter is offline, TCP 443 responds even if a host is in Maintenance Mode).
                    dom = _fresh_dom(dom_name) or d
                    mgmt_hosts = [it for it in (dom.get("items") or []) if it.get("category_key") == "esxi_host"]
                    mgmt_vc_up_now = any(it.get("category_key") == "vcenter" and it.get("status") == "running" for it in (dom.get("items") or []))
                    if mgmt_vc_up_now and mgmt_hosts and all(it.get("status") == "running" for it in mgmt_hosts):
                        _skip_step(f"{dom_name}: Step S1 all Management ESXi hosts verified active via vCenter — moving forward.")
                    else:
                        if not _next_step(f"{dom_name}:s1", f"{dom_name}: Step S1 — Exiting Maintenance Mode in parallel (starting vCenter as soon as '{anchor_label}' is active)..."):
                            return
                        mark_shutdown_in_progress(state_path, dom_name, active=False)
                        s1_res = run_domain_startup_step(dom, "exit_maintenance", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        self._record_step(str(s1_res.get("summary") or "Step S1 complete."), "info", log_fn)

                    # Step S2: Power on Management vCenter directly on lowest-order host immediately (bypasses HA Autostart lock!)
                    dom = _fresh_dom(dom_name) or d
                    mgmt_vc_running = any(it.get("category_key") == "vcenter" and it.get("status") == "running" for it in (dom.get("items") or []))
                    if mgmt_vc_running:
                        _skip_step(f"{dom_name}: Step S2 Management vCenter already Running — moving forward.")
                    else:
                        if not _next_step(f"{dom_name}:s2", f"{dom_name}: Step S2 — Starting Management vCenter on '{anchor_label}' & waiting for HTTPS 443..."):
                            return
                        try:
                            s2_res = run_domain_startup_step(dom, "start_vcenter", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                            self._record_step(str(s2_res.get("summary") or "Step S2 submitted."), "info", log_fn)
                        except Exception as vc_exc:
                            self._record_step(f"{dom_name}: Step S2 note ({vc_exc}) — verifying if vCenter is already coming online...", "warning", log_fn)
                        vc_ready = self._wait_until(
                            lambda: any(
                                it.get("status") == "running"
                                for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                if it.get("category_key") == "vcenter"
                            ),
                            timeout_sec=480.0,
                            poll_sec=8.0,
                        )
                        if not vc_ready:
                            if self._cancel.is_set():
                                return
                            self._record_step(f"{dom_name}: Management vCenter did not reach HTTPS 443 within 8 minutes — continuing.", "warning", log_fn)
                        else:
                            if not self._sleep_cancelable(30, f"{dom_name}: vCenter 443 open — waiting for vCenter API"):
                                return

                    # Post-vCenter Maintenance Mode Guard (always verify via vCenter before starting NSX & Core Appliances,
                    # preventing vSphere HA InsufficientFailoverResourcesFault if any host remained in Maintenance Mode!)
                    try:
                        dom_now = _fresh_dom(dom_name) or d
                        if any(it.get("category_key") == "esxi_host" and it.get("status") == "maintenance" for it in (dom_now.get("items") or [])):
                            self._record_step(f"{dom_name}: Detected Management ESXi host(s) still in Maintenance Mode via vCenter — exiting before VM power-on...", "info", log_fn)
                            run_domain_startup_step(dom_now, "exit_maintenance", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                            exited_ok = self._wait_until(
                                lambda: not any(
                                    it.get("category_key") == "esxi_host" and it.get("status") == "maintenance"
                                    for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                ),
                                timeout_sec=60.0,
                                poll_sec=5.0,
                            )
                            if not exited_ok and not self._cancel.is_set():
                                dom_retry = _fresh_dom(dom_name) or d
                                if any(it.get("category_key") == "esxi_host" and it.get("status") == "maintenance" for it in (dom_retry.get("items") or [])):
                                    self._record_step(f"{dom_name}: Retrying Exit Maintenance Mode on remaining Management host(s)...", "warning", log_fn)
                                    run_domain_startup_step(dom_retry, "exit_maintenance", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                                    self._wait_until(
                                        lambda: not any(
                                            it.get("category_key") == "esxi_host" and it.get("status") == "maintenance"
                                            for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                        ),
                                        timeout_sec=60.0,
                                        poll_sec=5.0,
                                    )
                    except Exception as maint_exc:
                        self._record_step(f"{dom_name}: Post-vCenter Maintenance Mode check warning: {maint_exc}", "warning", log_fn)

                    # Section 4: Check vSAN datastore readiness after vCenter comes online
                    if dom.get("vsan_enabled"):
                        vc_h = str(dom.get("vcenter_host") or "").strip().lower()
                        t_vc = next((c for c in vc_configs if c.host.lower() == vc_h), None)
                        if t_vc:
                            vsan_r = check_vsan_datastore_readiness(t_vc, log_fn=log_fn)
                            if vsan_r.get("vsan_present"):
                                self._record_step(str(vsan_r.get("summary") or "vSAN readiness checked."), "info" if vsan_r.get("all_accessible") else "warning", log_fn)

                    # Step S3: Start Management NSX Managers
                    dom = _fresh_dom(dom_name) or d
                    mgmt_nsx = [it for it in (dom.get("items") or []) if it.get("category_key") in ("nsx_manager", "nsx_edge")]
                    if mgmt_nsx and all(it.get("status") == "running" for it in mgmt_nsx):
                        _skip_step(f"{dom_name}: Step S3 Management NSX already Running — moving forward.")
                    elif mgmt_nsx:
                        if not _next_step(f"{dom_name}:s3", f"{dom_name}: Step S3 — Starting Management NSX Managers via vCenter..."):
                            return
                        s3_res = run_domain_startup_step(dom, "start_nsx", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        self._record_step(str(s3_res.get("summary") or "Step S3 submitted."), "info", log_fn)
                        self._wait_until(
                            lambda: all(
                                it.get("status") == "running"
                                for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                if it.get("category_key") in ("nsx_manager", "nsx_edge")
                            ),
                            timeout_sec=300.0,
                            poll_sec=8.0,
                        )

                    # Step S4: Start Core Management Appliances (standalone VMs only)
                    dom = _fresh_dom(dom_name) or d
                    core_apps = [
                        it
                        for it in (dom.get("items") or [])
                        if it.get("category_key") not in ("esxi_host", "vcenter", "nsx_manager", "nsx_edge", "vcf_services_runtime")
                        and not is_vmsp_hosted_service(it)
                    ]
                    if core_apps and all(it.get("status") == "running" for it in core_apps):
                        _skip_step(f"{dom_name}: Step S4 Core Management Appliances already Running — moving forward.")
                    elif core_apps:
                        if not _next_step(f"{dom_name}:s4", f"{dom_name}: Step S4 — Starting Core Management Appliances (SDDC Manager, VCF Ops, Licensing — standalone VMs only)..."):
                            return
                        s4_res = run_domain_startup_step(dom, "start_core_appliances", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        self._record_step(str(s4_res.get("summary") or "Step S4 submitted."), "info", log_fn)

                    # Step S5: Start VMSP Services Runtime (Control Plane -> 5 min wait -> Worker Nodes)
                    dom = _fresh_dom(dom_name) or d
                    vmsp_items = [it for it in (dom.get("items") or []) if it.get("category_key") == "vcf_services_runtime"]
                    vmsp_hosted_names = [
                        str(it.get("name") or it.get("fqdn") or "")
                        for it in (dom.get("items") or [])
                        if is_vmsp_hosted_service(it)
                    ]
                    if vmsp_items and all(it.get("status") == "running" for it in vmsp_items):
                        _skip_step(f"{dom_name}: Step S5 VMSP Services Runtime VMs already Running — moving forward.")
                    elif vmsp_items:
                        if not _next_step(f"{dom_name}:s5", f"{dom_name}: Step S5a — Starting VMSP Control Plane VMs (then waiting 5 min for Workers)..."):
                            return
                        try:
                            s5a = run_domain_startup_step(dom, "start_vmsp_cp", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                            self._record_step(str(s5a.get("summary") or "VMSP CP started."), "info", log_fn)
                            cp_newly_started = sum(1 for a in (s5a.get("actions") or []) if a.get("status") == "ok")
                            if cp_newly_started > 0:
                                if not self._sleep_cancelable(300, f"{dom_name}: Waiting 5 min before powering on VMSP Worker VMs"):
                                    return
                            else:
                                self._record_step(f"{dom_name}: VMSP Control Plane VMs were already running — skipping 5 min wait and checking Worker VMs.", "info", log_fn)
                            s5b = run_domain_startup_step(dom, "start_vmsp_workers", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                            self._record_step(str(s5b.get("summary") or "VMSP Workers started."), "info", log_fn)
                            if vmsp_hosted_names:
                                self._record_step(
                                    f"{dom_name}: VMSP-hosted service(s) ({', '.join(vmsp_hosted_names)}) start automatically inside VMSP pods — monitoring HTTPS availability (allow 15-20 min).",
                                    "info",
                                    log_fn,
                                )
                        except Exception as v_exc:
                            self._record_step(f"{dom_name}: VMSP startup warning: {v_exc}", "warning", log_fn)

                    # Optional Section 2b: Bring VCF Operations cluster ONLINE via CaSA REST API if enabled
                    import os as _os
                    if str(_os.getenv("AUTO_VCF_OPS_CASA") or "").strip().lower() in ("1", "true", "yes"):
                        ops_item = next((it for it in (dom.get("items") or []) if it.get("category_key") == "vcf_ops_node"), None)
                        ops_host = str((ops_item or {}).get("fqdn") or (ops_item or {}).get("ip") or "").strip()
                        if ops_host and _os.getenv("VCF_OPS_PASSWORD"):
                            try:
                                ops_res = vcf_ops_set_cluster_online_state(
                                    ops_host,
                                    online=True,
                                    username=str(_os.getenv("VCF_OPS_USERNAME") or "admin").strip(),
                                    password=str(_os.getenv("VCF_OPS_PASSWORD") or ""),
                                    log_fn=log_fn,
                                )
                                self._record_step(str(ops_res.get("detail") or "VCF Operations brought online."), "info", log_fn)
                            except Exception as ops_exc:
                                self._record_step(f"{dom_name}: VCF Ops CaSA Online note (may still be booting — bring online at /admin if needed): {ops_exc}", "warning", log_fn)

                # 2. VI Workload Domain(s) SECOND
                for d in wld_doms:
                    dom_name = str(d["name"])
                    dom = _fresh_dom(dom_name) or d
                    # Optional Section 1 (Experimental): Power on any offline Workload ESXi hosts with configured hooks
                    import os as _os
                    for h_it in (dom.get("items") or []):
                        if h_it.get("category_key") == "esxi_host" and h_it.get("status") == "not_running" and h_it.get("power_on_method"):
                            try:
                                p_res = power_on_esxi_host(h_it, env_map=dict(_os.environ), log_fn=log_fn)
                                if not p_res.get("skipped"):
                                    self._record_step(f"{dom_name}: {p_res.get('detail')}", "info", log_fn)
                            except HostPowerError as p_exc:
                                self._record_step(f"{dom_name}: Host power-on warning for {h_it.get('name')}: {p_exc}", "warning", log_fn)
                    wld_hosts = [it for it in (dom.get("items") or []) if it.get("category_key") == "esxi_host"]
                    wld_vc_up_now = any(it.get("category_key") == "vcenter" and it.get("status") == "running" for it in (dom.get("items") or []))
                    if wld_vc_up_now and wld_hosts and all(it.get("status") == "running" for it in wld_hosts):
                        _skip_step(f"{dom_name}: Step S1 Workload ESXi hosts verified active via vCenter — moving forward.")
                    else:
                        if not _next_step(f"{dom_name}:s1", f"{dom_name}: Step S1 — Waiting for Workload ESXi hosts & exiting Maintenance Mode..."):
                            return
                        self._wait_until(
                            lambda: any(
                                it.get("status") in ("running", "maintenance")
                                for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                if it.get("category_key") == "esxi_host"
                            ),
                            timeout_sec=300.0,
                            poll_sec=6.0,
                        )
                        dom = _fresh_dom(dom_name) or d
                        mark_shutdown_in_progress(state_path, dom_name, active=False)
                        run_domain_startup_step(dom, "exit_maintenance", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        # Wait for all online Workload ESXi hosts to actually finish exiting Maintenance Mode
                        # (prevents vSphere HA InsufficientFailoverResourcesFault when starting NSX Edges & VKS!)
                        exited_ok = self._wait_until(
                            lambda: not any(
                                it.get("category_key") == "esxi_host" and it.get("status") == "maintenance"
                                for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                            ),
                            timeout_sec=45.0,
                            poll_sec=5.0,
                        )
                        if not exited_ok and not self._cancel.is_set():
                            dom_retry = _fresh_dom(dom_name) or d
                            if any(it.get("category_key") == "esxi_host" and it.get("status") == "maintenance" for it in (dom_retry.get("items") or [])):
                                self._record_step(f"{dom_name}: Retrying Exit Maintenance Mode on remaining host(s)...", "warning", log_fn)
                                run_domain_startup_step(dom_retry, "exit_maintenance", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                                self._wait_until(
                                    lambda: not any(
                                        it.get("category_key") == "esxi_host" and it.get("status") == "maintenance"
                                        for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                    ),
                                    timeout_sec=60.0,
                                    poll_sec=5.0,
                                )

                    dom = _fresh_dom(dom_name) or d
                    wld_vc_running = any(it.get("category_key") == "vcenter" and it.get("status") == "running" for it in (dom.get("items") or []))
                    if wld_vc_running:
                        _skip_step(f"{dom_name}: Step S2 Workload vCenter already Running — moving forward.")
                    else:
                        if not _next_step(f"{dom_name}:s2", f"{dom_name}: Step S2 — Starting Workload vCenter via Management vCenter & waiting for HTTPS 443..."):
                            return
                        try:
                            run_domain_startup_step(dom, "start_vcenter", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        except Exception as wvc_exc:
                            self._record_step(f"{dom_name}: Step S2 note ({wvc_exc}) — verifying if Workload vCenter is already coming online...", "warning", log_fn)
                        self._wait_until(
                            lambda: any(
                                it.get("status") == "running"
                                for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                if it.get("category_key") == "vcenter"
                            ),
                            timeout_sec=480.0,
                            poll_sec=8.0,
                        )
                        if not self._sleep_cancelable(25, f"{dom_name}: Workload vCenter 443 open — waiting for API"):
                            return

                    # Post-Workload-vCenter Maintenance Mode Guard (verify via Workload vCenter before starting NSX/VKS)
                    try:
                        dom_now = _fresh_dom(dom_name) or d
                        if any(it.get("category_key") == "esxi_host" and it.get("status") == "maintenance" for it in (dom_now.get("items") or [])):
                            self._record_step(f"{dom_name}: Detected Workload ESXi host(s) still in Maintenance Mode via vCenter — exiting before NSX/VKS startup...", "info", log_fn)
                            run_domain_startup_step(dom_now, "exit_maintenance", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                            self._wait_until(
                                lambda: not any(
                                    it.get("category_key") == "esxi_host" and it.get("status") == "maintenance"
                                    for it in ((_fresh_dom(dom_name) or {}).get("items") or [])
                                ),
                                timeout_sec=60.0,
                                poll_sec=5.0,
                            )
                    except Exception as w_maint_exc:
                        self._record_step(f"{dom_name}: Post-Workload-vCenter Maintenance Mode check warning: {w_maint_exc}", "warning", log_fn)

                    dom = _fresh_dom(dom_name) or d
                    wld_nsx = [it for it in (dom.get("items") or []) if it.get("category_key") in ("nsx_manager", "nsx_edge")]
                    if wld_nsx and all(it.get("status") == "running" for it in wld_nsx):
                        _skip_step(f"{dom_name}: Step S3 Workload NSX already Running — moving forward.")
                    elif wld_nsx:
                        if not _next_step(f"{dom_name}:s3", f"{dom_name}: Step S3 — Starting Workload NSX Managers & Edge Nodes..."):
                            return
                        s3_wld = run_domain_startup_step(dom, "start_nsx", vc_configs, esxi_root_password=esxi_root_password, log_fn=log_fn)
                        self._record_step(str(s3_wld.get("summary") or "Workload NSX started."), "info", log_fn)

                # 3. VKS LAST
                vks_items_now = [it for d in (get_startup_state_fn().get("domains") or []) if d.get("type") == "VKS" for it in (d.get("items") or [])]
                vks_all_running = bool(vks_items_now) and all(it.get("status") == "running" for it in vks_items_now)
                if has_vks and wld_vc_cfg and not vks_all_running:
                    if not _next_step("vks", "Stage 3: Starting VKS Supervisor Control Plane VMs & Workload Cluster..."):
                        return
                    mark_shutdown_in_progress(state_path, "VKS", active=False)
                    try:
                        vks_res = startup_vks_gracefully(inventory, wld_vc_cfg, log_fn=log_fn, esxi_root_password=esxi_root_password)
                        self._record_step(str(vks_res.get("summary") or "VKS startup submitted."), "info", log_fn)
                    except Exception as exc:
                        self._record_step(f"VKS startup warning: {exc}", "warning", log_fn)
                elif has_vks and vks_all_running:
                    _skip_step("Stage 3: All VKS components already Running — moving forward.")

                self._record_step(
                    "Full VCF Fleet Startup complete! All VMs powered on — verify final VMSP service recovery and bring the cluster online in VCF Operations (/admin) & Fleet Management UI (allow 15-20 min for VMSP pods).",
                    "info",
                    log_fn,
                )
                final_total = max(step_no, int(self._state.get("total_steps") or step_no or 1))
                finished_ts = int(time.time())
                self._update(running=False, phase="completed", outcome="completed", step_index=final_total, total_steps=final_total, finished_at=finished_ts)
                try:
                    import os as _os
                    wh_url = str(_os.getenv("WEBHOOK_URL") or "").strip()
                    if wh_url:
                        send_webhook_notification(
                            wh_url,
                            title="VCF Fleet Startup Complete",
                            message="All VCF VMs powered on. Verify final VMSP service recovery in VCF Operations (/admin) & Fleet Management UI.",
                            level="info",
                            elapsed_sec=max(0, finished_ts - int(self._state.get("started_at") or finished_ts)),
                        )
                except Exception:
                    pass
            except Exception as exc:
                self._record_step(f"Full VCF Fleet Startup failed: {exc}", "error", log_fn)
                finished_ts = int(time.time())
                self._update(running=False, phase="error", outcome="error", error=str(exc), finished_at=finished_ts)
                try:
                    import os as _os
                    wh_url = str(_os.getenv("WEBHOOK_URL") or "").strip()
                    if wh_url:
                        send_webhook_notification(
                            wh_url,
                            title="VCF Fleet Startup Failed",
                            message=f"Startup encountered an error: {exc}",
                            level="error",
                            elapsed_sec=max(0, finished_ts - int(self._state.get("started_at") or finished_ts)),
                        )
                except Exception:
                    pass

        self._thread = threading.Thread(target=_worker, name="vcf-full-startup", daemon=True)
        self._thread.start()
        return self.get_status()

    def maybe_resume_from_disk(
        self,
        get_startup_state_fn: Callable[[], dict[str, Any]],
        inventory: dict[str, Any],
        wld_vc_cfg: VCenterConfig | None,
        vc_configs: list[VCenterConfig],
        esxi_root_password: str,
        state_path: Path,
        log_fn: Callable[[str, str, str], None] | None = None,
    ) -> dict[str, Any] | None:
        """If gui.py was restarted while Magic Start was running, automatically resume gracefully from live state."""
        data = _load_shutdown_progress(state_path)
        saved = data.get("full_startup") if isinstance(data.get("full_startup"), dict) else None
        if not saved:
            return None
        with self._lock:
            self._state_path = state_path
            if not saved.get("running") or saved.get("cancel_requested"):
                self._state.update({k: v for k, v in saved.items() if k in self._state})
                self._state["running"] = False
                return None
        return self.start(
            get_startup_state_fn=get_startup_state_fn,
            inventory=inventory,
            wld_vc_cfg=wld_vc_cfg,
            vc_configs=vc_configs,
            esxi_root_password=esxi_root_password,
            state_path=state_path,
            log_fn=log_fn,
            resumed=True,
            prior_history=saved.get("history") if isinstance(saved.get("history"), list) else [],
            prior_started_at=int(saved.get("started_at") or 0),
        )


FULL_STARTUP_ORCHESTRATOR = VcfFullStartupOrchestrator()


def run_vcf_preflight_check(
    shutdown_state: dict[str, Any],
    vc_configs: list[VCenterConfig],
    *,
    esxi_root_password: str = "",
    startup_plan_path: Path | None = None,
    mode: str = "both",
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Section 3: Dry-Run / Preflight Check — validates credentials, VMware Tools, vSAN,
    anchor hosts, and `vcf-startup-plan.json` and returns the exact planned execution order
    without modifying any infrastructure.
    """
    checks: list[dict[str, Any]] = []
    warnings: list[str] = []
    errors: list[str] = []

    domains = list(shutdown_state.get("domains") or [])
    if not domains:
        errors.append("Catalog has no VCF domains yet. Import an Installer JSON or add vCenters on Import & Classify.")
        return {
            "ok": False,
            "mode": mode,
            "checks": checks,
            "warnings": warnings,
            "errors": errors,
            "shutdown_plan": [],
            "startup_plan": [],
            "summary": "Preflight FAILED: catalog is empty.",
        }

    # 1. Validate vCenter API credentials & vSAN readiness
    for cfg in vc_configs:
        try:
            with VCenterClient(cfg) as client:
                hosts = client.list_hosts()
            checks.append({"category": "vcenter_auth", "target": cfg.host, "status": "ok", "detail": f"Authenticated ({len(hosts)} host(s) visible)"})
            vsan_r = check_vsan_datastore_readiness(cfg)
            if vsan_r.get("vsan_present"):
                checks.append({
                    "category": "vsan",
                    "target": cfg.host,
                    "status": "ok" if vsan_r.get("all_accessible") else "warning",
                    "detail": vsan_r.get("summary", ""),
                })
                if not vsan_r.get("all_accessible"):
                    warnings.append(str(vsan_r.get("summary") or f"vSAN warning on {cfg.host}"))
        except VCenterApiError as exc:
            msg = f"vCenter {cfg.host}: {exc}"
            checks.append({"category": "vcenter_auth", "target": cfg.host, "status": "warning", "detail": str(exc)})
            warnings.append(msg)

    # 2. Check ESXi root password presence & anchor hosts
    if not esxi_root_password:
        warnings.append("ESXI_ROOT_PASSWORD is not set in .env — Direct ESXi fallback (vCenter start/stop & last-host shutdown) will be unavailable.")
        checks.append({"category": "esxi_creds", "target": ".env", "status": "warning", "detail": "ESXI_ROOT_PASSWORD missing"})
    else:
        checks.append({"category": "esxi_creds", "target": ".env", "status": "ok", "detail": "ESXI_ROOT_PASSWORD configured"})

    # 3. Check startup plan file readiness
    plan_exists = bool(startup_plan_path and startup_plan_path.is_file())
    if plan_exists:
        checks.append({"category": "startup_plan", "target": str(startup_plan_path.name), "status": "ok", "detail": "vcf-startup-plan.json exists and is ready for Startup"})
    else:
        msg = "vcf-startup-plan.json does not exist yet — run Shutdown at least once before StartupAll."
        checks.append({"category": "startup_plan", "target": "vcf-startup-plan.json", "status": "error" if mode == "startup" else "warning", "detail": msg})
        if mode == "startup":
            errors.append(msg)
        else:
            warnings.append(msg)

    # 4. Check anchor hosts, non-VCF VMs, and build exact dry-run execution order
    shutdown_plan: list[dict[str, Any]] = []
    for dom in domains:
        d_name = str(dom.get("name") or "")
        d_type = str(dom.get("type") or "")
        anchor = dom.get("anchor_esxi_host") if isinstance(dom.get("anchor_esxi_host"), dict) else None
        if d_type != "VKS":
            if anchor and (anchor.get("fqdn") or anchor.get("name")):
                checks.append({"category": "anchor_host", "target": d_name, "status": "ok", "detail": f"Lowest-order anchor host: {anchor.get('fqdn') or anchor.get('name')}"})
            else:
                w = f"{d_name}: No ESXi anchor host detected."
                checks.append({"category": "anchor_host", "target": d_name, "status": "warning", "detail": w})
                warnings.append(w)

        # Flag running non-VCF VMs so operator knows they will be shut down first
        running_other = [v for v in (dom.get("other_vms") or []) if v.get("status") == "running"]
        if running_other:
            names = ", ".join(str(v.get("name") or v.get("vm_id") or "") for v in running_other[:6])
            w = f"{d_name}: {len(running_other)} running non-VCF VM(s) ({names}) — ensure VMware Tools is installed for graceful guest shutdown (falls back to Power Off)."
            checks.append({"category": "non_vcf_vms", "target": d_name, "status": "warning", "detail": w})
            warnings.append(w)

        steps = [
            {
                "order": it.get("order"),
                "name": it.get("name") or it.get("fqdn"),
                "category": it.get("category") or it.get("category_key"),
                "status": it.get("status_label") or it.get("status"),
                "monitor_only": bool(it.get("monitor_only")),
                "power_on_method": it.get("power_on_method") or "",
            }
            for it in (dom.get("items") or [])
        ]
        shutdown_plan.append({"domain": d_name, "type": d_type, "steps": steps})

    startup_plan = [
        {
            "domain": stage["domain"],
            "type": stage["type"],
            "steps": list(reversed(stage["steps"])),
        }
        for stage in reversed(shutdown_plan)
    ]

    ok = len(errors) == 0
    summary = (
        f"Preflight OK ({len(checks)} check(s), {len(warnings)} warning(s), 0 error(s)) — dry-run only, no changes made."
        if ok
        else f"Preflight FAILED ({len(errors)} error(s), {len(warnings)} warning(s)) — resolve errors before running."
    )
    if log_fn:
        log_fn("info" if ok else "warning", "VCF Preflight / Dry-Run", summary)
    return {
        "ok": ok,
        "mode": mode,
        "checks": checks,
        "warnings": warnings,
        "errors": errors,
        "shutdown_plan": shutdown_plan,
        "startup_plan": startup_plan,
        "summary": summary,
    }
