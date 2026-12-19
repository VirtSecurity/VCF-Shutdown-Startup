"""Standalone VCF Installer JSON importer, DNS IP resolver, and live Ping/HTTP/HTTPS system fingerprinter.

This module is completely independent of the legacy network-manager inventory.json
and stores its own catalog in `vcf-catalog.json`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import platform
import re
import socket
import ssl
import subprocess
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from providers.vcenter import VCenterApiError, VCenterClient, VCenterConfig


DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "vcf-catalog.json"

DOMAIN_CLASSIFICATIONS = (
    ("MANAGEMENT", "Management Domain"),
    ("WORKLOAD", "Workload Domain"),
    ("VKS", "VKS / Supervisor"),
    ("UNCLASSIFIED", "Unclassified"),
)

SYSTEM_TYPES = (
    ("esxi_host", "ESXi Host"),
    ("vcenter", "vCenter Server"),
    ("nsx_manager", "NSX Manager"),
    ("nsx_edge", "NSX Edge Node"),
    ("sddc_manager", "SDDC Manager"),
    ("vcf_ops_node", "VCF Operations"),
    ("vcf_ops_collector", "VCF Operations Collector"),
    ("vcf_ops_fleet", "VCF Operations Fleet Mgmt (VMSP Pod)"),
    ("vcf_services_runtime", "VCF Services Runtime (VMSP VM)"),
    ("vcf_license", "VCF Licensing"),
    ("vcf_automation", "VCF Automation (Experimental)"),
    ("vcf_logs", "VCF Operations for Logs"),
    ("vsan_witness", "vSAN Witness Appliance"),
    ("vks_supervisor", "VKS Supervisor"),
    ("vks_namespace", "vSphere Namespace"),
    ("vks_supervisor_vm", "VKS Supervisor CP VM"),
    ("vks_cluster_vm", "VKS Workload Cluster VM"),
    ("vmsp_hosted_service", "VMSP Hosted Service (Pod)"),
    ("other_vm", "Other / Non-VCF VM"),
    ("unknown", "Unknown"),
)

SYSTEM_TYPE_LABELS: dict[str, str] = dict(SYSTEM_TYPES)


def _natural_sort_key(text: str) -> list[Any]:
    return [int(p) if p.isdigit() else p.lower() for p in re.split(r"(\d+)", str(text or "").strip())]


def _split_hostname_fqdn(raw_host: str, dns_domain: str = "") -> tuple[str, str]:
    """Return (short_hostname, extended_fqdn)."""
    h = str(raw_host or "").strip()
    if not h:
        return "", ""
    # If it's an IPv4 address, keep as-is
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", h):
        return h, h
    dom = str(dns_domain or "").strip().lstrip(".")
    if "." in h:
        return h.split(".")[0], h
    fqdn = f"{h}.{dom}" if dom else h
    return h, fqdn


def _infer_dns_domain(spec: dict[str, Any]) -> str:
    """Find DNS domain/subdomain from Installer JSON or from any embedded FQDN."""
    dns_spec = spec.get("dnsSpec") if isinstance(spec.get("dnsSpec"), dict) else {}
    for k in ("subdomain", "domain", "dnsDomain"):
        val = str(dns_spec.get(k) or "").strip().lstrip(".")
        if val:
            return val
    # Walk spec looking for any FQDN string
    found_domains: list[str] = []

    def _walk(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str) and "." in v and not re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?", v.strip()):
                    if any(tok in k.lower() for tok in ("host", "fqdn", "domain", "name", "server")):
                        parts = v.strip().split(".", 1)
                        if len(parts) == 2 and "." in parts[1] and " " not in parts[1] and "/" not in parts[1]:
                            found_domains.append(parts[1].lower())
                else:
                    _walk(v)
        elif isinstance(obj, list):
            for item in obj:
                _walk(item)

    _walk(spec)
    return found_domains[0] if found_domains else ""


def _resolve_dns_ip(fqdn: str, hostname: str = "") -> tuple[str, str]:
    """Resolve IPv4 address via DNS. Returns (ip_address, status_note)."""
    for candidate in (fqdn, hostname):
        c = str(candidate or "").strip()
        if not c:
            continue
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", c):
            return c, "IP literal"
        try:
            ip = socket.gethostbyname(c)
            return ip, f"DNS OK ({c})"
        except socket.gaierror:
            continue
    return "", "DNS unresolved"


def _icmp_ping(target: str, timeout_ms: int = 700) -> tuple[bool, int | None, str]:
    """Single-packet ICMP ping returning (ok, latency_ms, detail)."""
    t = str(target or "").strip()
    if not t:
        return False, None, "No target"
    is_win = platform.system().lower() == "windows"
    cmd = ["ping", "-n", "1", "-w", str(int(timeout_ms)), t] if is_win else ["ping", "-c", "1", "-W", "1", t]
    t0 = time.monotonic()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=max(2.0, timeout_ms / 1000.0 + 1.0))
        if proc.returncode == 0:
            ms = int((time.monotonic() - t0) * 1000)
            return True, ms, f"Ping OK ({ms} ms)"
        return False, None, "No ping reply"
    except Exception as exc:
        return False, None, f"Ping error ({exc})"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


def _http_probe(host: str, scheme: str = "https", port: int | None = None, timeout: float = 3.0) -> dict[str, Any]:
    """Perform an HTTP or HTTPS GET and collect status, headers, redirect location, HTML title, and snippet."""
    p = int(port or (443 if scheme == "https" else 80))
    url = f"{scheme}://{host}/" if (scheme == "https" and p == 443) or (scheme == "http" and p == 80) else f"{scheme}://{host}:{p}/"
    result: dict[str, Any] = {
        "scheme": scheme,
        "port": p,
        "url": url,
        "reachable": False,
        "status_code": None,
        "server": "",
        "location": "",
        "title": "",
        "body_sample": "",
        "error": "",
    }
    if not host:
        result["error"] = "No host"
        return result

    handlers: list[Any] = [_NoRedirectHandler()]
    if scheme == "https":
        ctx = ssl._create_unverified_context()
        handlers.insert(0, urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "VCF-Shutdown-Startup-Probe/1.0"})

    def _extract_body(raw_bytes: bytes) -> tuple[str, str]:
        text = raw_bytes[:8192].decode("utf-8", errors="ignore")
        m_title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        title = re.sub(r"\s+", " ", m_title.group(1)).strip() if m_title else ""
        return title, text[:1500]

    try:
        with opener.open(req, timeout=timeout) as resp:
            result["reachable"] = True
            result["status_code"] = int(getattr(resp, "status", 200) or 200)
            result["server"] = str(resp.headers.get("Server") or "").strip()
            result["location"] = str(resp.headers.get("Location") or "").strip()
            title, sample = _extract_body(resp.read(8192))
            result["title"] = title
            result["body_sample"] = sample
    except urllib.error.HTTPError as exc:
        result["reachable"] = True
        result["status_code"] = int(exc.code)
        result["server"] = str(exc.headers.get("Server") or "").strip() if exc.headers else ""
        result["location"] = str(exc.headers.get("Location") or "").strip() if exc.headers else ""
        try:
            title, sample = _extract_body(exc.read(8192))
            result["title"] = title
            result["body_sample"] = sample
        except Exception:
            pass
    except Exception as exc:
        result["error"] = str(exc)
    return result


def _tcp_open(host: str, port: int, timeout: float = 1.2) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _fingerprint_system(
    hostname: str,
    fqdn: str,
    ip: str,
    http_res: dict[str, Any],
    https_res: dict[str, Any],
    ping_ok: bool,
    hint_type: str = "",
) -> tuple[str, str]:
    """Identify the VCF component type from HTTP/HTTPS response headers, titles, redirects, and hostname patterns.

    Returns (detected_system_type, evidence_summary).
    """
    h_low = f"{hostname} {fqdn}".lower()
    combined = " ".join(
        [
            str(https_res.get("title") or ""),
            str(https_res.get("server") or ""),
            str(https_res.get("location") or ""),
            str(https_res.get("body_sample") or ""),
            str(http_res.get("title") or ""),
            str(http_res.get("server") or ""),
            str(http_res.get("location") or ""),
            str(http_res.get("body_sample") or ""),
        ]
    ).lower()

    https_up = bool(https_res.get("reachable"))
    http_up = bool(http_res.get("reachable"))
    https_code = https_res.get("status_code")
    http_code = http_res.get("status_code")
    title = str(https_res.get("title") or http_res.get("title") or "").strip()

    # 1. Strong HTTP/HTTPS content fingerprints
    if "vmware esxi" in combined or "/ui/#/login" in combined or "esxi" in title.lower() or "vsphere-client/esx" in combined:
        return "esxi_host", f"HTTPS {https_code} · Detected VMware ESXi ({title or 'ESXi Web UI'})"
    if "sddc manager" in combined or "vmware cloud foundation" in title.lower():
        return "sddc_manager", f"HTTPS {https_code} · Detected SDDC Manager ({title or 'SDDC UI'})"
    if "fleet management" in combined or "vcf-ops-fm" in h_low or "ops-fm" in h_low:
        if https_up or http_up:
            return "vcf_ops_fleet", f"HTTPS {https_code} · Detected VCF Operations Fleet Mgmt ({title or 'VMSP Pod'})"
    if "aria operations" in combined or "vrealize operations" in combined or "vcf operations" in combined or "/ui/login.action" in combined:
        if "proxy" in h_low or "collector" in h_low:
            return "vcf_ops_collector", f"HTTPS {https_code} · Detected VCF Operations Collector"
        return "vcf_ops_node", f"HTTPS {https_code} · Detected VCF Operations ({title or 'Ops UI'})"
    if "vmware nsx" in combined or "nsx-t" in combined or "/login.jsp" in combined or "nsx manager" in combined:
        return "nsx_manager", f"HTTPS {https_code} · Detected NSX Manager ({title or 'NSX UI'})"
    if "vcenter" in combined or "vsphere" in title.lower() or "vmware vcenter" in combined or "/websso/" in combined:
        return "vcenter", f"HTTPS {https_code} · Detected vCenter Server ({title or 'vCenter'})"
    if "aria automation" in combined or "vcf automation" in combined or "vrealize automation" in combined or "vcfa" in h_low:
        if https_up or http_up:
            return "vcf_automation", f"HTTPS {https_code} · Detected VCF Automation ({title or 'VCFA'})"
    if "operations for logs" in combined or "log insight" in combined or "vrli" in h_low:
        if https_up or http_up:
            return "vcf_logs", f"HTTPS {https_code} · Detected VCF Operations for Logs"

    # 2. Secondary probe on vCenter/ESXi/NSX/SDDC well-known paths when root HTML is generic (e.g. SPA redirect)
    probe_target = fqdn or ip or hostname
    if https_up and probe_target:
        # ESXi Host Client always serves /ui/ or /sdk
        if _http_probe(probe_target, "https", 443, timeout=1.8).get("location", "").lower().endswith("/ui/"):
            # Could be ESXi or vCenter — disambiguate via hostname or /mob /rest
            if any(t in h_low for t in ("esx", "host")):
                return "esxi_host", f"HTTPS {https_code} -> /ui/ · ESXi Host"
            if any(t in h_low for t in ("vc", "vcenter")):
                return "vcenter", f"HTTPS {https_code} -> /ui/ · vCenter Server"

    # 3. Hostname & network-shape heuristics
    if any(t in h_low for t in ("edge", "-en-")):
        if ping_ok and not https_up:
            return "nsx_edge", "Ping OK, HTTPS 443 closed (typical NSX Edge Node)"
        return "nsx_edge", "Matched NSX Edge naming pattern"
    if any(t in h_low for t in ("-vsp", "vsp01-", "vmsp", "services-runtime")):
        return "vcf_services_runtime", "Matched VCF Services Runtime (VMSP VM) naming pattern"
    if "ops-fm" in h_low or "fleet" in h_low:
        return "vcf_ops_fleet", "Matched VCF Operations Fleet Mgmt (VMSP Pod) naming pattern"
    if "sddc" in h_low:
        return "sddc_manager", f"HTTPS {https_code} · Matched SDDC Manager" if https_up else "Matched SDDC Manager (offline)"
    if "nsx" in h_low:
        return "nsx_manager", f"HTTPS {https_code} · Matched NSX Manager" if https_up else "Matched NSX Manager (offline)"
    if "vcenter" in h_low or re.search(r"(^|-)vc\d+", h_low):
        return "vcenter", f"HTTPS {https_code} · Matched vCenter Server" if https_up else "Matched vCenter Server (offline)"
    if "esx" in h_low:
        return "esxi_host", f"HTTPS {https_code} · Matched ESXi Host" if https_up else "Matched ESXi Host (offline)"
    if "license" in h_low:
        return "vcf_license", "Matched VCF Licensing appliance"
    if "proxy" in h_low or "collector" in h_low:
        return "vcf_ops_collector", "Matched VCF Operations Collector"
    if "vcf-ops" in h_low or "vrops" in h_low:
        return "vcf_ops_node", "Matched VCF Operations node"
    if "witness" in h_low and ("vsan" in h_low or h_low.endswith("witness")):
        return "vsan_witness", "Matched vSAN Witness Appliance"

    if hint_type and hint_type in SYSTEM_TYPE_LABELS:
        if https_up or http_up:
            return hint_type, f"HTTP/S reachable ({https_code or http_code}); classified from Installer JSON ({SYSTEM_TYPE_LABELS[hint_type]})"
        if ping_ok:
            return hint_type, f"Ping OK; classified from Installer JSON ({SYSTEM_TYPE_LABELS[hint_type]})"
        return hint_type, f"Offline; classified from Installer JSON ({SYSTEM_TYPE_LABELS[hint_type]})"

    if https_up or http_up:
        return "other_vm", f"HTTP/S reachable (HTTP={http_code}, HTTPS={https_code}, title={title or 'none'})"
    if ping_ok:
        return "other_vm", "ICMP Ping OK (no HTTP/HTTPS response)"
    return "unknown", "Unreachable (no Ping/HTTP/HTTPS response)"


def probe_catalog_item(item: dict[str, Any]) -> dict[str, Any]:
    """Resolve DNS IP and run Ping + HTTP (80) + HTTPS (443) GET fingerprinting for one catalog item."""
    hostname = str(item.get("hostname") or "").strip()
    fqdn = str(item.get("fqdn") or hostname).strip()
    json_ip = str(item.get("ip_address") or "").strip()

    dns_ip, dns_note = _resolve_dns_ip(fqdn, hostname)
    effective_ip = dns_ip or json_ip
    probe_target = effective_ip or fqdn or hostname
    sni_target = fqdn or effective_ip or hostname

    ping_ok, ping_ms, ping_detail = _icmp_ping(probe_target) if probe_target else (False, None, "No target")
    https_res = _http_probe(sni_target, "https", 443, timeout=2.5) if sni_target else {"reachable": False, "error": "No target"}
    http_res = _http_probe(sni_target, "http", 80, timeout=2.0) if sni_target else {"reachable": False, "error": "No target"}

    detected_type, evidence = _fingerprint_system(
        hostname=hostname,
        fqdn=fqdn,
        ip=effective_ip,
        http_res=http_res,
        https_res=https_res,
        ping_ok=ping_ok,
        hint_type=str(item.get("system_type") or item.get("json_hint_type") or ""),
    )

    # Determine overall live reachability status
    if https_res.get("reachable") and int(https_res.get("status_code") or 0) in (502, 503, 504):
        live_status = "recovering"
    elif https_res.get("reachable") or http_res.get("reachable") or ping_ok:
        live_status = "online"
    elif not effective_ip and dns_note == "DNS unresolved":
        live_status = "dns_error"
    else:
        live_status = "offline"

    updated = dict(item)
    updated["ip_address"] = effective_ip
    updated["dns_ip"] = dns_ip
    updated["dns_note"] = dns_note
    updated["ping_ok"] = ping_ok
    updated["ping_ms"] = ping_ms
    updated["ping_detail"] = ping_detail
    updated["http_status"] = http_res.get("status_code")
    updated["http_reachable"] = bool(http_res.get("reachable"))
    updated["https_status"] = https_res.get("status_code")
    updated["https_reachable"] = bool(https_res.get("reachable"))
    updated["https_title"] = str(https_res.get("title") or http_res.get("title") or "")
    updated["https_server"] = str(https_res.get("server") or http_res.get("server") or "")
    updated["https_location"] = str(https_res.get("location") or http_res.get("location") or "")
    updated["detected_system_type"] = detected_type
    updated["detected_system_label"] = SYSTEM_TYPE_LABELS.get(detected_type, detected_type)
    updated["probe_evidence"] = evidence
    updated["live_status"] = live_status
    updated["last_probed_at"] = int(time.time())

    # Auto-fill system_type if user hasn't manually locked one or it was 'unknown'
    if not updated.get("user_locked_type") or updated.get("system_type") in ("", "unknown"):
        if detected_type != "unknown":
            updated["system_type"] = detected_type
            updated["system_type_label"] = SYSTEM_TYPE_LABELS.get(detected_type, detected_type)
    return updated


def parse_installer_json(
    raw_spec: dict[str, Any],
    source_name: str = "installer.json",
    default_domain_type: str = "",
    default_domain_name: str = "",
) -> dict[str, Any]:
    """Parse a Broadcom VCF 9.x Installer / Workload Domain / NSX Edge JSON into catalog items."""
    if not isinstance(raw_spec, dict):
        raise ValueError("Installer JSON must be a JSON object.")

    dns_domain = _infer_dns_domain(raw_spec)

    # Detect whether this JSON is Management Domain, Workload Domain, or NSX Edge
    inferred_domain_type = default_domain_type.strip().upper()
    if inferred_domain_type not in ("MANAGEMENT", "WORKLOAD", "VKS", "UNCLASSIFIED"):
        if raw_spec.get("sddcManagerSpec") or raw_spec.get("vcfOperationsSpec") or raw_spec.get("sddcId"):
            inferred_domain_type = "MANAGEMENT"
        elif raw_spec.get("domainName") or raw_spec.get("edgeClusterName") or raw_spec.get("edgeNodeSpecs"):
            inferred_domain_type = "WORKLOAD"
        else:
            inferred_domain_type = "UNCLASSIFIED"

    inferred_domain_name = str(
        default_domain_name
        or raw_spec.get("domainName")
        or raw_spec.get("sddcId")
        or ("vcf-m01" if inferred_domain_type == "MANAGEMENT" else ("wld-01" if inferred_domain_type == "WORKLOAD" else ""))
    ).strip()

    extracted: list[dict[str, Any]] = []
    seen_fqdns: set[str] = set()

    def _add(raw_host: str, ip: str, hint_type: str, section: str, monitor_only: bool = False) -> None:
        short_h, fqdn = _split_hostname_fqdn(raw_host, dns_domain)
        if not fqdn:
            return
        key = fqdn.lower()
        if key in seen_fqdns:
            return
        seen_fqdns.add(key)
        ip_clean = str(ip or "").split("/")[0].strip()
        extracted.append(
            {
                "id": f"{key}",
                "hostname": short_h,
                "fqdn": fqdn,
                "ip_address": ip_clean,
                "json_ip": ip_clean,
                "dns_ip": "",
                "dns_note": "",
                "domain_type": inferred_domain_type,
                "domain_name": inferred_domain_name,
                "system_type": hint_type,
                "system_type_label": SYSTEM_TYPE_LABELS.get(hint_type, hint_type),
                "json_hint_type": hint_type,
                "detected_system_type": "",
                "detected_system_label": "",
                "monitor_only": bool(monitor_only or hint_type in ("vcf_ops_fleet", "vmsp_hosted_service")),
                "user_locked_type": False,
                "source_file": source_name,
                "source_section": section,
                "live_status": "not_probed",
                "probe_evidence": "",
                "ping_ok": None,
                "ping_ms": None,
                "http_status": None,
                "https_status": None,
            }
        )

    # 1. ESXi hosts (hostSpecs or computeSpec.clusterSpecs[].hostSpecs)
    for h in (raw_spec.get("hostSpecs") or []) if isinstance(raw_spec.get("hostSpecs"), list) else []:
        if isinstance(h, dict):
            _add(str(h.get("hostname") or h.get("fqdn") or ""), str(h.get("ipAddress") or h.get("ip") or ""), "esxi_host", "hostSpecs")
    comp_spec = raw_spec.get("computeSpec") if isinstance(raw_spec.get("computeSpec"), dict) else {}
    for cl in (comp_spec.get("clusterSpecs") or []) if isinstance(comp_spec.get("clusterSpecs"), list) else []:
        if isinstance(cl, dict):
            for h in (cl.get("hostSpecs") or []) if isinstance(cl.get("hostSpecs"), list) else []:
                if isinstance(h, dict):
                    _add(str(h.get("hostname") or h.get("fqdn") or ""), str(h.get("ipAddress") or h.get("ip") or ""), "esxi_host", "computeSpec.hostSpecs")

    # 2. vCenter Server (vcenterSpec or vcenterSpecs[])
    vc = raw_spec.get("vcenterSpec") if isinstance(raw_spec.get("vcenterSpec"), dict) else {}
    if vc.get("vcenterHostname") or vc.get("name"):
        _add(str(vc.get("vcenterHostname") or vc.get("name") or ""), str(vc.get("vcenterIp") or vc.get("ipAddress") or ""), "vcenter", "vcenterSpec")
    for vc_item in (raw_spec.get("vcenterSpecs") or []) if isinstance(raw_spec.get("vcenterSpecs"), list) else []:
        if isinstance(vc_item, dict):
            _add(str(vc_item.get("vcenterHostname") or vc_item.get("name") or ""), str(vc_item.get("vcenterIp") or vc_item.get("ipAddress") or ""), "vcenter", "vcenterSpecs")

    # 3. NSX Manager nodes (nsxtSpec / nsxTSpec / nsxSpec)
    for nsx_key in ("nsxtSpec", "nsxTSpec", "nsxSpec"):
        nsx = raw_spec.get(nsx_key) if isinstance(raw_spec.get(nsx_key), dict) else {}
        for mgr_list_key in ("nsxtManagers", "nsxManagers", "nsxManagerSpecs"):
            for m in (nsx.get(mgr_list_key) or []) if isinstance(nsx.get(mgr_list_key), list) else []:
                if isinstance(m, dict):
                    _add(str(m.get("hostname") or m.get("name") or m.get("fqdn") or ""), str(m.get("ip") or m.get("ipAddress") or ""), "nsx_manager", f"{nsx_key}.{mgr_list_key}")

    # 4. NSX Edge nodes (edgeNodeSpecs / nsxEdgeClusterSpec.edgeNodeSpecs)
    edge_spec = raw_spec.get("nsxEdgeClusterSpec") if isinstance(raw_spec.get("nsxEdgeClusterSpec"), dict) else {}
    for e_list in (raw_spec.get("edgeNodeSpecs"), edge_spec.get("edgeNodeSpecs")):
        if isinstance(e_list, list):
            for e in e_list:
                if isinstance(e, dict):
                    _add(str(e.get("edgeNodeName") or e.get("hostname") or e.get("fqdn") or ""), str(e.get("managementIP") or e.get("ipAddress") or e.get("ip") or ""), "nsx_edge", "edgeNodeSpecs")

    # 5. SDDC Manager
    sddc = raw_spec.get("sddcManagerSpec") if isinstance(raw_spec.get("sddcManagerSpec"), dict) else {}
    if sddc.get("hostname"):
        _add(str(sddc.get("hostname") or ""), str(sddc.get("ipAddress") or ""), "sddc_manager", "sddcManagerSpec")

    # 6. VCF Operations Analytics nodes
    ops = raw_spec.get("vcfOperationsSpec") if isinstance(raw_spec.get("vcfOperationsSpec"), dict) else {}
    for n in (ops.get("nodes") or []) if isinstance(ops.get("nodes"), list) else []:
        if isinstance(n, dict) and n.get("hostname"):
            _add(str(n.get("hostname") or ""), str(n.get("ipAddress") or ""), "vcf_ops_node", "vcfOperationsSpec.nodes")

    # 7. VCF Operations Fleet Management (VMSP Pod — monitor only)
    fleet = raw_spec.get("vcfOperationsFleetManagementSpec") if isinstance(raw_spec.get("vcfOperationsFleetManagementSpec"), dict) else {}
    if fleet.get("hostname"):
        _add(str(fleet.get("hostname") or ""), str(fleet.get("ipAddress") or ""), "vcf_ops_fleet", "vcfOperationsFleetManagementSpec", monitor_only=True)

    # 8. VCF Operations Collector
    coll = raw_spec.get("vcfOperationsCollectorSpec") if isinstance(raw_spec.get("vcfOperationsCollectorSpec"), dict) else {}
    if coll.get("hostname"):
        _add(str(coll.get("hostname") or ""), str(coll.get("ipAddress") or ""), "vcf_ops_collector", "vcfOperationsCollectorSpec")

    # 9. VCF Automation
    auto = raw_spec.get("vcfAutomationSpec") if isinstance(raw_spec.get("vcfAutomationSpec"), dict) else {}
    if auto.get("hostname"):
        _add(str(auto.get("hostname") or ""), str(auto.get("ipAddress") or ""), "vcf_automation", "vcfAutomationSpec")
    if auto.get("platformFqdn"):
        _add(str(auto.get("platformFqdn") or ""), "", "vcf_services_runtime", "vcfAutomationSpec.platformFqdn")

    # 10. VCF Operations for Logs
    logs_spec = raw_spec.get("vcfLogsSpec") if isinstance(raw_spec.get("vcfLogsSpec"), dict) else {}
    if logs_spec.get("hostname"):
        _add(str(logs_spec.get("hostname") or ""), str(logs_spec.get("ipAddress") or ""), "vcf_logs", "vcfLogsSpec")

    # Resolve DNS IPs concurrently right on import so the table populates IPs immediately
    if extracted:
        def _fill_dns(it: dict[str, Any]) -> dict[str, Any]:
            dns_ip, dns_note = _resolve_dns_ip(it["fqdn"], it["hostname"])
            it["dns_ip"] = dns_ip
            it["dns_note"] = dns_note
            if not it["ip_address"] and dns_ip:
                it["ip_address"] = dns_ip
            return it

        with ThreadPoolExecutor(max_workers=min(len(extracted), 16)) as pool:
            extracted = list(pool.map(_fill_dns, extracted))

    extracted.sort(key=lambda x: (x["domain_type"], _natural_sort_key(x["hostname"])))
    return {
        "dns_domain": dns_domain,
        "inferred_domain_type": inferred_domain_type,
        "inferred_domain_name": inferred_domain_name,
        "items": extracted,
    }


def load_vcf_catalog(path: Path = DEFAULT_CATALOG_PATH) -> dict[str, Any]:
    if not path.is_file():
        return {"version": 2, "domains": [], "items": [], "updated_at": 0}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("items"), list):
            if not isinstance(data.get("domains"), list):
                data["domains"] = []
            return sync_domains_from_items(data)
    except Exception:
        pass
    return {"version": 2, "domains": [], "items": [], "updated_at": 0}


def save_vcf_catalog(catalog: dict[str, Any], path: Path = DEFAULT_CATALOG_PATH) -> dict[str, Any]:
    synced = sync_domains_from_items(catalog)
    payload = {
        "version": 2,
        "updated_at": int(time.time()),
        "domains": list(synced.get("domains") or []),
        "items": list(synced.get("items") or []),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return payload


def _slug_domain_id(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9._-]+", "-", str(name or "").strip()).strip("-").lower()
    return s or "domain"


def sync_domains_from_items(catalog: dict[str, Any]) -> dict[str, Any]:
    """Ensure every Management/Workload domain referenced by items exists in catalog['domains'] with vCenter host & parent links."""
    items = list(catalog.get("items") or [])
    by_id: dict[str, dict[str, Any]] = {}
    for d in catalog.get("domains") or []:
        if isinstance(d, dict) and (d.get("id") or d.get("name")):
            did = _slug_domain_id(str(d.get("id") or d.get("name")))
            dtype = str(d.get("type") or "WORKLOAD").strip().upper()
            if dtype not in ("MANAGEMENT", "WORKLOAD"):
                dtype = "WORKLOAD"
            by_id[did] = {
                "id": did,
                "name": str(d.get("name") or did).strip(),
                "type": dtype,
                "parent_mgmt_domain": str(d.get("parent_mgmt_domain") or "").strip().lower() if dtype == "WORKLOAD" else "",
                "vcenter_host": str(d.get("vcenter_host") or "").strip(),
            }

    # Discover domains from items
    for it in items:
        if not isinstance(it, dict):
            continue
        dt = str(it.get("domain_type") or "").strip().upper()
        dn = str(it.get("domain_name") or "").strip()
        if dt in ("MANAGEMENT", "WORKLOAD") and dn:
            did = _slug_domain_id(dn)
            if did not in by_id:
                by_id[did] = {
                    "id": did,
                    "name": dn,
                    "type": dt,
                    "parent_mgmt_domain": "",
                    "vcenter_host": "",
                }
            if str(it.get("system_type") or "") == "vcenter":
                vc_h = str(it.get("fqdn") or it.get("ip_address") or it.get("hostname") or "").strip()
                if vc_h:
                    by_id[did]["vcenter_host"] = vc_h

    # If there is exactly one Management domain, default unlinked Workload domains to it
    mgmt_ids = [d["id"] for d in by_id.values() if d["type"] == "MANAGEMENT"]
    valid_mgmt_set = set(mgmt_ids)
    for d in by_id.values():
        if d["type"] == "WORKLOAD":
            if d["parent_mgmt_domain"] and d["parent_mgmt_domain"] not in valid_mgmt_set:
                d["parent_mgmt_domain"] = ""
            if not d["parent_mgmt_domain"] and len(mgmt_ids) == 1:
                d["parent_mgmt_domain"] = mgmt_ids[0]

    domains_sorted = sorted(
        by_id.values(),
        key=lambda d: (0 if d["type"] == "MANAGEMENT" else 1, _natural_sort_key(d["name"])),
    )
    return {
        **catalog,
        "version": 2,
        "domains": domains_sorted,
        "items": items,
    }


def upsert_catalog_domain(
    catalog: dict[str, Any],
    name: str,
    domain_type: str,
    parent_mgmt_domain: str = "",
    vcenter_host: str = "",
    domain_id: str = "",
) -> dict[str, Any]:
    clean_name = str(name or "").strip()
    if not clean_name:
        raise ValueError("Domain name is required.")
    dtype = str(domain_type or "WORKLOAD").strip().upper()
    if dtype not in ("MANAGEMENT", "WORKLOAD"):
        raise ValueError("Domain type must be MANAGEMENT or WORKLOAD.")
    did = _slug_domain_id(domain_id or clean_name)

    synced = sync_domains_from_items(catalog)
    domains = [d for d in (synced.get("domains") or []) if str(d.get("id") or "").lower() != did]
    prev = next((d for d in (synced.get("domains") or []) if str(d.get("id") or "").lower() == did), None)
    domains.append(
        {
            "id": did,
            "name": clean_name,
            "type": dtype,
            "parent_mgmt_domain": _slug_domain_id(parent_mgmt_domain) if (dtype == "WORKLOAD" and parent_mgmt_domain.strip()) else "",
            "vcenter_host": str(vcenter_host or (prev or {}).get("vcenter_host") or "").strip(),
        }
    )
    return sync_domains_from_items({**synced, "domains": domains})


def delete_catalog_domain(catalog: dict[str, Any], domain_id: str) -> dict[str, Any]:
    did = _slug_domain_id(domain_id)
    synced = sync_domains_from_items(catalog)
    domains = [d for d in (synced.get("domains") or []) if str(d.get("id") or "").lower() != did]
    # Clear parent_mgmt_domain references if a Management domain was deleted
    for d in domains:
        if d.get("parent_mgmt_domain") == did:
            d["parent_mgmt_domain"] = ""
    return {**synced, "domains": domains}


def merge_imported_items(
    existing_catalog: dict[str, Any],
    imported_items: list[dict[str, Any]],
    replace_existing: bool = False,
) -> tuple[dict[str, Any], int, int]:
    """Merge imported items by lowercase ID/FQDN. Returns (catalog, added_count, updated_count)."""
    by_id: dict[str, dict[str, Any]] = {}
    existing_domains = [] if replace_existing else list(existing_catalog.get("domains") or [])
    if not replace_existing:
        for it in existing_catalog.get("items") or []:
            if isinstance(it, dict) and it.get("id"):
                by_id[str(it["id"]).lower()] = dict(it)

    added = 0
    updated = 0
    for it in imported_items:
        key = str(it.get("id") or it.get("fqdn") or "").strip().lower()
        if not key:
            continue
        if key in by_id:
            prev = by_id[key]
            merged = {**prev, **it}
            if prev.get("domain_type") and prev.get("domain_type") != "UNCLASSIFIED":
                merged["domain_type"] = prev["domain_type"]
            if prev.get("domain_name"):
                merged["domain_name"] = prev["domain_name"]
            if prev.get("user_locked_type"):
                merged["system_type"] = prev.get("system_type", it.get("system_type"))
                merged["system_type_label"] = SYSTEM_TYPE_LABELS.get(merged["system_type"], merged["system_type"])
                merged["user_locked_type"] = True
            for p_key in ("power_on_method", "mac_address", "bmc_host", "bmc_username", "power_on_cmd"):
                if prev.get(p_key) and not it.get(p_key):
                    merged[p_key] = prev[p_key]
            by_id[key] = merged
            updated += 1
        else:
            by_id[key] = dict(it)
            added += 1

    items_sorted = sorted(
        by_id.values(),
        key=lambda x: (
            {"MANAGEMENT": 0, "WORKLOAD": 1, "VKS": 2, "UNCLASSIFIED": 3}.get(str(x.get("domain_type") or ""), 9),
            _natural_sort_key(str(x.get("domain_name") or "")),
            _natural_sort_key(str(x.get("hostname") or x.get("fqdn") or "")),
        ),
    )
    merged_cat = sync_domains_from_items({"version": 2, "domains": existing_domains, "items": items_sorted})
    return merged_cat, added, updated


def discover_from_vcenters(
    catalog: dict[str, Any],
    resolve_vc_config_fn: Callable[[str, str, str], VCenterConfig | None],
    domain_filter: str = "",
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Query vCenter REST APIs for all vCenters in the catalog to discover VKS Supervisors, Namespaces,
    Supervisor CP VMs, VKS Cluster VMs, and Management VMs (e.g. VMSP / Licensing) without requiring DNS.
    """
    synced = sync_domains_from_items(catalog)
    domains = list(synced.get("domains") or [])
    items = list(synced.get("items") or [])
    dom_filter_low = str(domain_filter or "").strip().lower()

    # Collect target vCenters from BOTH catalog items AND catalog domains (vcenter_host)
    vc_targets: list[tuple[str, str, str]] = []  # (vc_host, domain_type, domain_name)
    seen_vcs: set[str] = set()
    for d in domains:
        vc_host = str(d.get("vcenter_host") or "").strip()
        d_type = str(d.get("type") or "WORKLOAD").strip().upper()
        d_name = str(d.get("name") or "").strip()
        if not vc_host:
            continue
        if dom_filter_low and d_name.lower() != dom_filter_low and _slug_domain_id(d_name) != dom_filter_low:
            continue
        if vc_host.lower() not in seen_vcs:
            seen_vcs.add(vc_host.lower())
            vc_targets.append((vc_host, d_type, d_name))

    for it in items:
        if str(it.get("system_type") or "") != "vcenter":
            continue
        vc_host = str(it.get("fqdn") or it.get("ip_address") or it.get("hostname") or "").strip()
        d_type = str(it.get("domain_type") or "WORKLOAD").strip().upper()
        d_name = str(it.get("domain_name") or "").strip()
        if dom_filter_low and d_name.lower() != dom_filter_low and _slug_domain_id(d_name) != dom_filter_low:
            continue
        if vc_host and vc_host.lower() not in seen_vcs:
            seen_vcs.add(vc_host.lower())
            vc_targets.append((vc_host, d_type, d_name))

    if not vc_targets:
        raise ValueError("No vCenter Server found in the catalog yet. Add a vCenter to a domain or import an Installer JSON first.")

    discovered: list[dict[str, Any]] = []
    report: dict[str, Any] = {"vcenters_queried": [], "errors": [], "discovered_count": 0}
    sr_tokens = ("-vsp", "vsp01-", "services-runtime", "services_runtime", "vcf-runtime", "vcfsr", "vsr-", "fleet-runtime")

    for vc_host, d_type, d_name in vc_targets:
        # Ensure the vCenter itself is represented in catalog items
        vc_short, vc_fqdn = _split_hostname_fqdn(vc_host, "")
        vc_dns_ip, vc_dns_note = _resolve_dns_ip(vc_fqdn, vc_short)
        discovered.append(
            {
                "id": vc_fqdn.lower(),
                "hostname": vc_short,
                "fqdn": vc_fqdn,
                "ip_address": vc_dns_ip,
                "json_ip": vc_dns_ip,
                "dns_ip": vc_dns_ip,
                "dns_note": vc_dns_note,
                "domain_type": d_type,
                "domain_name": d_name,
                "system_type": "vcenter",
                "system_type_label": SYSTEM_TYPE_LABELS["vcenter"],
                "json_hint_type": "vcenter",
                "detected_system_type": "vcenter",
                "detected_system_label": SYSTEM_TYPE_LABELS["vcenter"],
                "vcenter_host": vc_host,
                "monitor_only": False,
                "user_locked_type": False,
                "source_file": f"vcenter:{vc_host}",
                "source_section": "vcenter.self",
                "live_status": "online" if _tcp_open(vc_host, 443, timeout=1.5) else "offline",
                "probe_evidence": f"vCenter Server ({vc_host})",
                "ping_ok": None,
                "ping_ms": None,
                "http_status": None,
                "https_status": None,
            }
        )

        cfg = resolve_vc_config_fn(vc_host, d_type, d_name)
        if not cfg or not cfg.password:
            report["errors"].append(f"{vc_host}: No vCenter credentials configured in .env")
            continue
        if not _tcp_open(vc_host, 443, timeout=1.5):
            report["errors"].append(f"{vc_host}: HTTPS 443 unreachable (vCenter may be powered off)")
            continue

        vc_summary = {"vcenter": vc_host, "domain": d_name, "hosts": 0, "supervisors": 0, "namespaces": 0, "vms": 0}
        try:
            with VCenterClient(cfg) as client:
                # 0. ESXi Hosts in this vCenter
                try:
                    esxi_hosts = client.list_hosts()
                except VCenterApiError:
                    esxi_hosts = []
                for h in esxi_hosts:
                    if not isinstance(h, dict):
                        continue
                    h_name = str(h.get("name") or "").strip()
                    if not h_name:
                        continue
                    h_short, h_fqdn = _split_hostname_fqdn(h_name, "")
                    h_ip, h_dns_note = _resolve_dns_ip(h_fqdn, h_short)
                    conn_st = str(h.get("connection_state") or "").upper()
                    pwr_st = str(h.get("power_state") or "").upper()
                    discovered.append(
                        {
                            "id": h_fqdn.lower(),
                            "hostname": h_short,
                            "fqdn": h_fqdn,
                            "ip_address": h_ip,
                            "json_ip": h_ip,
                            "dns_ip": h_ip,
                            "dns_note": h_dns_note,
                            "domain_type": d_type,
                            "domain_name": d_name,
                            "system_type": "esxi_host",
                            "system_type_label": SYSTEM_TYPE_LABELS["esxi_host"],
                            "json_hint_type": "esxi_host",
                            "detected_system_type": "esxi_host",
                            "detected_system_label": SYSTEM_TYPE_LABELS["esxi_host"],
                            "vcenter_host": vc_host,
                            "host_moref": str(h.get("host") or ""),
                            "monitor_only": False,
                            "user_locked_type": False,
                            "source_file": f"vcenter:{vc_host}",
                            "source_section": "vcenter.host",
                            "live_status": "online" if (conn_st == "CONNECTED" and pwr_st == "POWERED_ON") else "offline",
                            "probe_evidence": f"vCenter Host API: {conn_st or '?'} / {pwr_st or '?'}",
                            "ping_ok": None,
                            "ping_ms": None,
                            "http_status": None,
                            "https_status": None,
                        }
                    )
                    vc_summary["hosts"] += 1
                # 1. VKS Supervisors (no DNS needed — vCenter returns api_server_cluster_endpoint IP!)
                try:
                    sups = client.list_supervisors()
                except VCenterApiError:
                    sups = []
                for sup in sups:
                    if not isinstance(sup, dict):
                        continue
                    sname = str(sup.get("name") or sup.get("supervisor") or "vks-supervisor").strip()
                    ep = str(sup.get("api_server_cluster_endpoint") or sup.get("control_plane_api_endpoint") or "").split(",")[0].strip()
                    cfg_st = str(sup.get("config_status") or sup.get("status") or "").upper()
                    live_st = "online" if cfg_st in ("RUNNING", "ACTIVE", "READY") else ("offline" if cfg_st in ("STOPPED", "OFF") else "recovering")
                    discovered.append(
                        {
                            "id": f"vks-sup:{d_name.lower()}:{sname.lower()}",
                            "hostname": sname,
                            "fqdn": ep or sname,
                            "ip_address": ep,
                            "json_ip": ep,
                            "dns_ip": "",
                            "dns_note": "From vCenter Supervisor API (no DNS needed)",
                            "domain_type": "VKS",
                            "domain_name": d_name or "wld-01",
                            "parent_workload_domain": _slug_domain_id(d_name) if d_name else "",
                            "system_type": "vks_supervisor",
                            "system_type_label": SYSTEM_TYPE_LABELS["vks_supervisor"],
                            "json_hint_type": "vks_supervisor",
                            "detected_system_type": "vks_supervisor",
                            "detected_system_label": SYSTEM_TYPE_LABELS["vks_supervisor"],
                            "vcenter_host": vc_host,
                            "monitor_only": False,
                            "user_locked_type": False,
                            "source_file": f"vcenter:{vc_host}",
                            "source_section": "vcenter.supervisors",
                            "live_status": live_st,
                            "probe_evidence": f"vCenter Supervisor API: status={cfg_st or 'UNKNOWN'}, endpoint={ep or 'none'}",
                            "ping_ok": None,
                            "ping_ms": None,
                            "http_status": None,
                            "https_status": None,
                        }
                    )
                    vc_summary["supervisors"] += 1

                # 2. vSphere Namespaces (no DNS needed!)
                try:
                    nss = client.list_namespaces()
                except VCenterApiError:
                    nss = []
                for ns in nss:
                    if not isinstance(ns, dict):
                        continue
                    ns_name = str(ns.get("namespace") or ns.get("name") or "").strip()
                    if not ns_name:
                        continue
                    ns_st = str(ns.get("config_status") or ns.get("status") or "").upper()
                    discovered.append(
                        {
                            "id": f"vks-ns:{d_name.lower()}:{ns_name.lower()}",
                            "hostname": ns_name,
                            "fqdn": ns_name,
                            "ip_address": "",
                            "json_ip": "",
                            "dns_ip": "",
                            "dns_note": "vSphere Namespace (vCenter API)",
                            "domain_type": "VKS",
                            "domain_name": d_name or "wld-01",
                            "parent_workload_domain": _slug_domain_id(d_name) if d_name else "",
                            "system_type": "vks_namespace",
                            "system_type_label": SYSTEM_TYPE_LABELS["vks_namespace"],
                            "json_hint_type": "vks_namespace",
                            "detected_system_type": "vks_namespace",
                            "detected_system_label": SYSTEM_TYPE_LABELS["vks_namespace"],
                            "vcenter_host": vc_host,
                            "monitor_only": True,
                            "user_locked_type": False,
                            "source_file": f"vcenter:{vc_host}",
                            "source_section": "vcenter.namespaces",
                            "live_status": "online" if ns_st in ("RUNNING", "ACTIVE") else "offline",
                            "probe_evidence": f"vCenter Namespace API: status={ns_st or 'UNKNOWN'}",
                            "ping_ok": None,
                            "ping_ms": None,
                            "http_status": None,
                            "https_status": None,
                        }
                    )
                    vc_summary["namespaces"] += 1

                # 3. Discover Supervisor CP VMs, VKS Cluster VMs, and Management VMSP/Licensing VMs via /api/vcenter/vm
                try:
                    vms = client.list_vms()
                except VCenterApiError:
                    vms = []
                for vm in vms:
                    if not isinstance(vm, dict):
                        continue
                    vname = str(vm.get("name") or "").strip()
                    vid = str(vm.get("vm") or "").strip()
                    if not vname or not vid:
                        continue
                    vlow = vname.lower()
                    if vlow.startswith("vcls-"):
                        continue
                    pwr = str(vm.get("power_state") or "POWERED_OFF").upper()
                    live_st = "online" if pwr == "POWERED_ON" else "offline"

                    # Check if this VM belongs to a known Workload Domain (e.g. wld-01-nsx-mgr-01 hosted on mgmt-vcenter01)
                    matched_wld_dom = ""
                    for d_rec in domains:
                        if d_rec.get("type") == "WORKLOAD":
                            dn_clean = str(d_rec.get("name") or "").strip()
                            dn_compact = dn_clean.lower().replace("-", "")
                            if dn_clean and (dn_clean.lower() in vlow or (dn_compact and dn_compact in vlow.replace("-", ""))):
                                matched_wld_dom = dn_clean
                                break

                    cat_key = "other_vm"
                    dom_type_for_vm = d_type
                    dom_name_for_vm = d_name
                    if vlow.startswith("supervisorcontrolplanevm"):
                        cat_key = "vks_supervisor_vm"
                        dom_type_for_vm = "VKS"
                    elif vlow.startswith("vks-") or vlow.startswith("cci-ns-controller-manager"):
                        cat_key = "vks_cluster_vm"
                        dom_type_for_vm = "VKS"
                    elif any(tok in vlow for tok in sr_tokens):
                        cat_key = "vcf_services_runtime"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "license" in vlow and ("mgmt" in vlow or "vcf" in vlow):
                        cat_key = "vcf_license"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "sddc" in vlow:
                        cat_key = "sddc_manager"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "ops-fm" in vlow or "fleet" in vlow:
                        cat_key = "vcf_ops_fleet"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "proxy" in vlow or "collector" in vlow:
                        cat_key = "vcf_ops_collector"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "vcf-ops" in vlow or "vrops" in vlow:
                        cat_key = "vcf_ops_node"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "edge" in vlow and ("nsx" in vlow or "wld" in vlow or "mgmt" in vlow):
                        cat_key = "nsx_edge"
                        if matched_wld_dom:
                            dom_type_for_vm = "WORKLOAD"
                            dom_name_for_vm = matched_wld_dom
                    elif "nsx" in vlow:
                        cat_key = "nsx_manager"
                        if matched_wld_dom:
                            dom_type_for_vm = "WORKLOAD"
                            dom_name_for_vm = matched_wld_dom
                    elif "vcenter" in vlow:
                        # Skip duplicating a vCenter already tracked by FQDN
                        if vlow == vc_short.lower() or any(
                            str(x.get("system_type") or "") == "vcenter" and str(x.get("hostname") or "").lower() == vlow
                            for x in items
                        ):
                            continue
                        cat_key = "vcenter"
                        if matched_wld_dom:
                            dom_type_for_vm = "WORKLOAD"
                            dom_name_for_vm = matched_wld_dom
                    elif "vcfa" in vlow or "automation" in vlow:
                        cat_key = "vcf_automation"
                        dom_type_for_vm = "MANAGEMENT"
                    elif "witness" in vlow and ("vsan" in vlow or vlow.endswith("witness")):
                        cat_key = "vsan_witness"
                        dom_type_for_vm = d_type
                    elif "vrli" in vlow or "vcf-logs" in vlow:
                        cat_key = "vcf_logs"
                        dom_type_for_vm = "MANAGEMENT"

                    # Avoid duplicating items already imported by FQDN with matching short hostname
                    if any(
                        str(existing.get("hostname") or "").strip().lower() == vlow
                        and not str(existing.get("id") or "").startswith("vc-vm:")
                        for existing in items
                    ):
                        continue

                    guest_ip = client.get_vm_guest_ip(vid) if pwr == "POWERED_ON" else ""
                    discovered.append(
                        {
                            "id": f"vc-vm:{vc_host.lower()}:{vid.lower()}",
                            "hostname": vname,
                            "fqdn": vname,
                            "ip_address": guest_ip,
                            "json_ip": guest_ip,
                            "dns_ip": "",
                            "dns_note": "From vCenter VMware Tools (no DNS needed)" if guest_ip else "vCenter VM MoRef (no DNS needed)",
                            "domain_type": dom_type_for_vm,
                            "domain_name": dom_name_for_vm,
                            "parent_workload_domain": _slug_domain_id(dom_name_for_vm) if dom_type_for_vm == "VKS" and dom_name_for_vm else "",
                            "system_type": cat_key,
                            "system_type_label": SYSTEM_TYPE_LABELS[cat_key],
                            "json_hint_type": cat_key,
                            "detected_system_type": cat_key,
                            "detected_system_label": SYSTEM_TYPE_LABELS[cat_key],
                            "vcenter_host": vc_host,
                            "vm_id": vid,
                            "monitor_only": cat_key in ("vcf_ops_fleet", "vmsp_hosted_service"),
                            "user_locked_type": False,
                            "source_file": f"vcenter:{vc_host}",
                            "source_section": "vcenter.vm",
                            "live_status": live_st,
                            "probe_evidence": f"vCenter VM {vid} ({pwr})" + (f" · IP {guest_ip}" if guest_ip else ""),
                            "ping_ok": None,
                            "ping_ms": None,
                            "http_status": None,
                            "https_status": None,
                        }
                    )
                    vc_summary["vms"] += 1
        except VCenterApiError as exc:
            report["errors"].append(f"{vc_host}: {exc}")

        report["vcenters_queried"].append(vc_summary)

    merged_cat, added, updated = merge_imported_items(synced, discovered, replace_existing=False)
    report["discovered_count"] = len(discovered)
    report["added"] = added
    report["updated"] = updated
    return merged_cat, report


def probe_all_catalog_items(
    catalog: dict[str, Any],
    item_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Run parallel DNS + Ping + HTTP/HTTPS GET checks across all (or specified) catalog items."""
    items = list(catalog.get("items") or [])
    target_set = {str(i).strip().lower() for i in (item_ids or []) if str(i).strip()}

    to_probe_idx = [
        idx
        for idx, it in enumerate(items)
        if not target_set or str(it.get("id") or it.get("fqdn") or "").strip().lower() in target_set
    ]
    if to_probe_idx:
        with ThreadPoolExecutor(max_workers=min(len(to_probe_idx), 16)) as pool:
            results = list(pool.map(lambda i: (i, probe_catalog_item(items[i])), to_probe_idx))
        for idx, probed in results:
            items[idx] = probed

    return {**catalog, "version": 2, "items": items}
