"""VCF 9.1.1 / 9.1.2 Management Domain Installer JSON builder, importer, and inventory linker."""

from __future__ import annotations

import copy
import ipaddress
import re
from typing import Any

from config import ConfigError, load_dns_server_config, load_ipam_state, load_mtu_policy, load_vlan_catalog

SUPPORTED_VCF_VERSIONS: tuple[str, ...] = ("9.1.1.0", "9.1.2.0", "9.0.1.0")
SUPPORTED_NETWORK_TYPES: tuple[str, ...] = (
    "MANAGEMENT",
    "VMOTION",
    "VSAN",
    "NFS",
    "VM_MANAGEMENT",
    "ISCSI",
)


def _default_gateway(cidr: str) -> str:
    try:
        net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
        if net.num_addresses >= 4:
            return str(net.network_address + 1)
    except ValueError:
        pass
    return ""


def _cidr_netmask(cidr: str) -> str:
    try:
        net = ipaddress.ip_network(str(cidr or "").strip(), strict=False)
        return str(net.netmask)
    except ValueError:
        return ""


def _find_vlan_match(
    vlans: list[dict[str, str]],
    blocks_by_vlan: dict[str, dict[str, Any]],
    keywords: tuple[str, ...],
) -> tuple[dict[str, str] | None, dict[str, Any] | None]:
    for v in vlans:
        vname = str(v.get("name") or "").lower()
        if any(kw in vname for kw in keywords):
            return v, blocks_by_vlan.get(str(v.get("id") or ""))
    return None, None


def _build_network_spec(
    network_type: str,
    vlan: dict[str, str] | None,
    block: dict[str, Any] | None,
    mtu: str | None,
    uplink: str,
    port_group_key: str,
) -> dict[str, Any]:
    vid_raw = str((vlan or {}).get("id") or (block or {}).get("vlan_id") or "").strip()
    vid: int | str = int(vid_raw) if vid_raw.isdigit() else vid_raw
    cidr = str((block or {}).get("cidr") or (vlan or {}).get("cidr") or "").strip()
    gw = str((block or {}).get("gateway") or "").strip() or _default_gateway(cidr)
    entry: dict[str, Any] = {
        "networkType": network_type,
        "subnet": cidr,
        "gateway": gw,
        "vlanId": vid,
        "teamingPolicy": "loadbalance_loadbased",
        "activeUplinks": [uplink],
        "portGroupKey": port_group_key,
    }
    if mtu:
        entry["mtu"] = int(mtu) if str(mtu).isdigit() else mtu
    return entry


def build_default_vcf_spec(
    inventory: dict[str, Any] | None = None,
    version: str = "9.1.1.0",
) -> dict[str, Any]:
    """Build a VCF 9.1.1 / 9.1.2 Installer JSON starter spec pre-linked from inventory.json."""
    inv = inventory or {}
    ver = version if version in SUPPORTED_VCF_VERSIONS else "9.1.1.0"

    vlans = load_vlan_catalog(inv)
    ipam = load_ipam_state(inv)
    mtu_policy = load_mtu_policy(inv)
    dns_cfg = load_dns_server_config(inv)

    blocks_by_vlan = {str(b.get("vlan_id") or ""): b for b in ipam["blocks"] if b.get("vlan_id")}
    reservations = ipam["reservations"]

    target_mtu = 9000
    raw_mtu = str(mtu_policy.get("target_mtu") or "").strip()
    if raw_mtu.isdigit() and 1500 <= int(raw_mtu) <= 9216:
        target_mtu = int(raw_mtu)

    subdomain = str(dns_cfg.get("zone") or "").strip().rstrip(".")
    if not subdomain:
        for r in reservations:
            z = str(r.get("dns_zone") or "").strip().rstrip(".")
            if z and not z.endswith(".arpa"):
                subdomain = z
                break
    subdomain = subdomain or "vcf.lab"

    nameservers: list[str] = []
    dns_host = str(dns_cfg.get("host") or "").strip()
    if dns_host:
        nameservers.append(dns_host)
    if not nameservers:
        nameservers = ["10.200.0.15"]

    mgmt_v, mgmt_b = _find_vlan_match(vlans, blocks_by_vlan, ("mgmt", "management"))
    vmot_v, vmot_b = _find_vlan_match(vlans, blocks_by_vlan, ("vmotion", "vmot"))
    vsan_v, vsan_b = _find_vlan_match(vlans, blocks_by_vlan, ("vsan",))

    network_specs = [
        _build_network_spec("MANAGEMENT", mgmt_v, mgmt_b, None, "uplink1", "vcf-mgmt-cluster-vds01-pg-esx-mgmt"),
        _build_network_spec("VMOTION", vmot_v, vmot_b, str(target_mtu), "uplink2", "vcf-mgmt-cluster-vds01-pg-vmotion"),
        _build_network_spec("VSAN", vsan_v, vsan_b, str(target_mtu), "uplink2", "vcf-mgmt-cluster-vds01-pg-vsan"),
    ]

    def _match_res(patterns: tuple[str, ...]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in reservations:
            h = str(r.get("hostname") or "").lower()
            if any(re.search(pat, h) for pat in patterns):
                out.append(r)
        return out

    def _fqdn(res: dict[str, Any] | None, fallback_host: str) -> str:
        if not res:
            return f"{fallback_host}.{subdomain}"
        h = str(res.get("hostname") or fallback_host).strip()
        z = str(res.get("dns_zone") or subdomain).strip().rstrip(".")
        return f"{h}.{z}" if (z and "." not in h) else h

    esx_matches = _match_res((r"mgmt[-_]?esx", r"^esx\d+", r"^esxi"))[:5]
    host_specs: list[dict[str, Any]] = []
    for idx, res in enumerate(esx_matches, start=1):
        host_specs.append(
            {
                "hostname": _fqdn(res, f"mgmt-esx{idx:02d}"),
                "sslThumbprint": "",
                "credentials": {"username": "root", "password": ""},
            }
        )
    if not host_specs:
        for idx in range(1, 5):
            host_specs.append(
                {
                    "hostname": f"mgmt-esx{idx:02d}.{subdomain}",
                    "sslThumbprint": "",
                    "credentials": {"username": "root", "password": ""},
                }
            )

    vc_res = (_match_res((r"mgmt[-_]?vcenter", r"mgmt[-_]?vc", r"vcenter")) or [None])[0]
    sddc_res = (_match_res((r"mgmt[-_]?sddc", r"sddc")) or [None])[0]
    nsx_vip_res = (_match_res((r"nsx.*vip", r"mgmt[-_]?nsx$")) or [None])[0]
    nsx_node_res = _match_res((r"nsx[-_]?mgr", r"nsx[-_]?0?[1-3]"))[:3]
    ops_fm_res = (_match_res((r"ops[-_]?fm", r"opsfm")) or [None])[0]
    ops_res = (_match_res((r"vcf[-_]?ops[-_]?0?1", r"mgmt[-_]?ops")) or [None])[0]
    ops_proxy_res = (_match_res((r"ops[-_]?proxy", r"collector")) or [None])[0]
    vsp_res = (_match_res((r"mgmt[-_]?vsp0?1", r"vsp")) or [None])[0]
    shared_res = (_match_res((r"mgmt[-_]?shared",)) or [None])[0]
    fleet_lcm_res = (_match_res((r"fleetlcm",)) or [None])[0]
    lic_res = (_match_res((r"license",)) or [None])[0]
    vidb_res = (_match_res((r"vidb",)) or [None])[0]

    nsx_managers = (
        [{"hostname": _fqdn(r, f"mgmt-nsx-mgr-0{i}")} for i, r in enumerate(nsx_node_res, start=1)]
        if nsx_node_res
        else [{"hostname": f"mgmt-nsx-mgr-01.{subdomain}"}]
    )

    mgmt_cidr = str((mgmt_b or {}).get("cidr") or (mgmt_v or {}).get("cidr") or "").strip()
    mgmt_gw = str((mgmt_b or {}).get("gateway") or "").strip() or _default_gateway(mgmt_cidr)
    mgmt_mask = _cidr_netmask(mgmt_cidr)

    return {
        "version": ver,
        "vcfInstanceName": subdomain.replace(".", "-"),
        "sddcId": "m01",
        "managementPoolName": "m01-np01",
        "ceipEnabled": True,
        "fipsEnabled": False,
        "workflowType": "VCF",
        "skipEsxThumbprintValidation": True,
        "skipGatewayPingValidation": True,
        "proxySpec": {
            "enabled": False,
            "host": "",
            "port": 3128,
            "transferProtocol": "HTTP",
            "username": "",
            "password": "",
        },
        "dnsSpec": {
            "subdomain": subdomain,
            "nameservers": nameservers,
        },
        "ntpServers": list(nameservers),
        "hostSpecs": host_specs,
        "networkSpecs": network_specs,
        "vspClusterSpec": {
            "ipv4Pool": {"ipRange": {"startIpAddress": "", "endIpAddress": ""}},
            "platformFqdn": _fqdn(vsp_res, "mgmt-vsp01"),
            "instanceFqdn": _fqdn(shared_res, "mgmt-shared01"),
            "fleetFqdn": _fqdn(fleet_lcm_res, "mgmt-fleetlcm"),
            "systemUserPassword": "",
            "size": "small",
            "name": "vmsp-01",
            "internalClusterCidrIpv4": "198.18.0.0/15",
        },
        "vcfOperationsSpec": {
            "applianceSize": "small",
            "adminUserPassword": "",
            "useExistingDeployment": False,
            "nodes": [
                {
                    "hostname": _fqdn(ops_res, "mgmt-vcf-ops-01"),
                    "rootUserPassword": "",
                    "type": "master",
                }
            ],
        },
        "vcfOperationsCollectorSpec": {
            "applianceSize": "small",
            "hostname": _fqdn(ops_proxy_res, "mgmt-vcf-ops-proxy-01"),
            "rootUserPassword": "",
            "useExistingDeployment": False,
            "applicationSize": "small",
        },
        "vcfOperationsFleetManagementSpec": {
            "hostname": _fqdn(ops_fm_res, "mgmt-vcf-ops-fm-01"),
            "rootUserPassword": "",
            "adminUserPassword": "",
            "useExistingDeployment": False,
        },
        "vcfAutomationSpec": {
            "enabled": False,
            "hostname": f"mgmt-vcfa-01.{subdomain}",
            "platformFqdn": f"mgmt-vsp02.{subdomain}",
            "nodePrefix": "vcfa",
            "ipPool": [],
            "internalClusterCidr": "198.18.0.0/15",
            "size": "small",
            "adminUserPassword": "",
            "useExistingDeployment": False,
        },
        "licenseServerSpec": {"hostname": _fqdn(lic_res, "mgmt-license")},
        "vidbSpec": {"hostname": _fqdn(vidb_res, "mgmt-vidb")},
        "fleetLcmSpec": {"hostname": _fqdn(fleet_lcm_res, "mgmt-fleetlcm")},
        "sddcLcmSpec": {"hostname": _fqdn(shared_res, "mgmt-shared01")},
        "vcenterSpec": {
            "vcenterHostname": _fqdn(vc_res, "vc-m01"),
            "adminUserSsoPassword": "",
            "rootVcenterPassword": "",
            "vmSize": "small",
            "storageSize": "lstorage",
            "ssoDomain": "vsphere.local",
            "useExistingDeployment": False,
            "version": ver,
        },
        "clusterSpec": {
            "datacenterName": "vcf-datacenter",
            "clusterName": "vcf-mgmt-cluster",
        },
        "datastoreSpec": {
            "vsanSpec": {
                "vsanDedup": False,
                "failuresToTolerate": 1,
                "esaConfig": {"enabled": True, "skipHclAutoDiskClaim": True},
                "datastoreName": "vcf-mgmt-cluster-ds-vsan01",
                "encryptionConfig": {"dataInTransitConfig": {"enable": False}},
            }
        },
        "dvsSpecs": [
            {
                "dvsName": "vcf-mgmt-cluster-vds01",
                "networks": [n["networkType"] for n in network_specs],
                "mtu": target_mtu,
                "nsxtSwitchConfig": {
                    "transportZones": [{"transportType": "OVERLAY", "name": "vcf-overlay-zone"}]
                },
                "vmnicsToUplinks": [
                    {"id": "vmnic1", "uplink": "uplink1"},
                    {"id": "vmnic2", "uplink": "uplink2"},
                ],
                "nsxTeamings": [
                    {"policy": "FAILOVER_ORDER", "activeUplinks": ["uplink2"], "standByUplinks": []}
                ],
                "lagSpecs": None,
                "vmnics": ["vmnic0", "vmnic1", "vmnic2"],
            }
        ],
        "nsxtSpec": {
            "nsxtManagerSize": "medium",
            "vipFqdn": _fqdn(nsx_vip_res, "nsx-m01"),
            "nsxtManagers": nsx_managers,
            "nsxtAdminPassword": "",
            "nsxtAuditPassword": "",
            "rootNsxtManagerPassword": "",
            "useExistingDeployment": False,
            "overlayVtepSpec": {"vtepType": "NO_IP"},
            "skipNsxOverlayOverManagementNetwork": True,
            "transportVlanId": 88,
            "version": ver,
        },
        "sddcManagerSpec": {
            "hostname": _fqdn(sddc_res, "sddc-m01"),
            "sslThumbprint": "",
            "rootPassword": "",
            "sshPassword": "",
            "localUserPassword": "",
            "useExistingDeployment": True,
            "version": ver,
            "ipAddress": str((sddc_res or {}).get("ip") or ""),
            "netmask": mgmt_mask,
            "gateway": mgmt_gw,
            "rootUserCredentials": {"username": "root", "password": ""},
            "secondUserCredentials": {"username": "vcf", "password": ""},
        },
        "fleetSpec": {"deploymentType": "SIMPLE"},
    }


def normalize_imported_vcf_spec(
    raw_spec: dict[str, Any],
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Import an existing VCF 9.1.x Installer JSON while preserving every key verbatim."""
    if not isinstance(raw_spec, dict):
        raise ConfigError("VCF Installer JSON must be a JSON object.")

    version = str(raw_spec.get("version") or "9.1.1.0").strip()
    base = build_default_vcf_spec(inventory=inventory, version=version)

    # Preserve every single key from the imported JSON without clobbering existing values
    merged = copy.deepcopy(raw_spec)
    for key, default_val in base.items():
        if key not in merged:
            merged[key] = copy.deepcopy(default_val)

    return merged


def validate_vcf_spec(spec: dict[str, Any], inventory: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Return readiness warnings/errors for the current VCF 9.1.x Management Domain JSON."""
    issues: list[dict[str, str]] = []
    if not str(spec.get("sddcId") or "").strip():
        issues.append({"severity": "error", "section": "General", "message": "sddcId is required."})

    dns_spec = spec.get("dnsSpec") if isinstance(spec.get("dnsSpec"), dict) else {}
    if not str(dns_spec.get("subdomain") or "").strip():
        issues.append({"severity": "error", "section": "DNS", "message": "dnsSpec.subdomain is required."})
    if not dns_spec.get("nameservers"):
        issues.append({"severity": "error", "section": "DNS", "message": "At least one DNS nameserver is required."})

    net_specs = spec.get("networkSpecs") if isinstance(spec.get("networkSpecs"), list) else []
    net_types = {str(n.get("networkType") or "").upper() for n in net_specs if isinstance(n, dict)}
    if "MANAGEMENT" not in net_types:
        issues.append({"severity": "error", "section": "Networks", "message": "MANAGEMENT networkSpec is required."})
    if "VMOTION" not in net_types:
        issues.append({"severity": "warning", "section": "Networks", "message": "VMOTION networkSpec is missing."})

    for n in net_specs:
        if not isinstance(n, dict):
            continue
        ntype = str(n.get("networkType") or "Network")
        if not str(n.get("subnet") or "").strip():
            issues.append({"severity": "error", "section": "Networks", "message": f"{ntype}: subnet CIDR is empty."})
        if not str(n.get("gateway") or "").strip():
            issues.append({"severity": "warning", "section": "Networks", "message": f"{ntype}: gateway IP is empty."})
        vid = n.get("vlanId")
        if vid is None or str(vid).strip() == "":
            issues.append({"severity": "warning", "section": "Networks", "message": f"{ntype}: vlanId is empty."})

    hosts = spec.get("hostSpecs") if isinstance(spec.get("hostSpecs"), list) else []
    if len(hosts) < 4:
        issues.append(
            {
                "severity": "warning",
                "section": "ESXi Hosts",
                "message": f"Only {len(hosts)} ESXi host(s) in hostSpecs (VCF Management Domain typically requires 4+ hosts).",
            }
        )
    for idx, h in enumerate(hosts, start=1):
        if isinstance(h, dict) and not str(h.get("hostname") or "").strip():
            issues.append({"severity": "error", "section": "ESXi Hosts", "message": f"Host #{idx} is missing a hostname."})

    # Detect duplicate entries in legacy hostsSpec if present
    alt_hosts = spec.get("hostsSpec")
    if isinstance(alt_hosts, list) and len(alt_hosts) > len(hosts):
        seen_fqdns: set[str] = set()
        dups = 0
        for item in alt_hosts:
            if isinstance(item, dict):
                f = str(item.get("hostfqdn") or "").lower()
                if f in seen_fqdns:
                    dups += 1
                elif f:
                    seen_fqdns.add(f)
        if dups:
            issues.append(
                {
                    "severity": "warning",
                    "section": "ESXi Hosts",
                    "message": f"hostsSpec contains {dups} duplicate host entry(ies) — you can deduplicate them in the Hosts section.",
                }
            )

    vc = spec.get("vcenterSpec") if isinstance(spec.get("vcenterSpec"), dict) else {}
    if not str(vc.get("vcenterHostname") or "").strip():
        issues.append({"severity": "error", "section": "vCenter", "message": "vcenterSpec.vcenterHostname is required."})
    vc_storage = str(vc.get("storageSize") or "").strip().lower()
    if vc_storage and vc_storage not in ("lstorage", "xlstorage"):
        issues.append(
            {
                "severity": "error",
                "section": "vCenter",
                "message": f"vcenterSpec.storageSize '{vc_storage}' is invalid for VCF 9.1.x (must be lstorage or xlstorage).",
            }
        )

    nsx = spec.get("nsxtSpec") if isinstance(spec.get("nsxtSpec"), dict) else {}
    if not str(nsx.get("vipFqdn") or "").strip():
        issues.append({"severity": "warning", "section": "NSX", "message": "nsxtSpec.vipFqdn is empty."})
    nsx_size = str(nsx.get("nsxtManagerSize") or "").strip().lower()
    if nsx_size and nsx_size not in ("medium", "large", "xlarge"):
        issues.append(
            {
                "severity": "error",
                "section": "NSX",
                "message": f"nsxtSpec.nsxtManagerSize '{nsx_size}' is invalid for VCF 9.1.x (must be medium, large, or xlarge).",
            }
        )
    vtep_type = str((nsx.get("overlayVtepSpec") or {}).get("vtepType") or "").strip().upper()
    if vtep_type == "NO_IP" and nsx.get("transportVlanId") not in (None, "", 0):
        issues.append(
            {
                "severity": "warning",
                "section": "NSX",
                "message": "nsxtSpec.transportVlanId is not allowed with overlayVtepSpec.vtepType=NO_IP (auto-stripped on export).",
            }
        )

    sddc_mgr = spec.get("sddcManagerSpec") if isinstance(spec.get("sddcManagerSpec"), dict) else {}
    sddc_existing = bool(sddc_mgr.get("useExistingDeployment"))
    root_pw = str(sddc_mgr.get("rootPassword") or "")
    ssh_pw = str(sddc_mgr.get("sshPassword") or "")
    if (not sddc_existing or root_pw) and len(root_pw) < 15:
        issues.append(
            {
                "severity": "error",
                "section": "SDDC Manager",
                "message": "sddcManagerSpec.rootPassword must be at least 15 characters.",
            }
        )
    if (not sddc_existing or ssh_pw) and len(ssh_pw) < 15:
        issues.append(
            {
                "severity": "error",
                "section": "SDDC Manager",
                "message": "sddcManagerSpec.sshPassword (vcf user) must be at least 15 characters.",
            }
        )

    # Cross-check appliance & host FQDNs against IPAM/DNS reservations when available
    if inventory:
        ipam = load_ipam_state(inventory)
        known_fqdns = {
            f"{str(r.get('hostname') or '').strip()}.{str(r.get('dns_zone') or '').strip()}".rstrip(".").lower()
            for r in ipam["reservations"]
            if r.get("hostname")
        }
        if known_fqdns:
            check_targets = [
                ("vCenter", vc.get("vcenterHostname")),
                ("NSX VIP", nsx.get("vipFqdn")),
                ("SDDC Manager", (spec.get("sddcManagerSpec") or {}).get("hostname")),
                ("Ops Fleet Mgmt", (spec.get("vcfOperationsFleetManagementSpec") or {}).get("hostname")),
            ]
            for label, fqdn in check_targets:
                f = str(fqdn or "").strip().rstrip(".").lower()
                if f and f not in known_fqdns:
                    issues.append(
                        {
                            "severity": "info",
                            "section": "IPAM",
                            "message": f"{label} ({fqdn}) is not yet matched in IPAM reservations.",
                        }
                    )

    return issues


def build_default_wld_spec(
    inventory: dict[str, Any] | None = None,
    version: str = "9.1.1.0",
) -> dict[str, Any]:
    """Build a VCF 9.1.x VI Workload Domain JSON spec (POST /v1/domains) pre-linked from inventory.json."""
    inv = inventory or {}
    vlans = load_vlan_catalog(inv)
    ipam = load_ipam_state(inv)
    mtu_policy = load_mtu_policy(inv)
    dns_cfg = load_dns_server_config(inv)

    blocks_by_vlan = {str(b.get("vlan_id") or ""): b for b in ipam["blocks"] if b.get("vlan_id")}
    reservations = ipam["reservations"]

    target_mtu = 9000
    raw_mtu = str(mtu_policy.get("target_mtu") or "").strip()
    if raw_mtu.isdigit() and 1500 <= int(raw_mtu) <= 9216:
        target_mtu = int(raw_mtu)

    subdomain = str(dns_cfg.get("zone") or "").strip().rstrip(".")
    if not subdomain:
        for r in reservations:
            z = str(r.get("dns_zone") or "").strip().rstrip(".")
            if z and not z.endswith(".arpa"):
                subdomain = z
                break
    subdomain = subdomain or "vcf.lab"

    mgmt_v, mgmt_b = _find_vlan_match(vlans, blocks_by_vlan, ("mgmt", "management"))
    vmot_v, vmot_b = _find_vlan_match(vlans, blocks_by_vlan, ("vmotion", "vmot"))
    vsan_v, vsan_b = _find_vlan_match(vlans, blocks_by_vlan, ("vsan",))
    nfs_v, nfs_b = _find_vlan_match(vlans, blocks_by_vlan, ("nfs",))

    mgmt_cidr = str((mgmt_b or {}).get("cidr") or (mgmt_v or {}).get("cidr") or "").strip()
    mgmt_gw = str((mgmt_b or {}).get("gateway") or "").strip() or _default_gateway(mgmt_cidr)
    mgmt_mask = _cidr_netmask(mgmt_cidr)

    def _match_res(patterns: tuple[str, ...]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for r in reservations:
            h = str(r.get("hostname") or "").lower()
            if any(re.search(pat, h) for pat in patterns):
                out.append(r)
        return out

    def _fqdn(res: dict[str, Any] | None, fallback_host: str) -> str:
        if not res:
            return f"{fallback_host}.{subdomain}"
        h = str(res.get("hostname") or fallback_host).strip()
        z = str(res.get("dns_zone") or subdomain).strip().rstrip(".")
        return f"{h}.{z}" if (z and "." not in h) else h

    wkld_vc = (_match_res((r"wkld.*vc", r"w01.*vc")) or [None])[0]
    wkld_nsx_vip = (_match_res((r"wkld.*nsx.*vip", r"w01.*nsx")) or [None])[0]
    wkld_hosts = _match_res((r"wkld[-_]?esx", r"^esx0?[6-9]", r"^esx1\d"))[:4]

    host_specs: list[dict[str, Any]] = []
    for idx, res in enumerate(wkld_hosts, start=1):
        host_specs.append(
            {
                "id": "",
                "fqdn": _fqdn(res, f"wkld-esx{idx:02d}"),
                "ipAddress": str(res.get("ip") or ""),
                "hostNetworkSpec": {
                    "vmNics": [
                        {"id": "vmnic0", "vdsName": "vcf-w01-cl01-vds01", "uplink": "uplink1"},
                        {"id": "vmnic1", "vdsName": "vcf-w01-cl01-vds01", "uplink": "uplink2"},
                    ]
                },
            }
        )
    if not host_specs:
        for idx in range(1, 4):
            host_specs.append(
                {
                    "id": "",
                    "fqdn": f"wkld-esx{idx:02d}.{subdomain}",
                    "ipAddress": "",
                    "hostNetworkSpec": {
                        "vmNics": [
                            {"id": "vmnic0", "vdsName": "vcf-w01-cl01-vds01", "uplink": "uplink1"},
                            {"id": "vmnic1", "vdsName": "vcf-w01-cl01-vds01", "uplink": "uplink2"},
                        ]
                    },
                }
            )

    net_specs = [
        _build_network_spec("MANAGEMENT", mgmt_v, mgmt_b, None, "uplink1", "vcf-w01-cl01-vds01-pg-mgmt"),
        _build_network_spec("VMOTION", vmot_v, vmot_b, str(target_mtu), "uplink2", "vcf-w01-cl01-vds01-pg-vmotion"),
        _build_network_spec("VSAN", vsan_v, vsan_b, str(target_mtu), "uplink2", "vcf-w01-cl01-vds01-pg-vsan"),
    ]
    if nfs_v or nfs_b:
        net_specs.append(
            _build_network_spec("NFS", nfs_v, nfs_b, str(target_mtu), "uplink2", "vcf-w01-cl01-vds01-pg-nfs")
        )

    return {
        "version": version if version in SUPPORTED_VCF_VERSIONS else "9.1.1.0",
        "domainName": "vcf-w01",
        "orgName": subdomain.split(".")[0],
        "ssoDomainSpec": {
            "ssoDomainName": "vsphere.local",
        },
        "vcenterSpec": {
            "datacenterName": "vcf-w01-dc01",
            "vmName": (wkld_vc or {}).get("hostname") or "wkld-01-vcenter",
            "ip": str((wkld_vc or {}).get("ip") or ""),
            "subnetMask": mgmt_mask,
            "gateway": mgmt_gw,
            "storageSize": "lstorage",
            "vmSize": "small",
            "networkDetailsSpec": {
                "dnsName": _fqdn(wkld_vc, "wkld-01-vcenter"),
                "ipAddress": str((wkld_vc or {}).get("ip") or ""),
                "subnetMask": mgmt_mask,
                "gateway": mgmt_gw,
            },
            "rootPassword": "",
            "localSsoUserPassword": "",
        },
        "computeSpec": {
            "clusterSpecs": [
                {
                    "name": "vcf-w01-cl01",
                    "clusterImageEnabled": True,
                    "hostSpecs": host_specs,
                    "networkSpec": {
                        "vdsSpecs": [
                            {
                                "name": "vcf-w01-cl01-vds01",
                                "mtu": target_mtu,
                                "portGroupSpecs": [
                                    {
                                        "name": n["portGroupKey"],
                                        "transportType": n["networkType"],
                                        "vlanId": n["vlanId"],
                                    }
                                    for n in net_specs
                                ],
                                "nsxtSwitchConfig": {
                                    "transportZones": [
                                        {"name": "vcf-w01-tz-overlay01", "transportType": "OVERLAY"},
                                        {"name": "vcf-w01-tz-vlan01", "transportType": "VLAN"},
                                    ]
                                },
                            }
                        ]
                    },
                    "datastoreSpec": {
                        "vsanDatastoreSpec": {
                            "name": "vcf-w01-cl01-ds-vsan01",
                            "failuresToTolerate": 1,
                            "esaEnabled": True,
                            "dedupAndCompressionEnabled": False,
                        }
                    },
                }
            ]
        },
        "networkSpecs": net_specs,
        "nsxTSpec": {
            "sharedNsxCluster": False,
            "vip": str((wkld_nsx_vip or {}).get("ip") or ""),
            "vipFqdn": _fqdn(wkld_nsx_vip, "wkld-01-nsx"),
            "formFactor": "medium",
            "nsxManagerAdminPassword": "",
            "nsxManagerAuditPassword": "",
            "nsxManagerSpecs": [
                {
                    "fqdn": f"wkld-01-nsx-mgr-01.{subdomain}",
                    "ip": "",
                    "gateway": mgmt_gw,
                    "subnetMask": mgmt_mask,
                }
            ],
        },
    }


def normalize_imported_wld_spec(
    raw_spec: dict[str, Any],
    inventory: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Import an existing VCF 9.1.x Workload Domain JSON preserving all custom fields."""
    if not isinstance(raw_spec, dict):
        raise ConfigError("VCF Workload Domain JSON must be a JSON object.")
    base = build_default_wld_spec(inventory=inventory, version=str(raw_spec.get("version") or "9.1.1.0"))
    merged = copy.deepcopy(raw_spec)
    for k, v in base.items():
        if k not in merged:
            merged[k] = copy.deepcopy(v)
    return merged


def validate_wld_spec(spec: dict[str, Any], inventory: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Return readiness warnings/errors for a VCF 9.1.x Workload Domain JSON spec."""
    issues: list[dict[str, str]] = []
    if not str(spec.get("domainName") or "").strip():
        issues.append({"severity": "error", "section": "General", "message": "domainName is required."})

    vc = spec.get("vcenterSpec") if isinstance(spec.get("vcenterSpec"), dict) else {}
    vc_net = vc.get("networkDetailsSpec") if isinstance(vc.get("networkDetailsSpec"), dict) else {}
    vc_fqdn = str(vc_net.get("dnsName") or vc.get("vcenterHostname") or "").strip()
    vc_ip = str(vc.get("ip") or vc_net.get("ipAddress") or "").strip()
    if not vc_fqdn:
        issues.append({"severity": "error", "section": "vCenter", "message": "vcenterSpec.networkDetailsSpec.dnsName is required."})
    if not vc_ip:
        issues.append({"severity": "warning", "section": "vCenter", "message": "vcenterSpec.ip is empty."})

    clusters = (spec.get("computeSpec") or {}).get("clusterSpecs")
    if not isinstance(clusters, list) or not clusters:
        issues.append({"severity": "error", "section": "Compute", "message": "At least one clusterSpec is required."})
    else:
        cl0 = clusters[0] if isinstance(clusters[0], dict) else {}
        if not str(cl0.get("name") or cl0.get("clusterName") or "").strip():
            issues.append({"severity": "error", "section": "Compute", "message": "Cluster name is required."})
        hosts = cl0.get("hostSpecs") if isinstance(cl0.get("hostSpecs"), list) else []
        if len(hosts) < 3:
            issues.append(
                {
                    "severity": "warning",
                    "section": "ESXi Hosts",
                    "message": f"Only {len(hosts)} host(s) assigned (3+ recommended for vSAN Workload Domain).",
                }
            )

    nsx = spec.get("nsxTSpec") if isinstance(spec.get("nsxTSpec"), dict) else {}
    if not nsx.get("sharedNsxCluster"):
        if not str(nsx.get("vipFqdn") or "").strip():
            issues.append({"severity": "warning", "section": "NSX", "message": "nsxTSpec.vipFqdn is empty."})
        if not str(nsx.get("vip") or "").strip():
            issues.append({"severity": "warning", "section": "NSX", "message": "nsxTSpec.vip IP is empty."})

    if inventory and vc_ip:
        ipam = load_ipam_state(inventory)
        known_ips = {str(r.get("ip") or "").strip() for r in ipam["reservations"]}
        if known_ips and vc_ip not in known_ips:
            issues.append({"severity": "info", "section": "IPAM", "message": f"Workload vCenter IP {vc_ip} is not yet reserved in IPAM."})

    # Cross-check compatibility against the existing Management Domain in inventory.json
    mgmt = (inventory or {}).get("vcf_management_domain") if isinstance(inventory, dict) else None
    if isinstance(mgmt, dict):
        mgmt_sddc_id = str(mgmt.get("sddcId") or "").strip().lower()
        wld_dom = str(spec.get("domainName") or "").strip().lower()
        if mgmt_sddc_id and wld_dom and wld_dom == mgmt_sddc_id:
            issues.append(
                {
                    "severity": "error",
                    "section": "Mgmt Conflict",
                    "message": f"domainName '{spec.get('domainName')}' collides with Management Domain sddcId.",
                }
            )

        mgmt_vc = mgmt.get("vcenterSpec") if isinstance(mgmt.get("vcenterSpec"), dict) else {}
        mgmt_sso = str(mgmt_vc.get("ssoDomain") or "").strip().lower()
        wld_sso = str((spec.get("ssoDomainSpec") or {}).get("ssoDomainName") or "").strip().lower()
        if mgmt_sso and wld_sso and wld_sso != mgmt_sso:
            issues.append(
                {
                    "severity": "warning",
                    "section": "Mgmt Alignment",
                    "message": f"SSO domain '{wld_sso}' differs from Management Domain SSO '{mgmt_sso}'.",
                }
            )

        mgmt_cl = mgmt.get("clusterSpec") if isinstance(mgmt.get("clusterSpec"), dict) else {}
        mgmt_dc = str(mgmt_cl.get("datacenterName") or "").strip().lower()
        mgmt_cl_name = str(mgmt_cl.get("clusterName") or "").strip().lower()
        wld_dc = str(vc.get("datacenterName") or "").strip().lower()
        if mgmt_dc and wld_dc and wld_dc == mgmt_dc:
            issues.append(
                {
                    "severity": "warning",
                    "section": "Mgmt Conflict",
                    "message": f"Datacenter name '{vc.get('datacenterName')}' matches Management Domain datacenter.",
                }
            )
        if isinstance(clusters, list) and clusters and isinstance(clusters[0], dict):
            cl0_check = clusters[0]
            wld_cl_name = str(cl0_check.get("name") or cl0_check.get("clusterName") or "").strip().lower()
            if mgmt_cl_name and wld_cl_name and wld_cl_name == mgmt_cl_name:
                issues.append(
                    {
                        "severity": "error",
                        "section": "Mgmt Conflict",
                        "message": f"Cluster name '{cl0_check.get('name')}' collides with Management Domain cluster.",
                    }
                )
            mgmt_dvs_names = {
                str(d.get("dvsName") or "").strip().lower()
                for d in (mgmt.get("dvsSpecs") or [])
                if isinstance(d, dict) and d.get("dvsName")
            }
            for vd in (cl0_check.get("networkSpec") or {}).get("vdsSpecs") or []:
                if isinstance(vd, dict) and str(vd.get("name") or "").strip().lower() in mgmt_dvs_names:
                    issues.append(
                        {
                            "severity": "error",
                            "section": "Mgmt Conflict",
                            "message": f"VDS name '{vd.get('name')}' collides with Management Domain VDS.",
                        }
                    )
            img_id = str(cl0_check.get("clusterImageId") or "").strip()
            if not img_id or "<" in img_id:
                issues.append(
                    {
                        "severity": "warning",
                        "section": "SDDC Prep",
                        "message": "clusterImageId is missing or placeholder — sync from GET /v1/personalities in Step 0.",
                    }
                )
            mgmt_hosts = {
                str(h.get("hostname") or "").strip().lower()
                for h in (mgmt.get("hostSpecs") or [])
                if isinstance(h, dict) and h.get("hostname")
            }
            for h in cl0_check.get("hostSpecs") or []:
                if not isinstance(h, dict):
                    continue
                hfqdn = str(h.get("hostName") or h.get("fqdn") or h.get("hostname") or "").strip()
                if hfqdn and hfqdn.lower() in mgmt_hosts:
                    issues.append(
                        {
                            "severity": "error",
                            "section": "Mgmt Conflict",
                            "message": f"ESXi host '{hfqdn}' is already used in the Management Domain.",
                        }
                    )
                hid = str(h.get("id") or "").strip()
                if not hid or "<" in hid:
                    issues.append(
                        {
                            "severity": "warning",
                            "section": "SDDC Prep",
                            "message": f"Host '{hfqdn or 'unnamed'}' needs a commissioned SDDC Manager UUID (sync in Step 0).",
                        }
                    )

        # Check FQDN collisions against Management Domain appliances
        mgmt_fqdns = {
            str(x).strip().rstrip(".").lower()
            for x in (
                mgmt_vc.get("vcenterHostname"),
                (mgmt.get("sddcManagerSpec") or {}).get("hostname"),
                (mgmt.get("nsxtSpec") or {}).get("vipFqdn"),
                *((m.get("hostname") for m in ((mgmt.get("nsxtSpec") or {}).get("nsxtManagers") or []) if isinstance(m, dict))),
                (mgmt.get("vspClusterSpec") or {}).get("platformFqdn"),
                (mgmt.get("vcfAutomationSpec") or {}).get("hostname"),
            )
            if x
        }
        wld_check_fqdns: list[tuple[str, str]] = []
        if vc_fqdn:
            wld_check_fqdns.append(("Workload vCenter", vc_fqdn))
        if not nsx.get("sharedNsxCluster"):
            if nsx.get("vipFqdn"):
                wld_check_fqdns.append(("Workload NSX VIP", str(nsx.get("vipFqdn"))))
            for m in nsx.get("nsxManagerSpecs") or []:
                if isinstance(m, dict):
                    mf = str((m.get("networkDetailsSpec") or {}).get("dnsName") or m.get("fqdn") or "").strip()
                    if mf:
                        wld_check_fqdns.append(("Workload NSX Manager", mf))
        for lbl, fqdn in wld_check_fqdns:
            if fqdn.strip().rstrip(".").lower() in mgmt_fqdns:
                issues.append(
                    {
                        "severity": "error",
                        "section": "Mgmt Conflict",
                        "message": f"{lbl} FQDN '{fqdn}' collides with an existing Management Domain appliance.",
                    }
                )

        # Check overlapping IP ranges on shared VLANs (e.g. VLAN 48 vMotion, VLAN 72 NFS)
        mgmt_ranges_by_vlan: dict[str, list[tuple[int, int, str]]] = {}
        for mn in mgmt.get("networkSpecs") or []:
            if not isinstance(mn, dict):
                continue
            vid = str(mn.get("vlanId") or "").strip()
            for rng in mn.get("includeIpAddressRanges") or []:
                if isinstance(rng, dict) and rng.get("startIpAddress") and rng.get("endIpAddress"):
                    try:
                        s_int = int(ipaddress.IPv4Address(str(rng["startIpAddress"]).strip()))
                        e_int = int(ipaddress.IPv4Address(str(rng["endIpAddress"]).strip()))
                        mgmt_ranges_by_vlan.setdefault(vid, []).append(
                            (min(s_int, e_int), max(s_int, e_int), f"{rng['startIpAddress']}-{rng['endIpAddress']}")
                        )
                    except ValueError:
                        pass
        for wn in spec.get("networkSpecs") or []:
            if not isinstance(wn, dict):
                continue
            vid = str(wn.get("vlanId") or "").strip()
            if vid not in mgmt_ranges_by_vlan:
                continue
            for rng in wn.get("includeIpAddressRanges") or []:
                if isinstance(rng, dict) and rng.get("startIpAddress") and rng.get("endIpAddress"):
                    try:
                        ws = int(ipaddress.IPv4Address(str(rng["startIpAddress"]).strip()))
                        we = int(ipaddress.IPv4Address(str(rng["endIpAddress"]).strip()))
                        w_lo, w_hi = min(ws, we), max(ws, we)
                        for m_lo, m_hi, m_lbl in mgmt_ranges_by_vlan[vid]:
                            if w_lo <= m_hi and m_lo <= w_hi:
                                issues.append(
                                    {
                                        "severity": "error",
                                        "section": "Mgmt Conflict",
                                        "message": f"VLAN {vid} ({wn.get('networkType')}) IP pool {rng['startIpAddress']}-{rng['endIpAddress']} overlaps Management Domain pool {m_lbl}.",
                                    }
                                )
                    except ValueError:
                        pass

    return issues


def sanitize_vcf_spec_for_export(
    spec: dict[str, Any],
    target: str = "management",
) -> dict[str, Any]:
    """Return a clean VCF 9.1.x API-ready copy of a spec with UI-only helper flags stripped."""
    cleaned = copy.deepcopy(spec)
    if target != "management":
        # VCF 9.1.x POST /v1/domains requires deployWithoutLicenseKeys=true (licensed via VCF Operations)
        cleaned["deployWithoutLicenseKeys"] = True
        # Strip UI / prep-only top-level keys not part of SDDC Manager DomainCreationSpec
        cleaned.pop("version", None)
        cleaned.pop("networkSpecs", None)

        if isinstance(cleaned.get("nsxTSpec"), dict):
            nsx_t = cleaned["nsxTSpec"]
            nsx_t.pop("sharedNsxCluster", None)
            raw_ff = str(nsx_t.get("formFactor") or "medium").strip().lower()
            nsx_t["formFactor"] = raw_ff if raw_ff in ("medium", "large", "xlarge") else "medium"
            nsx_t.pop("licenseKey", None)

        clusters = (cleaned.get("computeSpec") or {}).get("clusterSpecs")
        if isinstance(clusters, list):
            for cl in clusters:
                if not isinstance(cl, dict):
                    continue
                # Normalize datastoreSpec to VCF 9 DomainCreationSpec field names
                ds = cl.get("datastoreSpec")
                if isinstance(ds, dict):
                    if "nfsDatastoreSpec" in ds and "nfsDatastoreSpecs" not in ds:
                        legacy = ds.pop("nfsDatastoreSpec") or {}
                        nas = legacy.get("nasVolume") if isinstance(legacy.get("nasVolume"), dict) else {}
                        srv = nas.get("serverName") or legacy.get("serverName") or ""
                        servers = (
                            [str(x).strip() for x in srv if str(x).strip()]
                            if isinstance(srv, list)
                            else [s.strip() for s in str(srv).split(",") if s.strip()]
                        )
                        ds["nfsDatastoreSpecs"] = [
                            {
                                "datastoreName": str(legacy.get("datastoreName") or legacy.get("name") or "wld01-cl01-ds-nfs01"),
                                "nasVolume": {
                                    "serverName": servers,
                                    "path": str(nas.get("path") or legacy.get("mountPath") or legacy.get("path") or "/volume1/ESX"),
                                    "readOnly": bool(nas.get("readOnly", False)),
                                    "enableBindToVmknic": bool(nas.get("enableBindToVmknic", True)),
                                },
                            }
                        ]
                    if isinstance(ds.get("nfsDatastoreSpecs"), list):
                        for nfs_item in ds["nfsDatastoreSpecs"]:
                            if not isinstance(nfs_item, dict):
                                continue
                            nas = nfs_item.get("nasVolume")
                            if isinstance(nas, dict) and "serverName" in nas and not isinstance(nas["serverName"], list):
                                nas["serverName"] = [s.strip() for s in str(nas["serverName"] or "").split(",") if s.strip()]
                    if isinstance(ds.get("vsanDatastoreSpec"), dict):
                        vsan = ds["vsanDatastoreSpec"]
                        if not str(vsan.get("datastoreName") or "").strip():
                            vsan["datastoreName"] = str(vsan.pop("name", "") or "wld01-cl01-ds-vsan01")
                        else:
                            vsan.pop("name", None)
                        vsan.pop("licenseKey", None)
                    if isinstance(ds.get("vmfsDatastoreSpec"), dict):
                        vmfs = ds["vmfsDatastoreSpec"]
                        if not str(vmfs.get("datastoreName") or "").strip():
                            vmfs["datastoreName"] = str(vmfs.pop("name", "") or "wld01-cl01-ds-vmfs01")
                        else:
                            vmfs.pop("name", None)

                # Ensure networkSpec.nsxClusterSpec is populated (required by SDDC Manager POST /v1/domains)
                net_spec = cl.get("networkSpec")
                if isinstance(net_spec, dict) and not net_spec.get("nsxClusterSpec"):
                    vds_list = net_spec.get("vdsSpecs") if isinstance(net_spec.get("vdsSpecs"), list) else []
                    vds0 = vds_list[0] if vds_list and isinstance(vds_list[0], dict) else {}
                    nsx_sw = vds0.get("nsxtSwitchConfig") if isinstance(vds0.get("nsxtSwitchConfig"), dict) else {}
                    up = nsx_sw.get("uplinkProfile") if isinstance(nsx_sw.get("uplinkProfile"), dict) else {}
                    geneve_vlan = up.get("transportVlan")
                    if geneve_vlan is None:
                        geneve_vlan = 100
                    nsx_t_cl: dict[str, Any] = {"geneveVlanId": int(geneve_vlan)}
                    if isinstance(nsx_sw.get("ipAddressPoolSpec"), dict):
                        nsx_t_cl["ipAddressPoolSpec"] = copy.deepcopy(nsx_sw["ipAddressPoolSpec"])
                    net_spec["nsxClusterSpec"] = {"nsxTClusterSpec": nsx_t_cl}
        return cleaned

    # Strip short per-component 'version' keys (e.g. '9.1.2.0' without build number) from
    # vcenterSpec, nsxtSpec, and sddcManagerSpec so VCF Installer resolves the exact BOM builds
    # from the top-level 'version' field.
    for comp_key in ("vcenterSpec", "nsxtSpec", "sddcManagerSpec"):
        comp_obj = cleaned.get(comp_key)
        if isinstance(comp_obj, dict) and "version" in comp_obj:
            comp_obj.pop("version", None)

    # Ensure sddcManagerSpec.useExistingDeployment is present (default True)
    # and strip empty rootPassword/sshPassword when reusing an existing SDDC Manager
    if isinstance(cleaned.get("sddcManagerSpec"), dict):
        sddc_mgr = cleaned["sddcManagerSpec"]
        if "useExistingDeployment" not in sddc_mgr:
            sddc_mgr["useExistingDeployment"] = True
        if sddc_mgr.get("useExistingDeployment"):
            if not str(sddc_mgr.get("rootPassword") or "").strip():
                sddc_mgr.pop("rootPassword", None)
            if not str(sddc_mgr.get("sshPassword") or "").strip():
                sddc_mgr.pop("sshPassword", None)

    # Normalize nsxtSpec.nsxtManagerSize to lowercase valid VCF 9.1.x values (medium, large, xlarge)
    # and omit transportVlanId when overlayVtepSpec.vtepType == NO_IP (VLAN-backed VPC)
    if isinstance(cleaned.get("nsxtSpec"), dict):
        nsx_obj = cleaned["nsxtSpec"]
        raw_nsx_size = str(nsx_obj.get("nsxtManagerSize") or "medium").strip().lower()
        if raw_nsx_size not in ("medium", "large", "xlarge"):
            raw_nsx_size = "medium"
        nsx_obj["nsxtManagerSize"] = raw_nsx_size
        vtep_type = str((nsx_obj.get("overlayVtepSpec") or {}).get("vtepType") or "").strip().upper()
        if vtep_type == "NO_IP":
            nsx_obj.pop("transportVlanId", None)

    # Normalize vcenterSpec.storageSize (VCF 9.1.x only allows lstorage or xlstorage)
    if isinstance(cleaned.get("vcenterSpec"), dict):
        vc_storage = str(cleaned["vcenterSpec"].get("storageSize") or "lstorage").strip().lower()
        if vc_storage not in ("lstorage", "xlstorage"):
            cleaned["vcenterSpec"]["storageSize"] = "lstorage"

    # Convert legacy datastoreSpec.nfsDatastore -> VCF 9.1.x datastoreSpec.nfsDatastoreSpec (nasVolume)
    if isinstance(cleaned.get("datastoreSpec"), dict):
        ds_obj = cleaned["datastoreSpec"]
        if "nfsDatastore" in ds_obj and "nfsDatastoreSpec" not in ds_obj:
            legacy_nfs = ds_obj.pop("nfsDatastore") or {}
            srv_raw = legacy_nfs.get("serverName")
            if isinstance(srv_raw, list):
                servers = [str(x).strip() for x in srv_raw if str(x).strip()]
            else:
                servers = [s.strip() for s in str(srv_raw or "").split(",") if s.strip()]
            ds_obj["nfsDatastoreSpec"] = {
                "datastoreName": str(legacy_nfs.get("datastoreName") or "m01-cl01-ds-nfs01"),
                "nasVolume": {
                    "serverName": servers,
                    "path": str(legacy_nfs.get("serverPath") or legacy_nfs.get("mountPath") or "/volume1/esx"),
                    "readOnly": bool(legacy_nfs.get("readOnly", False)),
                    "enableBindToVmknic": bool(legacy_nfs.get("enableBindToVmknic", True)),
                },
            }

    # MANAGEMENT and VM_MANAGEMENT networks must not carry includeIpAddressRanges containing ESXi host IPs
    if isinstance(cleaned.get("networkSpecs"), list):
        for net in cleaned["networkSpecs"]:
            if isinstance(net, dict) and str(net.get("networkType") or "").upper() in ("MANAGEMENT", "VM_MANAGEMENT"):
                net.pop("includeIpAddressRanges", None)

    # vcfAutomationSpec: strip UI-only 'enabled' flag, or omit block entirely if disabled
    auto = cleaned.get("vcfAutomationSpec")
    if isinstance(auto, dict):
        is_enabled = auto.get("enabled")
        has_values = bool(
            str(auto.get("hostname") or "").strip()
            or str(auto.get("platformFqdn") or "").strip()
            or (isinstance(auto.get("ipPool"), list) and any(str(x).strip() for x in auto["ipPool"]))
        )
        if is_enabled is False or (is_enabled is None and not has_values):
            cleaned.pop("vcfAutomationSpec", None)
        else:
            auto.pop("enabled", None)

    # proxySpec: strip UI-only 'enabled' flag, or omit block entirely if disabled/empty
    proxy = cleaned.get("proxySpec")
    if isinstance(proxy, dict):
        if not proxy.get("enabled") or not str(proxy.get("host") or "").strip():
            cleaned.pop("proxySpec", None)
        else:
            proxy.pop("enabled", None)

    # On VCF 9.1.x, omit empty legacy 9.0 vcfOperationsFleetManagementSpec (replaced by vspClusterSpec)
    ver = str(cleaned.get("version") or "")
    ops_fm = cleaned.get("vcfOperationsFleetManagementSpec")
    if ver.startswith("9.1") and isinstance(ops_fm, dict) and not str(ops_fm.get("hostname") or "").strip():
        cleaned.pop("vcfOperationsFleetManagementSpec", None)

    return cleaned


def apply_shared_password(spec: dict[str, Any], password: str) -> dict[str, Any]:
    """Recursively apply a single password across every password field in a VCF JSON spec."""
    pwd = str(password or "")
    updated = copy.deepcopy(spec)

    def _walk(obj: Any, parent_key: str = "") -> None:
        if isinstance(obj, dict):
            if parent_key == "proxySpec" and not obj.get("enabled"):
                return
            for k, v in list(obj.items()):
                k_lower = str(k).lower()
                if isinstance(v, (dict, list)):
                    _walk(v, parent_key=str(k))
                elif k_lower == "password" or k_lower.endswith("password"):
                    obj[k] = pwd
        elif isinstance(obj, list):
            for item in obj:
                _walk(item, parent_key=parent_key)

    _walk(updated)
    return updated


def build_blank_vcf_spec(version: str = "9.1.2.0") -> dict[str, Any]:
    """Return a clean blank VCF 9.1.x Management Domain JSON skeleton."""
    ver = version if version in SUPPORTED_VCF_VERSIONS else "9.1.2.0"
    return {
        "version": ver,
        "vcfInstanceName": "",
        "sddcId": "",
        "managementPoolName": "",
        "workflowType": "VCF",
        "ceipEnabled": False,
        "fipsEnabled": False,
        "skipEsxThumbprintValidation": True,
        "skipGatewayPingValidation": True,
        "dnsSpec": {"subdomain": "", "nameservers": []},
        "ntpServers": [],
        "clusterSpec": {"datacenterName": "", "clusterName": ""},
        "networkSpecs": [],
        "dvsSpecs": [
            {
                "dvsName": "",
                "networks": [],
                "mtu": 9000,
                "nsxtSwitchConfig": {"transportZones": [{"transportType": "OVERLAY", "name": ""}]},
                "vmnicsToUplinks": [],
                "nsxTeamings": [{"policy": "LOADBALANCE_SRCID", "activeUplinks": [], "standByUplinks": []}],
            }
        ],
        "datastoreSpec": {
            "vsanSpec": {
                "datastoreName": "",
                "failuresToTolerate": 1,
                "vsanDedup": False,
                "esaConfig": {"enabled": True, "skipHclAutoDiskClaim": True},
            }
        },
        "vcenterSpec": {
            "vcenterHostname": "",
            "adminUserSsoPassword": "",
            "rootVcenterPassword": "",
            "vmSize": "small",
            "storageSize": "lstorage",
            "ssoDomain": "vsphere.local",
            "useExistingDeployment": False,
            "version": ver,
        },
        "sddcManagerSpec": {
            "hostname": "",
            "ipAddress": "",
            "sslThumbprint": "",
            "rootPassword": "",
            "sshPassword": "",
            "localUserPassword": "",
            "useExistingDeployment": True,
            "version": ver,
        },
        "nsxtSpec": {
            "nsxtManagerSize": "medium",
            "vipFqdn": "",
            "nsxtManagers": [],
            "nsxtAdminPassword": "",
            "nsxtAuditPassword": "",
            "rootNsxtManagerPassword": "",
            "useExistingDeployment": False,
            "skipNsxOverlayOverManagementNetwork": True,
            "transportVlanId": 0,
            "version": ver,
        },
        "vcfOperationsFleetManagementSpec": {
            "hostname": "",
            "rootUserPassword": "",
            "adminUserPassword": "",
            "useExistingDeployment": False,
        },
        "vcfOperationsSpec": {
            "applianceSize": "small",
            "adminUserPassword": "",
            "useExistingDeployment": False,
            "nodes": [{"hostname": "", "rootUserPassword": "", "type": "master"}],
        },
        "vcfOperationsCollectorSpec": {
            "applianceSize": "small",
            "hostname": "",
            "rootUserPassword": "",
            "useExistingDeployment": False,
        },
        "vspClusterSpec": {
            "ipv4Pool": {"ipRange": {"startIpAddress": "", "endIpAddress": ""}},
            "platformFqdn": "",
            "instanceFqdn": "",
            "fleetFqdn": "",
            "systemUserPassword": "",
            "size": "small",
            "internalClusterCidrIpv4": "198.18.0.0/15",
        },
        "licenseServerSpec": {"hostname": ""},
        "vidbSpec": {"hostname": ""},
        "hostSpecs": [],
    }


def build_blank_wld_spec(version: str = "9.1.2.0") -> dict[str, Any]:
    """Return a clean blank VCF 9.1.x Workload Domain JSON skeleton."""
    return {
        "version": version if version in SUPPORTED_VCF_VERSIONS else "9.1.2.0",
        "domainName": "",
        "orgName": "",
        "ssoDomainSpec": {"ssoDomainName": "vsphere.local"},
        "vcenterSpec": {
            "datacenterName": "",
            "vmName": "",
            "ip": "",
            "subnetMask": "",
            "gateway": "",
            "vmSize": "small",
            "networkDetailsSpec": {"dnsName": "", "ipAddress": "", "subnetMask": "", "gateway": ""},
            "rootPassword": "",
            "localSsoUserPassword": "",
        },
        "computeSpec": {
            "clusterSpecs": [
                {
                    "name": "",
                    "hostSpecs": [],
                    "networkSpec": {"vdsSpecs": [{"name": "", "mtu": 9000}]},
                    "datastoreSpec": {
                        "vsanDatastoreSpec": {"name": "", "failuresToTolerate": 1, "esaEnabled": True}
                    },
                }
            ]
        },
        "networkSpecs": [],
        "nsxTSpec": {
            "sharedNsxCluster": False,
            "vip": "",
            "vipFqdn": "",
            "formFactor": "medium",
            "nsxManagerAdminPassword": "",
            "nsxManagerAuditPassword": "",
            "nsxManagerSpecs": [],
        },
    }


def build_default_edge_spec(inventory: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build a default VCF 9.x NSX Edge Cluster + BGP + VPC/VKS spec from inventory.json."""
    inv = inventory if isinstance(inventory, dict) else {}
    mgmt = inv.get("vcf_management_domain") if isinstance(inv.get("vcf_management_domain"), dict) else {}
    wld = inv.get("vcf_workload_domain") if isinstance(inv.get("vcf_workload_domain"), dict) else {}
    domain_suffix = str((mgmt.get("dnsSpec") or {}).get("subdomain") or "example.local").strip() or "example.local"
    wld_name = str(wld.get("domainName") or "wld-01").strip()
    wld_prefix = wld_name.replace("-", "") or "wld01"
    wld_cl0 = ((wld.get("computeSpec") or {}).get("clusterSpecs") or [{}])[0]
    cluster_name = str(wld_cl0.get("name") or f"{wld_prefix}-cluster01").strip()

    # Pull VLAN 40 (Mgmt), VLAN 88 (Edge TEP), VLAN 92 (Tier-0 Route) from IPAM if present
    blocks = load_ipam_state(inv)["blocks"]
    by_vlan = {str(b.get("vlan_id") or "").strip(): b for b in blocks if b.get("vlan_id")}
    mgmt_blk = by_vlan.get("40") or {}
    tep_blk = by_vlan.get("88") or {}
    t0_blk = by_vlan.get("92") or {}

    def _first_host_ip(cidr_str: str, fallback: str) -> str:
        try:
            net = ipaddress.IPv4Network(cidr_str, strict=False)
            hosts_iter = net.hosts()
            return str(next(hosts_iter))
        except Exception:
            return fallback

    mgmt_cidr = str(mgmt_blk.get("cidr") or "10.200.40.0/21")
    mgmt_prefix = mgmt_cidr.split("/")[1] if "/" in mgmt_cidr else "21"
    mgmt_gw = str(mgmt_blk.get("gateway") or _first_host_ip(mgmt_cidr, "10.200.40.1"))

    tep_cidr = str(tep_blk.get("cidr") or "10.200.88.0/22")
    tep_prefix = tep_cidr.split("/")[1] if "/" in tep_cidr else "22"
    tep_gw = str(tep_blk.get("gateway") or _first_host_ip(tep_cidr, "10.200.88.1"))

    t0_cidr = str(t0_blk.get("cidr") or "10.200.92.0/22")
    t0_prefix = t0_cidr.split("/")[1] if "/" in t0_cidr else "22"
    t0_gw = str(t0_blk.get("gateway") or _first_host_ip(t0_cidr, "10.200.92.1"))

    return {
        "edgeClusterName": f"{wld_prefix}-edge-cl01",
        "edgeClusterType": "NSX-T",
        "edgeFormFactor": "MEDIUM",
        "edgeClusterProfileType": "DEFAULT",
        "edgeRootPassword": "",
        "edgeAdminPassword": "",
        "edgeAuditPassword": "",
        "tier0Name": f"{wld_prefix}-t0-gw01",
        "tier1Name": f"{wld_prefix}-t1-gw01",
        "tier0RoutingType": "EBGP",
        "tier0ServicesHighAvailability": "ACTIVE_ACTIVE",
        "asn": 65101,
        "mtu": 9000,
        "skipTepRoutabilityCheck": False,
        "targetClusterId": "",
        "targetClusterName": cluster_name,
        "nodeCount": 2,
        "remoteAsn": 65100,
        "bgpPassword": "",
        "edgeNodeSpecs": [
            {
                "edgeNodeName": f"{wld_prefix}-edge-01.{domain_suffix}",
                "managementIP": f"10.200.40.181/{mgmt_prefix}",
                "managementGateway": mgmt_gw,
                "edgeTep1IP": f"10.200.88.11/{tep_prefix}",
                "edgeTep2IP": f"10.200.88.12/{tep_prefix}",
                "edgeTepGateway": tep_gw,
                "edgeTepVlan": 88,
                "clusterName": cluster_name,
                "firstNsxVdsUplink": "uplink1",
                "secondNsxVdsUplink": "uplink2",
                "interRackCluster": False,
                "uplinkNetwork": [
                    {
                        "uplinkVlan": 92,
                        "uplinkInterfaceIP": f"10.200.92.11/{t0_prefix}",
                        "bgpPeers": [
                            {
                                "ip": f"{t0_gw}/{t0_prefix}",
                                "asn": 65100,
                                "password": "",
                            }
                        ],
                    },
                    {
                        "uplinkVlan": 93,
                        "uplinkInterfaceIP": "10.200.188.11/24",
                        "bgpPeers": [
                            {
                                "ip": "10.200.188.1/24",
                                "asn": 65100,
                                "password": "",
                            }
                        ],
                    },
                ],
            },
            {
                "edgeNodeName": f"{wld_prefix}-edge-02.{domain_suffix}",
                "managementIP": f"10.200.40.182/{mgmt_prefix}",
                "managementGateway": mgmt_gw,
                "edgeTep1IP": f"10.200.88.13/{tep_prefix}",
                "edgeTep2IP": f"10.200.88.14/{tep_prefix}",
                "edgeTepGateway": tep_gw,
                "edgeTepVlan": 88,
                "clusterName": cluster_name,
                "firstNsxVdsUplink": "uplink1",
                "secondNsxVdsUplink": "uplink2",
                "interRackCluster": False,
                "uplinkNetwork": [
                    {
                        "uplinkVlan": 92,
                        "uplinkInterfaceIP": f"10.200.92.12/{t0_prefix}",
                        "bgpPeers": [
                            {
                                "ip": f"{t0_gw}/{t0_prefix}",
                                "asn": 65100,
                                "password": "",
                            }
                        ],
                    },
                    {
                        "uplinkVlan": 93,
                        "uplinkInterfaceIP": "10.200.188.12/24",
                        "bgpPeers": [
                            {
                                "ip": "10.200.188.1/24",
                                "asn": 65100,
                                "password": "",
                            }
                        ],
                    },
                ],
            },
        ],
        "vpcPlan": {
            "externalCidr": "10.200.184.0/23",
            "privateVpcCidr": "10.10.0.0/16",
            "privateTgwCidr": "10.20.0.0/16",
            "vpcName": f"{wld_prefix}-vpc-01",
            "vksSupervisorCluster": cluster_name,
            "vksNamespace": f"{wld_prefix}-vks-ns01",
            "vksPodCidr": "10.244.0.0/16",
            "vksServiceCidr": "10.96.0.0/16",
        },
    }


def sanitize_edge_spec_for_sddc(spec: dict[str, Any]) -> dict[str, Any]:
    """Build a clean SDDC Manager POST /v1/edge-clusters JSON payload from saved Edge & VPC spec."""
    src = copy.deepcopy(spec)
    node_count = int(src.get("nodeCount") or len(src.get("edgeNodeSpecs") or []) or 2)
    raw_nodes = src.get("edgeNodeSpecs") if isinstance(src.get("edgeNodeSpecs"), list) else []
    selected_nodes = raw_nodes[: max(1, min(node_count, len(raw_nodes)))]
    target_cl_name = str(src.get("targetClusterName") or "").strip()
    remote_asn = int(src.get("remoteAsn") or 65100)
    bgp_pwd = str(src.get("bgpPassword") or "")

    clean_nodes: list[dict[str, Any]] = []
    for n in selected_nodes:
        if not isinstance(n, dict):
            continue
        uplinks_out: list[dict[str, Any]] = []
        for u in n.get("uplinkNetwork") or []:
            if not isinstance(u, dict):
                continue
            ul_ip = str(u.get("uplinkInterfaceIP") or "").strip()
            ul_prefix = ul_ip.split("/")[1].strip() if "/" in ul_ip else "24"
            peers_out: list[dict[str, Any]] = []
            for p in u.get("bgpPeers") or []:
                if not isinstance(p, dict) or not str(p.get("ip") or "").strip():
                    continue
                peer_ip = str(p.get("ip") or "").strip()
                if "/" not in peer_ip:
                    peer_ip = f"{peer_ip}/{ul_prefix}"
                peer_obj: dict[str, Any] = {
                    "ip": peer_ip,
                    "asn": int(p.get("asn") or remote_asn),
                    "password": str(p.get("password") or bgp_pwd or ""),
                }
                peers_out.append(peer_obj)
            uplinks_out.append(
                {
                    "uplinkVlan": int(u.get("uplinkVlan") or 92),
                    "uplinkInterfaceIP": ul_ip,
                    "bgpPeers": peers_out,
                }
            )
        mgmt_ip = str(n.get("managementIP") or "").strip()
        node_obj: dict[str, Any] = {
            "edgeNodeName": str(n.get("edgeNodeName") or "").strip(),
            "managementIP": mgmt_ip,
            "managementGateway": str(n.get("managementGateway") or "").strip(),
            "edgeTep1IP": str(n.get("edgeTep1IP") or "").strip(),
            "edgeTep2IP": str(n.get("edgeTep2IP") or "").strip(),
            "edgeTepGateway": str(n.get("edgeTepGateway") or "").strip(),
            "edgeTepVlan": int(n.get("edgeTepVlan") or 88),
            "clusterName": str(n.get("clusterName") or target_cl_name).strip(),
            "firstNsxVdsUplink": str(n.get("firstNsxVdsUplink") or "uplink1").strip(),
            "secondNsxVdsUplink": str(n.get("secondNsxVdsUplink") or "uplink2").strip(),
            "interRackCluster": bool(n.get("interRackCluster", False)),
            "uplinkNetwork": uplinks_out,
        }
        cid = str(n.get("clusterId") or src.get("targetClusterId") or "").strip()
        if cid:
            node_obj["clusterId"] = cid
        clean_nodes.append(node_obj)

    raw_ec_type = str(src.get("edgeClusterType") or "NSX-T").strip().upper()
    if raw_ec_type in ("", "NSXT_EDGE", "NSXT"):
        raw_ec_type = "NSX-T"
    out: dict[str, Any] = {
        "edgeClusterName": str(src.get("edgeClusterName") or "wld01-edge-cl01").strip(),
        "edgeClusterType": raw_ec_type,
        "edgeFormFactor": str(src.get("edgeFormFactor") or "MEDIUM").strip().upper(),
        "edgeClusterProfileType": str(src.get("edgeClusterProfileType") or "DEFAULT").strip().upper(),
        "edgeRootPassword": str(src.get("edgeRootPassword") or ""),
        "edgeAdminPassword": str(src.get("edgeAdminPassword") or ""),
        "edgeAuditPassword": str(src.get("edgeAuditPassword") or ""),
        "tier0Name": str(src.get("tier0Name") or "wld01-t0-gw01").strip(),
        "tier0RoutingType": str(src.get("tier0RoutingType") or "EBGP").strip().upper(),
        "tier0ServicesHighAvailability": str(src.get("tier0ServicesHighAvailability") or "ACTIVE_ACTIVE").strip().upper(),
        "asn": int(src.get("asn") or 65101),
        "mtu": int(src.get("mtu") or 9000),
        "skipTepRoutabilityCheck": bool(src.get("skipTepRoutabilityCheck", False)),
        "edgeNodeSpecs": clean_nodes,
    }
    tier1_name = str(src.get("tier1Name") or "").strip()
    if tier1_name:
        out["tier1Name"] = tier1_name
    return out


def validate_edge_spec_local(spec: dict[str, Any], inventory: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Return local readiness checks for an NSX Edge Cluster & VPC/VKS spec."""
    issues: list[dict[str, str]] = []
    if not str(spec.get("edgeClusterName") or "").strip():
        issues.append({"severity": "error", "section": "Edge Cluster", "message": "edgeClusterName is required."})
    if not str(spec.get("tier0Name") or "").strip():
        issues.append({"severity": "error", "section": "Tier-0", "message": "tier0Name is required."})
    for pwd_key in ("edgeRootPassword", "edgeAdminPassword", "edgeAuditPassword"):
        pwd = str(spec.get(pwd_key) or "")
        if len(pwd) < 12:
            issues.append(
                {
                    "severity": "warning",
                    "section": "Passwords",
                    "message": f"{pwd_key} should be at least 12 characters (use Shared Password bar).",
                }
            )
    node_count = int(spec.get("nodeCount") or 2)
    nodes = (spec.get("edgeNodeSpecs") or [])[: max(1, node_count)]
    if not nodes:
        issues.append({"severity": "error", "section": "Edge Nodes", "message": "At least 1 Edge Node is required."})
    ipam_fqdns: set[str] = set()
    if inventory:
        ipam = load_ipam_state(inventory)
        for r in ipam["reservations"]:
            host = str(r.get("hostname") or "").strip()
            zone = str(r.get("dns_zone") or "").strip()
            fq = f"{host}.{zone}" if (host and zone and not host.endswith(f".{zone}")) else host
            if fq:
                ipam_fqdns.add(fq.rstrip(".").lower())
    for idx, n in enumerate(nodes, start=1):
        if not isinstance(n, dict):
            continue
        fqdn = str(n.get("edgeNodeName") or "").strip()
        if not fqdn:
            issues.append({"severity": "error", "section": f"Edge #{idx}", "message": "Edge Node FQDN is required."})
        elif ipam_fqdns and fqdn.rstrip(".").lower() not in ipam_fqdns:
            issues.append(
                {
                    "severity": "warning",
                    "section": "DNS / IPAM",
                    "message": f"Edge Node '{fqdn}' is not yet in IPAM/DNS — click + Create DNS / IPAM.",
                }
            )
        if "/" not in str(n.get("managementIP") or ""):
            issues.append({"severity": "error", "section": f"Edge #{idx}", "message": "managementIP must include CIDR prefix (e.g. 10.200.40.181/21)."})
        if "/" not in str(n.get("edgeTep1IP") or "") or "/" not in str(n.get("edgeTep2IP") or ""):
            issues.append({"severity": "error", "section": f"Edge #{idx}", "message": "edgeTep1IP and edgeTep2IP must include CIDR prefix (e.g. 10.200.88.11/22)."})
    vpc = spec.get("vpcPlan") if isinstance(spec.get("vpcPlan"), dict) else {}
    ext_cidr = str(vpc.get("externalCidr") or "").strip()
    if ext_cidr:
        try:
            ipaddress.IPv4Network(ext_cidr, strict=False)
        except ValueError:
            issues.append({"severity": "error", "section": "VPC Plan", "message": f"Invalid VPC External CIDR '{ext_cidr}'."})
    return issues
