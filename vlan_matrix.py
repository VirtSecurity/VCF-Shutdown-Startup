"""Cross-system VLAN aggregation and conflict detection."""

from typing import Any

from providers.mikrotik import expand_vlan_ids


def _sort_vlan_key(vlan_id: str) -> tuple[int, int | str]:
    return (0, int(vlan_id)) if vlan_id.isdigit() else (1, vlan_id)


def build_vlan_matrix(
    switch_states: list[dict[str, Any]],
    catalog_vlans: list[dict[str, str]] | None = None,
    integrations: dict[str, Any] | None = None,
    unifi_networks: list[dict[str, Any]] | None = None,
    unifi_online: bool | None = None,
) -> dict[str, Any]:
    """Build a cross-system VLAN matrix with conflict (red), missing (grey), and deployed (green) states."""
    catalog = catalog_vlans or []
    catalog_by_id = {
        str(entry["id"]).strip(): str(entry.get("name", "")).strip()
        for entry in catalog
        if str(entry.get("id", "")).strip()
    }

    unifi_cfg = (integrations or {}).get("unifi", {})
    unifi_enabled = bool(unifi_cfg.get("enabled"))
    unifi_nets = unifi_networks or []
    unifi_active = unifi_enabled or bool(unifi_nets)
    unifi_is_online = bool(unifi_online) if unifi_online is not None else bool(unifi_nets)
    unifi_by_vid: dict[str, list[dict[str, Any]]] = {}
    for net in unifi_nets:
        if not isinstance(net, dict):
            continue
        vid = str(net.get("vlan_id") or "").strip()
        if not vid:
            continue
        unifi_by_vid.setdefault(vid, []).append(net)

    # Gather per-switch VLAN usage
    per_switch: list[dict[str, Any]] = []
    all_vlan_ids: set[str] = set(catalog_by_id.keys()) | set(unifi_by_vid.keys())
    names_by_id: dict[str, list[tuple[str, str]]] = {}  # vlan_id -> [(source, name)]
    ids_by_name: dict[str, set[str]] = {}  # lowered_name -> {vlan_id}
    ips_by_id: dict[str, list[tuple[str, str]]] = {}  # vlan_id -> [(source, ip)]

    for vid, cname in catalog_by_id.items():
        if cname:
            names_by_id.setdefault(vid, []).append(("Catalog", cname))
            ids_by_name.setdefault(cname.lower(), set()).add(vid)

    for sw_item in switch_states:
        sw_info = sw_item.get("switch", {})
        sw_name = str(sw_info.get("name") or sw_info.get("host") or "")
        status = sw_item.get("status", "error")
        default_bridge = (sw_item.get("bridges") or [{}])[0].get("name", "bridge")

        if status != "ok":
            per_switch.append(
                {
                    "name": sw_name,
                    "host": sw_info.get("host", ""),
                    "rack": sw_info.get("rack", ""),
                    "default_bridge": default_bridge,
                    "online": False,
                    "vlans": {},
                }
            )
            continue

        vlan_map: dict[str, dict[str, Any]] = {}

        def _ensure(vid: str) -> dict[str, Any]:
            all_vlan_ids.add(vid)
            return vlan_map.setdefault(
                vid,
                {
                    "l3_names": [],
                    "l3_ips": [],
                    "tagged_ports": set(),
                    "untagged_ports": set(),
                    "pvid_ports": set(),
                },
            )

        for l3 in sw_item.get("l3_vlans", []):
            vid = str(l3.get("vlan_id", "")).strip()
            if not vid:
                continue
            slot = _ensure(vid)
            vname = str(l3.get("name", "")).strip()
            if vname:
                slot["l3_names"].append(vname)
                names_by_id.setdefault(vid, []).append((sw_name, vname))
                ids_by_name.setdefault(vname.lower(), set()).add(vid)
            addr = str(l3.get("address", "")).strip()
            if addr and addr != "No IP assigned":
                slot["l3_ips"].append(addr)
                ips_by_id.setdefault(vid, []).append((sw_name, addr))

        for bv in sw_item.get("bridge_vlans", []):
            for vid in expand_vlan_ids(bv.get("vlan_ids", "")):
                slot = _ensure(vid)
                slot["tagged_ports"].update(bv.get("tagged", []))
                slot["untagged_ports"].update(bv.get("untagged", []))

        for port in sw_item.get("ports", []):
            pvid = str(port.get("pvid", "")).strip()
            if pvid and pvid != "-" and pvid.isdigit():
                slot = _ensure(pvid)
                slot["pvid_ports"].add(port.get("name", ""))

        per_switch.append(
            {
                "name": sw_name,
                "host": sw_info.get("host", ""),
                "rack": sw_info.get("rack", ""),
                "default_bridge": default_bridge,
                "online": True,
                "vlans": vlan_map,
            }
        )

    reachable_switches = sum(1 for sw in per_switch if sw["online"]) + (
        1 if (unifi_active and unifi_is_online) else 0
    )
    rows: list[dict[str, Any]] = []
    counts = {"total": 0, "deployed": 0, "missing": 0, "conflicts": 0, "missing_unifi": 0, "incomplete": 0}

    for vid in sorted(all_vlan_ids, key=_sort_vlan_key):
        conflicts: list[str] = []
        id_names = names_by_id.get(vid, [])
        distinct_lower_names = {name.lower() for _, name in id_names}
        distinct_display_names = list(dict.fromkeys(name for _, name in id_names))

        if len(distinct_lower_names) > 1:
            preview = ", ".join(f"{src}: {name}" for src, name in id_names)
            conflicts.append(f"Name mismatch across devices ({preview})")

        # Check duplicate name mapped to multiple VLAN IDs
        dup_name_conflicts: set[str] = set()
        for _, name in id_names:
            used_ids = ids_by_name.get(name.lower(), set())
            if len(used_ids) > 1:
                dup_name_conflicts.add(name.lower())
                other_ids = sorted(used_ids, key=_sort_vlan_key)
                conflicts.append(
                    f"Name '{name}' is used on multiple VLAN IDs ({', '.join(other_ids)})"
                )

        # Check duplicate L3 IP address on the same VLAN
        id_ips = ips_by_id.get(vid, [])
        seen_ips: dict[str, str] = {}
        dup_ip_sources: set[str] = set()
        for src, ip in id_ips:
            if ip in seen_ips:
                dup_ip_sources.add(src)
                dup_ip_sources.add(seen_ips[ip])
                conflicts.append(f"Duplicate IP '{ip}' on {seen_ips[ip]} and {src}")
            else:
                seen_ips[ip] = src

        # Deduplicate conflict strings cleanly
        conflicts = list(dict.fromkeys(conflicts))

        cells: list[dict[str, Any]] = []
        deployed_switches = 0
        missing_switches = 0

        for sw in per_switch:
            if not sw["online"]:
                cells.append(
                    {
                        "system": sw["name"],
                        "default_bridge": sw["default_bridge"],
                        "state": "offline",
                        "detail": "Offline",
                    }
                )
                continue

            slot = sw["vlans"].get(vid)
            if not slot:
                missing_switches += 1
                cells.append(
                    {
                        "system": sw["name"],
                        "default_bridge": sw["default_bridge"],
                        "state": "missing",
                        "detail": "Not added",
                    }
                )
                continue

            deployed_switches += 1
            parts: list[str] = []
            if slot["l3_names"]:
                parts.append(f"L3: {', '.join(slot['l3_names'])}")
            if slot["tagged_ports"] or slot["untagged_ports"]:
                parts.append(
                    f"Bridge: {len(slot['tagged_ports'])}T / {len(slot['untagged_ports'])}U"
                )
            if slot["pvid_ports"]:
                parts.append(f"PVID ({len(slot['pvid_ports'])})")

            cell_has_conflict = False
            if len(distinct_lower_names) > 1 and slot["l3_names"]:
                cell_has_conflict = True
            if any(n.lower() in dup_name_conflicts for n in slot["l3_names"]):
                cell_has_conflict = True
            if sw["name"] in dup_ip_sources:
                cell_has_conflict = True

            cells.append(
                {
                    "system": sw["name"],
                    "kind": "mikrotik",
                    "default_bridge": sw["default_bridge"],
                    "state": "conflict" if cell_has_conflict else "deployed",
                    "detail": " · ".join(parts) or "Configured",
                }
            )

        missing_on_unifi = False
        if unifi_active:
            if not unifi_is_online:
                cells.append(
                    {
                        "system": "UniFi",
                        "kind": "unifi",
                        "state": "offline",
                        "detail": "Offline",
                    }
                )
            elif vid in unifi_by_vid:
                deployed_switches += 1
                unets = unifi_by_vid[vid]
                u_parts: list[str] = []
                for un in unets:
                    uname = str(un.get("name") or "").strip()
                    ucidr = str(un.get("cidr") or "").strip()
                    label = f"{uname} ({ucidr})" if (uname and ucidr) else (uname or ucidr or "Configured")
                    u_parts.append(label)
                cells.append(
                    {
                        "system": "UniFi",
                        "kind": "unifi",
                        "state": "deployed",
                        "detail": ", ".join(u_parts),
                    }
                )
            else:
                missing_switches += 1
                missing_on_unifi = True
                counts["missing_unifi"] += 1
                cells.append(
                    {
                        "system": "UniFi",
                        "kind": "unifi",
                        "state": "missing",
                        "detail": "Not in UniFi",
                    }
                )

        if conflicts:
            row_status = "conflict"
            counts["conflicts"] += 1
        elif deployed_switches == 0:
            row_status = "missing"
            counts["missing"] += 1
        else:
            row_status = "deployed"
            counts["deployed"] += 1

        if missing_switches > 0 or deployed_switches == 0:
            counts["incomplete"] += 1

        counts["total"] += 1
        unifi_fallback_name = (
            str(unifi_by_vid[vid][0].get("name") or "").strip() if vid in unifi_by_vid else ""
        )
        primary_name = (
            catalog_by_id.get(vid)
            or (distinct_display_names[0] if distinct_display_names else "")
            or unifi_fallback_name
        )

        rows.append(
            {
                "vlan_id": vid,
                "name": primary_name,
                "all_names": distinct_display_names,
                "in_catalog": vid in catalog_by_id,
                "status": row_status,
                "deployed_count": deployed_switches,
                "reachable_count": reachable_switches,
                "missing_count": missing_switches,
                "missing_on_unifi": missing_on_unifi,
                "conflicts": conflicts,
                "cells": cells,
            }
        )

    systems = [
        {
            "name": sw["name"],
            "host": sw["host"],
            "rack": sw["rack"],
            "default_bridge": sw["default_bridge"],
            "online": sw["online"],
            "kind": "mikrotik",
        }
        for sw in per_switch
    ]
    unifi = (integrations or {}).get("unifi", {})
    vcf = (integrations or {}).get("vmware_vcf", {})
    systems.append(
        {
            "name": "UniFi",
            "online": unifi_is_online if unifi_active else False,
            "kind": "unifi" if unifi_active else "planned",
            "enabled": bool(unifi.get("enabled")),
        }
    )
    systems.append(
        {
            "name": "VMware VCF 9.x",
            "online": False,
            "kind": "planned",
            "enabled": bool(vcf.get("enabled")),
        }
    )

    return {
        "systems": systems,
        "rows": rows,
        "counts": counts,
    }
