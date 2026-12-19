"""Unit tests for config loading, MikroTik parsing, and CLI behavior."""

import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from config import (
    ConfigError,
    build_mikrotik_targets,
    cidr_from_reverse_zone,
    compute_ptr_for_ip,
    compute_reverse_zone_for_cidr,
    delete_catalog_vlan,
    delete_ipam_block,
    load_env_file,
    load_external_bgp_peers,
    load_inventory,
    load_ipam_state,
    load_mtu_policy,
    save_catalog_vlan,
    save_ipam_block,
    save_ipam_range,
    save_ipam_reservation,
    save_mtu_policy,
    sync_discovered_vlans_to_catalog,
    update_switch_rack,
)
from gui import NetworkManagerState, make_handler
from providers.mikrotik import (
    MikroTikApiError,
    MikroTikClient,
    SwitchTarget,
    expand_vlan_ids,
    format_switch_report,
)
from providers.dns_server import DnsApiError, DnsServerClient, DnsServerConfig, classify_dns_protection
from providers.unifi import UniFiClient, UniFiConfig
from vlan_matrix import build_vlan_matrix


class TestExpandVlanIds(unittest.TestCase):
    def test_expands_single_and_ranges(self) -> None:
        self.assertEqual(expand_vlan_ids("10, 20-22, 30"), ["10", "20", "21", "22", "30"])

    def test_handles_empty(self) -> None:
        self.assertEqual(expand_vlan_ids(""), [])
        self.assertEqual(expand_vlan_ids(None), [])


class TestConfigLoading(unittest.TestCase):
    def test_load_env_file_respects_existing_env_and_quotes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "# comment\n"
                "TEST_NM_USER='admin'\n"
                'export TEST_NM_PASS="secret123"\n'
                "TEST_NM_EXISTING=from_file\n",
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"TEST_NM_EXISTING": "from_shell"}, clear=False):
                os.environ.pop("TEST_NM_USER", None)
                os.environ.pop("TEST_NM_PASS", None)
                load_env_file(env_path)
                self.assertEqual(os.environ["TEST_NM_USER"], "admin")
                self.assertEqual(os.environ["TEST_NM_PASS"], "secret123")
                self.assertEqual(os.environ["TEST_NM_EXISTING"], "from_shell")

    def test_build_mikrotik_targets_applies_defaults_and_filters(self) -> None:
        inventory = {
            "mikrotik": {
                "defaults": {
                    "username_env": "TEST_MT_USER",
                    "password_env": "TEST_MT_PASS",
                    "use_https": True,
                    "timeout": 7,
                },
                "switches": [
                    {"name": "crs326-1", "host": "10.0.0.1", "role": "core"},
                    {
                        "name": "crs326-2",
                        "host": "10.0.0.2",
                        "use_https": False,
                        "password_env": "TEST_MT_SW2_PASS",
                    },
                ],
            }
        }
        with patch.dict(
            os.environ,
            {
                "TEST_MT_USER": "netops",
                "TEST_MT_PASS": "shared-pw",
                "TEST_MT_SW2_PASS": "sw2-pw",
            },
            clear=False,
        ):
            all_targets = build_mikrotik_targets(inventory)
            self.assertEqual(len(all_targets), 2)
            self.assertEqual(all_targets[0].base_url, "https://10.0.0.1/rest")
            self.assertEqual(all_targets[0].password, "shared-pw")
            self.assertEqual(all_targets[1].base_url, "http://10.0.0.2/rest")
            self.assertEqual(all_targets[1].password, "sw2-pw")

            filtered = build_mikrotik_targets(inventory, switch_filters=["crs326-2"])
            self.assertEqual([t.name for t in filtered], ["crs326-2"])

    def test_missing_env_var_raises_config_error(self) -> None:
        inventory = {
            "mikrotik": {
                "defaults": {"username_env": "MISSING_MT_USER", "password_env": "MISSING_MT_PASS"},
                "switches": [{"name": "crs326-1", "host": "10.0.0.1"}],
            }
        }
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(ConfigError):
                build_mikrotik_targets(inventory)

    def test_update_switch_rack_preserves_other_fields(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv_path = Path(tmp) / "inventory.json"
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "CRS312-Top", "host": "10.200.0.96", "role": "access"}
                            ],
                        },
                        "unifi": {"enabled": False, "host": "https://192.168.1.1"},
                    }
                ),
                encoding="utf-8",
            )

            updated = update_switch_rack(inv_path, "CRS312-Top", "Rack A")
            self.assertEqual(updated["mikrotik"]["switches"][0]["rack"], "Rack A")
            self.assertEqual(updated["unifi"]["host"], "https://192.168.1.1")

            cleared = update_switch_rack(inv_path, "CRS312-Top", "")
            self.assertNotIn("rack", cleared["mikrotik"]["switches"][0])


class TestGuiServer(unittest.TestCase):
    @staticmethod
    def _invoke_handler(
        handler_cls: type,
        method: str,
        path: str,
        body: dict | None = None,
    ) -> tuple[int, bytes]:
        raw_body = json.dumps(body).encode("utf-8") if body is not None else b""
        handler = handler_cls.__new__(handler_cls)
        handler.path = path
        handler.headers = {"Content-Length": str(len(raw_body))}
        handler.rfile = io.BytesIO(raw_body)
        handler.wfile = io.BytesIO()
        status_holder: list[int] = []
        handler.send_response = lambda code, *_args: status_holder.append(int(code))
        handler.send_header = lambda *_args: None
        handler.end_headers = lambda: None

        if method == "GET":
            handler.do_GET()
        else:
            handler.do_POST()
        return status_holder[0], handler.wfile.getvalue()

    def test_inventory_and_rack_update_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "CRS312-Top", "host": "10.200.0.96", "role": "access"}
                            ],
                        },
                        "unifi": {"enabled": False},
                        "vmware_vcf": {"enabled": False},
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            status, html_bytes = self._invoke_handler(handler_cls, "GET", "/")
            self.assertEqual(status, 200)
            self.assertIn("VCF Shutdown", html_bytes.decode("utf-8"))

            status, inv_bytes = self._invoke_handler(handler_cls, "GET", "/api/inventory")
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(inv_bytes)["switches"][0]["name"], "CRS312-Top")

            status, post_bytes = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/switches/rack",
                body={"switch": "CRS312-Top", "rack": "Main Rack"},
            )
            self.assertEqual(status, 200)
            payload = json.loads(post_bytes)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["racks"], ["Main Rack"])

            saved = load_inventory(inv_path)
            self.assertEqual(saved["mikrotik"]["switches"][0]["rack"], "Main Rack")

            fake_state = {
                "switch": {
                    "name": "CRS312-Top",
                    "host": "10.200.0.96",
                    "role": "access",
                    "rack": "Main Rack",
                },
                "bridges": [],
                "bonds": [],
                "ports": [
                    {
                        "name": "ether9",
                        "type": "ether",
                        "state": "UP",
                        "pvid": "1",
                        "frame_types": "admit-all",
                        "tagged": [],
                    }
                ],
                "l3_vlans": [],
            }
            with patch("gui.MikroTikClient.collect_state", return_value=fake_state):
                status, sw_bytes = self._invoke_handler(handler_cls, "GET", "/api/switches")
                self.assertEqual(status, 200)
                sw_payload = json.loads(sw_bytes)
                self.assertEqual(sw_payload["switches"][0]["status"], "ok")
                self.assertEqual(sw_payload["switches"][0]["switch"]["rack"], "Main Rack")

                with patch("gui.MikroTikClient.configure_port", return_value={}) as mock_port:
                    status, port_bytes = self._invoke_handler(
                        handler_cls,
                        "POST",
                        "/api/mikrotik/port",
                        body={
                            "switch": "CRS312-Top",
                            "interface": "ether9",
                            "bridge": "bridgeLocal",
                            "pvid": "40",
                            "frame_types": "admit-all",
                            "in_bridge": True,
                            "ingress_filtering": False,
                        },
                    )
                    self.assertEqual(status, 200)
                    self.assertTrue(json.loads(port_bytes)["ok"])
                    mock_port.assert_called_once()

                with patch("gui.MikroTikClient.save_bond", return_value={}) as mock_bond:
                    status, bond_bytes = self._invoke_handler(
                        handler_cls,
                        "POST",
                        "/api/mikrotik/bond",
                        body={
                            "switch": "CRS312-Top",
                            "name": "lag-test",
                            "mode": "balance-rr",
                            "slaves": ["ether1", "ether2"],
                            "add_to_bridge": "bridgeLocal",
                        },
                    )
                    self.assertEqual(status, 200)
                    self.assertTrue(json.loads(bond_bytes)["ok"])
                    mock_bond.assert_called_once()

                status, cat_bytes = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vlans/catalog",
                    body={"vlan_id": "110", "name": "Lab-Mgmt"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(
                    json.loads(cat_bytes)["vlans"],
                    [
                        {"id": "1", "name": "vlan1", "cidr": ""},
                        {"id": "110", "name": "Lab-Mgmt", "cidr": ""},
                    ],
                )

                status, sw_bytes2 = self._invoke_handler(handler_cls, "GET", "/api/switches")
                self.assertEqual(status, 200)
                matrix = json.loads(sw_bytes2)["vlan_matrix"]
                self.assertEqual(matrix["counts"]["missing"], 1)

                status, del_cat_bytes = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vlans/catalog/delete",
                    body={"vlan_id": "110"},
                )
                self.assertEqual(status, 200)
                self.assertEqual(
                    json.loads(del_cat_bytes)["vlans"],
                    [{"id": "1", "name": "vlan1", "cidr": ""}],
                )

    def test_bulk_deploy_skips_existing_and_creates_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "CRS312-Top", "host": "10.200.0.96"},
                                {"name": "CRS326-Top", "host": "10.200.0.98"},
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            def fake_collect(client_self: MikroTikClient) -> dict:
                if client_self.target.name == "CRS312-Top":
                    return {
                        "switch": {"name": "CRS312-Top"},
                        "bridges": [{"name": "bridgeLocal"}],
                        "l3_vlans": [],
                        "bridge_vlans": [],
                    }
                return {
                    "switch": {"name": "CRS326-Top"},
                    "bridges": [{"name": "bridge"}],
                    "l3_vlans": [{"vlan_id": "104", "name": "VPC-VLAN"}],
                    "bridge_vlans": [],
                }

            with (
                patch("gui.MikroTikClient.collect_state", autospec=True, side_effect=fake_collect),
                patch("gui.MikroTikClient.save_vlan_interface", autospec=True) as mock_l3,
                patch("gui.MikroTikClient.save_bridge_vlan", autospec=True) as mock_bv,
            ):
                status, raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vlans/deploy",
                    body={
                        "switches": ["CRS312-Top", "CRS326-Top"],
                        "vlans": [
                            {"vlan_id": "104", "name": "VPC-VLAN"},
                            {"vlan_id": "110", "name": "Lab-Mgmt"},
                        ],
                        "create_l3_iface": True,
                        "create_bridge_vlan": True,
                    },
                )

            self.assertEqual(status, 200)
            payload = json.loads(raw)
            self.assertTrue(payload["ok"])
            by_sw = {r["switch"]: r for r in payload["results"]}
            self.assertEqual(by_sw["CRS312-Top"]["created"], 4)
            self.assertEqual(by_sw["CRS312-Top"]["skipped"], 0)
            self.assertEqual(by_sw["CRS326-Top"]["created"], 3)
            self.assertEqual(by_sw["CRS326-Top"]["skipped"], 1)
            self.assertEqual(mock_l3.call_count, 3)
            self.assertEqual(mock_bv.call_count, 4)

    def test_bulk_remove_unconfigures_switches_and_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "CRS312-Top", "host": "10.200.0.96"},
                                {"name": "CRS326-Top", "host": "10.200.0.98"},
                            ],
                        },
                        "vlans": [{"id": "110", "name": "Lab-Mgmt"}],
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            def fake_unconfigure(client_self: MikroTikClient, **_kwargs) -> dict:
                if client_self.target.name == "CRS312-Top":
                    return {"removed": 0}
                return {"removed": 2}

            with patch("gui.MikroTikClient.unconfigure_vlan", autospec=True, side_effect=fake_unconfigure):
                status, raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vlans/remove",
                    body={
                        "switches": ["CRS312-Top", "CRS326-Top"],
                        "vlan_ids": ["110"],
                        "remove_l3_iface": True,
                        "remove_bridge_vlan": True,
                        "reset_pvid": True,
                        "remove_from_catalog": True,
                    },
                )

            self.assertEqual(status, 200)
            payload = json.loads(raw)
            self.assertTrue(payload["ok"])
            by_sw = {r["switch"]: r for r in payload["results"]}
            self.assertEqual(by_sw["CRS312-Top"]["removed"], 0)
            self.assertEqual(by_sw["CRS312-Top"]["skipped"], 1)
            self.assertEqual(by_sw["CRS326-Top"]["removed"], 2)
            self.assertEqual(load_inventory(inv_path)["vlans"], [])

    def test_bulk_bridge_ports_inclusion_and_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [{"name": "CRS312-Top", "host": "10.200.0.96"}],
                        }
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)
            fake_state = {
                "switch": {"name": "CRS312-Top", "host": "10.200.0.96", "role": "", "rack": ""},
                "bridges": [{"name": "bridgeLocal"}],
                "bonds": [],
                "bridge_vlans": [],
                "ports": [],
                "l3_vlans": [],
            }

            with (
                patch("gui.MikroTikClient.configure_port", autospec=True) as mock_cfg,
                patch("gui.MikroTikClient.collect_state", return_value=fake_state),
            ):
                status, raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/mikrotik/bridge-ports/bulk",
                    body={
                        "switch": "CRS312-Top",
                        "bridge": "bridgeLocal",
                        "interfaces": ["ether1", "ether2"],
                        "in_bridge": False,
                    },
                )

            self.assertEqual(status, 200)
            self.assertTrue(json.loads(raw)["ok"])
            self.assertEqual(mock_cfg.call_count, 2)
            self.assertEqual(mock_cfg.call_args_list[0].kwargs["interface"], "ether1")
            self.assertFalse(mock_cfg.call_args_list[0].kwargs["in_bridge"])
            self.assertEqual(mock_cfg.call_args_list[1].kwargs["interface"], "ether2")
            self.assertFalse(mock_cfg.call_args_list[1].kwargs["in_bridge"])

    def test_mtu_policy_and_bulk_mtu_skips_hw_capped_ports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [{"name": "CRS312-Top", "host": "10.200.0.96"}],
                        }
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            status, pol_raw = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/mtu/policy",
                body={"target_mtu": "9000", "target_l2mtu": "9018", "ignore_hw_capped": True},
            )
            self.assertEqual(status, 200)
            self.assertEqual(
                load_mtu_policy(load_inventory(inv_path)),
                {
                    "target_mtu": "9000",
                    "target_l2mtu": "9018",
                    "ignore_hw_capped": True,
                    "ignored_ports": [],
                },
            )

            status, ign_raw = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/mtu/ignore",
                body={"switch": "CRS312-Top", "interface": "ether9", "ignore": True},
            )
            self.assertEqual(status, 200)
            saved_inv = load_inventory(inv_path)
            self.assertEqual(saved_inv["mikrotik"]["switches"][0]["ignored_ports"], ["ether9"])
            self.assertNotIn("ignored_ports", saved_inv.get("mtu_policy", {}))
            self.assertEqual(
                load_mtu_policy(saved_inv)["ignored_ports"],
                ["CRS312-Top:ether9"],
            )

            # Updating switch metadata via Setup preserves its per-switch ignored_ports
            status_sw_upd, _ = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/switch",
                body={
                    "original_name": "CRS312-Top",
                    "switch_data": {
                        "name": "CRS312-Top",
                        "host": "10.200.0.96",
                        "rack": "Front",
                        "use_https": False,
                    },
                },
            )
            self.assertEqual(status_sw_upd, 200)
            self.assertEqual(
                load_inventory(inv_path)["mikrotik"]["switches"][0]["ignored_ports"],
                ["ether9"],
            )

            status, unign_raw = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/mtu/ignore",
                body={"switch": "CRS312-Top", "interface": "ether9", "ignore": False},
            )
            self.assertEqual(status, 200)
            inv_after_unign = load_inventory(inv_path)
            self.assertNotIn("ignored_ports", inv_after_unign["mikrotik"]["switches"][0])
            self.assertEqual(load_mtu_policy(inv_after_unign)["ignored_ports"], [])

            fake_state = {
                "switch": {"name": "CRS312-Top", "host": "10.200.0.96", "role": "", "rack": ""},
                "bridges": [{"name": "bridgeLocal"}],
                "bonds": [],
                "bridge_vlans": [],
                "ports": [],
                "l3_vlans": [],
            }

            def fake_get_endpoint(client_self: MikroTikClient, endpoint: str) -> list[dict]:
                if endpoint == "interface/ethernet":
                    return [
                        {".id": "*1", "name": "ether1", "max-l2mtu": "10218"},
                        {".id": "*9", "name": "ether9", "max-l2mtu": "2028"},
                    ]
                return []

            with (
                patch("gui.MikroTikClient.get_endpoint", autospec=True, side_effect=fake_get_endpoint),
                patch("gui.MikroTikClient.configure_interface_mtu", autospec=True) as mock_mtu,
                patch("gui.MikroTikClient.collect_state", return_value=fake_state),
            ):
                status, raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/mikrotik/mtu",
                    body={
                        "switch": "CRS312-Top",
                        "interfaces": ["ether1", "ether9"],
                        "mtu": "9000",
                        "l2mtu": "9018",
                        "skip_hw_capped": True,
                    },
                )

            self.assertEqual(status, 200)
            payload = json.loads(raw)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["skipped"], ["ether9 (max-l2mtu 2028)"])
            # ether1 gets mtu+l2mtu; ether9 gets mtu only (l2mtu skipped due to max-l2mtu 2028)
            self.assertEqual(mock_mtu.call_count, 2)
            self.assertEqual(mock_mtu.call_args_list[0].kwargs["l2mtu"], "9018")
            self.assertIsNone(mock_mtu.call_args_list[1].kwargs["l2mtu"])

    def test_bgp_and_services_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "CRS326-Top", "host": "10.200.0.98"},
                                {"name": "CRS326-Bottom", "host": "10.200.0.99"},
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)
            fake_state = {
                "switch": {"name": "CRS326-Top", "host": "10.200.0.98", "role": "", "rack": ""},
                "bridges": [],
                "bonds": [],
                "bridge_vlans": [],
                "ports": [],
                "l3_vlans": [],
                "bgp": {"connections": [], "sessions": []},
                "services": {"dns": {}, "dhcp_relays": [], "ntp": {}},
            }

            with (
                patch("gui.MikroTikClient.save_bgp_connection", autospec=True) as mock_bgp,
                patch("gui.MikroTikClient.configure_dns", autospec=True) as mock_dns,
                patch("gui.MikroTikClient.configure_ntp", autospec=True) as mock_ntp,
                patch("gui.MikroTikClient.save_dhcp_relay", autospec=True) as mock_relay,
                patch("gui.MikroTikClient.collect_state", return_value=fake_state),
            ):
                status1, _ = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/mikrotik/bgp",
                    body={
                        "switch": "CRS326-Top",
                        "name": "peer1",
                        "as": "65000",
                        "remote_address": "10.92.0.1",
                        "remote_as": "65001",
                    },
                )
                status2, _ = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/mikrotik/dhcp-relay",
                    body={
                        "switch": "CRS326-Top",
                        "name": "relay1",
                        "interface": "MGMT-VLAN",
                        "dhcp_server": "10.200.0.1",
                    },
                )
                status3, sync_raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/services/sync",
                    body={
                        "switches": ["CRS326-Top", "CRS326-Bottom"],
                        "dns_servers": "10.200.0.1",
                        "allow_remote_requests": False,
                        "ntp_servers": "10.200.0.1",
                        "ntp_enabled": True,
                    },
                )

            self.assertEqual(status1, 200)
            self.assertEqual(status2, 200)
            self.assertEqual(status3, 200)
            self.assertTrue(json.loads(sync_raw)["ok"])
            mock_bgp.assert_called_once()
            mock_relay.assert_called_once()
            self.assertEqual(mock_dns.call_count, 2)
            self.assertEqual(mock_ntp.call_count, 2)

    def test_bgp_automesh_and_external_ebgp_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "SW-1", "host": "10.200.0.96"},
                                {"name": "SW-2", "host": "10.200.0.97"},
                                {"name": "SW-3", "host": "10.200.0.98"},
                            ],
                        }
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            def fake_collect(client_self: MikroTikClient) -> dict:
                if client_self.target.name == "SW-1":
                    return {
                        "bgp": {
                            "connections": [{"remote_address": "10.200.0.97"}],
                            "sessions": [],
                        }
                    }
                return {"bgp": {"connections": [], "sessions": []}}

            with (
                patch("gui.MikroTikClient.collect_state", autospec=True, side_effect=fake_collect),
                patch("gui.MikroTikClient.save_bgp_connection", autospec=True) as mock_save,
            ):
                status, mesh_raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/mikrotik/bgp/automesh",
                    body={
                        "nodes": [
                            {"switch": "SW-1", "bgp_ip": "10.200.0.96"},
                            {"switch": "SW-2", "bgp_ip": "10.200.0.97"},
                            {"switch": "SW-3", "bgp_ip": "10.200.0.98"},
                        ],
                        "as": "65000",
                        "nexthop_choice": "force-self",
                    },
                )

            self.assertEqual(status, 200)
            mesh_payload = json.loads(mesh_raw)
            self.assertTrue(mesh_payload["ok"])
            by_sw = {r["switch"]: r for r in mesh_payload["results"]}
            # SW-1 already had peer 10.200.0.97 -> 1 created, 1 skipped
            self.assertEqual(by_sw["SW-1"]["created"], 1)
            self.assertEqual(by_sw["SW-1"]["skipped"], 1)
            self.assertEqual(by_sw["SW-2"]["created"], 2)
            self.assertEqual(by_sw["SW-3"]["created"], 2)
            self.assertEqual(mock_save.call_count, 5)

            status_save, ext_raw = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/bgp/external",
                body={
                    "name": "nsx-edge-t0",
                    "source_type": "NSX Edge",
                    "remote_address": "10.92.0.10",
                    "remote_as": "65001",
                    "local_as": "65000",
                    "target_switches": ["SW-2", "SW-3"],
                    "notes": "Tier-0 VLAN 92",
                },
            )
            self.assertEqual(status_save, 200)
            self.assertEqual(len(load_external_bgp_peers(load_inventory(inv_path))), 1)

            with (
                patch("gui.MikroTikClient.collect_state", return_value={"bgp": {"connections": [], "sessions": []}}),
                patch("gui.MikroTikClient.save_bgp_connection", autospec=True) as mock_ext_save,
            ):
                status_dep, dep_raw = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/bgp/external/deploy",
                    body={"name": "nsx-edge-t0"},
                )
            self.assertEqual(status_dep, 200)
            self.assertTrue(json.loads(dep_raw)["ok"])
            self.assertEqual(mock_ext_save.call_count, 2)

            status_del, del_raw = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/bgp/external/delete",
                body={"name": "nsx-edge-t0"},
            )
            self.assertEqual(status_del, 200)
            self.assertEqual(json.loads(del_raw)["external_bgp_peers"], [])

    def test_setup_switches_env_and_environments_endpoints(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=False),
        ):
            for key in (
                "MIKROTIK_USERNAME",
                "MIKROTIK_PASSWORD",
                "UNIFI_API_KEY",
                "UNIFI_USERNAME",
                "UNIFI_PASSWORD",
                "VCENTER_USERNAME",
                "VCENTER_PASSWORD",
                "NSX_USERNAME",
                "NSX_PASSWORD",
                "CUSTOM_SETUP_TOKEN",
            ):
                os.environ.pop(key, None)

            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text(
                "# Keep this comment intact\nMIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=supersecretpw\n",
                encoding="utf-8",
            )
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [{"name": "SW-1", "host": "10.200.0.96", "rack": "Rack 1"}],
                        }
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            # 1. GET /api/setup exposes env_status without leaking plaintext passwords
            status_get, raw_get = self._invoke_handler(handler_cls, "GET", "/api/setup")
            self.assertEqual(status_get, 200)
            self.assertNotIn(b"supersecretpw", raw_get)
            setup_payload = json.loads(raw_get)
            self.assertTrue(setup_payload["env_status"]["MIKROTIK_PASSWORD"]["is_set"])
            self.assertEqual(setup_payload["env_status"]["MIKROTIK_PASSWORD"]["length"], len("supersecretpw"))
            self.assertFalse(setup_payload["env_status"]["UNIFI_API_KEY"]["is_set"])

            # 2. POST /api/setup/env updates .env while preserving comments
            status_env, raw_env = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/env",
                body={
                    "vars": {
                        "UNIFI_API_KEY": "unifi-token-123",
                        "VCENTER_PASSWORD": "vc-secret!",
                        "CUSTOM_SETUP_TOKEN": "custom-xyz",
                    }
                },
            )
            self.assertEqual(status_env, 200)
            self.assertNotIn(b"unifi-token-123", raw_env)
            self.assertNotIn(b"vc-secret!", raw_env)
            env_after = json.loads(raw_env)
            self.assertTrue(env_after["ok"])
            self.assertTrue(env_after["env_status"]["UNIFI_API_KEY"]["is_set"])
            self.assertTrue(env_after["env_status"]["VCENTER_PASSWORD"]["is_set"])
            self.assertEqual(env_after["env_status"]["CUSTOM_SETUP_TOKEN"]["length"], len("custom-xyz"))
            env_text = env_path.read_text(encoding="utf-8")
            self.assertIn("# Keep this comment intact", env_text)
            self.assertIn("UNIFI_API_KEY=unifi-token-123", env_text)

            # 3. POST /api/setup/switch add, rename/edit, and delete
            status_add, raw_add = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/switch",
                body={
                    "original_name": None,
                    "switch_data": {
                        "name": "CRS309-Edge",
                        "host": "10.200.0.100",
                        "role": "core",
                        "rack": "Rack 2",
                        "use_https": False,
                        "port": 80,
                        "username_env": "MIKROTIK_USERNAME",
                        "password_env": "MIKROTIK_PASSWORD",
                        "enabled": True,
                    },
                },
            )
            self.assertEqual(status_add, 200)
            names_after_add = [s["name"] for s in json.loads(raw_add)["switches"]]
            self.assertEqual(names_after_add, ["SW-1", "CRS309-Edge"])

            status_edit, raw_edit = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/switch",
                body={
                    "original_name": "CRS309-Edge",
                    "switch_data": {
                        "name": "CRS309-Core",
                        "host": "10.200.0.101",
                        "role": "core",
                        "rack": "Rack 2",
                        "use_https": True,
                        "port": 443,
                        "username_env": "MIKROTIK_USERNAME",
                        "password_env": "MIKROTIK_PASSWORD",
                        "enabled": True,
                    },
                },
            )
            self.assertEqual(status_edit, 200)
            edited_list = {s["name"]: s for s in json.loads(raw_edit)["switches"]}
            self.assertNotIn("CRS309-Edge", edited_list)
            self.assertEqual(edited_list["CRS309-Core"]["host"], "10.200.0.101")
            self.assertTrue(edited_list["CRS309-Core"]["use_https"])

            status_del_sw, raw_del_sw = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/switch/delete",
                body={"name": "CRS309-Core"},
            )
            self.assertEqual(status_del_sw, 200)
            self.assertEqual([s["name"] for s in json.loads(raw_del_sw)["switches"]], ["SW-1"])

            # 4. POST /api/setup/environments updates UniFi and VMware VCF 9.x sections
            status_envs, raw_envs = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/environments",
                body={
                    "unifi": {
                        "enabled": True,
                        "host": "10.200.0.1",
                        "site": "default",
                        "api_key_env": "UNIFI_API_KEY",
                        "username_env": "UNIFI_USERNAME",
                        "password_env": "UNIFI_PASSWORD",
                        "verify_ssl": False,
                    },
                    "vmware_vcf": {
                        "enabled": True,
                        "vcenter": {
                            "host": "vcenter.lab.local",
                            "username_env": "VCENTER_USERNAME",
                            "password_env": "VCENTER_PASSWORD",
                            "verify_ssl": False,
                        },
                        "nsx": {
                            "host": "nsx.lab.local",
                            "username_env": "NSX_USERNAME",
                            "password_env": "NSX_PASSWORD",
                            "verify_ssl": False,
                        },
                    },
                },
            )
            self.assertEqual(status_envs, 200)
            envs_payload = json.loads(raw_envs)
            self.assertTrue(envs_payload["unifi"]["enabled"])
            self.assertEqual(envs_payload["unifi"]["host"], "10.200.0.1")
            self.assertTrue(envs_payload["vmware_vcf"]["enabled"])
            self.assertEqual(envs_payload["vmware_vcf"]["vcenter"]["host"], "vcenter.lab.local")
            self.assertEqual(envs_payload["vmware_vcf"]["nsx"]["host"], "nsx.lab.local")

            # 5. POST /api/setup/test-mikrotik checks connectivity using mocked RouterOS client
            with patch(
                "gui.MikroTikClient.get_endpoint",
                autospec=True,
                return_value=[{"name": "bridge"}],
            ):
                status_test, raw_test = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/setup/test-mikrotik",
                    body={
                        "name": "SW-1",
                        "host": "10.200.0.96",
                        "use_https": False,
                        "username_env": "MIKROTIK_USERNAME",
                        "password_env": "MIKROTIK_PASSWORD",
                    },
                )
            self.assertEqual(status_test, 200)
            test_payload = json.loads(raw_test)
            self.assertTrue(test_payload["ok"])
            self.assertEqual(test_payload["bridges"], ["bridge"])

    def test_device_console_visibility_and_unifi_discovery(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=False),
        ):
            for key in ("MIKROTIK_USERNAME", "MIKROTIK_PASSWORD", "UNIFI_API_KEY"):
                os.environ.pop(key, None)

            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text(
                "MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\nUNIFI_API_KEY=unifi-secret-key\n",
                encoding="utf-8",
            )
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {
                            "defaults": {"use_https": False},
                            "switches": [
                                {"name": "MT-Shown", "host": "10.200.0.96", "rack": "Front"},
                                {"name": "MT-Hidden", "host": "10.200.0.97", "rack": "Front"},
                            ],
                        },
                        "unifi": {
                            "enabled": True,
                            "host": "https://10.200.0.1",
                            "site": "default",
                            "api_key_env": "UNIFI_API_KEY",
                            "verify_ssl": False,
                        },
                    }
                ),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            # 1. Hide MT-Hidden in console via Setup toggle
            st_vis, raw_vis = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/switch/visibility",
                body={"name": "MT-Hidden", "visible_in_console": False},
            )
            self.assertEqual(st_vis, 200)
            sw_vis_map = {s["name"]: s["visible_in_console"] for s in json.loads(raw_vis)["switches"]}
            self.assertTrue(sw_vis_map["MT-Shown"])
            self.assertFalse(sw_vis_map["MT-Hidden"])

            # 2. Discover UniFi devices (UDM Pro SE gateway, USW-Aggregation switch, U6-Pro AP)
            discovered_mock = [
                {
                    "id": "u-udm",
                    "mac": "dc:9f:db:00:00:01",
                    "name": "UDM-Pro-SE",
                    "host": "10.200.0.1",
                    "model": "UDM-SE",
                    "device_type": "gateway",
                    "state": "ONLINE",
                    "version": "4.0.21",
                    "ports": [{"name": "Port 10", "type": "sfp", "state": "UP", "speed": "10000M", "media": "SFP+", "poe": False}],
                },
                {
                    "id": "u-agg",
                    "mac": "dc:9f:db:00:00:02",
                    "name": "USW-Aggregation",
                    "host": "10.200.0.10",
                    "model": "USW-Aggregation",
                    "device_type": "switch",
                    "state": "ONLINE",
                    "version": "7.1.26",
                    "ports": [{"name": "Port 1", "type": "sfp", "state": "UP", "speed": "10000M", "media": "SFP+", "poe": False}],
                },
                {
                    "id": "u-ap",
                    "mac": "dc:9f:db:00:00:03",
                    "name": "Office-AP",
                    "host": "10.200.0.50",
                    "model": "U6-Pro",
                    "device_type": "ap",
                    "state": "ONLINE",
                    "version": "6.6.77",
                    "ports": [],
                },
            ]
            with patch("gui.UniFiClient.collect_devices", autospec=True, return_value=discovered_mock):
                st_disc, raw_disc = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/setup/unifi/discover",
                    body={},
                )
            self.assertEqual(st_disc, 200)
            disc_payload = json.loads(raw_disc)
            self.assertEqual(disc_payload["discovered_count"], 3)
            disc_vis = {d["id"]: d["visible_in_console"] for d in disc_payload["unifi_devices"]}
            # Gateway & switch default visible; AP defaults hidden
            self.assertTrue(disc_vis["u-udm"])
            self.assertTrue(disc_vis["u-agg"])
            self.assertFalse(disc_vis["u-ap"])

            # 3. Assign rack to USW-Aggregation and hide UDM-Pro-SE from console
            st_rk, raw_rk = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/switches/rack",
                body={"provider": "unifi", "device_id": "u-agg", "rack": "Back"},
            )
            self.assertEqual(st_rk, 200)
            self.assertIn("Back", json.loads(raw_rk)["racks"])

            st_u_vis, raw_u_vis = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/unifi/device/visibility",
                body={"id": "u-udm", "visible_in_console": False},
            )
            self.assertEqual(st_u_vis, 200)
            u_vis_map = {d["id"]: d["visible_in_console"] for d in json.loads(raw_u_vis)["unifi_devices"]}
            self.assertFalse(u_vis_map["u-udm"])
            self.assertTrue(u_vis_map["u-agg"])

            # 4. GET /api/switches only queries MT-Shown and includes USW-Aggregation (excludes hidden MT & hidden UniFi)
            def fake_mt_collect(client_self: MikroTikClient) -> dict:
                return {
                    "switch": {"name": client_self.target.name, "host": client_self.target.host, "role": "", "rack": client_self.target.rack},
                    "bridges": [],
                    "bonds": [],
                    "bridge_vlans": [],
                    "ports": [],
                    "l3_vlans": [],
                    "bgp": {"connections": [], "sessions": []},
                    "services": {"dns": {}, "dhcp_relays": [], "ntp": {}},
                }

            with (
                patch("gui.MikroTikClient.collect_state", autospec=True, side_effect=fake_mt_collect) as mock_mt,
                patch("gui.UniFiClient.collect_devices", autospec=True, return_value=discovered_mock),
            ):
                st_sw, raw_sw = self._invoke_handler(handler_cls, "GET", "/api/switches")
            self.assertEqual(st_sw, 200)
            sw_payload = json.loads(raw_sw)
            names_in_console = [s["switch"]["name"] for s in sw_payload["switches"]]
            self.assertEqual(mock_mt.call_count, 1)
            self.assertIn("MT-Shown", names_in_console)
            self.assertNotIn("MT-Hidden", names_in_console)
            self.assertIn("USW-Aggregation", names_in_console)
            self.assertNotIn("UDM-Pro-SE", names_in_console)
            self.assertNotIn("Office-AP", names_in_console)

            # 5. Bulk visibility ('all') and manual add/delete UniFi device
            st_bulk, raw_bulk = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/unifi/device/bulk-visibility",
                body={"mode": "all"},
            )
            self.assertEqual(st_bulk, 200)
            self.assertTrue(all(d["visible_in_console"] for d in json.loads(raw_bulk)["unifi_devices"]))

            st_man, raw_man = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/unifi/device",
                body={
                    "device_data": {
                        "name": "Lab-USW-Flex",
                        "host": "10.200.0.55",
                        "mac": "dc:9f:db:00:00:99",
                        "model": "USW-Flex",
                        "device_type": "switch",
                        "rack": "Front",
                        "visible_in_console": False,
                    }
                },
            )
            self.assertEqual(st_man, 200)
            self.assertEqual(len(json.loads(raw_man)["unifi_devices"]), 4)

            st_del_u, raw_del_u = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/unifi/device/delete",
                body={"id": "dc:9f:db:00:00:99"},
            )
            self.assertEqual(st_del_u, 200)
            self.assertEqual(len(json.loads(raw_del_u)["unifi_devices"]), 3)

    def test_dns_server_setup_and_remote_dns_endpoints(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, {}, clear=False),
        ):
            for key in ("DNS_USERNAME", "DNS_PASSWORD", "DNS_API_KEY"):
                os.environ.pop(key, None)

            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("MIKROTIK_USERNAME=admin\nMIKROTIK_PASSWORD=pw\n", encoding="utf-8")
            inv_path.write_text(
                json.dumps({"mikrotik": {"defaults": {}, "switches": []}}),
                encoding="utf-8",
            )

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            # 1. Save generic DNS_USERNAME / DNS_PASSWORD credentials to .env
            st_env, raw_env = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/env",
                body={
                    "vars": {
                        "DNS_USERNAME": "dnsadmin@lab.local",
                        "DNS_PASSWORD": "StrongDnsPassword!",
                    }
                },
            )
            self.assertEqual(st_env, 200)
            self.assertNotIn(b"StrongDnsPassword!", raw_env)
            env_res = json.loads(raw_env)
            self.assertTrue(env_res["env_status"]["DNS_USERNAME"]["is_set"])
            self.assertTrue(env_res["env_status"]["DNS_PASSWORD"]["is_set"])

            # 2. Save Active Directory DC DNS config in inventory.json
            st_envs, raw_envs = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/setup/environments",
                body={
                    "dns_server": {
                        "enabled": True,
                        "provider": "active_directory",
                        "host": "dc01.lab.local",
                        "zone": "lab.local",
                        "username_env": "DNS_USERNAME",
                        "password_env": "DNS_PASSWORD",
                        "api_key_env": "DNS_API_KEY",
                    }
                },
            )
            self.assertEqual(st_envs, 200)
            envs_data = json.loads(raw_envs)
            self.assertTrue(envs_data["dns_server"]["enabled"])
            self.assertEqual(envs_data["dns_server"]["provider"], "active_directory")
            self.assertEqual(envs_data["dns_server"]["host"], "dc01.lab.local")

            # 3. Test connection + query zones/records + add/delete records via mocked DnsServerClient
            fake_zones = [{"name": "lab.local", "type": "Primary", "is_reverse": False}]
            fake_records = [{"name": "esxi-01", "type": "A", "ttl": 3600, "value": "10.200.0.21"}]
            with (
                patch("gui.DnsServerClient.list_zones", autospec=True, return_value=fake_zones),
                patch("gui.DnsServerClient.list_records", autospec=True, return_value=fake_records),
                patch("gui.DnsServerClient.add_record", autospec=True, return_value={"ok": True}) as mock_add,
                patch("gui.DnsServerClient.delete_record", autospec=True, return_value={"ok": True}) as mock_del,
            ):
                st_t, raw_t = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/setup/test-dns",
                    body={"provider": "active_directory", "host": "dc01.lab.local"},
                )
                self.assertEqual(st_t, 200)
                self.assertEqual(json.loads(raw_t)["zones"], fake_zones)

                st_z, raw_z = self._invoke_handler(handler_cls, "GET", "/api/dns/zones")
                self.assertEqual(st_z, 200)
                self.assertEqual(
                    json.loads(raw_z)["zones"],
                    [
                        {
                            **fake_zones[0],
                            "has_cidr": True,
                            "matched_cidr": "",
                            "matched_block_id": "",
                            "ignored": False,
                            "is_special_ignored": False,
                            "ignore_reason": "",
                        }
                    ],
                )

                st_r, raw_r = self._invoke_handler(handler_cls, "GET", "/api/dns/records?zone=lab.local")
                self.assertEqual(st_r, 200)
                self.assertEqual(json.loads(raw_r)["records"], fake_records)

                st_add, _ = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/dns/record",
                    body={
                        "zone": "lab.local",
                        "name": "esxi-02",
                        "type": "A",
                        "value": "10.200.0.22",
                        "ttl": 1800,
                        "create_ptr": True,
                    },
                )
                self.assertEqual(st_add, 200)
                mock_add.assert_called_once()

                st_del, _ = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/dns/record/delete",
                    body={"zone": "lab.local", "name": "esxi-02", "type": "A", "value": "10.200.0.22"},
                )
                self.assertEqual(st_del, 200)
                mock_del.assert_called_once()

            # 4. Generic record edit, reverse zone creation, and IPAM endpoints + Sync A+PTR
            with (
                patch("gui.DnsServerClient.edit_record", autospec=True, return_value={"ok": True}) as mock_edit,
                patch("gui.DnsServerClient.create_zone", autospec=True, return_value={"ok": True}) as mock_cz,
            ):
                st_ed, _ = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/dns/record/edit",
                    body={
                        "zone": "lab.local",
                        "old_name": "esxi-01",
                        "old_type": "A",
                        "old_value": "10.200.0.21",
                        "name": "esxi-01",
                        "type": "A",
                        "value": "10.200.0.25",
                        "ttl": 1200,
                    },
                )
                self.assertEqual(st_ed, 200)
                mock_edit.assert_called_once()

                st_cz, _ = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/dns/zone",
                    body={"network_id": "10.200.0.0/24"},
                )
                self.assertEqual(st_cz, 200)
                mock_cz.assert_called_once()

            st_blk, raw_blk = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/ipam/block",
                body={
                    "name": "MGMT",
                    "cidr": "10.200.0.0/24",
                    "vlan_id": "40",
                    "gateway": "10.200.0.1",
                    "dns_zone": "lab.local",
                },
            )
            self.assertEqual(st_blk, 200)
            ipam_blk = json.loads(raw_blk)["ipam"]["blocks"][0]
            self.assertEqual(ipam_blk["reverse_zone"], "0.200.10.in-addr.arpa")
            self.assertEqual(ipam_blk["next_free_ip"], "10.200.0.2")

            st_rng, raw_rng = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/ipam/range",
                body={
                    "block_id": ipam_blk["id"],
                    "name": "DHCP-Pool",
                    "start_ip": "10.200.0.100",
                    "end_ip": "10.200.0.200",
                    "purpose": "dhcp",
                },
            )
            self.assertEqual(st_rng, 200)
            self.assertEqual(json.loads(raw_rng)["ipam"]["block_reservations"][0]["count"], 101)

            st_res, raw_res = self._invoke_handler(
                handler_cls,
                "POST",
                "/api/ipam/reservation",
                body={
                    "block_id": ipam_blk["id"],
                    "ip": "10.200.0.21",
                    "hostname": "esxi-01",
                    "dns_zone": "lab.local",
                    "create_ptr": True,
                },
            )
            self.assertEqual(st_res, 200)
            res_entry = json.loads(raw_res)["ipam"]["reservations"][0]

            with patch("gui.DnsServerClient.add_record", autospec=True, return_value={"ok": True}) as mock_sync_add:
                st_sync, raw_sync = self._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/sync-dns",
                    body={"reservation_id": res_entry["id"]},
                )
            self.assertEqual(st_sync, 200)
            self.assertTrue(json.loads(raw_sync)["ok"])
            self.assertEqual(mock_sync_add.call_count, 2)
            # Call 1: forward A in lab.local; Call 2: reverse PTR in 0.200.10.in-addr.arpa
            self.assertEqual(mock_sync_add.call_args_list[0].kwargs["zone"], "lab.local")
            self.assertEqual(mock_sync_add.call_args_list[0].kwargs["record_type"], "A")
            self.assertEqual(mock_sync_add.call_args_list[1].kwargs["zone"], "0.200.10.in-addr.arpa")
            self.assertEqual(mock_sync_add.call_args_list[1].kwargs["name"], "21")
            self.assertEqual(mock_sync_add.call_args_list[1].kwargs["record_type"], "PTR")
            self.assertEqual(mock_sync_add.call_args_list[1].kwargs["value"], "esxi-01.lab.local.")


class TestUniFiClient(unittest.TestCase):
    def test_v1_integration_api_discovers_devices_and_ports(self) -> None:
        cfg = UniFiConfig(host="10.200.0.1", site="default", api_key="key-123", verify_ssl=False)

        def fake_get(url: str, headers=None, verify=False, timeout=5.0) -> MagicMock:
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            if url.endswith("/integration/v1/sites"):
                resp.json.return_value = {"data": [{"id": "site-uuid-1", "internalReference": "default", "name": "Default"}]}
            elif url.endswith("/sites/site-uuid-1/devices"):
                resp.json.return_value = {
                    "data": [
                        {
                            "id": "dev-1",
                            "name": "USW-Aggregation",
                            "model": "USW-Aggregation",
                            "macAddress": "dc:9f:db:aa:bb:cc",
                            "ipAddress": "10.200.0.10",
                            "state": "ONLINE",
                            "features": ["switching"],
                            "interfaces": {
                                "ports": [
                                    {"idx": 1, "name": "SFP+ 1", "state": "UP", "connector": "SFPPLUS", "speedMbps": 10000}
                                ]
                            },
                        }
                    ]
                }
            else:
                resp.json.return_value = {}
            return resp

        with UniFiClient(cfg) as client:
            with patch.object(client._session, "get", side_effect=fake_get):
                devices = client.collect_devices()

        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["name"], "USW-Aggregation")
        self.assertEqual(devices[0]["device_type"], "switch")
        self.assertEqual(devices[0]["ports"][0]["state"], "UP")
        self.assertEqual(devices[0]["ports"][0]["type"], "sfp")
        self.assertEqual(devices[0]["ports"][0]["speed"], "10000M")

    def test_collect_networks_v1_and_classic(self) -> None:
        cfg = UniFiConfig(host="10.200.0.1", site="default", api_key="key-123", verify_ssl=False)

        def fake_v1_get(url: str, headers=None, verify=False, timeout=5.0) -> MagicMock:
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            if url.endswith("/integration/v1/sites"):
                resp.json.return_value = {"data": [{"id": "site-1", "internalReference": "default"}]}
            elif url.endswith("/sites/site-1/networks"):
                resp.json.return_value = {
                    "data": [
                        {
                            "id": "net-40",
                            "name": "MGMT",
                            "vlanId": 40,
                            "enabled": True,
                            "ipv4Configuration": {
                                "hostIpAddress": "10.200.0.1",
                                "prefixLength": 24,
                                "dhcpConfiguration": {
                                    "startIpAddress": "10.200.0.100",
                                    "stopIpAddress": "10.200.0.200",
                                },
                            },
                        }
                    ]
                }
            else:
                resp.json.return_value = {"data": []}
            return resp

        with UniFiClient(cfg) as client:
            with patch.object(client._session, "get", side_effect=fake_v1_get):
                nets = client.collect_networks()

        self.assertEqual(len(nets), 1)
        self.assertEqual(nets[0]["vlan_id"], "40")
        self.assertEqual(nets[0]["cidr"], "10.200.0.0/24")
        self.assertEqual(nets[0]["gateway"], "10.200.0.1")
        self.assertEqual(nets[0]["dhcp_start"], "10.200.0.100")

        def fake_classic_get(url: str, headers=None, verify=False, timeout=5.0) -> MagicMock:
            resp = MagicMock()
            if "/integration/v1/" in url:
                resp.ok = False
                resp.status_code = 404
                resp.json.return_value = {}
            else:
                resp.ok = True
                resp.status_code = 200
                resp.json.return_value = {
                    "data": [
                        {
                            "_id": "classic-48",
                            "name": "VMOTION",
                            "vlan": 48,
                            "ip_subnet": "10.10.48.1/24",
                            "dhcpd_start": "10.10.48.50",
                            "dhcpd_stop": "10.10.48.150",
                            "enabled": True,
                        }
                    ]
                }
            return resp

        def fake_classic_post(url: str, json=None, headers=None, verify=False, timeout=5.0) -> MagicMock:
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            resp.json.return_value = {}
            return resp

        classic_cfg = UniFiConfig(
            host="10.200.0.1",
            site="default",
            username="admin",
            password="pw",
            api_key="",
            verify_ssl=False,
        )
        with UniFiClient(classic_cfg) as client:
            with patch.object(client._session, "post", side_effect=fake_classic_post), patch.object(
                client._session, "get", side_effect=fake_classic_get
            ):
                classic_nets = client.collect_networks()

        self.assertEqual(len(classic_nets), 1)
        self.assertEqual(classic_nets[0]["vlan_id"], "48")
        self.assertEqual(classic_nets[0]["cidr"], "10.10.48.0/24")
        self.assertEqual(classic_nets[0]["gateway"], "10.10.48.1")

    def test_create_and_delete_unifi_network_v1_and_classic_fallback(self) -> None:
        cfg = UniFiConfig(
            host="10.200.0.1",
            site="default",
            api_key="key-123",
            username="admin",
            password="pw",
            verify_ssl=False,
        )
        posted_bodies: list[tuple[str, dict]] = []

        def fake_get(url: str, headers=None, verify=False, timeout=5.0) -> MagicMock:
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            if url.endswith("/integration/v1/sites"):
                resp.json.return_value = {"data": [{"id": "site-1", "internalReference": "default"}]}
            elif url.endswith("/sites/site-1/networks"):
                resp.json.return_value = {"data": [{"id": "net-56", "name": "iscsi1vlan", "vlanId": 56}]}
            else:
                resp.json.return_value = {"data": []}
            return resp

        def fake_post(url: str, json=None, headers=None, verify=False, timeout=5.0) -> MagicMock:
            posted_bodies.append((url, json or {}))
            resp = MagicMock()
            if "/integration/v1/" in url:
                # Simulate v1 POST unsupported -> falls back to classic REST with CSRF
                resp.ok = False
                resp.status_code = 405
                resp.text = "Method Not Allowed"
                return resp
            resp.ok = True
            resp.status_code = 200
            resp.headers = {"X-CSRF-Token": "csrf-tok-1"}
            resp.content = b'{"meta":{"rc":"ok"}}'
            resp.json.return_value = {"meta": {"rc": "ok"}}
            return resp

        def fake_delete(url: str, headers=None, verify=False, timeout=5.0) -> MagicMock:
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            return resp

        with UniFiClient(cfg) as client:
            with patch.object(client._session, "get", side_effect=fake_get), patch.object(
                client._session, "post", side_effect=fake_post
            ), patch.object(client._session, "delete", side_effect=fake_delete) as mock_del:
                client.create_network(name="iscsi1vlan", vlan_id="56", cidr="10.200.56.0/21")
                classic_calls = [b for u, b in posted_bodies if "/rest/networkconf" in u]
                self.assertEqual(len(classic_calls), 1)
                self.assertEqual(classic_calls[0]["vlan"], 56)
                self.assertEqual(classic_calls[0]["ip_subnet"], "10.200.56.1/21")
                self.assertEqual(classic_calls[0]["purpose"], "corporate")

                res_del = client.delete_network(vlan_id="56")
                self.assertEqual(res_del["removed"], 1)
                mock_del.assert_called_once()

                with self.assertRaises(Exception):
                    client.delete_network(vlan_id="1")


class TestVlanMatrix(unittest.TestCase):
    def test_detects_deployed_missing_and_conflict_states(self) -> None:
        switches = [
            {
                "status": "ok",
                "switch": {"name": "SW-1", "host": "10.200.0.96", "rack": "Rack 1"},
                "bridges": [{"name": "bridge"}],
                "ports": [{"name": "ether1", "pvid": "1"}],
                "bridge_vlans": [{"vlan_ids": "40", "tagged": ["ether1"], "untagged": []}],
                "l3_vlans": [
                    {"vlan_id": "40", "name": "MGMT-VLAN", "address": "10.0.40.2/24"},
                    {"vlan_id": "104", "name": "VPC-VLAN", "address": "No IP assigned"},
                ],
            },
            {
                "status": "ok",
                "switch": {"name": "SW-2", "host": "10.200.0.97", "rack": "Rack 1"},
                "bridges": [{"name": "bridge"}],
                "ports": [{"name": "ether1", "pvid": "1"}],
                "bridge_vlans": [],
                "l3_vlans": [
                    {"vlan_id": "40", "name": "Management", "address": "No IP assigned"},
                    {"vlan_id": "105", "name": "VPC-VLAN", "address": "No IP assigned"},
                ],
            },
        ]
        catalog = [{"id": "200", "name": "Unused-VLAN"}]

        matrix = build_vlan_matrix(switches, catalog_vlans=catalog)
        by_id = {row["vlan_id"]: row for row in matrix["rows"]}

        # VLAN 1 is on both switches (PVID) with no conflict -> green / deployed
        self.assertEqual(by_id["1"]["status"], "deployed")
        self.assertEqual(by_id["1"]["deployed_count"], 2)

        # VLAN 40 has different names across SW-1 and SW-2 -> red / conflict
        self.assertEqual(by_id["40"]["status"], "conflict")
        self.assertEqual(by_id["40"]["cells"][0]["state"], "conflict")
        self.assertEqual(by_id["40"]["cells"][1]["state"], "conflict")

        # VLAN 104 and 105 share the same name 'VPC-VLAN' -> both red / conflict
        self.assertEqual(by_id["104"]["status"], "conflict")
        self.assertEqual(by_id["105"]["status"], "conflict")

        # VLAN 200 is only in catalog -> grey / missing
        self.assertEqual(by_id["200"]["status"], "missing")
        self.assertEqual(by_id["200"]["cells"][0]["state"], "missing")
        self.assertEqual(by_id["200"]["cells"][1]["state"], "missing")

    def test_catalog_helpers_save_and_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            inv_path = Path(tmp) / "inventory.json"
            inv_path.write_text(json.dumps({"mikrotik": {"switches": []}}), encoding="utf-8")
            updated = save_catalog_vlan(inv_path, "40", "MGMT-VLAN")
            self.assertEqual(updated["vlans"], [{"id": "40", "name": "MGMT-VLAN", "cidr": ""}])
            synced = save_catalog_vlan(inv_path, "40", "MGMT-VLAN", cidr="10.200.0.0/24", sync_ipam=True)
            self.assertEqual(synced["vlans"], [{"id": "40", "name": "MGMT-VLAN", "cidr": "10.200.0.0/24"}])
            self.assertEqual(load_ipam_state(synced)["blocks"][0]["cidr"], "10.200.0.0/24")
            cleared = delete_catalog_vlan(inv_path, "40")
            self.assertEqual(cleared["vlans"], [])

    def test_vlan_matrix_includes_live_unifi_deployed_and_missing_vlans(self) -> None:
        switches = [
            {
                "status": "ok",
                "switch": {"name": "SW-1", "host": "10.200.0.96", "rack": "Front"},
                "bridges": [{"name": "bridge"}],
                "ports": [{"name": "ether1", "pvid": "1"}],
                "bridge_vlans": [],
                "l3_vlans": [
                    {"vlan_id": "40", "name": "MGMT-VLAN", "address": "No IP assigned"},
                    {"vlan_id": "56", "name": "iscsi1vlan", "address": "No IP assigned"},
                ],
            }
        ]
        unifi_nets = [
            {"id": "u-40", "name": "MGMT", "vlan_id": "40", "cidr": "10.200.40.0/21"},
            {"id": "u-99", "name": "UniFi-Guest", "vlan_id": "99", "cidr": "10.200.99.0/24"},
        ]
        matrix = build_vlan_matrix(
            switches,
            integrations={"unifi": {"enabled": True}, "vmware_vcf": {"enabled": False}},
            unifi_networks=unifi_nets,
            unifi_online=True,
        )
        sys_by_name = {s["name"]: s for s in matrix["systems"]}
        self.assertEqual(sys_by_name["UniFi"]["kind"], "unifi")
        self.assertTrue(sys_by_name["UniFi"]["online"])
        self.assertEqual(sys_by_name["VMware VCF 9.x"]["kind"], "planned")

        by_id = {r["vlan_id"]: r for r in matrix["rows"]}
        # VLAN 40 is on both SW-1 and UniFi
        unifi_cell_40 = [c for c in by_id["40"]["cells"] if c["system"] == "UniFi"][0]
        self.assertEqual(unifi_cell_40["state"], "deployed")
        self.assertIn("10.200.40.0/21", unifi_cell_40["detail"])
        self.assertFalse(by_id["40"]["missing_on_unifi"])

        # VLAN 56 is on SW-1 but missing from UniFi
        unifi_cell_56 = [c for c in by_id["56"]["cells"] if c["system"] == "UniFi"][0]
        self.assertEqual(unifi_cell_56["state"], "missing")
        self.assertEqual(unifi_cell_56["detail"], "Not in UniFi")
        self.assertTrue(by_id["56"]["missing_on_unifi"])

        # VLAN 99 exists only on UniFi -> appears in matrix and shows missing on SW-1
        self.assertIn("99", by_id)
        sw1_cell_99 = [c for c in by_id["99"]["cells"] if c["system"] == "SW-1"][0]
        self.assertEqual(sw1_cell_99["state"], "missing")
        self.assertEqual(matrix["counts"]["missing_unifi"], 2)  # VLAN 1 and VLAN 56
        self.assertEqual(matrix["counts"]["incomplete"], 3)  # VLAN 1, 56 (missing UniFi), 99 (missing SW-1)


class TestMikroTikClient(unittest.TestCase):
    def test_collect_state_and_format_report(self) -> None:
        target = SwitchTarget(
            name="crs326-1",
            host="192.168.88.1",
            role="core",
            username="admin",
            password="pw",
        )
        canned = {
            "interface/bridge": [
                {"name": "bridge", "vlan-filtering": "true", "protocol-mode": "rstp"}
            ],
            "interface": [
                {"name": "ether1", "type": "ether", "running": "true", "disabled": "false"},
                {"name": "ether2", "type": "ether", "running": "false", "disabled": "true"},
                {"name": "vlan10", "type": "vlan", "running": "true", "disabled": "false"},
            ],
            "interface/bonding": [],
            "interface/bridge/port": [
                {"interface": "ether1", "pvid": "1", "frame-types": "admit-only-vlan-tagged"},
                {"interface": "ether2", "pvid": "10", "frame-types": "admit-only-untagged-and-priority-tagged"},
            ],
            "interface/bridge/vlan": [
                {"vlan-ids": "10,20-21", "tagged": "ether1", "untagged": "ether2"}
            ],
            "interface/vlan": [{"name": "vlan10", "vlan-id": "10"}],
            "ip/address": [{"interface": "vlan10", "address": "192.168.10.2/24"}],
            "routing/bgp/instance": [
                {"name": "as65000", "as": "65000", "router-id": "192.168.88.1"}
            ],
            "routing/bgp/connection": [
                {
                    ".id": "*1",
                    "name": "bgp-nsx",
                    "instance": "as65000",
                    "remote.address": "10.92.0.1",
                    "remote.as": "65001",
                    "local.role": "ebgp",
                }
            ],
            "routing/bgp/session": [
                {
                    ".id": "*2",
                    "name": "bgp-nsx-1",
                    "established": True,
                    "remote": {"address": "10.92.0.1", "as": 65001, "id": "10.92.0.1"},
                }
            ],
            "ip/dns": {"servers": "10.200.0.1", "allow-remote-requests": "false"},
            "ip/dhcp-relay": [
                {".id": "*3", "name": "vlan10-relay", "interface": "vlan10", "dhcp-server": "10.200.0.1"}
            ],
            "system/ntp/client": {"enabled": "true", "mode": "unicast", "servers": "10.200.0.1"},
            "system/clock": {"time": "12:00:00", "date": "2026-12-13", "time-zone-name": "America/Chicago"},
        }

        def fake_get(url: str, timeout: float) -> MagicMock:
            endpoint = url.split("/rest/", 1)[1]
            resp = MagicMock()
            resp.raise_for_status.return_value = None
            resp.json.return_value = canned[endpoint]
            return resp

        with MikroTikClient(target) as client:
            with patch.object(client._session, "get", side_effect=fake_get):
                state = client.collect_state()

        self.assertEqual(state["ports"][0]["state"], "UP")
        self.assertEqual(state["ports"][0]["tagged"], ["10", "20", "21"])
        self.assertEqual(state["ports"][1]["state"], "DISABLED")
        self.assertEqual(state["ports"][1]["untagged"], ["10", "20", "21"])

        report = format_switch_report(state)
        self.assertIn("Switch: crs326-1 (192.168.88.1) [core]", report)
        self.assertIn("ether1", report)
        self.assertIn("10,20,21", report)
        self.assertIn("192.168.10.2/24", report)

    def test_write_methods_use_expected_routeros_rest_verbs(self) -> None:
        target = SwitchTarget(
            name="crs326-1",
            host="192.168.88.1",
            username="admin",
            password="pw",
        )
        calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, url: str, json=None, timeout: float = 5.0) -> MagicMock:
            endpoint = url.split("/rest/", 1)[1]
            calls.append((method, endpoint, json))
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            resp.content = b"{}"
            resp.json.return_value = {}
            return resp

        with MikroTikClient(target) as client:
            with patch.object(client._session, "request", side_effect=fake_request):
                with patch.object(
                    client,
                    "get_endpoint",
                    return_value=[{".id": "*5", "interface": "ether1", "bridge": "bridge"}],
                ):
                    client.configure_port(
                        interface="ether1",
                        bridge="bridge",
                        pvid="40",
                        frame_types="admit-only-untagged-and-priority-tagged",
                        ingress_filtering=True,
                    )
                    client.save_bridge_vlan(
                        bridge="bridge",
                        vlan_ids="40",
                        tagged=["sfp-sfpplus1"],
                        untagged=["ether1"],
                    )
                    client.save_bond(
                        name="lag-nas",
                        mode="802.3ad",
                        slaves=["ether1", "ether2"],
                        lacp_rate="1sec",
                        transmit_hash_policy="layer-2-and-3",
                        add_to_bridge="bridge",
                    )
                    client.configure_bridge(
                        bridge_id="*0",
                        vlan_filtering=True,
                        protocol_mode="rstp",
                    )

        self.assertEqual(calls[0][0], "PATCH")
        self.assertEqual(calls[0][1], "interface/bridge/port/*5")
        self.assertEqual(calls[0][2]["pvid"], "40")

        self.assertEqual(calls[1][0], "PUT")
        self.assertEqual(calls[1][1], "interface/bridge/vlan")
        self.assertEqual(calls[1][2]["tagged"], "sfp-sfpplus1")

        # save_bond removes slave port from bridge before PUTting bond, then adds bond to bridge
        self.assertEqual(calls[2], ("DELETE", "interface/bridge/port/*5", None))
        self.assertEqual(calls[3][0], "PUT")
        self.assertEqual(calls[3][1], "interface/bonding")
        self.assertEqual(calls[3][2]["mode"], "802.3ad")
        self.assertEqual(calls[4], ("PUT", "interface/bridge/port", {"bridge": "bridge", "interface": "lag-nas"}))

        self.assertEqual(calls[5], ("PATCH", "interface/bridge/*0", {"vlan-filtering": "yes", "protocol-mode": "rstp"}))

    def test_unconfigure_vlan_removes_pvid_bridge_vlan_and_l3_iface(self) -> None:
        target = SwitchTarget(name="crs326-1", host="192.168.88.1", username="admin", password="pw")
        calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, url: str, json=None, timeout: float = 5.0) -> MagicMock:
            endpoint = url.split("/rest/", 1)[1]
            calls.append((method, endpoint, json))
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 204
            resp.content = b""
            return resp

        def fake_get(endpoint: str) -> list[dict]:
            if endpoint == "interface/bridge/port":
                return [{".id": "*2", "interface": "ether1", "pvid": "40"}]
            if endpoint == "interface/bridge/vlan":
                return [
                    {".id": "*10", "vlan-ids": "40", "dynamic": "false"},
                    {".id": "*11", "vlan-ids": "40,48", "dynamic": "false"},
                ]
            if endpoint == "interface/vlan":
                return [{".id": "*20", "vlan-id": "40", "name": "MGMT-VLAN"}]
            return []

        with MikroTikClient(target) as client:
            with (
                patch.object(client._session, "request", side_effect=fake_request),
                patch.object(client, "get_endpoint", side_effect=fake_get),
            ):
                outcome = client.unconfigure_vlan("40")

        self.assertEqual(outcome["removed"], 4)
        self.assertEqual(calls[0], ("PATCH", "interface/bridge/port/*2", {"pvid": "1"}))
        self.assertEqual(calls[1], ("DELETE", "interface/bridge/vlan/*10", None))
        self.assertEqual(calls[2], ("PATCH", "interface/bridge/vlan/*11", {"vlan-ids": "48"}))
        self.assertEqual(calls[3], ("DELETE", "interface/vlan/*20", None))

    def test_configure_interface_mtu_and_hw_limit(self) -> None:
        target = SwitchTarget(name="crs312-1", host="10.200.0.96", username="admin", password="pw")
        calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, url: str, json=None, timeout: float = 5.0) -> MagicMock:
            endpoint = url.split("/rest/", 1)[1]
            calls.append((method, endpoint, json))
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            resp.content = b"{}"
            resp.json.return_value = {}
            return resp

        ethernets = [
            {".id": "*1", "name": "ether1", "max-l2mtu": "10218"},
            {".id": "*9", "name": "ether9", "max-l2mtu": "2028"},
        ]

        with MikroTikClient(target) as client:
            with (
                patch.object(client._session, "request", side_effect=fake_request),
                patch.object(client, "get_endpoint", return_value=ethernets),
            ):
                client.configure_interface_mtu("ether1", mtu="9000", l2mtu="9018")
                with self.assertRaises(MikroTikApiError):
                    client.configure_interface_mtu("ether9", l2mtu="9018")

        self.assertEqual(
            calls[0],
            ("PATCH", "interface/ethernet/*1", {"mtu": "9000", "l2mtu": "9018"}),
        )

    def test_bgp_dns_dhcp_relay_and_ntp_methods(self) -> None:
        target = SwitchTarget(name="crs326-1", host="10.200.0.98", username="admin", password="pw")
        calls: list[tuple[str, str, dict | None]] = []

        def fake_request(method: str, url: str, json=None, timeout: float = 5.0) -> MagicMock:
            endpoint = url.split("/rest/", 1)[1]
            calls.append((method, endpoint, json))
            resp = MagicMock()
            resp.ok = True
            resp.status_code = 200
            resp.content = b"{}"
            resp.json.return_value = {}
            return resp

        with MikroTikClient(target) as client:
            with (
                patch.object(client._session, "request", side_effect=fake_request),
                patch.object(client, "get_endpoint", return_value=[]),
            ):
                client.save_bgp_connection(
                    name="bgp-nsx",
                    local_as="65000",
                    remote_address="10.92.0.1",
                    remote_as="65001",
                    local_role="ebgp",
                    router_id="10.200.0.98",
                )
                client.clear_bgp_sessions("*1")
                client.configure_dns(servers=["10.200.0.1", "1.1.1.1"], allow_remote_requests=True)
                client.save_dhcp_relay(
                    name="vlan40-relay",
                    interface="MGMT-VLAN",
                    dhcp_server="10.200.0.1",
                    local_address="10.40.0.2",
                )
                client.configure_ntp(enabled=True, servers="0.pool.ntp.org,1.pool.ntp.org", mode="unicast")

        self.assertEqual(calls[0], ("PUT", "routing/bgp/instance", {"name": "as65000", "as": "65000", "router-id": "10.200.0.98"}))
        self.assertEqual(calls[1][0], "PUT")
        self.assertEqual(calls[1][1], "routing/bgp/connection")
        self.assertEqual(calls[1][2]["instance"], "as65000")
        self.assertEqual(calls[1][2]["remote.address"], "10.92.0.1")
        self.assertNotIn("router-id", calls[1][2])
        self.assertNotIn("address-families", calls[1][2])
        self.assertEqual(calls[2], ("POST", "routing/bgp/session/clear", {".id": "*1"}))
        self.assertEqual(calls[3], ("POST", "ip/dns/set", {"servers": "10.200.0.1,1.1.1.1", "allow-remote-requests": "yes"}))
        self.assertEqual(calls[4][0], "PUT")
        self.assertEqual(calls[4][1], "ip/dhcp-relay")
        self.assertEqual(calls[5], ("POST", "system/ntp/client/set", {"enabled": "yes", "mode": "unicast", "servers": "0.pool.ntp.org,1.pool.ntp.org"}))

    def test_invalid_pvid_raises_api_error(self) -> None:
        target = SwitchTarget(name="sw1", host="192.168.88.1", username="admin", password="pw")
        with MikroTikClient(target) as client:
            with patch.object(client, "get_endpoint", return_value=[]):
                with self.assertRaises(MikroTikApiError):
                    client.configure_port(interface="ether1", bridge="bridge", pvid="5000")

    def test_collect_state_reads_negotiated_port_speeds(self) -> None:
        target = SwitchTarget(name="crs326-1", host="10.200.0.98", username="admin", password="pw")
        canned = {
            "interface/bridge": [{"name": "bridge"}],
            "interface": [
                {"name": "ether1", "type": "ether", "running": "true", "disabled": "false"},
                {"name": "ether2", "type": "ether", "running": "true", "disabled": "false"},
                {"name": "sfp-sfpplus1", "type": "ether", "running": "true", "disabled": "false"},
                {"name": "qsfpplus1-1", "type": "ether", "running": "true", "disabled": "false"},
                {"name": "sfp-sfpplus2", "type": "ether", "running": "false", "disabled": "false"},
            ],
            "interface/bonding": [],
            "interface/bridge/port": [],
            "interface/bridge/vlan": [],
            "interface/vlan": [],
            "ip/address": [],
        }
        monitor_reply = [
            {"name": "ether1", "rate": "100Mbps", "status": "link-ok"},
            {"name": "ether2", "rate": "1Gbps", "status": "link-ok"},
            {"name": "sfp-sfpplus1", "rate": "10Gbps", "status": "link-ok"},
            {"name": "qsfpplus1-1", "rate": "40Gbps", "status": "link-ok"},
        ]

        with MikroTikClient(target) as client:
            with (
                patch.object(client, "get_endpoint", side_effect=lambda ep: canned.get(ep, [])),
                patch.object(client, "_request", return_value=monitor_reply) as mock_req,
            ):
                state = client.collect_state()

        mock_req.assert_called_once()
        self.assertEqual(mock_req.call_args[0][0], "POST")
        self.assertEqual(mock_req.call_args[0][1], "interface/ethernet/monitor")
        speed_by_port = {p["name"]: p["speed"] for p in state["ports"]}
        self.assertEqual(speed_by_port["ether1"], "100Mbps")
        self.assertEqual(speed_by_port["ether2"], "1Gbps")
        self.assertEqual(speed_by_port["sfp-sfpplus1"], "10Gbps")
        self.assertEqual(speed_by_port["qsfpplus1-1"], "40Gbps")
        self.assertEqual(speed_by_port["sfp-sfpplus2"], "")


class TestDnsServerClient(unittest.TestCase):
    def test_active_directory_uses_pypsrp_cross_platform_for_ip_and_fqdn(self) -> None:
        cfg_ip = DnsServerConfig(
            host="10.200.0.15",
            provider="active_directory",
            username="LAB\\dnsadmin",
            password="SecretPassword!",
            use_https=False,
        )
        fake_streams = MagicMock()
        fake_streams.error = []
        fake_instance = MagicMock()
        fake_instance.execute_ps.return_value = (
            json.dumps(
                [{"ZoneName": "lab.local", "ZoneType": "Primary", "IsReverseLookupZone": False, "IsDsIntegrated": True}]
            ),
            fake_streams,
            False,
        )

        with (
            patch("providers.dns_server.PyPSRPClient", return_value=fake_instance) as mock_psrp,
            DnsServerClient(cfg_ip) as client,
        ):
            zones = client.list_zones()
            self.assertEqual(zones[0]["name"], "lab.local")
            self.assertTrue(zones[0]["ds_integrated"])
            self.assertEqual(mock_psrp.call_args.args[0], "10.200.0.15")
            self.assertEqual(mock_psrp.call_args.kwargs["auth"], "ntlm")
            self.assertEqual(mock_psrp.call_args.kwargs["port"], 5985)
            self.assertFalse(mock_psrp.call_args.kwargs["ssl"])

            client.add_record("lab.local", "esxi-01", "A", "10.200.0.21", ttl=1800, create_ptr=True)
            passed_env = fake_instance.execute_ps.call_args.kwargs["environment"]
            self.assertEqual(passed_env["NM_DNS_ZONE"], "lab.local")
            self.assertEqual(passed_env["NM_DNS_NAME"], "esxi-01")
            self.assertEqual(passed_env["NM_DNS_VALUE"], "10.200.0.21")
            self.assertEqual(passed_env["NM_DNS_PTR"], "1")

            with self.assertRaises(DnsApiError):
                client.add_record("lab.local", "bad;whoami", "A", "10.200.0.10")

        cfg_fqdn = DnsServerConfig(
            host="dc01.lab.local",
            provider="active_directory",
            username="LAB\\dnsadmin",
            password="SecretPassword!",
            use_https=True,
        )
        with (
            patch("providers.dns_server.PyPSRPClient", return_value=fake_instance) as mock_psrp_fqdn,
            DnsServerClient(cfg_fqdn) as client_fqdn,
        ):
            client_fqdn.list_zones()
            self.assertEqual(mock_psrp_fqdn.call_args.kwargs["auth"], "negotiate")
            self.assertEqual(mock_psrp_fqdn.call_args.kwargs["port"], 5986)
            self.assertTrue(mock_psrp_fqdn.call_args.kwargs["ssl"])

    def test_active_directory_windows_powershell_fallback_when_pypsrp_missing(self) -> None:
        cfg = DnsServerConfig(
            host="dc01.lab.local",
            provider="active_directory",
            username="LAB\\dnsadmin",
            password="SecretPassword!",
        )
        proc_ok = MagicMock()
        proc_ok.returncode = 0
        proc_ok.stdout = json.dumps(
            [{"ZoneName": "lab.local", "ZoneType": "Primary", "IsReverseLookupZone": False, "IsDsIntegrated": True}]
        )
        proc_ok.stderr = ""

        with (
            patch("providers.dns_server.PyPSRPClient", None),
            patch("providers.dns_server.shutil.which", return_value="powershell.exe"),
            patch("providers.dns_server.subprocess.run", return_value=proc_ok) as mock_run,
            DnsServerClient(cfg) as client,
        ):
            zones = client.list_zones()
            self.assertEqual(zones[0]["name"], "lab.local")
            run_env = mock_run.call_args.kwargs["env"]
            self.assertEqual(run_env["NM_DNS_HOST"], "dc01.lab.local")
            self.assertEqual(run_env["NM_DNS_USER"], "LAB\\dnsadmin")
            self.assertEqual(run_env["NM_DNS_PASS"], "SecretPassword!")
            cmd_args = " ".join(mock_run.call_args.args[0])
            self.assertNotIn("SecretPassword!", cmd_args)

    def test_powerdns_and_technitium_providers_work_with_generic_user_pass(self) -> None:
        pdns_cfg = DnsServerConfig(
            host="10.200.0.50",
            provider="powerdns",
            port=8081,
            username="dnsadmin",
            password="pw",
            api_key="pdns-key",
        )
        with DnsServerClient(pdns_cfg) as client:
            zones_resp = MagicMock(ok=True, status_code=200)
            zones_resp.json.return_value = [{"name": "lab.local.", "kind": "Native"}]
            recs_resp = MagicMock(ok=True, status_code=200)
            recs_resp.json.return_value = {
                "rrsets": [
                    {"name": "host1.lab.local.", "type": "A", "ttl": 300, "records": [{"content": "10.200.0.31"}]}
                ]
            }
            patch_resp = MagicMock(ok=True, status_code=204)

            with (
                patch.object(client._session, "get", side_effect=[zones_resp, recs_resp, recs_resp]),
                patch.object(client._session, "patch", return_value=patch_resp) as mock_patch,
            ):
                zones = client.list_zones()
                recs = client.list_records("lab.local")
                client.add_record("lab.local", "host2", "A", "10.200.0.32", ttl=300)

            self.assertEqual(zones[0]["name"], "lab.local")
            self.assertEqual(
                recs,
                [{"name": "host1", "type": "A", "ttl": 300, "value": "10.200.0.31", "protected": False, "protection_reason": ""}],
            )
            self.assertEqual(mock_patch.call_args.kwargs["auth"], ("dnsadmin", "pw"))

        tech_cfg = DnsServerConfig(
            host="10.200.0.51",
            provider="technitium",
            username="dnsadmin",
            password="pw",
        )
        with DnsServerClient(tech_cfg) as client:
            login_resp = MagicMock(ok=True, status_code=200)
            login_resp.json.return_value = {"status": "ok", "token": "tech-tok"}
            zones_resp = MagicMock(ok=True, status_code=200)
            zones_resp.json.return_value = {"status": "ok", "response": {"zones": [{"name": "lab.local", "type": "Primary"}]}}
            add_resp = MagicMock(ok=True, status_code=200)
            add_resp.json.return_value = {"status": "ok", "response": {}}

            with (
                patch.object(client._session, "post", return_value=login_resp) as mock_post,
                patch.object(client._session, "get", side_effect=[zones_resp, add_resp]),
            ):
                zones = client.list_zones()
                client.add_record("lab.local", "host3", "A", "10.200.0.33")

            self.assertEqual(zones[0]["name"], "lab.local")
            self.assertEqual(mock_post.call_args.kwargs["data"], {"user": "dnsadmin", "pass": "pw"})

    def test_mx_srv_ns_edit_record_and_create_zone(self) -> None:
        cfg = DnsServerConfig(
            host="10.200.0.15",
            provider="active_directory",
            username="LAB\\dnsadmin",
            password="SecretPassword!",
        )
        fake_streams = MagicMock()
        fake_streams.error = []
        fake_instance = MagicMock()
        fake_instance.execute_ps.return_value = ('{"ok":true}', fake_streams, False)

        with (
            patch("providers.dns_server.PyPSRPClient", return_value=fake_instance),
            DnsServerClient(cfg) as client,
        ):
            client.add_record("lab.local", "@", "MX", "10 mail.lab.local.")
            mx_env = fake_instance.execute_ps.call_args.kwargs["environment"]
            self.assertEqual(mx_env["NM_DNS_PREF"], "10")
            self.assertEqual(mx_env["NM_DNS_MX"], "mail.lab.local.")

            client.add_record("lab.local", "_sip._tcp", "SRV", "0 100 5060 pbx.lab.local.")
            srv_env = fake_instance.execute_ps.call_args.kwargs["environment"]
            self.assertEqual(srv_env["NM_DNS_PORT"], "5060")
            self.assertEqual(srv_env["NM_DNS_SRV_TARGET"], "pbx.lab.local.")

            client.create_zone(network_id="10.200.0.0/24")
            self.assertEqual(fake_instance.execute_ps.call_args.kwargs["environment"]["NM_DNS_NET"], "10.200.0.0/24")

            client.edit_record("lab.local", "old", "CNAME", "a.lab.local.", "old", "CNAME", "b.lab.local.", ttl=900)
            self.assertEqual(fake_instance.execute_ps.call_args.kwargs["environment"]["NM_DNS_VALUE"], "b.lab.local.")

    def test_protected_ad_and_linux_dns_records_are_locked(self) -> None:
        # 1. Active Directory protection rules
        ad_cfg = DnsServerConfig(
            host="10.200.0.15",
            provider="active_directory",
            username="LAB\\dnsadmin",
            password="SecretPassword!",
        )
        ad_canned = [
            {"name": "@", "type": "SOA", "ttl": 3600, "value": "dc01.lab.local."},
            {"name": "@", "type": "NS", "ttl": 3600, "value": "dc01.lab.local."},
            {"name": "@", "type": "A", "ttl": 600, "value": "10.200.0.15"},
            {"name": "dc01", "type": "A", "ttl": 1200, "value": "10.200.0.15"},
            {"name": "_ldap._tcp.dc._msdcs", "type": "SRV", "ttl": 600, "value": "0 100 389 dc01.lab.local."},
            {"name": "_kerberos._tcp", "type": "SRV", "ttl": 600, "value": "0 100 88 dc01.lab.local."},
            {"name": "DomainDnsZones", "type": "A", "ttl": 600, "value": "10.200.0.15"},
            {"name": "esxi-01", "type": "A", "ttl": 3600, "value": "10.200.0.21"},
        ]
        fake_streams = MagicMock()
        fake_streams.error = []
        fake_instance = MagicMock()
        fake_instance.execute_ps.return_value = (json.dumps(ad_canned), fake_streams, False)

        with (
            patch("providers.dns_server.PyPSRPClient", return_value=fake_instance),
            DnsServerClient(ad_cfg) as client,
        ):
            recs = client.list_records("lab.local")
            by_key = {(r["name"], r["type"]): r for r in recs}
            self.assertTrue(by_key[("@", "SOA")]["protected"])
            self.assertTrue(by_key[("@", "NS")]["protected"])
            self.assertTrue(by_key[("@", "A")]["protected"])
            self.assertTrue(by_key[("dc01", "A")]["protected"])  # NS glue host record
            self.assertTrue(by_key[("_ldap._tcp.dc._msdcs", "SRV")]["protected"])
            self.assertTrue(by_key[("_kerberos._tcp", "SRV")]["protected"])
            self.assertTrue(by_key[("DomainDnsZones", "A")]["protected"])
            self.assertFalse(by_key[("esxi-01", "A")]["protected"])

            # Attempting to delete or edit protected AD records fails BEFORE contacting DC
            fake_instance.execute_ps.reset_mock()
            with self.assertRaises(DnsApiError):
                client.delete_record("lab.local", "@", "NS", "dc01.lab.local.")
            with self.assertRaises(DnsApiError):
                client.delete_record("lab.local", "@", "A", "10.200.0.15")
            with self.assertRaises(DnsApiError):
                client.delete_record("lab.local", "_ldap._tcp.dc._msdcs", "SRV", "0 100 389 dc01.lab.local.")
            with self.assertRaises(DnsApiError):
                client.edit_record("lab.local", "DomainDnsZones", "A", "10.200.0.15", "DomainDnsZones", "A", "10.200.0.99")
            with self.assertRaises(DnsApiError):
                client.delete_record("_msdcs.lab.local", "gc", "A", "10.200.0.15")
            fake_instance.execute_ps.assert_not_called()

        # 2. Linux / Unix DNS (PowerDNS / BIND / Technitium / FreeIPA / Samba AD) protection rules
        self.assertIsNotNone(classify_dns_protection("lab.local", "@", "SOA", "ns1.lab.local.", provider="powerdns"))
        self.assertIsNotNone(classify_dns_protection("lab.local", "@", "NS", "ns1.lab.local.", provider="bind_rfc2136"))
        self.assertIsNotNone(classify_dns_protection("lab.local", "@", "DNSKEY", "257 3 13 abc", provider="powerdns"))
        self.assertIsNotNone(classify_dns_protection("lab.local", "ipa-ca", "A", "10.200.0.40", provider="bind_rfc2136"))
        self.assertIsNotNone(classify_dns_protection("lab.local", "_kerberos._tcp", "SRV", "0 100 88 kdc.lab.local.", provider="technitium"))
        self.assertIsNotNone(classify_dns_protection("lab.local", "ns1", "A", "10.200.0.50", provider="powerdns", dns_host="ns1.lab.local"))
        # Normal Linux A record is NOT protected
        self.assertIsNone(classify_dns_protection("lab.local", "app01", "A", "10.200.0.60", provider="powerdns", dns_host="ns1.lab.local"))


class TestIpamAndReverseDns(unittest.TestCase):
    def test_reverse_zone_and_ipam_validation_and_next_free_ip(self) -> None:
        self.assertEqual(compute_reverse_zone_for_cidr("10.200.0.0/24"), "0.200.10.in-addr.arpa")
        self.assertEqual(compute_reverse_zone_for_cidr("10.200.0.0/16"), "200.10.in-addr.arpa")
        self.assertEqual(cidr_from_reverse_zone("40.200.10.in-addr.arpa"), "10.200.40.0/24")
        self.assertEqual(cidr_from_reverse_zone("200.10.in-addr.arpa"), "10.200.0.0/16")
        self.assertEqual(cidr_from_reverse_zone("8.b.d.0.1.0.0.2.ip6.arpa"), "2001:db8::/32")
        self.assertEqual(compute_ptr_for_ip("10.200.0.21", "0.200.10.in-addr.arpa"), ("0.200.10.in-addr.arpa", "21"))
        self.assertEqual(compute_ptr_for_ip("10.200.0.21", "200.10.in-addr.arpa"), ("200.10.in-addr.arpa", "21.0"))

        with tempfile.TemporaryDirectory() as tmp:
            inv_path = Path(tmp) / "inventory.json"
            inv_path.write_text(json.dumps({"mikrotik": {"switches": []}}), encoding="utf-8")

            inv = save_ipam_block(
                inv_path,
                {"id": "blk-mgmt", "name": "MGMT", "cidr": "10.200.0.0/29", "gateway": "10.200.0.1", "dns_zone": "lab.local"},
            )
            with self.assertRaises(ConfigError):
                save_ipam_block(inv_path, {"name": "Overlap", "cidr": "10.200.0.0/28"})

            save_ipam_range(
                inv_path,
                {"block_id": "blk-mgmt", "name": "Pool", "start_ip": "10.200.0.2", "end_ip": "10.200.0.3"},
            )
            # .1 is gateway, .2-.3 are reserved in Pool -> next_free_ip must be .4
            state = load_ipam_state(load_inventory(inv_path))
            self.assertEqual(state["blocks"][0]["next_free_ip"], "10.200.0.4")

            save_ipam_reservation(inv_path, {"block_id": "blk-mgmt", "ip": "10.200.0.4", "hostname": "host4"})
            with self.assertRaises(ConfigError):
                save_ipam_reservation(inv_path, {"block_id": "blk-mgmt", "ip": "10.200.0.4", "hostname": "dup"})

            cleared = delete_ipam_block(inv_path, "blk-mgmt")
            self.assertEqual(load_ipam_state(cleared)["blocks"], [])
            self.assertEqual(load_ipam_state(cleared)["reservations"], [])

    def test_catalog_sync_unassociated_highlights_and_dns_unifi_reconciliation_apis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text(
                "DNS_USER=admin\nDNS_PASS=pw\nUNIFI_API_KEY=u-key\n",
                encoding="utf-8",
            )
            inv_path.write_text(
                json.dumps(
                    {
                        "mikrotik": {"switches": []},
                        "vlans": [{"id": "56", "name": "iscsi1vlan", "cidr": ""}],
                        "unifi": {
                            "enabled": True,
                            "host": "10.200.0.1",
                            "site": "default",
                            "api_key_env": "UNIFI_API_KEY",
                        },
                        "dns_server": {
                            "enabled": True,
                            "provider": "powerdns",
                            "host": "10.200.0.15",
                            "zone": "lab.local",
                            "api_key_env": "DNS_PASS",
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Sync discovered VLANs into inventory["vlans"] preserving cidr keypair
            inv = sync_discovered_vlans_to_catalog(
                inv_path,
                [{"vlan_id": "40", "name": "MGMT-VLAN", "cidr": ""}, {"vlan_id": "56", "name": "iscsi1vlan"}],
            )
            by_id = {v["id"]: v for v in inv["vlans"]}
            self.assertEqual(by_id["40"]["cidr"], "")

            # Create an IPAM block WITHOUT a VLAN and attach a range -> flagged unassociated
            save_ipam_block(inv_path, {"id": "blk-orphan", "name": "OrphanNet", "cidr": "192.168.50.0/24"})
            save_ipam_range(
                inv_path,
                {"block_id": "blk-orphan", "name": "Orphan-Pool", "start_ip": "192.168.50.10", "end_ip": "192.168.50.20"},
            )
            ipam_state = load_ipam_state(load_inventory(inv_path))
            self.assertEqual(ipam_state["unassociated_blocks_count"], 1)
            self.assertEqual(ipam_state["unassociated_ranges_count"], 1)
            self.assertTrue(ipam_state["block_reservations"][0]["unassociated"])
            self.assertEqual(len(ipam_state["vlans_missing_cidr"]), 2)

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)

            # Reconcile VLAN 40 with a /21 CIDR (10.200.0.0/21) -> updates inventory["vlans"] & creates IPAM block
            st_rec, raw_rec = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vlans/reconcile",
                body={
                    "vlan_id": "40",
                    "name": "MGMT-VLAN",
                    "cidr": "10.200.0.0/21",
                    "sync_ipam": True,
                    "gateway": "10.200.0.1",
                },
            )
            self.assertEqual(st_rec, 200)
            rec_payload = json.loads(raw_rec)
            rec_vlan_40 = [v for v in rec_payload["vlans"] if v["id"] == "40"][0]
            self.assertEqual(rec_vlan_40["cidr"], "10.200.0.0/21")
            self.assertTrue(any(b["cidr"] == "10.200.0.0/21" and b["vlan_id"] == "40" for b in rec_payload["ipam"]["blocks"]))

            # Mock DNS zones & records: check /24 reverse zone auto-matching /21 CIDR, RFC 6303 exclusions & populate-from-dns
            fake_dns = MagicMock()
            fake_dns.list_zones.return_value = [
                {"name": "lab.local", "type": "Primary", "is_reverse": False},
                {"name": "0.200.10.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "2.200.10.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "99.99.10.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "0.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "127.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "255.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "254.169.in-addr.arpa", "type": "Primary", "is_reverse": True},
                {"name": "8.b.d.0.1.0.0.2.ip6.arpa", "type": "Primary", "is_reverse": True},
                {"name": "10.in-addr.arpa", "type": "Primary", "is_reverse": True},
            ]

            queried_zones: list[str] = []

            def fake_list_records(zone_name: str):
                queried_zones.append(zone_name)
                if zone_name == "lab.local":
                    return [
                        {"name": "esxi-01", "type": "A", "value": "10.200.0.21", "ttl": 3600},
                        {"name": "outside", "type": "A", "value": "10.0.0.5", "ttl": 3600},
                    ]
                if zone_name == "0.200.10.in-addr.arpa":
                    return [{"name": "22", "type": "PTR", "value": "vc01.lab.local.", "ttl": 3600}]
                return []

            fake_dns.list_records.side_effect = fake_list_records

            with patch("gui.DnsServerClient") as mock_dns_cls:
                mock_dns_cls.return_value.__enter__.return_value = fake_dns
                st_z, raw_z = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/dns/zones")
                self.assertEqual(st_z, 200)
                zones_by_name = {z["name"]: z for z in json.loads(raw_z)["zones"]}
                # Both /24 reverse zones inside 10.200.0.0/21 auto-match via subnet containment
                self.assertTrue(zones_by_name["0.200.10.in-addr.arpa"]["has_cidr"])
                self.assertEqual(zones_by_name["0.200.10.in-addr.arpa"]["matched_cidr"], "10.200.0.0/21")
                self.assertFalse(zones_by_name["0.200.10.in-addr.arpa"]["ignored"])
                self.assertTrue(zones_by_name["2.200.10.in-addr.arpa"]["has_cidr"])
                self.assertEqual(zones_by_name["2.200.10.in-addr.arpa"]["matched_cidr"], "10.200.0.0/21")
                self.assertFalse(zones_by_name["99.99.10.in-addr.arpa"]["has_cidr"])
                self.assertFalse(zones_by_name["99.99.10.in-addr.arpa"]["ignored"])
                for rfc_zone in (
                    "0.in-addr.arpa",
                    "127.in-addr.arpa",
                    "255.in-addr.arpa",
                    "254.169.in-addr.arpa",
                    "8.b.d.0.1.0.0.2.ip6.arpa",
                    "10.in-addr.arpa",
                ):
                    self.assertTrue(zones_by_name[rfc_zone]["ignored"], msg=f"{rfc_zone} should be ignored")
                    self.assertTrue(zones_by_name[rfc_zone]["is_special_ignored"])

                st_pop, raw_pop = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/populate-from-dns",
                    body={},
                )
                self.assertEqual(st_pop, 200)
                pop_data = json.loads(raw_pop)
                self.assertEqual(pop_data["added_count"], 2)
                # Parent block dns_zone auto-filled from matched forward DNS records
                blk_40 = [b for b in pop_data["ipam"]["blocks"] if b["vlan_id"] == "40"][0]
                self.assertEqual(blk_40["dns_zone"], "lab.local")
                self.assertNotIn("0.in-addr.arpa", queried_zones)
                self.assertNotIn("127.in-addr.arpa", queried_zones)
                self.assertNotIn("255.in-addr.arpa", queried_zones)
                self.assertNotIn("10.in-addr.arpa", queried_zones)
                res_by_ip = {r["ip"]: r for r in pop_data["ipam"]["reservations"]}
                self.assertEqual(res_by_ip["10.200.0.21"]["hostname"], "esxi-01")
                self.assertEqual(res_by_ip["10.200.0.22"]["hostname"], "vc01")
                self.assertNotIn("10.0.0.5", res_by_ip)

                # Check live Forward DNS & Reverse PTR status for selected reservations
                esxi_id = res_by_ip["10.200.0.21"]["id"]
                vc_id = res_by_ip["10.200.0.22"]["id"]
                st_chk, raw_chk = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/check-dns",
                    body={"reservation_ids": [esxi_id, vc_id]},
                )
                self.assertEqual(st_chk, 200)
                chk_data = json.loads(raw_chk)
                self.assertEqual(chk_data["checked_count"], 2)
                # 10.200.0.21 has Forward A in lab.local, no PTR in 0.200.10.in-addr.arpa
                self.assertEqual(chk_data["results"][esxi_id]["forward_status"], "match")
                self.assertEqual(chk_data["results"][esxi_id]["reverse_status"], "missing")
                # 10.200.0.22 has PTR in 0.200.10.in-addr.arpa, no Forward A in lab.local
                self.assertEqual(chk_data["results"][vc_id]["forward_status"], "missing")
                self.assertEqual(chk_data["results"][vc_id]["reverse_status"], "match")

                # Custom ignore & un-ignore works for both custom zones and RFC 6303 zones
                st_ign, _ = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/ignored-zones",
                    body={"zone": "99.99.10.in-addr.arpa", "ignored": True},
                )
                self.assertEqual(st_ign, 200)
                st_z2, raw_z2 = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/dns/zones")
                self.assertEqual(st_z2, 200)
                z2_by_name = {z["name"]: z for z in json.loads(raw_z2)["zones"]}
                self.assertTrue(z2_by_name["99.99.10.in-addr.arpa"]["ignored"])
                self.assertFalse(z2_by_name["99.99.10.in-addr.arpa"]["is_special_ignored"])

                # Un-ignore an RFC 6303 zone (e.g. 10.in-addr.arpa)
                st_unign, _ = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/ignored-zones",
                    body={"zone": "10.in-addr.arpa", "ignored": False},
                )
                self.assertEqual(st_unign, 200)
                st_z3, raw_z3 = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/dns/zones")
                self.assertEqual(st_z3, 200)
                z3_by_name = {z["name"]: z for z in json.loads(raw_z3)["zones"]}
                self.assertFalse(z3_by_name["10.in-addr.arpa"]["ignored"])

                # Associate an ignored reverse zone and a forward zone with an existing IPAM block
                st_assoc_rev, raw_assoc_rev = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/block/associate-zone",
                    body={"block_id": "blk-orphan", "zone": "99.99.10.in-addr.arpa", "zone_type": "auto"},
                )
                self.assertEqual(st_assoc_rev, 200)
                orphan_blk = [b for b in json.loads(raw_assoc_rev)["ipam"]["blocks"] if b["id"] == "blk-orphan"][0]
                self.assertEqual(orphan_blk["reverse_zone"], "99.99.10.in-addr.arpa")

                st_assoc_fwd, raw_assoc_fwd = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/ipam/block/associate-zone",
                    body={"block_id": "blk-orphan", "zone": "lab.local", "zone_type": "auto"},
                )
                self.assertEqual(st_assoc_fwd, 200)
                orphan_blk2 = [b for b in json.loads(raw_assoc_fwd)["ipam"]["blocks"] if b["id"] == "blk-orphan"][0]
                self.assertEqual(orphan_blk2["dns_zone"], "lab.local")

                # Associating also automatically un-ignores 99.99.10.in-addr.arpa and links it to blk-orphan
                st_z4, raw_z4 = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/dns/zones")
                self.assertEqual(st_z4, 200)
                z4_by_name = {z["name"]: z for z in json.loads(raw_z4)["zones"]}
                self.assertFalse(z4_by_name["99.99.10.in-addr.arpa"]["ignored"])
                self.assertTrue(z4_by_name["99.99.10.in-addr.arpa"]["has_cidr"])
                self.assertEqual(z4_by_name["99.99.10.in-addr.arpa"]["matched_block_id"], "blk-orphan")

            # Discover UniFi networks & sync VLAN 48 + CIDR into catalog
            with patch("gui.UniFiClient") as mock_unifi_cls:
                mock_unifi_cls.return_value.__enter__.return_value.collect_networks.return_value = [
                    {
                        "id": "u-48",
                        "name": "VMOTION",
                        "vlan_id": "48",
                        "cidr": "10.10.48.0/24",
                        "gateway": "10.10.48.1",
                        "dhcp_start": "",
                        "dhcp_stop": "",
                        "enabled": True,
                    }
                ]
                st_u, raw_u = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/unifi/networks/discover",
                    body={},
                )
                self.assertEqual(st_u, 200)
                u_data = json.loads(raw_u)
                self.assertEqual(u_data["discovered_count"], 1)
                vlans_by_id = {v["id"]: v for v in u_data["vlans"]}
                self.assertEqual(vlans_by_id["48"]["name"], "VMOTION")
                self.assertEqual(vlans_by_id["48"]["cidr"], "10.10.48.0/24")

                # Create VLAN 56 on UniFi via /api/unifi/vlan & bulk deploy VLAN 40 to UniFi
                fake_uc = mock_unifi_cls.return_value.__enter__.return_value
                fake_uc.create_network.return_value = {"ok": True}
                fake_uc.delete_network.return_value = {"ok": True, "removed": 1}
                st_cu, _ = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/unifi/vlan",
                    body={"vlan_id": "56", "name": "iscsi1vlan", "cidr": "10.200.56.0/21", "purpose": "corporate"},
                )
                self.assertEqual(st_cu, 200)
                fake_uc.create_network.assert_called_once()

                st_bd, raw_bd = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vlans/deploy",
                    body={"switches": ["UniFi"], "vlans": [{"vlan_id": "40", "name": "MGMT-VLAN"}]},
                )
                self.assertEqual(st_bd, 200)
                self.assertEqual(json.loads(raw_bd)["results"][0]["switch"], "UniFi")
                self.assertEqual(json.loads(raw_bd)["results"][0]["created"], 1)

                st_du, _ = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/unifi/vlan/delete",
                    body={"vlan_id": "56"},
                )
                self.assertEqual(st_du, 200)
                fake_uc.delete_network.assert_called_once()

            # Activity & error log captures failed and successful endpoints and supports clear
            st_bad, _ = TestGuiServer._invoke_handler(handler_cls, "POST", "/api/ipam/block", body={"name": ""})
            self.assertEqual(st_bad, 400)
            st_logs, raw_logs = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/logs?level=error")
            self.assertEqual(st_logs, 200)
            logs_data = json.loads(raw_logs)
            self.assertGreaterEqual(logs_data["error_count"], 1)
            self.assertEqual(logs_data["events"][0]["level"], "error")
            self.assertIn("/api/ipam/block", logs_data["events"][0]["action"])

            st_clr, raw_clr = TestGuiServer._invoke_handler(handler_cls, "POST", "/api/logs/clear", body={})
            self.assertEqual(st_clr, 200)
            self.assertEqual(json.loads(raw_clr)["events"], [])

            st_dz, raw_dz = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/dns/default-zone",
                body={"zone": "example.local"},
            )
            self.assertEqual(st_dz, 200)
            self.assertEqual(json.loads(raw_dz)["default_zone"], "example.local")
            self.assertEqual(load_inventory(inv_path)["dns_server"]["zone"], "example.local")

            # VCF 9.1.x Management Domain Builder: default auto-link, import, modify, save, and reset
            st_vget, raw_vget = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/vcf/spec")
            self.assertEqual(st_vget, 200)
            vget_data = json.loads(raw_vget)
            self.assertIn("9.1.1.0", vget_data["versions"])
            self.assertEqual(vget_data["spec"]["workflowType"], "VCF")
            mgmt_net = [n for n in vget_data["spec"]["networkSpecs"] if n["networkType"] == "MANAGEMENT"][0]
            self.assertEqual(mgmt_net["vlanId"], 40)
            self.assertEqual(mgmt_net["subnet"], "10.200.0.0/21")

            imported_json = {
                "version": "9.1.1.0",
                "vcfInstanceName": "example-vcf-lab",
                "sddcId": "vcf-m01",
                "workflowType": "VCF",
                "dnsSpec": {"subdomain": "example.local", "nameservers": ["10.200.0.15"]},
                "ntpServers": ["10.200.0.15"],
                "hostSpecs": [{"hostname": "mgmt-esx01.example.local", "sslThumbprint": "AA:BB"}],
                "networkSpecs": [
                    {"networkType": "MANAGEMENT", "subnet": "10.200.40.0/21", "gateway": "10.200.40.1", "vlanId": 40}
                ],
                "vcenterSpec": {"vcenterHostname": "mgmt-vcenter01.example.local"},
                "nsxtSpec": {"vipFqdn": "mgmt-nsx-vip-01.example.local"},
                "customExtraField": "keep-me",
            }
            st_vimp, raw_vimp = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/import",
                body={"raw_json": json.dumps(imported_json)},
            )
            self.assertEqual(st_vimp, 200)
            vimp_data = json.loads(raw_vimp)
            self.assertEqual(vimp_data["spec"]["vcfInstanceName"], "example-vcf-lab")
            self.assertEqual(vimp_data["spec"]["customExtraField"], "keep-me")
            self.assertEqual(vimp_data["spec"]["hostSpecs"][0]["sslThumbprint"], "AA:BB")

            modified_spec = vimp_data["spec"]
            modified_spec["version"] = "9.1.2.0"
            st_vsave, raw_vsave = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec",
                body={"spec": modified_spec},
            )
            self.assertEqual(st_vsave, 200)
            self.assertEqual(json.loads(raw_vsave)["spec"]["version"], "9.1.2.0")
            self.assertEqual(load_inventory(inv_path)["vcf_management_domain"]["version"], "9.1.2.0")

            # VCF 9.1.x Workload Domain Builder endpoints
            st_wget, raw_wget = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/vcf/wld/spec")
            self.assertEqual(st_wget, 200)
            wget_data = json.loads(raw_wget)
            self.assertEqual(wget_data["spec"]["domainName"], "vcf-w01")

            st_wimp, raw_wimp = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/wld/spec/import",
                body={"raw_json": json.dumps({"domainName": "wkld-prod", "customWldKey": 42})},
            )
            self.assertEqual(st_wimp, 200)
            wimp_data = json.loads(raw_wimp)
            self.assertEqual(wimp_data["spec"]["domainName"], "wkld-prod")
            self.assertEqual(wimp_data["spec"]["customWldKey"], 42)

            # VCF 9.1.x Installer API config, test, validate, and deploy endpoints
            st_icfg, raw_icfg = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/installer/config",
                body={
                    "host": "10.200.40.10",
                    "sddc_manager_host": "10.200.40.50",
                    "installer_username": "admin@local",
                    "installer_password": "pw",
                    "verify_ssl": False,
                },
            )
            self.assertEqual(st_icfg, 200)
            self.assertEqual(json.loads(raw_icfg)["config"]["host"], "10.200.40.10")

            with patch("gui.VcfInstallerClient") as mock_vcf_cls:
                fake_vcf = mock_vcf_cls.return_value.__enter__.return_value
                fake_vcf.test_connection.return_value = {"ok": True, "host": "https://10.200.40.10", "token_acquired": True}
                fake_vcf.validate_management_domain.return_value = {"id": "val-123", "executionStatus": "IN_PROGRESS"}
                fake_vcf.deploy_workload_domain.return_value = {"id": "task-999", "status": "IN_PROGRESS"}

                st_it, raw_it = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/installer/test",
                    body={"target": "management"},
                )
                self.assertEqual(st_it, 200)
                self.assertTrue(json.loads(raw_it)["token_acquired"])

                st_iv, raw_iv = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/installer/validate",
                    body={"target": "management"},
                )
                self.assertEqual(st_iv, 200)
                self.assertEqual(json.loads(raw_iv)["validation"]["id"], "val-123")

                st_id, raw_id = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/installer/deploy",
                    body={"target": "workload"},
                )
                self.assertEqual(st_id, 200)
                self.assertEqual(json.loads(raw_id)["deployment"]["id"], "task-999")

                # Online Depot endpoints (status, activate, sync, bundles, download)
                fake_vcf.get_depot_settings.return_value = {
                    "ok": True,
                    "host": "https://10.200.40.10",
                    "installer_id": "VCF-INST-ABCD-1234",
                    "depot_settings": {"installerId": "VCF-INST-ABCD-1234"},
                    "sync_info": {"syncStatus": "SYNCED"},
                    "appliance_probe": {},
                }
                fake_vcf.activate_online_depot.return_value = {"ok": True, "request_payload_keys": ["vmwareAccount"], "result": {"status": "OK"}}
                fake_vcf.trigger_depot_sync.return_value = {"ok": True, "sync_result": {"status": "IN_PROGRESS"}}
                fake_vcf.list_depot_bundles.return_value = {
                    "ok": True,
                    "versions": ["9.1.2.0", "9.1.1.0"],
                    "bundles": [
                        {"id": "bnd-vc-912", "version": "9.1.2.0", "type": "INSTALL", "description": "vCenter 9.1.2.0", "download_status": "AVAILABLE", "size_mb": 12400}
                    ],
                    "raw_bundles_count": 1,
                }
                fake_vcf.download_bundle.return_value = {"id": "dl-1", "status": "IN_PROGRESS"}

                st_ds, raw_ds = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/vcf/depot/status")
                self.assertEqual(st_ds, 200)
                self.assertEqual(json.loads(raw_ds)["installer_id"], "VCF-INST-ABCD-1234")

                st_da, raw_da = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/depot/activate",
                    body={"auth_mode": "activation_code", "key_pattern": "ACT-KEY-999"},
                )
                self.assertEqual(st_da, 200)
                self.assertTrue(json.loads(raw_da)["ok"])

                st_dsy, raw_dsy = TestGuiServer._invoke_handler(handler_cls, "POST", "/api/vcf/depot/sync", body={})
                self.assertEqual(st_dsy, 200)
                self.assertTrue(json.loads(raw_dsy)["ok"])

                st_db, raw_db = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/vcf/depot/bundles")
                self.assertEqual(st_db, 200)
                self.assertEqual(json.loads(raw_db)["versions"], ["9.1.2.0", "9.1.1.0"])

                st_ddl, raw_ddl = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/depot/download",
                    body={"bundle_ids": ["bnd-vc-912"]},
                )
                self.assertEqual(st_ddl, 200)
                self.assertEqual(json.loads(raw_ddl)["requested"], 1)

                # SDDC Manager Workload Domain Prep endpoints (network pool, host commission, sync UUIDs/personality)
                fake_vcf.list_network_pools.return_value = {"elements": [{"id": "np-1", "name": "wld01-np01"}]}
                fake_vcf.create_network_pool.return_value = {"id": "np-2", "name": "wld01-np01"}
                fake_vcf.list_hosts.return_value = {
                    "elements": [{"id": "host-uuid-06", "fqdn": "esx06.example.local", "status": "UNASSIGNED_USEABLE"}]
                }
                fake_vcf.list_personalities.return_value = {
                    "elements": [{"personalityId": "pers-uuid-912", "personalityName": "VCF-9.1.2-Image"}]
                }
                fake_vcf.commission_hosts.return_value = {"id": "comm-task-1", "status": "IN_PROGRESS"}

                st_ws, raw_ws = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/vcf/wld/sddc-state")
                self.assertEqual(st_ws, 200)
                self.assertEqual(json.loads(raw_ws)["personalities"][0]["personalityId"], "pers-uuid-912")

                st_wnp, raw_wnp = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/wld/network-pool",
                    body={
                        "name": "wld01-np01",
                        "networks": [{"type": "NFS", "vlanId": 72, "mtu": 9000, "subnet": "10.200.72.0", "mask": "255.255.248.0", "gateway": "10.200.72.1", "ipPools": []}],
                    },
                )
                self.assertEqual(st_wnp, 200)
                self.assertEqual(json.loads(raw_wnp)["result"]["id"], "np-2")

                st_wch, raw_wch = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/wld/hosts/commission",
                    body={
                        "network_pool_name": "wld01-np01",
                        "storage_type": "NFS",
                        "password": "VMware1!VMware1!",
                        "hosts": [{"fqdn": "esx06.example.local"}],
                    },
                )
                self.assertEqual(st_wch, 200)
                self.assertEqual(json.loads(raw_wch)["result"]["id"], "comm-task-1")

                # Save a workload spec with esx06 placeholder and sync UUID + clusterImageId from SDDC Manager
                TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/wld/spec",
                    body={
                        "spec": {
                            "domainName": "wld-01",
                            "computeSpec": {
                                "clusterSpecs": [
                                    {"name": "wld01-cluster01", "clusterImageId": "<PLACEHOLDER>", "hostSpecs": [{"id": "<HOST_06_UUID>", "hostName": "esx06.example.local"}]}
                                ]
                            },
                        }
                    },
                )
                st_wsy, raw_wsy = TestGuiServer._invoke_handler(
                    handler_cls,
                    "POST",
                    "/api/vcf/wld/sync-from-sddc",
                    body={},
                )
                self.assertEqual(st_wsy, 200)
                wsy_data = json.loads(raw_wsy)
                self.assertEqual(wsy_data["cluster_image_id"], "pers-uuid-912")
                self.assertEqual(wsy_data["matched_hosts"], 1)
                self.assertEqual(wsy_data["spec"]["computeSpec"]["clusterSpecs"][0]["hostSpecs"][0]["id"], "host-uuid-06")

            # Reset both specs to full VCF 9.1.2 templates, then apply shared password across all fields
            st_vrst, _ = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/reset",
                body={"version": "9.1.2.0"},
            )
            self.assertEqual(st_vrst, 200)
            st_wrst, _ = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/wld/spec/reset",
                body={},
            )
            self.assertEqual(st_wrst, 200)

            st_pwd, raw_pwd = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/apply-password",
                body={"target": "management", "password": "SuperSecret!2026"},
            )
            self.assertEqual(st_pwd, 200)
            pwd_spec = json.loads(raw_pwd)["spec"]
            self.assertEqual(pwd_spec["vcenterSpec"]["rootVcenterPassword"], "SuperSecret!2026")
            self.assertEqual(pwd_spec["vcenterSpec"]["adminUserSsoPassword"], "SuperSecret!2026")
            self.assertEqual(pwd_spec["nsxtSpec"]["nsxtAdminPassword"], "SuperSecret!2026")
            self.assertEqual(pwd_spec["sddcManagerSpec"]["localUserPassword"], "SuperSecret!2026")
            self.assertEqual(pwd_spec["vspClusterSpec"]["systemUserPassword"], "SuperSecret!2026")
            self.assertEqual(pwd_spec["vcfOperationsSpec"]["adminUserPassword"], "SuperSecret!2026")
            self.assertEqual(pwd_spec["vcfOperationsSpec"]["nodes"][0]["rootUserPassword"], "SuperSecret!2026")
            if pwd_spec.get("hostSpecs"):
                self.assertEqual(pwd_spec["hostSpecs"][0]["credentials"]["password"], "SuperSecret!2026")

            st_wpwd, raw_wpwd = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/apply-password",
                body={"target": "workload", "password": "WldSecret!2026"},
            )
            self.assertEqual(st_wpwd, 200)
            wpwd_spec = json.loads(raw_wpwd)["spec"]
            self.assertEqual(wpwd_spec["vcenterSpec"]["rootPassword"], "WldSecret!2026")
            self.assertEqual(wpwd_spec["nsxTSpec"]["nsxManagerAdminPassword"], "WldSecret!2026")

            # Export formatted JSON to local file inside <inventory_dir>/vcf-specs/
            st_exp, raw_exp = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/export-file",
                body={"target": "management", "filename": "m01-lab-export.json"},
            )
            self.assertEqual(st_exp, 200)
            exp_data = json.loads(raw_exp)
            exported_path = Path(exp_data["path"])
            self.assertTrue(exported_path.exists())
            self.assertEqual(exported_path.parent.name, "vcf-specs")
            self.assertEqual(exported_path.name, "m01-lab-export.json")
            exported_json = json.loads(exported_path.read_text(encoding="utf-8"))
            self.assertEqual(exported_json["vcenterSpec"]["rootVcenterPassword"], "SuperSecret!2026")
            # Clean local export strips disabled optional specs and sets sddcManagerSpec.useExistingDeployment = True
            self.assertTrue(exported_json["sddcManagerSpec"]["useExistingDeployment"])
            self.assertNotIn("vcfAutomationSpec", exported_json)
            self.assertNotIn("proxySpec", exported_json)

            # When vcfAutomationSpec is enabled, clean local export keeps it but strips the UI-only 'enabled' key
            enabled_auto_spec = dict(pwd_spec)
            enabled_auto_spec["vcfAutomationSpec"] = {
                "enabled": True,
                "hostname": "mgmt-vcfa-01.example.local",
                "platformFqdn": "mgmt-vsp02.example.local",
                "ipPool": ["10.200.40.150", "10.200.40.151"],
            }
            st_exp2, raw_exp2 = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/export-file",
                body={"target": "management", "filename": "m01-with-vcfa.json", "spec": enabled_auto_spec},
            )
            self.assertEqual(st_exp2, 200)
            exp2_json = json.loads(Path(json.loads(raw_exp2)["path"]).read_text(encoding="utf-8"))
            self.assertIn("vcfAutomationSpec", exp2_json)
            self.assertNotIn("enabled", exp2_json["vcfAutomationSpec"])
            self.assertEqual(exp2_json["vcfAutomationSpec"]["platformFqdn"], "mgmt-vsp02.example.local")

            # Clear management and workload specifications to blank skeletons
            st_clr, raw_clr = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/spec/clear",
                body={"version": "9.1.2.0"},
            )
            self.assertEqual(st_clr, 200)
            clr_spec = json.loads(raw_clr)["spec"]
            self.assertEqual(clr_spec["sddcId"], "")
            self.assertEqual(clr_spec["hostSpecs"], [])
            self.assertEqual(clr_spec["networkSpecs"], [])
            self.assertEqual(clr_spec["vcenterSpec"]["rootVcenterPassword"], "")

            st_wclr, raw_wclr = TestGuiServer._invoke_handler(
                handler_cls,
                "POST",
                "/api/vcf/wld/spec/clear",
                body={},
            )
            self.assertEqual(st_wclr, 200)
            wclr_spec = json.loads(raw_wclr)["spec"]
            self.assertEqual(wclr_spec["domainName"], "")
            self.assertEqual(wclr_spec["networkSpecs"], [])

    def test_vmsp_hosted_services_monitor_only_in_vcf_startup(self) -> None:
        from providers.vcf_shutdown import (
            MGMT_RANK,
            build_vcf_startup_state,
            is_vmsp_hosted_service,
            shutdown_domain_appliances,
            startup_domain_appliances,
        )

        # vcf_ops_fleet and vmsp_hosted_service must rank ahead of vcf_services_runtime in shutdown
        # so that reversing for startup places them AFTER VMSP VMs.
        self.assertLess(MGMT_RANK["vcf_ops_fleet"][0], MGMT_RANK["vcf_services_runtime"][0])
        self.assertLess(MGMT_RANK["vmsp_hosted_service"][0], MGMT_RANK["vcf_services_runtime"][0])
        self.assertTrue(is_vmsp_hosted_service({"category_key": "vcf_ops_fleet"}))
        self.assertTrue(is_vmsp_hosted_service({"category_key": "vmsp_hosted_service"}))
        self.assertTrue(is_vmsp_hosted_service({"category_key": "custom", "runtime_hosted": True}))
        self.assertFalse(is_vmsp_hosted_service({"category_key": "sddc_manager"}))

        shutdown_state = {
            "domains": [
                {
                    "id": "vcf-m01",
                    "name": "vcf-m01",
                    "type": "MANAGEMENT",
                    "source": "test",
                    "items": [
                        {"category_key": "vcf_ops_fleet", "category": "VCF Operations Fleet Mgmt (VMSP Pod)", "name": "mgmt-vcf-ops-fm-01.example.local", "fqdn": "mgmt-vcf-ops-fm-01.example.local", "ip": "10.200.40.145", "port": 443, "status": "not_running", "status_label": "Not Running", "runtime_hosted": True, "monitor_only": True},
                        {"category_key": "vcf_services_runtime", "category": "VCF Services Runtime (VSP)", "name": "mgmt-vsp01-cp-01", "fqdn": "mgmt-vsp01-cp-01", "ip": "", "port": 443, "status": "running", "status_label": "Running"},
                        {"category_key": "sddc_manager", "category": "SDDC Manager", "name": "mgmt-sddc01.example.local", "fqdn": "mgmt-sddc01.example.local", "ip": "10.200.40.120", "port": 443, "status": "running", "status_label": "Running"},
                        {"category_key": "nsx_manager", "category": "NSX Manager Node", "name": "mgmt-nsx01.example.local", "fqdn": "mgmt-nsx01.example.local", "ip": "10.200.40.111", "port": 443, "status": "running", "status_label": "Running"},
                        {"category_key": "vcenter", "category": "vCenter Server", "name": "mgmt-vcenter01.example.local", "fqdn": "mgmt-vcenter01.example.local", "ip": "10.200.40.110", "port": 443, "status": "running", "status_label": "Running"},
                        {"category_key": "esxi_host", "category": "ESXi Host", "name": "mgmt-esx01.example.local", "fqdn": "mgmt-esx01.example.local", "ip": "10.200.40.101", "port": 443, "status": "running", "status_label": "Running"},
                    ],
                }
            ]
        }

        startup_state = build_vcf_startup_state(shutdown_state)
        dom = startup_state["domains"][0]
        # Core Appliances (S4) only counts sddc_manager (1/1 Running) — NOT mgmt-vcf-ops-fm-01
        self.assertEqual(dom["startup_step_statuses"]["start_core_appliances"]["status"], "done")
        self.assertIn("1/1", dom["startup_step_statuses"]["start_core_appliances"]["label"])
        # Step S6 tracks mgmt-vcf-ops-fm-01 waiting for VMSP pods
        self.assertEqual(dom["startup_step_statuses"]["monitor_vmsp_services"]["status"], "in_progress")
        self.assertIn("Waiting for VMSP Pods", dom["startup_step_statuses"]["monitor_vmsp_services"]["label"])
        # In startup order, mgmt-vcf-ops-fm-01 appears LAST (after mgmt-vsp01-cp-01)
        self.assertEqual(dom["items"][-1]["name"], "mgmt-vcf-ops-fm-01.example.local")
        self.assertTrue(dom["items"][-1]["monitor_only"])

        # startup_domain_appliances and shutdown_domain_appliances must skip mgmt-vcf-ops-fm-01 without warnings
        logs: list[tuple[str, str, str]] = []
        res_start = startup_domain_appliances(
            dom,
            vc_configs=[],
            log_fn=lambda lvl, title, msg: logs.append((lvl, title, msg)),
            exclude_vcenter=True,
            exclude_nsx=True,
            exclude_vmsp=True,
        )
        self.assertEqual([a["item"] for a in res_start["actions"]], ["mgmt-sddc01.example.local"])
        self.assertTrue(any("mgmt-vcf-ops-fm-01.example.local" in m and lvl == "info" for lvl, _, m in logs))

        res_stop = shutdown_domain_appliances(dom, vc_configs=[], exclude_vcenter=True, exclude_nsx=True)
        self.assertNotIn("mgmt-vcf-ops-fm-01.example.local", [a["item"] for a in res_stop["actions"]])

        # Verify HTTPS health check + ICMP ping fallback on VMSP-hosted services
        from providers.vcf_shutdown import _probe_item

        fm_item = {"category_key": "vcf_ops_fleet", "name": "mgmt-vcf-ops-fm-01.example.local", "fqdn": "mgmt-vcf-ops-fm-01.example.local", "ip": "10.200.40.230", "port": 443}
        with (
            patch("providers.vcf_shutdown._tcp_probe", return_value=("running", "TCP 443 reachable (2 ms)")),
            patch("providers.vcf_shutdown._https_health_probe", return_value=("running", "Running", "HTTPS 302 (5 ms) · Service UI reachable")),
        ):
            r_ok = _probe_item(fm_item)
            self.assertEqual(r_ok["status"], "running")
            self.assertEqual(r_ok["status_label"], "Running")

        with (
            patch("providers.vcf_shutdown._tcp_probe", return_value=("running", "TCP 443 reachable (2 ms)")),
            patch("providers.vcf_shutdown._https_health_probe", return_value=("shutting_down", "Recovering", "HTTPS 503 (5 ms) · VMSP ingress up, waiting for service pod")),
        ):
            r_503 = _probe_item(fm_item)
            self.assertEqual(r_503["status"], "shutting_down")
            self.assertEqual(r_503["status_label"], "Recovering")

        with (
            patch("providers.vcf_shutdown._tcp_probe", return_value=("not_running", "Port 443 timed out")),
            patch("providers.vcf_shutdown._icmp_ping", return_value=(True, "Ping OK (1 ms)")),
        ):
            r_ping = _probe_item(fm_item)
            self.assertEqual(r_ping["status"], "shutting_down")
            self.assertEqual(r_ping["status_label"], "Recovering")

        with (
            patch("providers.vcf_shutdown._tcp_probe", return_value=("not_running", "Port 443 timed out")),
            patch("providers.vcf_shutdown._icmp_ping", return_value=(False, "No ping reply")),
        ):
            r_off = _probe_item(fm_item)
            self.assertEqual(r_off["status"], "not_running")
            self.assertEqual(r_off["status_label"], "Not Running")

    def test_vcf_catalog_import_classify_and_fingerprint(self) -> None:
        from providers.vcf_catalog import parse_installer_json, probe_catalog_item

        sample_installer = {
            "sddcId": "vcf-m01",
            "dnsSpec": {"subdomain": "example.local"},
            "hostSpecs": [{"hostname": "mgmt-esx01", "ipAddress": "10.200.40.101"}],
            "vcenterSpec": {"vcenterHostname": "mgmt-vcenter01", "vcenterIp": "10.200.40.110"},
            "sddcManagerSpec": {"hostname": "mgmt-sddc01", "ipAddress": "10.200.40.50"},
            "vcfOperationsFleetManagementSpec": {"hostname": "mgmt-vcf-ops-fm-01"},
        }
        with patch("providers.vcf_catalog._resolve_dns_ip", return_value=("10.200.40.230", "DNS OK")):
            parsed = parse_installer_json(sample_installer, source_name="m01.json")
        self.assertEqual(parsed["dns_domain"], "example.local")
        self.assertEqual(parsed["inferred_domain_type"], "MANAGEMENT")
        by_h = {it["hostname"]: it for it in parsed["items"]}
        self.assertEqual(by_h["mgmt-esx01"]["fqdn"], "mgmt-esx01.example.local")
        self.assertEqual(by_h["mgmt-vcf-ops-fm-01"]["fqdn"], "mgmt-vcf-ops-fm-01.example.local")
        self.assertEqual(by_h["mgmt-vcf-ops-fm-01"]["ip_address"], "10.200.40.230")
        self.assertTrue(by_h["mgmt-vcf-ops-fm-01"]["monitor_only"])

        # Fingerprint ESXi Host via mocked HTTPS response
        with (
            patch("providers.vcf_catalog._resolve_dns_ip", return_value=("10.200.40.101", "DNS OK")),
            patch("providers.vcf_catalog._icmp_ping", return_value=(True, 2, "Ping OK (2 ms)")),
            patch(
                "providers.vcf_catalog._http_probe",
                side_effect=[
                    {"reachable": True, "status_code": 200, "title": "VMware ESXi", "server": "", "location": "", "body_sample": ""},
                    {"reachable": True, "status_code": 301, "title": "", "server": "", "location": "https://mgmt-esx01.example.local/", "body_sample": ""},
                ],
            ),
        ):
            probed = probe_catalog_item({"hostname": "mgmt-esx01", "fqdn": "mgmt-esx01.example.local", "system_type": "unknown"})
        self.assertEqual(probed["detected_system_type"], "esxi_host")
        self.assertEqual(probed["system_type"], "esxi_host")
        self.assertEqual(probed["live_status"], "online")

    def test_vcf_catalog_multi_domain_links_and_vcenter_discovery(self) -> None:
        from providers.vcenter import VCenterConfig
        from providers.vcf_catalog import discover_from_vcenters, upsert_catalog_domain

        cat: dict = {"version": 2, "domains": [], "items": []}
        cat = upsert_catalog_domain(cat, name="vcf-m01", domain_type="MANAGEMENT", vcenter_host="mgmt-vcenter01.example.local")
        cat = upsert_catalog_domain(cat, name="vcf-m02", domain_type="MANAGEMENT", vcenter_host="mgmt2-vcenter01.example.local")
        cat = upsert_catalog_domain(cat, name="wld-01", domain_type="WORKLOAD", parent_mgmt_domain="vcf-m01", vcenter_host="wld01-vcenter01.example.local")
        cat = upsert_catalog_domain(cat, name="wld-02", domain_type="WORKLOAD", parent_mgmt_domain="vcf-m02", vcenter_host="wld02-vcenter01.example.local")

        dom_map = {d["id"]: d for d in cat["domains"]}
        self.assertEqual(dom_map["wld-01"]["parent_mgmt_domain"], "vcf-m01")
        self.assertEqual(dom_map["wld-02"]["parent_mgmt_domain"], "vcf-m02")

        cat["items"] = [
            {"id": "wld01-vcenter01.example.local", "hostname": "wld01-vcenter01", "fqdn": "wld01-vcenter01.example.local", "domain_type": "WORKLOAD", "domain_name": "wld-01", "system_type": "vcenter"},
        ]

        class _FakeVC:
            def __init__(self, cfg):
                self.cfg = cfg

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def list_hosts(self):
                return [{"host": "host-17", "name": "esx06.example.local", "connection_state": "CONNECTED", "power_state": "POWERED_ON"}]

            def list_supervisors(self):
                return [{"name": "wld01-sup", "api_server_cluster_endpoint": "10.200.184.5", "config_status": "RUNNING"}]

            def list_namespaces(self):
                return [{"namespace": "wld01-vks-ns01", "config_status": "RUNNING"}]

            def list_vms(self):
                return [
                    {"vm": "vm-58", "name": "SupervisorControlPlaneVM (1)", "power_state": "POWERED_ON"},
                    {"vm": "vm-85", "name": "vks-cl01-node-01", "power_state": "POWERED_ON"},
                ]

            def get_vm_guest_ip(self, vid):
                return "10.200.184.10" if vid == "vm-58" else "10.200.184.20"

        with (
            patch("providers.vcf_catalog._tcp_open", return_value=True),
            patch("providers.vcf_catalog._resolve_dns_ip", return_value=("10.200.40.106", "DNS OK")),
            patch("providers.vcf_catalog.VCenterClient", _FakeVC),
        ):
            merged, report = discover_from_vcenters(
                cat,
                lambda h, dt, dn: VCenterConfig(host=h, username="administrator@vsphere.local", password="pw", verify_ssl=False),
                domain_filter="wld-01",
            )
        self.assertEqual(report["discovered_count"], 6)  # vCenter + ESXi host + Supervisor + Namespace + 2 VMs
        types = {it["system_type"] for it in merged["items"]}
        self.assertIn("vks_supervisor", types)
        self.assertIn("vks_namespace", types)
        self.assertIn("vks_supervisor_vm", types)
        self.assertIn("vks_cluster_vm", types)
        sup_item = next(it for it in merged["items"] if it["system_type"] == "vks_supervisor")
        self.assertEqual(sup_item["ip_address"], "10.200.184.5")
        self.assertEqual(sup_item["parent_workload_domain"], "wld-01")

    def test_generic_catalog_shutdown_and_startup_plans_multi_domain(self) -> None:
        from providers.vcf_shutdown import build_vcf_startup_state, collect_vcf_shutdown_state_from_catalog

        generic_catalog = {
            "version": 2,
            "domains": [
                {"id": "corp-mgmt-a", "name": "corp-mgmt-a", "type": "MANAGEMENT", "parent_mgmt_domain": "", "vcenter_host": "vc-mgmta.acme.local"},
                {"id": "corp-mgmt-b", "name": "corp-mgmt-b", "type": "MANAGEMENT", "parent_mgmt_domain": "", "vcenter_host": "vc-mgmtb.acme.local"},
                {"id": "prod-wld-01", "name": "prod-wld-01", "type": "WORKLOAD", "parent_mgmt_domain": "corp-mgmt-a", "vcenter_host": "vc-prod01.acme.local"},
                {"id": "dev-wld-02", "name": "dev-wld-02", "type": "WORKLOAD", "parent_mgmt_domain": "corp-mgmt-b", "vcenter_host": "vc-dev02.acme.local"},
            ],
            "items": [
                {"id": "mgmt-a-esx02.acme.local", "hostname": "mgmt-a-esx02", "fqdn": "mgmt-a-esx02.acme.local", "ip_address": "10.0.1.12", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-a", "system_type": "esxi_host", "live_status": "online"},
                {"id": "mgmt-a-esx01.acme.local", "hostname": "mgmt-a-esx01", "fqdn": "mgmt-a-esx01.acme.local", "ip_address": "10.0.1.11", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-a", "system_type": "esxi_host", "live_status": "online"},
                {"id": "vc-mgmta.acme.local", "hostname": "vc-mgmta", "fqdn": "vc-mgmta.acme.local", "ip_address": "10.0.1.10", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-a", "system_type": "vcenter", "live_status": "online"},
                {"id": "sddc-a.acme.local", "hostname": "sddc-a", "fqdn": "sddc-a.acme.local", "ip_address": "10.0.1.20", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-a", "system_type": "sddc_manager", "live_status": "online"},
                {"id": "vsp-a-01", "hostname": "vsp-a-01", "fqdn": "vsp-a-01", "ip_address": "10.0.1.30", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-a", "system_type": "vcf_services_runtime", "live_status": "online"},
                {"id": "fm-a.acme.local", "hostname": "fm-a", "fqdn": "fm-a.acme.local", "ip_address": "10.0.1.40", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-a", "system_type": "vcf_ops_fleet", "monitor_only": True, "live_status": "online"},
                {"id": "vc-mgmtb.acme.local", "hostname": "vc-mgmtb", "fqdn": "vc-mgmtb.acme.local", "ip_address": "10.0.2.10", "domain_type": "MANAGEMENT", "domain_name": "corp-mgmt-b", "system_type": "vcenter", "live_status": "online"},
                {"id": "prod-esx02.acme.local", "hostname": "prod-esx02", "fqdn": "prod-esx02.acme.local", "ip_address": "10.1.1.12", "domain_type": "WORKLOAD", "domain_name": "prod-wld-01", "system_type": "esxi_host", "live_status": "online"},
                {"id": "prod-esx01.acme.local", "hostname": "prod-esx01", "fqdn": "prod-esx01.acme.local", "ip_address": "10.1.1.11", "domain_type": "WORKLOAD", "domain_name": "prod-wld-01", "system_type": "esxi_host", "live_status": "online"},
                {"id": "vc-prod01.acme.local", "hostname": "vc-prod01", "fqdn": "vc-prod01.acme.local", "ip_address": "10.1.1.10", "domain_type": "WORKLOAD", "domain_name": "prod-wld-01", "system_type": "vcenter", "live_status": "online"},
                {"id": "app-vm-01", "hostname": "app-vm-01", "fqdn": "app-vm-01", "ip_address": "10.1.1.99", "domain_type": "WORKLOAD", "domain_name": "prod-wld-01", "system_type": "other_vm", "vm_id": "vm-99", "live_status": "online"},
                {"id": "vc-dev02.acme.local", "hostname": "vc-dev02", "fqdn": "vc-dev02.acme.local", "ip_address": "10.2.1.10", "domain_type": "WORKLOAD", "domain_name": "dev-wld-02", "system_type": "vcenter", "live_status": "online"},
                {"id": "vks-sup-1", "hostname": "prod-supervisor", "fqdn": "10.1.9.5", "ip_address": "10.1.9.5", "domain_type": "VKS", "domain_name": "prod-wld-01", "system_type": "vks_supervisor", "live_status": "online"},
            ],
        }

        with (
            patch("providers.vcf_shutdown._tcp_probe", return_value=("running", "TCP 443 reachable (1 ms)")),
            patch("providers.vcf_shutdown._https_health_probe", return_value=("running", "Running", "HTTPS 200 OK")),
        ):
            shut = collect_vcf_shutdown_state_from_catalog(generic_catalog, resolve_vc_config_fn=lambda h, dt, dn: None)

        dom_types = [d["type"] for d in shut["domains"]]
        self.assertEqual(dom_types, ["VKS", "WORKLOAD", "WORKLOAD", "MANAGEMENT", "MANAGEMENT"])
        prod_wld = next(d for d in shut["domains"] if d["name"] == "prod-wld-01")
        self.assertEqual(prod_wld["parent_mgmt_domain"], "corp-mgmt-a")
        self.assertEqual(prod_wld["anchor_esxi_host"]["name"], "prod-esx01")
        self.assertEqual([v["name"] for v in prod_wld["other_vms"]], ["app-vm-01"])

        mgmt_a = next(d for d in shut["domains"] if d["name"] == "corp-mgmt-a")
        self.assertEqual(mgmt_a["anchor_esxi_host"]["name"], "mgmt-a-esx01")
        self.assertTrue(mgmt_a["services_runtime"]["detected"])

        # Reversed Startup Plan must put Management Domains FIRST, Workload SECOND, VKS LAST
        start = build_vcf_startup_state(shut)
        self.assertEqual([d["type"] for d in start["domains"]], ["MANAGEMENT", "MANAGEMENT", "WORKLOAD", "WORKLOAD", "VKS"])
        mgmt_a_start = next(d for d in start["domains"] if d["name"] == "corp-mgmt-a")
        self.assertEqual(mgmt_a_start["startup_step_statuses"]["monitor_vmsp_services"]["status"], "done")
        self.assertEqual(len(shut["host_readiness"]["vcenters"]), 4)

    def test_startup_refuses_to_run_when_startup_plan_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            inv_path = tmp_dir / "inventory.json"
            env_path = tmp_dir / ".env"
            env_path.write_text("", encoding="utf-8")
            missing_plan = tmp_dir / "vcf-startup-plan.json"

            state = NetworkManagerState(inv_path, env_path)
            handler_cls = make_handler(state)
            with patch.object(state, "_startup_plan_path", return_value=missing_plan):
                st_get, raw_get = TestGuiServer._invoke_handler(handler_cls, "GET", "/api/vcf/startup/state")
                self.assertEqual(st_get, 200)
                self.assertFalse(json.loads(raw_get)["startup_plan_exists"])
                self.assertFalse(missing_plan.exists())

                for ep, body in (
                    ("/api/vcf/startup/full/start", {}),
                    ("/api/vcf/startup/domain", {"domain_name": "vcf-m01"}),
                    ("/api/vcf/startup/domain-step", {"domain_name": "vcf-m01", "step": "exit_maintenance"}),
                    ("/api/vcf/startup/vks", {}),
                ):
                    code, raw = TestGuiServer._invoke_handler(handler_cls, "POST", ep, body=body)
                    self.assertEqual(code, 400, f"Expected 400 on {ep}")
                    self.assertIn("vcf-startup-plan.json", json.loads(raw)["error"])


if __name__ == "__main__":
    unittest.main()
