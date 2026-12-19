"""Unit tests for Sections 1–6 homelab extensions (all hardware/network calls mocked)."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from providers.host_power import (
    HostPowerError,
    build_wol_magic_packet,
    normalize_mac_address,
    power_on_esxi_host,
    redfish_power_on,
    run_custom_power_on_command,
    send_wol_magic_packet,
)
from providers.vcf_automation_ops import (
    build_webhook_payload,
    check_vmsp_pod_health_via_ssh,
    check_vsan_datastore_readiness,
    run_vmsp_shutdown_via_sddc_ssh,
    send_webhook_notification,
    vcf_ops_get_cluster_state,
    vcf_ops_set_cluster_online_state,
)
from providers.vcenter import VCenterConfig
from providers.vcf_shutdown import (
    build_vcf_startup_state,
    collect_vcf_shutdown_state_from_catalog,
    run_vcf_preflight_check,
)


def _mock_http_response(body_obj: dict, status: int = 200) -> MagicMock:
    cm = MagicMock()
    resp = MagicMock()
    resp.status = status
    resp.read.return_value = json.dumps(body_obj).encode("utf-8")
    cm.__enter__.return_value = resp
    cm.__exit__.return_value = False
    return cm


class HostPowerTests(unittest.TestCase):
    def test_wol_magic_packet_format_and_send(self) -> None:
        self.assertEqual(normalize_mac_address("aa-bb-cc-dd-ee-ff"), "AA:BB:CC:DD:EE:FF")
        pkt = build_wol_magic_packet("aa:bb:cc:dd:ee:ff")
        self.assertEqual(len(pkt), 102)
        self.assertEqual(pkt[:6], b"\xff" * 6)
        self.assertEqual(pkt[6:], bytes.fromhex("AABBCCDDEEFF") * 16)

        with self.assertRaises(HostPowerError):
            normalize_mac_address("not-a-mac")

        with patch("providers.host_power.socket.socket") as mock_sock_cls:
            sock_inst = mock_sock_cls.return_value.__enter__.return_value
            res = send_wol_magic_packet("AA:BB:CC:DD:EE:FF", broadcast="192.168.1.255", port=9)
            self.assertTrue(res["ok"])
            self.assertEqual(res["method"], "wol")
            sock_inst.sendto.assert_called_once()
            sent_bytes, addr = sock_inst.sendto.call_args[0]
            self.assertEqual(len(sent_bytes), 102)
            self.assertEqual(addr, ("192.168.1.255", 9))

    def test_redfish_power_on_off_to_on_and_already_on(self) -> None:
        # Case 1: Host is Off -> sends ResetType=On
        with patch("providers.host_power.urllib.request.urlopen") as mock_open:
            mock_open.side_effect = [
                _mock_http_response({"Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}]}),
                _mock_http_response({
                    "PowerState": "Off",
                    "Actions": {"#ComputerSystem.Reset": {"target": "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset"}},
                }),
                _mock_http_response({}, status=204),
            ]
            res = redfish_power_on("10.0.0.51", "root", "secret")
            self.assertTrue(res["ok"])
            self.assertFalse(res["already_on"])
            self.assertEqual(res["http_status"], 204)
            self.assertEqual(mock_open.call_count, 3)

        # Case 2: Host is already On -> no POST reset sent
        with patch("providers.host_power.urllib.request.urlopen") as mock_open:
            mock_open.side_effect = [
                _mock_http_response({"Members": [{"@odata.id": "/redfish/v1/Systems/1"}]}),
                _mock_http_response({"PowerState": "On"}),
            ]
            res = redfish_power_on("10.0.0.52", "admin", "secret")
            self.assertTrue(res["ok"])
            self.assertTrue(res["already_on"])
            self.assertEqual(mock_open.call_count, 2)

    def test_custom_command_and_dispatch_noop(self) -> None:
        noop = power_on_esxi_host({"fqdn": "esx01.example.local"})
        self.assertTrue(noop["ok"])
        self.assertTrue(noop["skipped"])

        with patch("providers.host_power.subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout="powered on esx01", stderr="")
            res = run_custom_power_on_command("echo wake {host} {ip}", host_fqdn="esx01.example.local", host_ip="10.0.0.11")
            self.assertTrue(res["ok"])
            called_cmd = mock_run.call_args[0][0]
            self.assertIn("esx01.example.local", called_cmd)
            self.assertIn("10.0.0.11", called_cmd)


class VcfAutomationOpsTests(unittest.TestCase):
    def test_vcf_ops_casa_offline_and_online(self) -> None:
        with patch("providers.vcf_automation_ops.urllib.request.urlopen") as mock_open:
            mock_open.return_value = _mock_http_response({"online_state": "ONLINE"})
            st = vcf_ops_get_cluster_state("ops01.example.local", "admin", "pass")
            self.assertEqual(st["online_state"], "ONLINE")

        with patch("providers.vcf_automation_ops.urllib.request.urlopen") as mock_open:
            mock_open.return_value = _mock_http_response({"online_state": "OFFLINE"}, status=200)
            res = vcf_ops_set_cluster_online_state("ops01.example.local", online=False, username="admin", password="pass")
            self.assertTrue(res["ok"])
            self.assertEqual(res["target_state"], "OFFLINE")

    def test_vmsp_shutdown_via_sddc_ssh_mocked(self) -> None:
        with patch("providers.vcf_automation_ops._ssh_exec_with_paramiko", return_value=(0, "VMSP shutdown complete\n", "")) as mock_ssh:
            res = run_vmsp_shutdown_via_sddc_ssh(
                "sddc01.example.local",
                vcf_user="vcf",
                vcf_password="vcf-pw",
                root_password="root-pw",
            )
            self.assertTrue(res["ok"])
            self.assertEqual(res["returncode"], 0)
            cmd_arg = mock_ssh.call_args[0][3]
            self.assertIn("vcf_services_runtime_shutdown.sh", cmd_arg)

    def test_vmsp_pod_health_healthy_and_unhealthy(self) -> None:
        healthy_out = "===NODES===\nvmsp-cp-01 Ready control-plane 10d\n===MARKER===\nNOT_FOUND\n===UNHEALTHY_PODS===\n"
        with patch("providers.vcf_automation_ops._ssh_exec_with_paramiko", return_value=(0, healthy_out, "")):
            res = check_vmsp_pod_health_via_ssh("10.0.0.80", ssh_password="pw")
            self.assertTrue(res["healthy"])
            self.assertFalse(res["power_off_marker_present"])
            self.assertEqual(res["unhealthy_pod_count"], 0)

        unhealthy_out = (
            "===NODES===\nvmsp-cp-01 Ready,SchedulingDisabled control-plane 10d\n"
            "===MARKER===\npower-off-marker 1 15m\n"
            "===UNHEALTHY_PODS===\nvmsp-platform fleet-mgr-0 0/1 CrashLoopBackOff 5 10m\n"
        )
        with patch("providers.vcf_automation_ops._ssh_exec_with_paramiko", return_value=(0, unhealthy_out, "")):
            res = check_vmsp_pod_health_via_ssh("10.0.0.80", ssh_password="pw")
            self.assertFalse(res["healthy"])
            self.assertTrue(res["power_off_marker_present"])
            self.assertEqual(len(res["scheduling_disabled_nodes"]), 1)
            self.assertEqual(res["unhealthy_pod_count"], 1)

    def test_vsan_readiness_check(self) -> None:
        cfg = VCenterConfig(host="vc01.example.local", username="admin", password="pw", verify_ssl=False)
        with patch("providers.vcf_automation_ops.VCenterClient") as mock_vc:
            mock_vc.return_value.__enter__.return_value.list_datastores.return_value = [
                {"name": "vsanDatastore", "type": "VSAN", "accessible": True}
            ]
            r1 = check_vsan_datastore_readiness(cfg)
            self.assertTrue(r1["ok"])
            self.assertTrue(r1["vsan_present"])
            self.assertTrue(r1["all_accessible"])

            mock_vc.return_value.__enter__.return_value.list_datastores.return_value = [
                {"name": "vsanDatastore", "type": "VSAN", "accessible": False}
            ]
            r2 = check_vsan_datastore_readiness(cfg)
            self.assertFalse(r2["ok"])
            self.assertFalse(r2["all_accessible"])

    def test_webhook_payload_formats_and_delivery(self) -> None:
        for url, expected_ct in (
            ("https://discord.com/api/webhooks/123/abc", "application/json"),
            ("https://hooks.slack.com/services/T00/B00/XXX", "application/json"),
            ("https://example.webhook.office.com/webhookb2/123", "application/json"),
            ("https://api.pushover.net/1/messages.json", "application/x-www-form-urlencoded"),
            ("https://hooks.example.local/notify", "application/json"),
        ):
            body, ct = build_webhook_payload(url, title="VCF Startup", message="All done", level="info", elapsed_sec=125)
            self.assertEqual(ct, expected_ct)
            self.assertTrue(b"2m 5s" in body or b"2m+5s" in body)

        noop = send_webhook_notification("", title="t", message="m")
        self.assertTrue(noop["skipped"])

        with patch("providers.vcf_automation_ops.urllib.request.urlopen") as mock_open:
            mock_open.return_value = _mock_http_response({}, status=204)
            res = send_webhook_notification("https://discord.com/api/webhooks/123/abc", title="Done", message="OK", elapsed_sec=60)
            self.assertTrue(res["ok"])
            self.assertEqual(res["http_status"], 204)


class PreflightAndWitnessOrderTests(unittest.TestCase):
    def test_vsan_witness_ordered_last_on_shutdown_and_first_on_startup(self) -> None:
        catalog = {
            "domains": [{"id": "vcf-m01", "name": "vcf-m01", "type": "MANAGEMENT", "vcenter_host": "vc01.example.local"}],
            "items": [
                {"id": "esx01.example.local", "hostname": "esx01", "fqdn": "esx01.example.local", "domain_type": "MANAGEMENT", "domain_name": "vcf-m01", "system_type": "esxi_host", "power_on_method": "wol", "mac_address": "AA:BB:CC:DD:EE:01"},
                {"id": "esx02.example.local", "hostname": "esx02", "fqdn": "esx02.example.local", "domain_type": "MANAGEMENT", "domain_name": "vcf-m01", "system_type": "esxi_host"},
                {"id": "vc01.example.local", "hostname": "vc01", "fqdn": "vc01.example.local", "domain_type": "MANAGEMENT", "domain_name": "vcf-m01", "system_type": "vcenter"},
                {"id": "vsan-witness.example.local", "hostname": "vsan-witness", "fqdn": "vsan-witness.example.local", "domain_type": "MANAGEMENT", "domain_name": "vcf-m01", "system_type": "vsan_witness"},
            ],
        }
        with patch("providers.vcf_shutdown._probe_item", side_effect=lambda it: {**it, "status": "not_running", "status_label": "Not Running", "detail": "offline"}), \
             patch("providers.vcf_shutdown._tcp_probe", return_value=("not_running", "closed")), \
             patch("providers.vcf_shutdown._icmp_ping", return_value=(False, "no reply")):
            shut = collect_vcf_shutdown_state_from_catalog(catalog, lambda h, dt, dn: None)
            items = shut["domains"][0]["items"]
            # Shutdown: vCenter -> esx02 -> esx01 -> vsan-witness LAST
            self.assertEqual([i["name"] for i in items], ["vc01", "esx02", "esx01", "vsan-witness"])
            self.assertEqual(items[2]["power_on_method"], "wol")

            start = build_vcf_startup_state(shut)
            start_items = start["domains"][0]["items"]
            # Startup (reversed): vsan-witness FIRST -> esx01 -> esx02 -> vCenter
            self.assertEqual([i["name"] for i in start_items], ["vsan-witness", "esx01", "esx02", "vc01"])

    def test_preflight_blocks_startup_when_plan_missing_and_succeeds_when_present(self) -> None:
        shut_state = {
            "domains": [
                {
                    "name": "vcf-m01",
                    "type": "MANAGEMENT",
                    "anchor_esxi_host": {"fqdn": "esx01.example.local"},
                    "other_vms": [{"name": "lab-jumpbox", "status": "running"}],
                    "items": [{"order": 1, "name": "esx01", "category": "ESXi Host", "status": "running", "status_label": "Running"}],
                }
            ]
        }
        with tempfile.TemporaryDirectory() as td:
            missing_plan = Path(td) / "vcf-startup-plan.json"
            res_missing = run_vcf_preflight_check(shut_state, [], esxi_root_password="pw", startup_plan_path=missing_plan, mode="startup")
            self.assertFalse(res_missing["ok"])
            self.assertTrue(any("vcf-startup-plan.json" in e for e in res_missing["errors"]))

            missing_plan.write_text('{"schema": "vcf-9.1-startup-plan/v1"}\n', encoding="utf-8")
            res_ok = run_vcf_preflight_check(shut_state, [], esxi_root_password="pw", startup_plan_path=missing_plan, mode="startup")
            self.assertTrue(res_ok["ok"])
            self.assertEqual(len(res_ok["startup_plan"]), 1)
            self.assertTrue(any("lab-jumpbox" in w for w in res_ok["warnings"]))

    def test_clear_all_local_data_isolated_temp_dir(self) -> None:
        import os
        import gui

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text("VCENTER_MGMT_PASSWORD=testsecret\nWEBHOOK_URL=https://example.invalid\n", encoding="utf-8")
            (root / "vcf-catalog.json").write_text('{"items": []}\n', encoding="utf-8")
            (root / "vcf-shutdown-state.json").write_text('{}\n', encoding="utf-8")
            (root / "vcf-startup-plan.json").write_text('{}\n', encoding="utf-8")
            (root / "custom-export.json").write_text('{}\n', encoding="utf-8")
            (root / "logs").mkdir()
            (root / "logs" / "activity.log").write_text("sample log\n", encoding="utf-8")
            os.environ["VCENTER_MGMT_PASSWORD"] = "testsecret"

            st = gui.NetworkManagerState(root / "inventory.json", root / ".env")
            res = st.clear_all_local_data(base_dir=root)
            self.assertTrue(res["ok"])
            self.assertFalse((root / ".env").exists())
            self.assertFalse((root / "vcf-catalog.json").exists())
            self.assertFalse((root / "vcf-shutdown-state.json").exists())
            self.assertFalse((root / "vcf-startup-plan.json").exists())
            self.assertFalse((root / "custom-export.json").exists())
            self.assertFalse((root / "logs" / "activity.log").exists())
            self.assertNotIn("VCENTER_MGMT_PASSWORD", os.environ)


if __name__ == "__main__":
    unittest.main()
