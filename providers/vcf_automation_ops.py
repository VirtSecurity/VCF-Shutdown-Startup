"""VCF 9.1.x Lifecycle Automation Helpers (Sections 2, 4, 5 & 6).

Provides:
  - Section 2a: Optional SDDC Manager SSH trigger for Broadcom KB 454795
                (`/opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh`)
  - Section 2b: VCF Operations CaSA REST API (`GET/PUT /casa/sysadmin/cluster/online_state`)
                to take VCF Ops Offline before shutdown and Online on startup
  - Section 4:  vSAN datastore accessibility/readiness checks via vCenter REST API
  - Section 5:  Experimental VMSP Pod Health Diagnostics (`kubectl get nodes`,
                `power-off-marker` ConfigMap, non-Running/Completed pods via SSH)
  - Section 6:  Webhook notifications (Discord, Slack, Microsoft Teams, Pushover,
                or generic JSON) for scheduled/hands-free Shutdown & Startup runs
"""
from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

from providers.vcenter import VCenterApiError, VCenterClient, VCenterConfig


class VcfOpsAutomationError(RuntimeError):
    """Raised when a VCF Ops, VMSP SSH, or webhook automation helper fails."""


# ---------------------------------------------------------------------------
# Section 2b: VCF Operations CaSA Cluster Offline / Online REST API
# ---------------------------------------------------------------------------

def _casa_request(
    ops_host: str,
    path: str,
    username: str,
    password: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    verify_ssl: bool = False,
    timeout: float = 20.0,
) -> tuple[int, dict[str, Any]]:
    host = str(ops_host or "").strip()
    if not host:
        raise VcfOpsAutomationError("VCF Operations host/FQDN is required.")
    if not username or not password:
        raise VcfOpsAutomationError("VCF Operations admin credentials (VCF_OPS_USERNAME / VCF_OPS_PASSWORD) are required.")
    base_url = host if host.startswith(("http://", "https://")) else f"https://{host}"
    url = f"{base_url.rstrip('/')}/{path.lstrip('/')}"
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    headers = {
        "Authorization": f"Basic {token}",
        "Accept": "application/json",
    }
    data_bytes = None
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", errors="replace").strip()
            body = json.loads(raw) if raw else {}
            return int(resp.status), body if isinstance(body, dict) else {"raw": body}
    except urllib.error.HTTPError as exc:
        err_body = ""
        try:
            err_body = exc.read().decode("utf-8", errors="replace")[:300]
        except Exception:
            pass
        raise VcfOpsAutomationError(f"VCF Ops CaSA HTTP {exc.code} on {method} {path}: {err_body or exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise VcfOpsAutomationError(f"VCF Ops CaSA unreachable at {base_url}: {exc.reason}") from exc


def vcf_ops_get_cluster_state(
    ops_host: str,
    username: str = "admin",
    password: str = "",
    *,
    verify_ssl: bool = False,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Read current VCF Operations cluster online/offline state via CaSA API."""
    status_code, body = _casa_request(
        ops_host,
        "/casa/sysadmin/cluster/online_state",
        username,
        password,
        method="GET",
        verify_ssl=verify_ssl,
        timeout=timeout,
    )
    state_val = str(body.get("online_state") or body.get("cluster_state") or "UNKNOWN").upper()
    return {
        "ok": True,
        "host": ops_host,
        "http_status": status_code,
        "online_state": state_val,
        "raw": body,
    }


def vcf_ops_set_cluster_online_state(
    ops_host: str,
    *,
    online: bool,
    username: str = "admin",
    password: str = "",
    reason: str = "",
    verify_ssl: bool = False,
    timeout: float = 30.0,
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Bring VCF Operations cluster OFFLINE (before shutdown) or ONLINE (during startup) via CaSA API."""
    target_state = "ONLINE" if online else "OFFLINE"
    state_reason = reason or (
        "VCF Startup Manager: bringing VCF Operations cluster online"
        if online
        else "VCF Shutdown Manager: taking VCF Operations cluster offline before graceful shutdown"
    )
    payload = {
        "online_state": target_state,
        "online_state_reason": state_reason,
    }
    status_code, body = _casa_request(
        ops_host,
        "/casa/sysadmin/cluster/online_state",
        username,
        password,
        method="PUT",
        payload=payload,
        verify_ssl=verify_ssl,
        timeout=timeout,
    )
    detail = f"VCF Operations ({ops_host}) CaSA cluster state set to {target_state} (HTTP {status_code})."
    if log_fn:
        log_fn("info", "VCF Operations CaSA", detail)
    return {
        "ok": True,
        "host": ops_host,
        "target_state": target_state,
        "http_status": status_code,
        "detail": detail,
        "raw": body,
    }


# ---------------------------------------------------------------------------
# Section 2a & Section 5: SSH Helpers (KB 454795 VMSP Shutdown & Pod Health)
# ---------------------------------------------------------------------------

def _ssh_exec_with_paramiko(
    host: str,
    username: str,
    password: str,
    command: str,
    *,
    timeout: float = 60.0,
    stdin_text: str | None = None,
) -> tuple[int, str, str]:
    try:
        import paramiko  # type: ignore[import-not-found]
    except ImportError as exc:
        raise VcfOpsAutomationError(
            "Optional package 'paramiko' is required for automated SSH operations. "
            "Install it in your venv with: pip install paramiko"
        ) from exc

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=host,
            username=username,
            password=password,
            timeout=15.0,
            banner_timeout=15.0,
            auth_timeout=15.0,
            look_for_keys=False,
            allow_agent=False,
        )
        stdin, stdout, stderr = client.exec_command(command, timeout=timeout, get_pty=True)
        if stdin_text is not None:
            stdin.write(stdin_text)
            stdin.flush()
        out = stdout.read().decode("utf-8", errors="replace")
        err = stderr.read().decode("utf-8", errors="replace")
        rc = stdout.channel.recv_exit_status()
        return int(rc), out, err
    except Exception as exc:
        raise VcfOpsAutomationError(f"SSH to {username}@{host} failed: {exc}") from exc
    finally:
        try:
            client.close()
        except Exception:
            pass


def run_vmsp_shutdown_via_sddc_ssh(
    sddc_host: str,
    *,
    vcf_user: str = "vcf",
    vcf_password: str = "",
    root_password: str = "",
    script_path: str = "/opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh",
    timeout: float = 900.0,
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Trigger Broadcom KB 454795 VMSP shutdown script on SDDC Manager via SSH.

    Connects as `vcf` (or configured SSH user), elevates via `su -` using `root_password`
    (or runs directly if already `root`), and executes `vcf_services_runtime_shutdown.sh`.
    """
    host = str(sddc_host or "").strip()
    if not host:
        raise VcfOpsAutomationError("SDDC Manager host/FQDN is required for VMSP shutdown script.")
    if not vcf_password:
        raise VcfOpsAutomationError("SDDC_SSH_PASSWORD is required in .env to run VMSP shutdown via SSH.")
    if vcf_user != "root" and not root_password:
        raise VcfOpsAutomationError("SDDC_ROOT_PASSWORD is required in .env to switch to root on SDDC Manager.")

    if log_fn:
        log_fn("info", "VMSP Shutdown (KB 454795)", f"Running {script_path} on {host} via SSH...")

    if vcf_user == "root":
        cmd = f"bash {script_path}"
        stdin_text = None
    else:
        cmd = f"su - root -c 'bash {script_path}'"
        stdin_text = f"{root_password}\n"

    rc, out, err = _ssh_exec_with_paramiko(
        host,
        vcf_user,
        vcf_password,
        cmd,
        timeout=timeout,
        stdin_text=stdin_text,
    )
    tail = "\n".join((out or err).splitlines()[-25:])
    if rc != 0:
        msg = f"VMSP shutdown script on {host} exited with code {rc}."
        if log_fn:
            log_fn("error", "VMSP Shutdown (KB 454795)", msg)
        raise VcfOpsAutomationError(f"{msg} Output tail: {tail[:400]}")

    detail = f"Broadcom KB 454795 VMSP shutdown script completed on {host} (exit 0)."
    if log_fn:
        log_fn("info", "VMSP Shutdown (KB 454795)", detail)
    return {
        "ok": True,
        "host": host,
        "script": script_path,
        "returncode": rc,
        "detail": detail,
        "output_tail": tail,
    }


def check_vmsp_pod_health_via_ssh(
    cp_host: str,
    *,
    ssh_user: str = "vmware-system-user",
    ssh_password: str = "",
    timeout: float = 45.0,
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Experimental: Inspect VMSP Kubernetes node/pod recovery status via SSH (KB 454795 Step 4).

    Checks:
      1. `kubectl get nodes` (flags any nodes stuck in `Ready,SchedulingDisabled`)
      2. `kubectl get configmap power-off-marker -n vmsp-platform` (exists = recovery incomplete)
      3. `kubectl get pods -A` (lists any pods not in `Running` or `Completed` state)
    """
    host = str(cp_host or "").strip()
    if not host:
        raise VcfOpsAutomationError("VMSP Control Plane node host/IP is required.")
    if not ssh_password:
        raise VcfOpsAutomationError(
            "VMSP_SSH_PASSWORD (password for vmware-system-user) is required in .env to run VMSP Pod Health Diagnostics."
        )

    probe_cmd = (
        "sudo -S bash -c '"
        "export KUBECONFIG=/etc/kubernetes/admin.conf; "
        "echo ===NODES===; kubectl get nodes --no-headers 2>&1; "
        "echo ===MARKER===; kubectl get configmap power-off-marker -n vmsp-platform --no-headers 2>&1 || echo NOT_FOUND; "
        "echo ===UNHEALTHY_PODS===; kubectl get pods -A --no-headers 2>&1 | grep -vE \"(Running|Completed)\" || true"
        "'"
    )
    rc, out, err = _ssh_exec_with_paramiko(
        host,
        ssh_user,
        ssh_password,
        probe_cmd,
        timeout=timeout,
        stdin_text=f"{ssh_password}\n",
    )

    sections: dict[str, list[str]] = {"nodes": [], "marker": [], "unhealthy_pods": []}
    cur: str | None = None
    for raw_line in (out or "").splitlines():
        line = raw_line.strip()
        if not line or "[sudo]" in line.lower():
            continue
        if line == "===NODES===":
            cur = "nodes"
            continue
        if line == "===MARKER===":
            cur = "marker"
            continue
        if line == "===UNHEALTHY_PODS===":
            cur = "unhealthy_pods"
            continue
        if cur:
            sections[cur].append(line)

    scheduling_disabled = [n for n in sections["nodes"] if "SchedulingDisabled" in n]
    marker_text = " ".join(sections["marker"])
    power_off_marker_present = bool(marker_text) and ("NOT_FOUND" not in marker_text) and ("NotFound" not in marker_text)
    unhealthy_pods = [p for p in sections["unhealthy_pods"] if p and not p.startswith("No resources")]

    healthy = (rc == 0) and (not scheduling_disabled) and (not power_off_marker_present) and (len(unhealthy_pods) == 0)
    summary = (
        f"VMSP healthy on {host}: {len(sections['nodes'])} node(s) Ready, power-off-marker absent, 0 unhealthy pods."
        if healthy
        else (
            f"VMSP recovery still in progress / needs attention on {host}: "
            f"cordoned_nodes={len(scheduling_disabled)}, power_off_marker={'PRESENT' if power_off_marker_present else 'absent'}, "
            f"unhealthy_pods={len(unhealthy_pods)}."
        )
    )
    if log_fn:
        log_fn("info" if healthy else "warning", "VMSP Pod Health (Experimental)", summary)
    return {
        "ok": True,
        "experimental": True,
        "healthy": healthy,
        "host": host,
        "nodes": sections["nodes"],
        "scheduling_disabled_nodes": scheduling_disabled,
        "power_off_marker_present": power_off_marker_present,
        "unhealthy_pods": unhealthy_pods[:50],
        "unhealthy_pod_count": len(unhealthy_pods),
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# Section 4: vSAN Datastore Readiness Check
# ---------------------------------------------------------------------------

def check_vsan_datastore_readiness(
    vc_cfg: VCenterConfig,
    *,
    log_fn: Callable[[str, str, str], None] | None = None,
) -> dict[str, Any]:
    """Check vSAN datastore mount/accessibility status on a vCenter Server."""
    try:
        with VCenterClient(vc_cfg) as client:
            datastores = client.list_datastores()
    except VCenterApiError as exc:
        return {
            "ok": False,
            "vcenter": vc_cfg.host,
            "vsan_present": False,
            "all_accessible": False,
            "datastores": [],
            "error": str(exc),
            "summary": f"Could not query datastores on {vc_cfg.host}: {exc}",
        }

    vsan_ds = [ds for ds in datastores if isinstance(ds, dict) and str(ds.get("type") or "").upper() == "VSAN"]
    if not vsan_ds:
        return {
            "ok": True,
            "vcenter": vc_cfg.host,
            "vsan_present": False,
            "all_accessible": True,
            "datastores": [],
            "summary": f"No vSAN datastores detected on {vc_cfg.host}.",
        }

    inaccessible = [ds for ds in vsan_ds if ds.get("accessible") is False]
    all_acc = len(inaccessible) == 0
    summary = (
        f"vSAN ready on {vc_cfg.host}: {len(vsan_ds)}/{len(vsan_ds)} vSAN datastore(s) accessible."
        if all_acc
        else f"vSAN WARNING on {vc_cfg.host}: {len(inaccessible)}/{len(vsan_ds)} vSAN datastore(s) inaccessible ({', '.join(str(d.get('name') or d.get('datastore')) for d in inaccessible)})."
    )
    if log_fn:
        log_fn("info" if all_acc else "warning", f"vSAN Readiness ({vc_cfg.host})", summary)
    return {
        "ok": all_acc,
        "vcenter": vc_cfg.host,
        "vsan_present": True,
        "all_accessible": all_acc,
        "datastores": [
            {
                "name": str(d.get("name") or d.get("datastore") or ""),
                "accessible": d.get("accessible", True),
                "free_space": d.get("free_space"),
                "capacity": d.get("capacity"),
            }
            for d in vsan_ds
        ],
        "summary": summary,
    }


# ---------------------------------------------------------------------------
# Section 6: Webhook Notifications (Discord, Slack, Teams, Pushover, Generic)
# ---------------------------------------------------------------------------

def _format_duration(seconds: float | int | None) -> str:
    if seconds is None or seconds < 0:
        return ""
    total = int(seconds)
    mins, secs = divmod(total, 60)
    hrs, mins = divmod(mins, 60)
    if hrs > 0:
        return f"{hrs}h {mins}m {secs}s"
    if mins > 0:
        return f"{mins}m {secs}s"
    return f"{secs}s"


def build_webhook_payload(
    webhook_url: str,
    *,
    title: str,
    message: str,
    level: str = "info",
    elapsed_sec: float | int | None = None,
    details: dict[str, Any] | None = None,
) -> tuple[bytes, str]:
    """Build a platform-appropriate webhook payload and Content-Type for Discord/Slack/Teams/Pushover/Generic."""
    url_l = str(webhook_url or "").strip().lower()
    dur = _format_duration(elapsed_sec)
    dur_suffix = f" (elapsed: {dur})" if dur else ""
    lvl = str(level or "info").lower()
    icon = "✅" if lvl in ("info", "ok", "success") else ("⚠️" if lvl == "warning" else "❌")
    full_text = f"{icon} **{title}**{dur_suffix}\n{message}"

    # Discord webhook
    if "discord.com/api/webhooks" in url_l or "discordapp.com/api/webhooks" in url_l:
        color = 0x22C55E if lvl in ("info", "ok", "success") else (0xF59E0B if lvl == "warning" else 0xEF4444)
        body = {
            "content": f"{icon} **{title}**{dur_suffix}",
            "embeds": [{"title": title, "description": message, "color": color}],
        }
        return json.dumps(body).encode("utf-8"), "application/json"

    # Slack incoming webhook
    if "hooks.slack.com" in url_l:
        body = {"text": f"{icon} *{title}*{dur_suffix}\n{message}"}
        return json.dumps(body).encode("utf-8"), "application/json"

    # Microsoft Teams / Power Automate webhook
    if "webhook.office.com" in url_l or "powerplatform.com" in url_l or "logic.azure.com" in url_l:
        theme = "22C55E" if lvl in ("info", "ok", "success") else ("F59E0B" if lvl == "warning" else "EF4444")
        body = {
            "@type": "MessageCard",
            "@context": "http://schema.org/extensions",
            "themeColor": theme,
            "summary": title,
            "title": f"{icon} {title}{dur_suffix}",
            "text": message,
        }
        return json.dumps(body).encode("utf-8"), "application/json"

    # Pushover API (expects token/user in query params or details)
    if "api.pushover.net" in url_l:
        form_data = {
            "title": f"{title}{dur_suffix}",
            "message": message,
        }
        if isinstance(details, dict):
            if details.get("pushover_token"):
                form_data["token"] = str(details["pushover_token"])
            if details.get("pushover_user"):
                form_data["user"] = str(details["pushover_user"])
        return urllib.parse.urlencode(form_data).encode("utf-8"), "application/x-www-form-urlencoded"

    # Generic JSON webhook
    body = {
        "title": title,
        "message": message,
        "level": lvl,
        "elapsed_sec": int(elapsed_sec) if elapsed_sec is not None else None,
        "elapsed_human": dur,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "text": full_text,
        "details": details or {},
    }
    return json.dumps(body).encode("utf-8"), "application/json"


def send_webhook_notification(
    webhook_url: str,
    *,
    title: str,
    message: str,
    level: str = "info",
    elapsed_sec: float | int | None = None,
    details: dict[str, Any] | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """Send a concise pass/fail webhook notification. No-op if `webhook_url` is blank."""
    url = str(webhook_url or "").strip()
    if not url:
        return {"ok": True, "skipped": True, "detail": "No WEBHOOK_URL configured."}
    payload_bytes, content_type = build_webhook_payload(
        url,
        title=title,
        message=message,
        level=level,
        elapsed_sec=elapsed_sec,
        details=details,
    )
    req = urllib.request.Request(
        url,
        data=payload_bytes,
        headers={"Content-Type": content_type, "User-Agent": "VCF-Shutdown-Startup-Manager/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return {
                "ok": True,
                "skipped": False,
                "http_status": int(resp.status),
                "detail": f"Webhook delivered (HTTP {resp.status}).",
            }
    except urllib.error.HTTPError as exc:
        raise VcfOpsAutomationError(f"Webhook HTTP {exc.code}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise VcfOpsAutomationError(f"Webhook unreachable: {exc.reason}") from exc
