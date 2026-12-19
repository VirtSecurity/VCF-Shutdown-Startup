# VCF 9.x Shutdown & Startup Manager

A standalone, local Python + Web UI tool for **importing, classifying, gracefully shutting down, and starting up** VMware Cloud Foundation (**VCF 9.1.x+**) environments in Broadcom TechDocs order — interactively via browser or headlessly from a task scheduler.

Supports **multiple Management Domains**, **multiple VI Workload Domains** (with explicit Workload ↔ Management links), **VKS Supervisors / Namespaces / Workload Clusters**, **VCF Services Runtime (VMSP)**, and **VMSP-hosted pod services** (such as VCF Operations Fleet Management).

## Table of Contents

- [Features](#features)
- [Requirements](#requirements)
- [Installation](#installation)
- [Launching the Application](#launching-the-application)
- [Headless CLI & Task Scheduler Mode](#headless-cli--task-scheduler-mode)
- [Shutdown & Startup Orders](#shutdown--startup-orders)
- [Optional Homelab Automation & Experimental Features](#optional-homelab-automation--experimental-features)
- [Quick-Start Workflow](#quick-start-workflow)
- [Sharing & Security Notes](#sharing--security-notes)
- [License & Disclaimer](#license--disclaimer)

## Features

### Import & Classify (`vcf-catalog.json`)

- Import Broadcom VCF 9.x Installer JSONs (Management Domain, VI Workload Domain, NSX Edge) via file upload or raw paste, or simply add your Management and Workload Domain vCenter FQDNs.
- **Direct vCenter API Auto-Discovery** (no DNS required for VKS or internal VMs): automatically discovers ESXi hosts, VMs, VKS Supervisors (with Kubernetes VIP IP), vSphere Namespaces, Supervisor Control Plane VMs, VKS Workload Cluster VMs, VMSP Services Runtime VMs, and Licensing VMs.
- **Live DNS + Ping + HTTP/HTTPS Fingerprinting**: resolves IPs and probes systems to identify ESXi, vCenter, NSX Manager, NSX Edge, SDDC Manager, VCF Operations, and VMSP Pods, with editable Domain Classification, Domain Assignment, and System Type dropdowns.

### VCF Shutdown (Broadcom VCF 9.1.x TechDocs Order)

- Ordered top-to-bottom: **VKS First → VI Workload Domain(s) Second → Management Domain(s) Last**.
- Lists **Other / Non-VCF VMs** per domain with individual **Shut Down Guest OS** and **Power Off** fallback actions.
- Ordered appliance shutdown leaving **NSX next-to-last** and **vCenter last**, followed by **Steps A → B0 → B1 → B2 → B3 → C**:
  - **Step A:** vSAN cluster shutdown check (auto-skipped on non-vSAN domains)
  - **Step B0:** Consolidates powered-off and running VMs onto the lowest-order ESXi host by natural DNS name
  - **Step B1:** Parallel Maintenance Mode across non-anchor ESXi hosts (with direct ESXi `/sdk` SOAP fallback for EAM-locked Supervisor VMs) + optional host power-off
  - **Step B2:** Graceful vCenter shutdown (with pre-shutdown verification saved to `vcf-startup-plan.json`)
  - **Step B3:** Final/lowest-order ESXi host handling (keeps Management anchor host out of Maintenance Mode for clean restart)
  - **Step C:** ESXi host power-off from highest-order down to lowest-order host
- Includes Broadcom **KB 454795** support for **VCF Services Runtime (VMSP)** and a **One-Click Magic Shutdown** orchestrator with **Abort / Stop** and **Reset / Start Over**.

### VCF Startup (Exact Reverse Order)

- Ordered top-to-bottom: **Management Domain(s) First → VI Workload Domain(s) Second → VKS Last**, backed by `vcf-startup-plan.json`.
- **Live Host & vCenter Readiness Monitor** (parallel ICMP ping + HTTPS 443 + Maintenance Mode checks).
- **Steps S1 → S6:** Parallel Exit Maintenance Mode (`S1`) → Direct ESXi vCenter Power-On with all-host scan (`S2`) → NSX (`S3`) → Core Standalone Appliances (`S4`) → VMSP Control Plane + 5-min wait + VMSP Workers (`S5a`/`S5b`) → VMSP-Hosted Pod Services HTTPS + Ping availability monitoring (`S6`).
- Includes a **One-Click Magic Start** orchestrator, **Reset / Start Over**, and an embedded **VMSP Startup & Recovery Guide**.

### Setup & Logs

- **Setup tab:** Manage environment-specific usernames (pre-filled with standard defaults) and masked passwords stored locally in `.env`, plus a **Clear All Local Data (Factory Reset)** control.
- **Logs tab:** Live activity log with filters and **Copy All / Copy Warnings / Copy Errors / Copy Selected** buttons.

## Requirements

- **Python 3.10+** (tested on Python 3.13 on Windows 11)
- Required Python packages (in `requirements.txt`):
  - `requests>=2.32.0`
  - `urllib3>=2.2.0`
  - `pypsrp>=0.9.0`
- Optional package for automated SSH features (KB 454795 VMSP shutdown & VMSP pod health diagnostics):
  - `paramiko` (`pip install paramiko`)

## Installation

### Windows (PowerShell)

```powershell
cd C:\Projects\Shutdown-Startup-VCF
python -m venv .venv
.\.venv\Scripts\pip.exe install -r requirements.txt
Copy-Item .env.example .env
```

### Linux / macOS

```bash
cd /path/to/Shutdown-Startup-VCF
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env
```

Edit `.env` with your environment credentials—or leave it at defaults and configure usernames and passwords directly from the **Setup** tab in the web UI.

## Launching the Application

By default, the web server listens on **`http://127.0.0.1:8766`** and opens your browser automatically.

### Windows (PowerShell)

```powershell
.\.venv\Scripts\python.exe gui.py
```

### Linux / macOS

```bash
.venv/bin/python gui.py
```

### Command-Line Options

| Flag / Switch | Default | Description |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | Bind address (`0.0.0.0` to listen on all interfaces) |
| `--port` | `8766` | TCP port to listen on |
| `--env` | `.env` | Path to credentials `.env` file |
| `--no-browser` | *(off)* | Start the server without auto-opening a browser tab |
| `--ShutdownAll` / `ShutdownAll` | *(off)* | Run hands-free Full VCF Fleet Graceful Shutdown headlessly (no web UI) and exit |
| `--StartupAll` / `StartupAll` | *(off)* | Run hands-free Full VCF Fleet Ordered Startup headlessly (no web UI; requires `vcf-startup-plan.json`) and exit |
| `--dry-run` / `--preflight` | *(off)* | Non-destructive Preflight / Dry-Run check (validates credentials, vSAN, anchor hosts, startup plan & prints planned order) |

Example on a custom port:

```powershell
.\.venv\Scripts\python.exe gui.py --host 0.0.0.0 --port 8770 --no-browser
```

## Headless CLI & Task Scheduler Mode

For automated scheduling (Windows Task Scheduler, cron, or automation scripts), you can invoke the full hands-free shutdown, startup, or dry-run preflight directly from the command line **without starting the web server**:

```powershell
# Non-destructive preflight / dry-run check (validates credentials, vSAN, startup plan & execution order)
.\.venv\Scripts\python.exe gui.py --preflight
.\.venv\Scripts\python.exe gui.py --ShutdownAll --dry-run
.\.venv\Scripts\python.exe gui.py --StartupAll --dry-run

# Full graceful shutdown of the entire VCF fleet (VKS -> Workload -> Management -> ESXi Hosts)
.\.venv\Scripts\python.exe gui.py --ShutdownAll
# Also accepts: gui.py ShutdownAll  or  gui.py --shutdown-all

# Full ordered startup of the entire VCF fleet (Management -> Workload -> VKS)
# Exits with code 1 if vcf-startup-plan.json is missing.
.\.venv\Scripts\python.exe gui.py --StartupAll
# Also accepts: gui.py StartupAll  or  gui.py --startup-all
```

- Live timestamped progress is streamed to `stdout` (errors to `stderr`) and logged to `logs/activity.log`.
- **Exit codes:** `0` = completed, `1` = failed / cancelled / missing startup plan, `2` = invalid arguments, `130` = interrupted (`Ctrl+C`).

> [!TIP]
> **Windows Task Scheduler:** Set **Program/script** to `C:\Projects\Shutdown-Startup-VCF\.venv\Scripts\python.exe`, **Add arguments** to `gui.py --ShutdownAll` (or `gui.py --StartupAll`), and **Start in** to `C:\Projects\Shutdown-Startup-VCF`.

## Shutdown & Startup Orders

### Shutdown Order (Top → Bottom)

VCF Shutdown powers down domains strictly from top-layer workloads down to the Management Domain:

1. **Stage 1 — VKS (Supervisors, Namespaces & Workload Clusters)**
   - Pause Cluster API / VKS Workload Cluster VMs → verify vSphere Namespaces → stop vSphere Supervisor Control Plane VMs (via direct ESXi `/sdk` SOAP for EAM-locked Supervisor VMs).
2. **Stage 2 — VI Workload Domain(s)** *(all Workload Domains shut down before touching Management)*
   - Non-VCF / Other VMs (Guest OS Shutdown → Power Off fallback) → NSX Edge Nodes → NSX Manager Nodes.
   - **Steps A → B0 → B1 → B2 → B3 → C:** vSAN check → consolidate VMs onto lowest-order ESXi host → parallel Maintenance Mode (+ optional host power-off) on other hosts → save pre-vCenter verification to `vcf-startup-plan.json` → shut down Workload vCenter → lowest-order host Maintenance Mode → power off remaining ESXi hosts (highest → lowest) → vSAN Witness (if present).
3. **Stage 3 — Management Domain(s)** *(shut down LAST)*
   - Non-VCF / Other VMs → **VCF Services Runtime (VMSP)** & pod services (KB 454795) → standalone Management Appliances (VCF Automation → Ops for Networks → Collectors → Licensing → VCF Operations → Logs → SDDC Manager) → Management NSX Edges & Managers *(next-to-last)*.
   - **Steps A → B0 → B1 → B2 → B3 → C:** Consolidate VMs onto lowest-order Management ESXi host → parallel Maintenance Mode + power-off on other hosts → shut down Management vCenter **last** → keep lowest-order Management host ready for restart → power off remaining ESXi hosts (highest → lowest) → vSAN Witness (if present).

> [!NOTE]
> **Graceful Resume on Restart:** Both **One-Click Magic Shutdown** and **One-Click Magic Start** persist live progress to `vcf-shutdown-state.json`. If `gui.py` is restarted mid-operation, it automatically resumes from live state and skips components already in their target state.

### Startup Order (Exact Reverse)

> [!IMPORTANT]
> **Startup requires `vcf-startup-plan.json`.** This file is generated automatically during shutdown to record the exact reversed power-on sequence and lowest-order anchor host for each domain while vCenter is still online. If `vcf-startup-plan.json` is missing, all Startup actions are disabled in the UI and rejected by the API/CLI (HTTP `400` / exit code `1`).

Once ESXi hosts are powered back on, VCF Startup brings the fleet up in exact reverse order:

1. **Stage 1 — Management Domain(s) FIRST**
   - **Step S1:** Exit Maintenance Mode on Management ESXi hosts in parallel (lowest → highest).
   - **Step S2:** Power on Management vCenter directly on the lowest-order ESXi host via ESXi `/sdk` SOAP (with all-host scan fallback if vCenter moved), then verify all hosts are out of Maintenance Mode and vSAN datastores are accessible.
   - **Step S3:** Power on Management NSX Managers (& Edges).
   - **Step S4:** Power on standalone Core Management Appliances (`SDDC Manager` → `VCF Operations` → `VCF Licensing` → `Collectors`).
   - **Step S5a / S5b:** Power on VMSP Control Plane VMs first (smaller CPU/RAM), wait **5 minutes**, then power on VMSP Worker VMs.
   - **Step S6:** Monitor VMSP-hosted pod services (e.g., VCF Operations Fleet Management) via HTTPS + ICMP ping while VMSP automatic recovery completes (allow 15–20 minutes).
2. **Stage 2 — VI Workload Domain(s) SECOND**
   - **Step S1:** Exit Maintenance Mode on Workload ESXi hosts in parallel.
   - **Step S2:** Power on Workload vCenter via Management vCenter, then verify all Workload hosts are out of Maintenance Mode.
   - **Step S3:** Power on Workload NSX Managers & NSX Edge Nodes.
3. **Stage 3 — VKS LAST**
   - Power on Supervisor Control Plane VMs & VKS Workload Cluster VMs.

## Optional Homelab Automation & Experimental Features

All features below are strictly **opt-in** and never affect standard Shutdown/Startup unless configured:

### ESXi Host Power-On Hooks *(Experimental / Community-Tested)*

Configure per-host on the **Import & Classify** tab under each ESXi host's **Power-On Hook (Exp.)** dropdown:

- **Wake-on-LAN (WoL):** Sends a 102-byte UDP magic packet to the host's `mac_address`.
- **Standard DMTF Redfish API:** Queries `/redfish/v1/Systems` on `bmc_host` (Dell iDRAC, HPE iLO, Supermicro, Lenovo XCC) and sends `ResetType: On` using `BMC_DEFAULT_USERNAME` / `BMC_DEFAULT_PASSWORD` from `.env`.
- **Custom Command Hook:** Runs a user-defined command (supports `{host}`, `{fqdn}`, `{ip}` placeholders, e.g., `ipmitool` or smart-plug CLI).

> [!NOTE]
> Unit-tested against mocked Redfish and WoL responses; not tested against bare-metal BMC hardware by the author.

### Automated VMSP Shutdown (KB 454795) & VCF Operations Offline/Online

- **VMSP Shutdown:** Set `AUTO_VMSP_SHUTDOWN=1`, `SDDC_SSH_PASSWORD`, and `SDDC_ROOT_PASSWORD` in `.env` (requires `pip install paramiko`), or click **Run VMSP KB 454795** on the Shutdown tab.
- **VCF Ops CaSA API:** Set `AUTO_VCF_OPS_CASA=1` and `VCF_OPS_PASSWORD` in `.env` to automatically take VCF Operations **Offline** before shutdown and **Online** during startup (or use the **VCF Ops Offline / Online** buttons).

### Preflight / Dry-Run Validation

Click **Preflight / Dry-Run** on either the Shutdown or Startup tab (or run `gui.py --preflight`) to validate vCenter credentials, `ESXI_ROOT_PASSWORD`, vSAN datastore accessibility, running non-VCF VMs, anchor hosts, and `vcf-startup-plan.json` without making any changes.

### vSAN Datastore Readiness & Witness Appliance

- Startup automatically verifies vSAN datastore accessibility via vCenter REST API before powering on VMs.
- Hosts/appliances classified as **`vSAN Witness Appliance`** (`vsan_witness`) are ordered **last off** (after cluster ESXi hosts) and **first on** (before cluster ESXi hosts).

### VCF Automation & VMSP Pod Health Diagnostics *(Experimental / Untested)*

- VMs matching `vcf-automation` / `vcfa` are auto-classified as `VCF Automation (Experimental)`.
- Click **Check VMSP Pods (Exp.)** on the Startup tab (requires `VMSP_SSH_PASSWORD` and `paramiko`) to inspect `kubectl get nodes`, the `power-off-marker` ConfigMap, and non-Running pods on a VMSP Control Plane node per KB 454795.

> [!NOTE]
> Marked experimental/untested as the author does not have VCF Automation deployed.

### Webhook Notifications (Scheduled Runs)

Set `WEBHOOK_URL` in `.env` (auto-formats payloads for **Discord**, **Slack**, **Microsoft Teams**, **Pushover**, or generic JSON) to receive pass/fail summaries with elapsed time when `ShutdownAll` or `StartupAll` finishes. Use **Test Webhook** on the Startup tab to verify delivery.

## Quick-Start Workflow

1. **Configure Credentials (`Setup` tab):** Verify or update usernames (`VCENTER_MGMT_USERNAME`, `VCENTER_WLD_USERNAME`, `ESXI_ROOT_USERNAME`, `SDDC_MANAGER_USERNAME`) and enter the corresponding passwords.
2. **Import & Classify (`Import & Classify` tab):** Add your Management and Workload Domains (with vCenter FQDNs and Workload → Management parent links) or import your VCF Installer JSON(s), click **Discover VMs & VKS from vCenter**, add any VMSP-hosted pod services manually, and run **Probe All**.
3. **Shut Down (`VCF Shutdown` tab):** Run **Preflight / Dry-Run** if desired, then step through VKS → Workload Domain(s) → Management Domain(s), or use **One-Click Magic Shutdown**.
4. **Start Up (`VCF Startup` tab):** Watch the **Live Readiness Monitor** as ESXi hosts power back on, then step through **S1 → S6** or run **One-Click Magic Start**.

## Sharing & Security Notes

The included `.gitignore` excludes all sensitive and environment-specific files so credentials, IPs, and hostnames are never committed or shared:

- `.env` (credentials)
- `vcf-catalog.json` (imported domains, FQDNs, IPs, and VMs)
- `vcf-shutdown-state.json` & `vcf-startup-plan.json` (runtime state snapshots)
- `logs/`, `vcf-specs/`, `.config/`, `.venv/`

Before zipping or sharing this folder manually, you can click **Clear All Local Data (Factory Reset)** on the **Setup** tab (or delete the files above) so only the source code, `requirements.txt`, `.env.example`, `.gitignore`, `LICENSE`, and `README.md` remain.

## License & Disclaimer

Licensed under the [MIT License](LICENSE) — Copyright © 2026 **Jonathan Copeland (VirtSecurity)**.

*Disclaimer: This is an independent community tool and is not affiliated with, endorsed by, or supported by Broadcom or VMware.*
