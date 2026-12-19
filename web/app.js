// VCF 9.x Shutdown & Startup Manager — Standalone Frontend

const appData = {
  activePage: "vcf_import",
  updatedAt: null,
  logs: [],
  logsFilePath: "",
  logsFilter: "all",
  logsSearch: "",
  logsErrorCount: 0,
  setupState: null,
  vcfCatalog: null,
  vcfCatalogLoading: false,
  vcfCatalogProbing: false,
  vcfCatalogDiscovering: false,
  vcfCatalogFilter: "ALL",
  vcfShutdownState: null,
  vcfShutdownLoading: false,
  vcfShutdownAutoRefreshEnabled: false,
  vcfShutdownAutoRefreshTimer: null,
  vcfShutdownAutoRefreshCountdown: 15,
  vcfShutdownVksInProgress: false,
  vcfShutdownDomainsInProgress: {},
  vcfStartupState: null,
  vcfStartupLoading: false,
  vcfStartupAutoRefreshEnabled: false,
  vcfStartupAutoRefreshTimer: null,
  vcfStartupAutoRefreshCountdown: 15,
};

const el = {
  globalBanner: document.getElementById("globalBanner"),
  vcfImportPageContainer: document.getElementById("vcfImportPageContainer"),
  vcfShutdownPageContainer: document.getElementById("vcfShutdownPageContainer"),
  vcfStartupPageContainer: document.getElementById("vcfStartupPageContainer"),
  setupPageContainer: document.getElementById("setupPageContainer"),
  logsPageContainer: document.getElementById("logsPageContainer"),
  navVcfImportBtn: document.getElementById("navVcfImportBtn"),
  navVcfShutdownBtn: document.getElementById("navVcfShutdownBtn"),
  navVcfStartupBtn: document.getElementById("navVcfStartupBtn"),
  navSetupBtn: document.getElementById("navSetupBtn"),
  navLogsBtn: document.getElementById("navLogsBtn"),
  updatedAt: document.getElementById("updatedAt"),
  refreshBtn: document.getElementById("refreshBtn"),
  toast: document.getElementById("toast"),
};

let toastTimer = null;
function showToast(message) {
  if (!el.toast) return;
  el.toast.textContent = String(message || "");
  el.toast.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.toast.classList.add("hidden"), 4500);
}

function showBanner(message) {
  if (!el.globalBanner) return;
  el.globalBanner.textContent = String(message || "");
  el.globalBanner.classList.remove("hidden");
}

function clearBanner() {
  if (!el.globalBanner) return;
  el.globalBanner.textContent = "";
  el.globalBanner.classList.add("hidden");
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function updateUpdatedAt() {
  appData.updatedAt = new Date();
  if (el.updatedAt) {
    el.updatedAt.textContent = `Updated ${appData.updatedAt.toLocaleTimeString()}`;
  }
}

async function fetchJson(url) {
  const resp = await fetch(url);
  let data = {};
  try {
    data = await resp.json();
  } catch {
    data = {};
  }
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status} on ${url}`);
  }
  updateUpdatedAt();
  return data;
}

async function postJson(url, payload) {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  let data = {};
  try {
    data = await resp.json();
  } catch {
    data = {};
  }
  if (!resp.ok) {
    throw new Error(data.error || `HTTP ${resp.status} on ${url}`);
  }
  updateUpdatedAt();
  return data;
}

function updatePageNav() {
  const page = appData.activePage;
  const btns = [
    [el.navVcfImportBtn, "vcf_import"],
    [el.navVcfShutdownBtn, "vcf_shutdown"],
    [el.navVcfStartupBtn, "vcf_startup"],
    [el.navSetupBtn, "setup"],
    [el.navLogsBtn, "logs"],
  ];
  for (const [btn, key] of btns) {
    if (btn) btn.classList.toggle("active", page === key);
  }
  if (el.navLogsBtn) {
    const errCnt = Number(appData.logsErrorCount || 0);
    el.navLogsBtn.textContent = errCnt > 0 ? `Logs (${errCnt} err)` : "Logs";
  }
  if (el.vcfImportPageContainer) el.vcfImportPageContainer.classList.toggle("hidden", page !== "vcf_import");
  if (el.vcfShutdownPageContainer) el.vcfShutdownPageContainer.classList.toggle("hidden", page !== "vcf_shutdown");
  if (el.vcfStartupPageContainer) el.vcfStartupPageContainer.classList.toggle("hidden", page !== "vcf_startup");
  if (el.setupPageContainer) el.setupPageContainer.classList.toggle("hidden", page !== "setup");
  if (el.logsPageContainer) el.logsPageContainer.classList.toggle("hidden", page !== "logs");
}

async function setActivePage(page) {
  const valid = ["vcf_import", "vcf_shutdown", "vcf_startup", "setup", "logs"];
  const target = valid.includes(page) ? page : "vcf_import";
  if (appData.activePage === "vcf_shutdown" && target !== "vcf_shutdown") {
    stopVcfShutdownAutoRefresh();
  }
  if (appData.activePage === "vcf_startup" && target !== "vcf_startup") {
    stopVcfStartupAutoRefresh();
  }
  appData.activePage = target;
  clearBanner();
  updatePageNav();
  if (target === "vcf_import") {
    renderVcfImportPage();
    await loadVcfCatalog(true);
  } else if (target === "vcf_shutdown") {
    renderVcfShutdownPage();
    await loadVcfShutdownState(true);
  } else if (target === "vcf_startup") {
    renderVcfStartupPage();
    await loadVcfStartupState(true);
    if (!appData.vcfStartupAutoRefreshEnabled) startVcfStartupAutoRefresh();
  } else if (target === "setup") {
    await loadSetupState();
  } else if (target === "logs") {
    await loadLogs();
  }
}

async function loadSetupState() {
  try {
    appData.setupState = await fetchJson("/api/setup");
    if (appData.activePage === "setup") renderSetupPage();
  } catch (err) {
    showBanner(err.message);
  }
}

function renderSetupPage() {
  if (!el.setupPageContainer) return;
  const st = appData.setupState || {};
  const envStatus = st.env_status || {};
  const envUsernames = st.env_usernames || {};
  const vcfGroups = [
    {
      title: "Management Domain vCenter",
      desc: "Used for Management Domain API discovery, VM/Host status, and ordered shutdown/startup.",
      userKey: "VCENTER_MGMT_USERNAME",
      userPlaceholder: "administrator@vsphere.local",
      passKey: "VCENTER_MGMT_PASSWORD",
    },
    {
      title: "Workload Domain vCenter",
      desc: "Used for Workload Domain discovery (VKS Supervisors, Namespaces, VMs, Hosts) and lifecycle actions.",
      userKey: "VCENTER_WLD_USERNAME",
      userPlaceholder: "administrator@vsphere.local",
      passKey: "VCENTER_WLD_PASSWORD",
    },
    {
      title: "ESXi Hosts (Direct /sdk SOAP)",
      desc: "Used for direct ESXi Maintenance Mode, Supervisor CP VM shutdown, and vCenter power-on.",
      userKey: "ESXI_ROOT_USERNAME",
      userPlaceholder: "root",
      passKey: "ESXI_ROOT_PASSWORD",
    },
    {
      title: "SDDC Manager",
      desc: "Used for SDDC Manager API queries and Runtime Management Services shutdown.",
      userKey: "SDDC_MANAGER_USERNAME",
      userPlaceholder: "administrator@vsphere.local",
      passKey: "SDDC_MANAGER_PASSWORD",
    },
    {
      title: "VCF Installer / Shared Fallback",
      desc: "Optional fallback credentials if domain-specific credentials are not set.",
      userKey: "VCF_INSTALLER_USERNAME",
      userPlaceholder: "admin@local",
      passKey: "VCF_INSTALLER_PASSWORD",
    },
  ];

  const rowsHtml = vcfGroups
    .map((g) => {
      const savedUser = String(envUsernames[g.userKey] || "").trim();
      const uVal = savedUser || g.userPlaceholder;
      const pInfo = envStatus[g.passKey] || {};
      const pSet = Boolean(pInfo.is_set);
      const uPill = savedUser
        ? `<span class="vlan-status-pill vlan-status-deployed">Saved</span>`
        : `<span class="vlan-status-pill vlan-status-missing">Default</span>`;
      const pPill = pSet
        ? `<span class="vlan-status-pill vlan-status-deployed">Set (${escapeHtml(pInfo.length || 0)} chars)</span>`
        : `<span class="vlan-status-pill vlan-status-missing">Not Set</span>`;
      return `
        <div class="bridge-port-item" style="padding:10px; margin-bottom:10px;">
          <div style="margin-bottom:8px;">
            <strong style="font-size:0.92rem;">${escapeHtml(g.title)}</strong>
            <div class="switch-meta">${escapeHtml(g.desc)}</div>
          </div>
          <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap:10px;">
            <div>
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <label class="mono" style="font-size:0.76rem; font-weight:600;">${escapeHtml(g.userKey)}</label>
                ${uPill}
              </div>
              <input type="text" class="input-text vcf-env-input" data-key="${escapeHtml(g.userKey)}" data-orig="${escapeHtml(savedUser)}" value="${escapeHtml(uVal)}" placeholder="${escapeHtml(g.userPlaceholder)}" autocomplete="off" style="width:100%;" />
            </div>
            <div>
              <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
                <label class="mono" style="font-size:0.76rem; font-weight:600;">${escapeHtml(g.passKey)}</label>
                ${pPill}
              </div>
              <input type="password" class="input-text vcf-env-input" data-key="${escapeHtml(g.passKey)}" data-orig="" placeholder="${pSet ? "Leave blank to keep existing password" : "Enter password..."}" autocomplete="new-password" style="width:100%;" />
            </div>
          </div>
        </div>
      `;
    })
    .join("");

  el.setupPageContainer.innerHTML = `
    <div class="vlan-card">
      <div class="rack-header" style="margin-bottom:10px;">
        <div>
          <strong style="font-size:1.05rem;">VCF Shutdown &amp; Startup Credentials (.env)</strong>
          <div class="subtitle">Configure usernames and passwords for each VCF environment. Usernames are shown for easy verification; passwords are never displayed in plaintext.</div>
        </div>
        <button type="button" id="vcfSetupSaveEnvBtn" class="btn btn-primary btn-sm">Save Credentials</button>
      </div>
      <div>${rowsHtml}</div>
    </div>

    <div class="vlan-card" style="margin-top:14px; border-color:rgba(239,68,68,0.55); background:rgba(239,68,68,0.05);">
      <div class="rack-header" style="margin-bottom:8px;">
        <div>
          <strong style="font-size:1.02rem; color:#f87171;">Clear All Local Data (Factory Reset)</strong>
          <div class="subtitle">Permanently deletes all local logins/credentials (<code class="mono">.env</code>), catalog (<code class="mono">vcf-catalog.json</code>), shutdown/startup plans &amp; state (<code class="mono">vcf-shutdown-state.json</code>, <code class="mono">vcf-startup-plan.json</code>), any other local <code class="mono">*.json</code> files in the app folder, and <code class="mono">logs/activity.log</code>. Useful before sharing the app or starting fresh.</div>
        </div>
      </div>
      <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
        <label class="checkbox-inline" style="margin:0; font-size:0.82rem;">
          <input type="checkbox" id="vcfSetupClearAllChk" />
          Confirm permanent deletion of <strong>ALL local logins, catalog, shutdown/startup plans, JSON files, and logs</strong>
        </label>
        <button type="button" id="vcfSetupClearAllBtn" class="btn btn-sm" style="border-color:var(--danger); color:var(--danger); font-weight:600;">Clear All Local Data</button>
      </div>
    </div>
  `;

  const saveBtn = document.getElementById("vcfSetupSaveEnvBtn");
  if (saveBtn) {
    saveBtn.addEventListener("click", async () => {
      const vars = {};
      el.setupPageContainer.querySelectorAll(".vcf-env-input").forEach((inp) => {
        const k = String(inp.dataset.key || "").trim();
        const v = String(inp.value || "").trim();
        const orig = String(inp.dataset.orig || "").trim();
        if (!k || !v) return;
        if (inp.type === "password" || v !== orig) {
          vars[k] = v;
        }
      });
      if (!Object.keys(vars).length) {
        showToast("No credential changes entered.");
        return;
      }
      saveBtn.disabled = true;
      saveBtn.textContent = "Saving...";
      try {
        await postJson("/api/setup/env", { vars });
        showToast(`Saved ${Object.keys(vars).length} credential(s) to .env`);
        await loadSetupState();
      } catch (err) {
        showToast(err.message);
        saveBtn.disabled = false;
        saveBtn.textContent = "Save Credentials";
      }
    });
  }

  const clearAllBtn = document.getElementById("vcfSetupClearAllBtn");
  if (clearAllBtn) {
    clearAllBtn.addEventListener("click", async () => {
      const chk = document.getElementById("vcfSetupClearAllChk");
      if (!chk || !chk.checked) {
        showToast("Check the confirmation box before clearing all local data.");
        return;
      }
      clearAllBtn.disabled = true;
      clearAllBtn.textContent = "Clearing...";
      try {
        const res = await postJson("/api/setup/clear-all", {});
        appData.vcfCatalog = null;
        appData.vcfShutdownState = null;
        appData.vcfStartupState = null;
        appData.logs = [];
        showToast(res.summary || "All local data cleared.");
        await loadSetupState();
      } catch (err) {
        showToast(err.message);
        clearAllBtn.disabled = false;
        clearAllBtn.textContent = "Clear All Local Data";
      }
    });
  }
}

async function loadLogs() {
  try {
    const resp = await fetch("/api/logs?limit=300");
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || "Failed to load logs.");
    appData.logs = data.events || [];
    appData.logsFilePath = data.log_file || "";
    appData.logsErrorCount = data.error_count || 0;
    updatePageNav();
    if (appData.activePage === "logs") renderLogsPage();
  } catch (err) {
    showBanner(err.message);
  }
}

function renderLogsPage() {
  if (!el.logsPageContainer) return;
  const allLogs = appData.logs || [];
  const search = (appData.logsSearch || "").trim().toLowerCase();
  const filtered = allLogs.filter((ev) => {
    if (appData.logsFilter !== "all" && ev.level !== appData.logsFilter) return false;
    if (!search) return true;
    return [ev.timestamp, ev.level, ev.action, ev.message, String(ev.status_code || "")]
      .join(" ")
      .toLowerCase()
      .includes(search);
  });

  const errorTotal = allLogs.filter((e) => e.level === "error").length;
  const warnTotal = allLogs.filter((e) => e.level === "warning").length;
  const infoTotal = allLogs.filter((e) => e.level === "info").length;

  const rowsHtml = filtered.length
    ? filtered
        .map((ev, idx) => {
          const pillCls =
            ev.level === "error"
              ? "vlan-status-conflict"
              : ev.level === "warning"
                ? "vlan-status-missing"
                : "vlan-status-deployed";
          const rowCls = ev.level === "error" ? "row-warning" : "";
          return `
            <tr class="${rowCls}">
              <td style="width:94px; vertical-align:top; white-space:nowrap;">
                <div style="display:inline-flex; align-items:center; gap:6px;">
                  <input type="checkbox" class="log-select-row-chk" data-idx="${idx}" aria-label="Select log row ${idx + 1}" />
                  <button type="button" class="btn btn-xs log-copy-row-btn" data-idx="${idx}">Copy</button>
                </div>
              </td>
              <td class="mono" style="width:155px; vertical-align:top; white-space:normal; word-break:break-word;">${escapeHtml(ev.timestamp || "")}</td>
              <td style="width:84px; vertical-align:top; white-space:nowrap;"><span class="vlan-status-pill ${pillCls}">${escapeHtml(String(ev.level || "info").toUpperCase())}</span></td>
              <td class="mono" style="width:210px; vertical-align:top; white-space:normal; word-break:break-word; overflow-wrap:anywhere;">${escapeHtml(ev.action || "")} (${escapeHtml(String(ev.status_code || 200))})</td>
              <td class="mono" style="vertical-align:top; white-space:pre-wrap; word-break:break-word; overflow-wrap:anywhere; user-select:text;">${escapeHtml(ev.message || "")}</td>
            </tr>
          `;
        })
        .join("")
    : '<tr><td colspan="5" class="meta-badge">No log events match the current filter.</td></tr>';

  el.logsPageContainer.innerHTML = `
    <div class="vlan-card">
      <div class="vlan-toolbar">
        <div>
          <strong>Activity &amp; Error Logs (${filtered.length})</strong>
          <div class="subtitle">Persistent log file: <span class="mono">${escapeHtml(appData.logsFilePath || "logs/activity.log")}</span></div>
        </div>
        <div class="form-actions" style="margin-top:0; flex-wrap:wrap; gap:6px;">
          <button type="button" id="logsRefreshBtn" class="btn btn-primary btn-sm">Refresh</button>
          <button type="button" id="logsCopyAllBtn" class="btn btn-sm" ${allLogs.length ? "" : "disabled"}>Copy All (${allLogs.length})</button>
          <button type="button" id="logsCopyWarningsBtn" class="btn btn-sm" ${warnTotal ? "" : "disabled"}>Copy Warnings (${warnTotal})</button>
          <button type="button" id="logsCopyErrorsBtn" class="btn btn-sm" ${errorTotal ? "" : "disabled"}>Copy Errors (${errorTotal})</button>
          <button type="button" id="logsCopySelectedBtn" class="btn btn-sm" disabled>Copy Selected (0)</button>
          <button type="button" id="logsClearBtn" class="btn btn-danger btn-sm" ${allLogs.length ? "" : "disabled"}>Clear Logs</button>
        </div>
      </div>

      <div class="vlan-toolbar" style="margin-top:10px; margin-bottom:10px;">
        <div class="vlan-filter-group">
          <button type="button" class="vlan-filter-btn logs-filter-btn ${appData.logsFilter === "all" ? "active" : ""}" data-lfilter="all">All (${allLogs.length})</button>
          <button type="button" class="vlan-filter-btn filter-red logs-filter-btn ${appData.logsFilter === "error" ? "active" : ""}" data-lfilter="error">Errors (${errorTotal})</button>
          <button type="button" class="vlan-filter-btn filter-grey logs-filter-btn ${appData.logsFilter === "warning" ? "active" : ""}" data-lfilter="warning">Warnings (${warnTotal})</button>
          <button type="button" class="vlan-filter-btn filter-green logs-filter-btn ${appData.logsFilter === "info" ? "active" : ""}" data-lfilter="info">Info (${infoTotal})</button>
        </div>
        <input type="search" id="logsSearchInput" class="input-text" value="${escapeHtml(appData.logsSearch || "")}" placeholder="Search endpoint, error, IP..." />
      </div>

      <div class="table-wrap">
        <table style="table-layout:fixed; width:100%;">
          <thead>
            <tr>
              <th style="width:94px;">
                <label style="display:inline-flex; align-items:center; gap:5px; cursor:pointer; margin:0;">
                  <input type="checkbox" id="logsSelectAllChk" aria-label="Select all visible logs" />
                  <span>Copy</span>
                </label>
              </th>
              <th style="width:155px;">Timestamp</th>
              <th style="width:84px;">Level</th>
              <th style="width:210px;">Action / Status</th>
              <th>Message</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </div>
  `;

  bindLogsPageEvents(filtered, allLogs);
}

function bindLogsPageEvents(visibleLogs, allLogs = []) {
  const formatLogLine = (e) =>
    `[${e.timestamp}] ${String(e.level || "").toUpperCase()} ${e.action} (${e.status_code}): ${e.message}`;
  const copyLogList = async (items, label) => {
    if (!items || !items.length) {
      showToast(`No ${label} to copy.`);
      return;
    }
    const text = items.map(formatLogLine).join("\n");
    try {
      await navigator.clipboard.writeText(text);
      showToast(`Copied ${items.length} ${label} line(s)`);
    } catch {
      showBanner("Clipboard copy blocked by browser; select text directly from the table below.");
    }
  };

  const refreshBtn = document.getElementById("logsRefreshBtn");
  if (refreshBtn) refreshBtn.addEventListener("click", loadLogs);

  const clearBtn = document.getElementById("logsClearBtn");
  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      try {
        const res = await postJson("/api/logs/clear", {});
        appData.logs = res.events || [];
        appData.logsErrorCount = 0;
        updatePageNav();
        renderLogsPage();
        showToast("Cleared activity log");
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  const copyAllBtn = document.getElementById("logsCopyAllBtn");
  if (copyAllBtn) {
    copyAllBtn.addEventListener("click", () => copyLogList(allLogs, "log"));
  }

  const copyWarningsBtn = document.getElementById("logsCopyWarningsBtn");
  if (copyWarningsBtn) {
    copyWarningsBtn.addEventListener("click", () =>
      copyLogList(allLogs.filter((e) => e.level === "warning"), "warning")
    );
  }

  const copyErrorsBtn = document.getElementById("logsCopyErrorsBtn");
  if (copyErrorsBtn) {
    copyErrorsBtn.addEventListener("click", () =>
      copyLogList(allLogs.filter((e) => e.level === "error"), "error")
    );
  }

  const rowChecks = Array.from(el.logsPageContainer.querySelectorAll(".log-select-row-chk"));
  const selectAllChk = document.getElementById("logsSelectAllChk");
  const copySelectedBtn = document.getElementById("logsCopySelectedBtn");

  const updateSelectedState = () => {
    const checked = rowChecks.filter((c) => c.checked);
    if (copySelectedBtn) {
      copySelectedBtn.textContent = `Copy Selected (${checked.length})`;
      copySelectedBtn.disabled = checked.length === 0;
    }
    if (selectAllChk) {
      selectAllChk.checked = rowChecks.length > 0 && checked.length === rowChecks.length;
      selectAllChk.indeterminate = checked.length > 0 && checked.length < rowChecks.length;
    }
  };

  rowChecks.forEach((chk) => chk.addEventListener("change", updateSelectedState));
  if (selectAllChk) {
    selectAllChk.addEventListener("change", () => {
      rowChecks.forEach((chk) => {
        chk.checked = selectAllChk.checked;
      });
      updateSelectedState();
    });
  }
  if (copySelectedBtn) {
    copySelectedBtn.addEventListener("click", () => {
      const selectedItems = rowChecks
        .filter((c) => c.checked)
        .map((c) => (visibleLogs || [])[Number(c.dataset.idx)])
        .filter(Boolean);
      copyLogList(selectedItems, "selected log");
    });
  }

  for (const btn of el.logsPageContainer.querySelectorAll(".log-copy-row-btn")) {
    btn.addEventListener("click", async () => {
      const ev = (visibleLogs || [])[Number(btn.dataset.idx)];
      if (!ev) return;
      const line = `[${ev.timestamp}] ${String(ev.level || "").toUpperCase()} ${ev.action} (${ev.status_code}): ${ev.message}`;
      try {
        await navigator.clipboard.writeText(line);
        showToast("Copied log entry to clipboard");
      } catch {
        showBanner(line);
      }
    });
  }

  for (const btn of el.logsPageContainer.querySelectorAll(".logs-filter-btn")) {
    btn.addEventListener("click", () => {
      appData.logsFilter = btn.dataset.lfilter || "all";
      renderLogsPage();
    });
  }

  const searchInput = document.getElementById("logsSearchInput");
  if (searchInput) {
    searchInput.addEventListener("input", () => {
      appData.logsSearch = searchInput.value;
      renderLogsPage();
      const refreshed = document.getElementById("logsSearchInput");
      if (refreshed) {
        refreshed.focus();
        refreshed.setSelectionRange(refreshed.value.length, refreshed.value.length);
      }
    });
  }
}

function _captureVcfPageUiState(container) {
  if (!container) return null;
  const ancestors = [];
  let p = container.parentElement;
  while (p) {
    if (p.scrollTop > 0) ancestors.push({ el: p, top: p.scrollTop });
    p = p.parentElement;
  }
  const listScrolls = Array.from(container.querySelectorAll(".vcf-domain-listbox")).map((lb) => lb.scrollTop);
  const checked = new Map();
  container.querySelectorAll('input[type="checkbox"]').forEach((chk, idx) => {
    const key = chk.id || `${chk.className}|${chk.dataset.dom || ""}|${chk.dataset.step || ""}|${idx}`;
    checked.set(key, Boolean(chk.checked));
  });
  const openDetails = Array.from(container.querySelectorAll("details")).map((d) => Boolean(d.open));
  return { winX: window.scrollX, winY: window.scrollY, ancestors, listScrolls, checked, openDetails };
}

function _restoreVcfPageUiState(container, snap) {
  if (!container || !snap) return;
  container.querySelectorAll('input[type="checkbox"]').forEach((chk, idx) => {
    const key = chk.id || `${chk.className}|${chk.dataset.dom || ""}|${chk.dataset.step || ""}|${idx}`;
    if (snap.checked.has(key) && snap.checked.get(key)) chk.checked = true;
  });
  Array.from(container.querySelectorAll("details")).forEach((d, idx) => {
    if (idx < snap.openDetails.length) d.open = snap.openDetails[idx];
  });
  Array.from(container.querySelectorAll(".vcf-domain-listbox")).forEach((lb, idx) => {
    if (idx < snap.listScrolls.length) lb.scrollTop = snap.listScrolls[idx];
  });
  for (const a of snap.ancestors) {
    if (a.el) a.el.scrollTop = a.top;
  }
  window.scrollTo(snap.winX, snap.winY);
}

async function loadVcfShutdownState(silent = false) {
  appData.vcfShutdownLoading = true;
  const refBtnEl = document.getElementById("vcfShutdownRefreshBtn");
  if (refBtnEl) {
    refBtnEl.disabled = true;
    refBtnEl.textContent = "Probing...";
  } else if (!silent && appData.activePage === "vcf_shutdown") {
    renderVcfShutdownPage();
  }
  try {
    appData.vcfShutdownState = await fetchJson("/api/vcf/shutdown/state");
    const doms = Array.isArray(appData.vcfShutdownState?.domains) ? appData.vcfShutdownState.domains : [];
    const vksDom = doms.find((d) => d.type === "VKS");
    if (vksDom?.shutting_down) {
      appData.vcfShutdownVksInProgress = true;
    } else if (appData.vcfShutdownVksInProgress && vksDom && Number(vksDom.summary?.running || 0) === 0) {
      appData.vcfShutdownVksInProgress = false;
      showToast("VKS shutdown complete — all VKS components are Not Running!");
    }
    if (!appData.vcfShutdownDomainsInProgress || typeof appData.vcfShutdownDomainsInProgress !== "object") {
      appData.vcfShutdownDomainsInProgress = {};
    }
    for (const dom of doms) {
      if (dom.type === "VKS") continue;
      const items = Array.isArray(dom.items) ? dom.items : [];
      const hasNonNsx = items.some((i) => !["esxi_host", "vcenter", "nsx_edge", "nsx_manager"].includes(i.category_key));
      const step1Running = items.filter(
        (i) =>
          !["esxi_host", "vcenter"].includes(i.category_key) &&
          (!hasNonNsx || !["nsx_edge", "nsx_manager"].includes(i.category_key)) &&
          (i.status === "running" || i.status === "shutting_down")
      ).length;
      if (dom.shutting_down) {
        appData.vcfShutdownDomainsInProgress[dom.name] = true;
      } else if (appData.vcfShutdownDomainsInProgress[dom.name] && step1Running === 0) {
        delete appData.vcfShutdownDomainsInProgress[dom.name];
        showToast(`${dom.name} Step 1 shutdown complete — all targeted appliances are Not Running!`);
      }
    }
    if (appData.vcfShutdownState?.any_shutting_down && !appData.vcfShutdownAutoRefreshEnabled && appData.activePage === "vcf_shutdown") {
      startVcfShutdownAutoRefresh();
    }
    if (!silent) {
      const totalItems = doms.reduce((sum, d) => sum + ((d.items && d.items.length) || 0), 0);
      showToast(`Checked ${totalItems} VCF component(s) across ${doms.length} domain(s)`);
    }
  } catch (err) {
    if (!silent) showToast(err.message);
  } finally {
    appData.vcfShutdownLoading = false;
    if (appData.activePage === "vcf_shutdown") renderVcfShutdownPage();
  }
}

function stopVcfShutdownAutoRefresh() {
  appData.vcfShutdownAutoRefreshEnabled = false;
  if (appData.vcfShutdownAutoRefreshTimer) {
    clearInterval(appData.vcfShutdownAutoRefreshTimer);
    appData.vcfShutdownAutoRefreshTimer = null;
  }
  appData.vcfShutdownAutoRefreshCountdown = 15;
}

function startVcfShutdownAutoRefresh() {
  stopVcfShutdownAutoRefresh();
  appData.vcfShutdownAutoRefreshEnabled = true;
  appData.vcfShutdownAutoRefreshCountdown = 15;
  appData.vcfShutdownAutoRefreshTimer = setInterval(async () => {
    if (appData.activePage !== "vcf_shutdown") {
      stopVcfShutdownAutoRefresh();
      return;
    }
    if (appData.vcfShutdownLoading) return;
    appData.vcfShutdownAutoRefreshCountdown = Math.max(0, Number(appData.vcfShutdownAutoRefreshCountdown || 15) - 1);
    document.querySelectorAll(".vcf-shutdown-auto-sync").forEach((btn) => {
      btn.textContent = `Auto-Refresh ON (${appData.vcfShutdownAutoRefreshCountdown}s)`;
    });
    if (appData.vcfShutdownAutoRefreshCountdown <= 0) {
      appData.vcfShutdownAutoRefreshCountdown = 15;
      await loadVcfShutdownState(true);
    }
  }, 1000);
  renderVcfShutdownPage();
}

function renderVcfShutdownPage() {
  if (!el.vcfShutdownPageContainer) return;
  const uiSnap = _captureVcfPageUiState(el.vcfShutdownPageContainer);
  const st = appData.vcfShutdownState || {};
  const domains = Array.isArray(st.domains) ? st.domains : [];
  const autoOn = Boolean(appData.vcfShutdownAutoRefreshEnabled);
  const autoSec = Number(appData.vcfShutdownAutoRefreshCountdown || 15);

  const bubbleHtml = (status, label) => {
    const cls =
      status === "running"
        ? "vcf-status-running"
        : status === "maintenance"
          ? "vcf-status-maintenance"
          : status === "shutting_down"
            ? "vcf-status-shutting-down"
            : status === "pending_host_shutdown"
              ? "vcf-status-pending-host"
              : status === "not_running"
                ? "vcf-status-not-running"
                : "vcf-status-error";
    const icon = status === "maintenance" ? "🔧 " : "";
    return `<span class="vcf-status-bubble ${cls}">${icon}${escapeHtml(label || status)}</span>`;
  };

  const domainBoxesHtml = domains.length
    ? domains
        .map((dom) => {
          const isVks = dom.type === "VKS";
          const isMgmt = dom.type === "MANAGEMENT";
          const sum = dom.summary || { running: 0, not_running: 0, error: 0, total: 0 };
          const items = Array.isArray(dom.items) ? dom.items : [];
          const stageLabel = isVks
            ? `Stage #${dom.shutdown_priority} · VKS Supervisors, Namespaces & Clusters (Shut Down FIRST)`
            : isMgmt
              ? `Stage #${dom.shutdown_priority} · Management Domain (Shut Down LAST)`
              : `Stage #${dom.shutdown_priority} · VI Workload Domain (Shut Down Before Management)`;
          const stagePillCls = isMgmt ? "vlan-status-conflict" : isVks ? "vlan-status-deployed" : "vlan-status-missing";
          const rowStatusCls = (stVal) =>
            stVal === "running"
              ? "vcf-shutdown-row-running"
              : stVal === "maintenance"
                ? "vcf-shutdown-row-maintenance"
                : stVal === "shutting_down"
                  ? "vcf-shutdown-row-shutting-down"
                  : stVal === "pending_host_shutdown"
                    ? "vcf-shutdown-row-pending-host"
                    : stVal === "not_running"
                      ? "vcf-shutdown-row-not-running"
                      : "vcf-shutdown-row-error";
          const rowsHtml = items.length
            ? items
                .map(
                  (it) => `
                    <div class="vcf-shutdown-row ${rowStatusCls(it.status)}" role="listitem">
                      <div style="display:flex; align-items:flex-start; gap:10px; min-width:0;">
                        <span class="vcf-shutdown-step" title="VCF 9.1.x Shutdown Step #${escapeHtml(it.order)}">${escapeHtml(it.order)}</span>
                        <div style="min-width:0;">
                          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                            <strong class="mono" style="word-break:break-all;">${escapeHtml(it.name || it.fqdn)}</strong>
                            <span class="meta-badge">${escapeHtml(it.category || "")}</span>
                            ${it.runtime_hosted || it.monitor_only ? `<span class="vcf-status-bubble vcf-status-pending-host" style="font-size:0.7rem; padding:1px 7px;">VMSP Pod &middot; Monitor Only</span>` : ""}
                            ${it.is_anchor_host ? `<span class="vcf-status-bubble vcf-status-pending-host" style="font-size:0.7rem; padding:1px 7px;">Lowest-Order Host &middot; Consolidates All VMs (Last Off / First On)</span>` : ""}
                            ${it.hosts_vcenter && !it.is_anchor_host ? `<span class="vcf-status-bubble vcf-status-shutting-down" style="font-size:0.7rem; padding:1px 7px;">Currently Hosts vCenter</span>` : ""}
                          </div>
                          <div class="switch-meta mono" style="margin-top:2px;">
                            ${escapeHtml(it.ip || it.fqdn || "")}${it.port && !it.skip_tcp_probe ? `:${escapeHtml(it.port)}` : ""}
                            ${it.detail ? ` &middot; ${escapeHtml(it.detail)}` : ""}
                          </div>
                          ${it.shutdown_note ? `<div class="meta-badge" style="margin-top:3px; white-space:normal;">${escapeHtml(it.shutdown_note)}</div>` : ""}
                        </div>
                      </div>
                      <div>${bubbleHtml(it.status, it.status_label)}</div>
                    </div>
                  `
                )
                .join("")
            : '<div class="meta-badge" style="padding:12px;">No deployed VCF items detected for this domain.</div>';

          const opsNode = isMgmt ? items.find((i) => i.category_key === "vcf_ops_node") : null;
          const srInfo = isMgmt ? dom.services_runtime || null : null;
          const srVms = Array.isArray(srInfo?.vms) ? srInfo.vms : [];
          const srRunning = Number(srInfo?.running_count || 0);
          const srNoticeHtml = isMgmt
            ? srInfo?.detected
              ? srRunning > 0
                ? `<div class="meta-badge" style="width:100%; white-space:normal; margin-top:4px; border:1px solid rgba(245,158,11,0.6); background:rgba(245,158,11,0.12); color:#fbbf24; padding:6px 8px;"><strong>⚠ VCF Services Runtime (VMSP) Detected (${srRunning}/${srVms.length} Running):</strong> <code class="mono">${escapeHtml(srVms.map((v) => v.name).join(", "))}</code>. Before Step 1, SSH to SDDC Manager as <code>vcf</code>, switch to <code>root</code> (<code>su -</code>), and run <code>/opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh</code> (Broadcom <strong>KB 454795</strong>) — verify all VSP/VMSP VMs turn Blue.</div>`
                : `<div class="meta-badge" style="width:100%; white-space:normal; margin-top:4px; border:1px solid rgba(59,130,246,0.5); background:rgba(37,99,235,0.1); color:#60a5fa; padding:6px 8px;"><strong>✓ VCF Services Runtime (VMSP) Powered Off:</strong> All ${srVms.length} VSP/VMSP VM(s) (<code class="mono">${escapeHtml(srVms.map((v) => v.name).join(", "))}</code>) are powered off — ready for Step 1.</div>`
              : `<div class="meta-badge" style="width:100%; white-space:normal; margin-top:4px; padding:5px 8px;"><strong>VCF Services Runtime Check (Broadcom KB 454795):</strong> No VSP/VMSP VMs auto-detected on <code class="mono">${escapeHtml(dom.vcenter_host || "mgmt-vcenter")}</code>. If deployed, SSH to SDDC Manager as <code>vcf</code> &rarr; <code>su -</code> &rarr; run <code>/opt/vmware/vcf/sddc-manager/scripts/vcf_services_runtime_shutdown.sh</code> before Step 1.</div>`
            : "";
          const opsAdminHint =
            isMgmt && opsNode
              ? `<div class="meta-badge" style="width:100%; white-space:normal; margin-top:4px;">VCF 9.1.x TechDocs: Before powering off VCF Operations, take the cluster offline at <a href="https://${escapeHtml(opsNode.fqdn || opsNode.ip)}/admin" target="_blank" rel="noopener" style="color:var(--accent); text-decoration:underline;">https://${escapeHtml(opsNode.fqdn || opsNode.ip)}/admin</a> &rarr; System Status &rarr; Take Cluster Offline.</div>${srNoticeHtml}`
              : srNoticeHtml;
          const vksActiveCount = Number(sum.running || 0) + Number(sum.shutting_down || 0);
          const vksPendingHostCount = Number(sum.pending_host_shutdown || 0);
          const vksShuttingDown = Boolean(isVks && (dom.shutting_down || appData.vcfShutdownVksInProgress) && vksActiveCount > 0);
          const vksAllDown = Boolean(isVks && sum.total > 0 && vksActiveCount === 0 && sum.error === 0);
          const vksBtnLabel = vksShuttingDown
            ? `Shutting Down VKS (${vksActiveCount}/${sum.total} active — Click to Retry)`
            : vksAllDown
              ? vksPendingHostCount > 0
                ? "✓ VKS Ready for Host Shutdown"
                : "✓ VKS Shut Down"
              : "Shut Down VKS";
          const vksBtnStyle = vksShuttingDown
            ? "background:rgba(245,158,11,0.2); border-color:#f59e0b; color:#fbbf24;"
            : vksAllDown
              ? "background:rgba(37,99,235,0.18); border-color:#3b82f6; color:#60a5fa;"
              : "border-color:var(--danger); color:var(--danger);";

          const selfHostedVc = Boolean(dom.self_hosted_vcenter);
          const anchorHost = dom.anchor_esxi_host || null;
          const vcEsxiHost = dom.vcenter_esxi_host || null;
          const vcItem = items.find((i) => i.category_key === "vcenter") || null;
          const hasNonNsxAppliances = items.some(
            (i) => !["esxi_host", "vcenter", "nsx_edge", "nsx_manager"].includes(i.category_key)
          );
          const hasNsxAppliances = items.some((i) => ["nsx_edge", "nsx_manager"].includes(i.category_key));
          const nsxRunning = items.filter(
            (i) => ["nsx_edge", "nsx_manager"].includes(i.category_key) && (i.status === "running" || i.status === "shutting_down")
          ).length;
          const domNonHostRunning = !isVks
            ? items.filter(
                (i) =>
                  !["esxi_host", "vcenter"].includes(i.category_key) &&
                  (!hasNonNsxAppliances || !["nsx_edge", "nsx_manager"].includes(i.category_key)) &&
                  (i.status === "running" || i.status === "shutting_down")
              ).length
            : 0;
          const domStep1Total = !isVks
            ? items.filter(
                (i) =>
                  !["esxi_host", "vcenter"].includes(i.category_key) &&
                  (!hasNonNsxAppliances || !["nsx_edge", "nsx_manager"].includes(i.category_key))
              ).length
            : 0;
          const domShuttingDown = Boolean(!isVks && (dom.shutting_down || appData.vcfShutdownDomainsInProgress?.[dom.name]) && domNonHostRunning > 0);
          const domAllDown = Boolean(!isVks && domStep1Total > 0 && domNonHostRunning === 0);
          const domBtnLabel = domShuttingDown
            ? `Shutting Down ${dom.name} (${domNonHostRunning} left — Retry)`
            : domAllDown
              ? hasNonNsxAppliances
                ? `✓ ${dom.name} Appliances Shut Down`
                : `✓ ${dom.name} NSX Shut Down`
              : hasNonNsxAppliances
                ? `1. Shut Down ${dom.name} Appliances (Keep NSX & vCenter)`
                : `1. Shut Down ${dom.name} NSX (Keep vCenter)`;
          const domBtnStyle = domShuttingDown
            ? "background:rgba(245,158,11,0.2); border-color:#f59e0b; color:#fbbf24;"
            : domAllDown
              ? "background:rgba(37,99,235,0.18); border-color:#3b82f6; color:#60a5fa;"
              : "border-color:var(--danger); color:var(--danger);";
          const domConfirmText = hasNonNsxAppliances
            ? `Confirm Broadcom-order appliance shutdown for <strong>${escapeHtml(dom.name)}</strong> (leaves NSX for next-to-last &amp; vCenter for last)`
            : `Confirm NSX shutdown for <strong>${escapeHtml(dom.name)}</strong> (keeps vCenter online for VM migration &amp; Maint. Mode)`;

          const nsxShuttingDown = Boolean(dom.nsx_shutting_down && nsxRunning > 0);
          const nsxStepBtnHtml =
            !isVks && hasNonNsxAppliances && hasNsxAppliances
              ? `<button type="button" class="btn btn-sm vcf-shutdown-dom-nsx-btn" data-dom="${escapeHtml(dom.name)}" style="${nsxShuttingDown ? "background:rgba(245,158,11,0.2); border-color:#f59e0b; color:#fbbf24;" : nsxRunning > 0 ? "border-color:var(--danger); color:var(--danger);" : "background:rgba(37,99,235,0.18); border-color:#3b82f6; color:#60a5fa;"}" ${nsxRunning > 0 ? "" : "disabled"}>${nsxShuttingDown ? `Shutting Down ${escapeHtml(dom.name)} NSX (${nsxRunning} left — Retry)` : nsxRunning > 0 ? `2. Shut Down ${escapeHtml(dom.name)} NSX (Next-to-Last)` : "✓ NSX Shut Down"}</button>`
              : "";

          const vksActionBar = isVks
            ? `
              <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <label class="checkbox-inline" style="margin:0; font-size:0.8rem;"><input type="checkbox" id="vcfShutdownVksConfirmChk" ${vksShuttingDown ? "checked" : ""} /> Confirm graceful shutdown of VKS Clusters, Namespaces &amp; Supervisor</label>
                  <button type="button" id="vcfShutdownVksBtn" class="btn btn-sm" style="${vksBtnStyle}" ${vksAllDown ? "disabled" : ""}>${escapeHtml(vksBtnLabel)}</button>
                </div>
                <button type="button" id="vcfShutdownVksAutoBtn" class="btn btn-sm vcf-shutdown-auto-sync ${autoOn ? "btn-primary" : ""}">${autoOn ? `Auto-Refresh ON (${autoSec}s)` : "Auto-Refresh (15s)"}</button>
              </div>
            `
            : `
              <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <label class="checkbox-inline" style="margin:0; font-size:0.8rem;"><input type="checkbox" class="vcf-shutdown-dom-chk" data-dom="${escapeHtml(dom.name)}" ${domShuttingDown ? "checked" : ""} /> ${domConfirmText}</label>
                  <button type="button" class="btn btn-sm vcf-shutdown-dom-btn" data-dom="${escapeHtml(dom.name)}" style="${domBtnStyle}" ${domAllDown ? "disabled" : ""}>${escapeHtml(domBtnLabel)}</button>
                  ${nsxStepBtnHtml}
                </div>
                <button type="button" class="btn btn-sm vcf-shutdown-auto-sync ${autoOn ? "btn-primary" : ""}">${autoOn ? `Auto-Refresh ON (${autoSec}s)` : "Auto-Refresh (15s)"}</button>
                ${opsAdminHint}
              </div>
            `;

          const otherVms = Array.isArray(dom.other_vms) ? dom.other_vms : [];
          const otherVmsHtml = !isVks
            ? `
              <div style="margin-top:12px; padding-top:10px; border-top:1px dashed var(--border);">
                <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:6px; margin-bottom:6px;">
                  <strong style="font-size:0.86rem;">Other / Non-VCF VMs on ${escapeHtml(dom.vcenter_host || dom.name)} (${otherVms.length})</strong>
                  <span class="meta-badge">VMs found in vCenter not in VCF inventory/JSON — shut down Guest OS before powering off hosts.</span>
                </div>
                ${
                  otherVms.length
                    ? `<div class="vcf-domain-listbox" style="max-height:260px;" role="list">
                        ${otherVms
                          .map((vm) => {
                            const isOn = vm.status === "running";
                            const ramGb = vm.memory_mib ? `${(vm.memory_mib / 1024).toFixed(1)} GB` : "";
                            return `
                              <div class="vcf-shutdown-row ${rowStatusCls(vm.status)}" role="listitem">
                                <div style="min-width:0;">
                                  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                                    <strong class="mono">${escapeHtml(vm.name)}</strong>
                                    <span class="meta-badge mono">${escapeHtml(vm.vm_id)}</span>
                                    ${vm.cpu_count || ramGb ? `<span class="meta-badge">${escapeHtml(`${vm.cpu_count || 0} vCPU${ramGb ? " · " + ramGb : ""}`)}</span>` : ""}
                                  </div>
                                  <div class="switch-meta mono">vCenter: ${escapeHtml(vm.vcenter_host || "—")} &middot; Power: ${escapeHtml(vm.power_state || "—")}</div>
                                </div>
                                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                                  ${bubbleHtml(vm.status, vm.status_label)}
                                  <button type="button" class="btn btn-sm vcf-shutdown-other-vm-btn" data-action="guest_shutdown" data-vmid="${escapeHtml(vm.vm_id)}" data-vmname="${escapeHtml(vm.name)}" data-vchost="${escapeHtml(vm.vcenter_host || "")}" style="${isOn ? "border-color:var(--danger); color:var(--danger);" : ""}" ${isOn ? "" : "disabled"}>
                                    ${isOn ? "Shut Down Guest OS" : "Powered Off"}
                                  </button>
                                  ${isOn ? `<button type="button" class="btn btn-sm vcf-shutdown-other-vm-btn" data-action="power_off" data-vmid="${escapeHtml(vm.vm_id)}" data-vmname="${escapeHtml(vm.name)}" data-vchost="${escapeHtml(vm.vcenter_host || "")}" title="Hard Power Off (use when VMware Tools is not running)">Power Off</button>` : ""}
                                </div>
                              </div>
                            `;
                          })
                          .join("")}
                      </div>`
                    : '<div class="meta-badge">✓ No non-VCF / unmanaged VMs detected on this vCenter.</div>'
                }
              </div>
            `
            : "";

          const hostCount = items.filter((i) => i.category_key === "esxi_host").length;
          const vsanEnabled = Boolean(dom.vsan_enabled);
          const dsLabel = Array.isArray(dom.storage_types) && dom.storage_types.length ? dom.storage_types.join(", ") : "Non-vSAN";
          const anchorLabel = anchorHost ? String(anchorHost.name || anchorHost.fqdn || anchorHost.ip || "") : "";
          const vcNameLabel = vcItem ? String(vcItem.name || vcItem.fqdn || "vCenter") : "vCenter";
          const vcIsRunning = Boolean(vcItem && (vcItem.status === "running" || vcItem.status === "shutting_down"));
          const otherHostCount = Math.max(0, hostCount - (anchorLabel ? 1 : 0));
          const hostOrderList = Array.isArray(dom.host_shutdown_order) ? dom.host_shutdown_order : [];
          const hostOrderSummary = hostOrderList.length >= 2
            ? `${hostOrderList[0].split(".")[0]} → ... → ${hostOrderList[hostOrderList.length - 1].split(".")[0]}`
            : (anchorLabel || "all hosts");
          const stepSt = dom.step_statuses || {};
          const stepBadgeHtml = (key) => {
            const s = stepSt[key] || { status: "pending", label: "Pending" };
            const cls =
              s.status === "done"
                ? "vcf-status-not-running"
                : s.status === "skipped"
                  ? "vcf-status-running"
                  : s.status === "in_progress"
                    ? "vcf-status-shutting-down"
                    : s.status === "error"
                      ? "vcf-status-error"
                      : "";
            const prefix = s.status === "done" || s.status === "skipped" ? "✓ " : "";
            return cls
              ? `<span class="vcf-status-bubble ${cls}" style="font-size:0.7rem; padding:1px 7px;">${prefix}${escapeHtml(s.label || s.status)}</span>`
              : `<span class="meta-badge" style="font-size:0.7rem;">${escapeHtml(s.label || "Pending")}</span>`;
          };
          const stepCardStyle = (key) => {
            const stVal = (stepSt[key] || {}).status || "pending";
            if (stVal === "done") return "padding:10px; border-color:rgba(59,130,246,0.55); background:rgba(37,99,235,0.06);";
            if (stVal === "in_progress") return "padding:10px; border-color:rgba(245,158,11,0.65); background:rgba(245,158,11,0.07);";
            if (stVal === "error") return "padding:10px; border-color:rgba(239,68,68,0.65); background:rgba(239,68,68,0.06);";
            return "padding:10px;";
          };
          const stepDetailHtml = (key) => {
            const d = (stepSt[key] || {}).detail || "";
            return d ? `<div class="meta-badge" style="margin-top:6px; white-space:normal; font-size:0.72rem;">${escapeHtml(d)}</div>` : "";
          };

          const hostStepsHtml =
            !isVks && hostCount > 0
              ? `
              <div style="margin-top:12px; padding-top:10px; border-top:1px dashed var(--border);">
                <strong style="display:block; font-size:0.86rem; margin-bottom:8px;">Host &amp; Storage Shutdown Sequence for ${escapeHtml(dom.name)} (${hostCount} ESXi Host${hostCount === 1 ? "" : "s"} — A → B0 → B1 → B2 → B3 → C)</strong>
                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap:10px;">
                  <div class="bridge-port-item" style="${stepCardStyle("vsan_shutdown")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step A &middot; vSAN Storage</span>
                      ${stepBadgeHtml("vsan_shutdown")}
                    </div>
                    ${
                      vsanEnabled
                        ? `
                          <div class="switch-meta" style="margin-bottom:8px;"><strong>vSAN Detected</strong> — place vSAN cluster into shutdown/maintenance mode before host shutdown.</div>
                          <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                            <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" class="vcf-host-step-chk" data-dom="${escapeHtml(dom.name)}" data-step="vsan_shutdown" /> Confirm vSAN</label>
                            <button type="button" class="btn btn-sm vcf-host-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="vsan_shutdown" style="border-color:var(--danger); color:var(--danger);">Shut Down vSAN Cluster</button>
                          </div>
                        `
                        : `
                          <div style="display:flex; align-items:center; gap:6px; margin-top:4px;">
                            <span class="vlan-status-pill vlan-status-deployed">vSAN Not Enabled (${escapeHtml(dsLabel)})</span>
                          </div>
                          <div class="switch-meta" style="margin-top:6px;">No vSAN shutdown needed — proceed to Step B0.</div>
                        `
                    }
                    ${stepDetailHtml("vsan_shutdown")}
                  </div>

                  <div class="bridge-port-item" style="${stepCardStyle("migrate_to_lowest_host")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step B0 &middot; Consolidate VMs</span>
                      ${stepBadgeHtml("migrate_to_lowest_host")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">
                      Migrate <strong>all powered-off &amp; running VMs</strong> onto lowest-order host <code class="mono">${escapeHtml(anchorLabel || "lowest host")}</code> so startup is effortless.
                    </div>
                    <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                      <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" class="vcf-host-step-chk" data-dom="${escapeHtml(dom.name)}" data-step="migrate_to_lowest_host" /> Confirm Migrate</label>
                      <button type="button" class="btn btn-sm vcf-host-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="migrate_to_lowest_host" ${vcIsRunning ? "" : "disabled"}>Migrate All VMs to ${escapeHtml((anchorLabel || "Lowest Host").split(".")[0])}</button>
                    </div>
                    ${stepDetailHtml("migrate_to_lowest_host")}
                  </div>

                  <div class="bridge-port-item" style="${stepCardStyle("maintenance_mode")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step B1 &middot; Maint. Mode (${otherHostCount} Other)</span>
                      ${stepBadgeHtml("maintenance_mode")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">
                      Place all other ${otherHostCount} host(s) into Maintenance Mode via vCenter, keeping <code class="mono">${escapeHtml(anchorLabel || "lowest host")}</code> online.
                    </div>
                    <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                      <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" class="vcf-host-step-chk" data-dom="${escapeHtml(dom.name)}" data-step="maintenance_mode" /> Confirm B1</label>
                      <label class="checkbox-inline" style="margin:0; font-size:0.76rem;" title="After each non-anchor host enters Maintenance Mode, immediately power it off"><input type="checkbox" class="vcf-host-step-autoshut-chk" data-dom="${escapeHtml(dom.name)}" data-step="maintenance_mode" /> Also shut down these hosts after Maint. Mode</label>
                      <button type="button" class="btn btn-sm vcf-host-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="maintenance_mode" ${vcIsRunning ? "" : "disabled"}>Maint. Mode (Other Hosts)</button>
                    </div>
                    ${stepDetailHtml("maintenance_mode")}
                  </div>

                  <div class="bridge-port-item" style="${stepCardStyle("shutdown_vcenter")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step B2 &middot; Shut Down vCenter</span>
                      ${stepBadgeHtml("shutdown_vcenter")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">
                      Shut down <strong>${escapeHtml(vcNameLabel)}</strong> last after all VMs are on <code class="mono">${escapeHtml((anchorLabel || "lowest host").split(".")[0])}</code> and other hosts are in Maint. Mode.
                    </div>
                    <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                      <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" class="vcf-host-step-chk" data-dom="${escapeHtml(dom.name)}" data-step="shutdown_vcenter" /> Confirm vCenter</label>
                      <button type="button" class="btn btn-sm vcf-host-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="shutdown_vcenter" style="${vcIsRunning ? "border-color:var(--danger); color:var(--danger);" : ""}" ${vcIsRunning ? "" : "disabled"}>${vcIsRunning ? "Shut Down vCenter" : "✓ vCenter Powered Off"}</button>
                    </div>
                    ${stepDetailHtml("shutdown_vcenter")}
                  </div>

                  <div class="bridge-port-item" style="${stepCardStyle("maintenance_mode_last_host")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">${selfHostedVc ? "Step B3 &middot; vCenter Auto-Start (No Maint.)" : "Step B3 &middot; Maint. Mode (Last Host)"}</span>
                      ${stepBadgeHtml("maintenance_mode_last_host")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">
                      ${
                        selfHostedVc
                          ? `Once <strong>${escapeHtml(vcNameLabel)}</strong> is Blue, mark it for <strong>ESXi VM AutoStart</strong> on <code class="mono">${escapeHtml(anchorLabel || "last host")}</code> and keep that host <strong>out of Maintenance Mode</strong> so vCenter boots automatically on restart.`
                          : `Once <strong>${escapeHtml(vcNameLabel)}</strong> is Blue, place <code class="mono">${escapeHtml(anchorLabel || "last host")}</code> into Maintenance Mode directly via ESXi API.`
                      }
                    </div>
                    <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                      <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" class="vcf-host-step-chk" data-dom="${escapeHtml(dom.name)}" data-step="maintenance_mode_last_host" /> Confirm B3</label>
                      <button type="button" class="btn btn-sm vcf-host-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="maintenance_mode_last_host" ${selfHostedVc && vcIsRunning ? "disabled" : ""}>${selfHostedVc ? `Set Auto-Start (${escapeHtml((anchorLabel || "Last Host").split(".")[0])})` : `Maint. Mode (${escapeHtml((anchorLabel || "Last Host").split(".")[0])})`}</button>
                    </div>
                    ${stepDetailHtml("maintenance_mode_last_host")}
                  </div>

                  <div class="bridge-port-item" style="${stepCardStyle("shutdown_hosts")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step C &middot; Power Off Hosts</span>
                      ${stepBadgeHtml("shutdown_hosts")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">
                      Shut down all ${hostCount} ESXi host(s) in descending DNS order: <code class="mono">${escapeHtml(hostOrderSummary)}</code>.
                    </div>
                    <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                      <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" class="vcf-host-step-chk" data-dom="${escapeHtml(dom.name)}" data-step="shutdown_hosts" /> Confirm Power-Off</label>
                      <button type="button" class="btn btn-sm vcf-host-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="shutdown_hosts" style="border-color:var(--danger); color:var(--danger);" ${selfHostedVc && vcIsRunning ? "disabled" : ""}>Shut Down Hosts (${escapeHtml(hostOrderSummary)})</button>
                    </div>
                    ${stepDetailHtml("shutdown_hosts")}
                  </div>
                </div>
              </div>
            `
              : "";

          return `
            <div class="vlan-card" style="margin-bottom:0;">
              <div class="rack-header" style="margin-bottom:10px;">
                <div>
                  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:4px;">
                    <span class="vlan-status-pill ${stagePillCls}">
                      ${escapeHtml(stageLabel)}
                    </span>
                    <span class="meta-badge">${escapeHtml(dom.source || "")}</span>
                  </div>
                  <strong style="font-size:1.05rem;">${escapeHtml(dom.name)}</strong>
                  <div class="subtitle">${sum.total} deployed VCF component(s) listed in official VCF 9.1.x shutdown order (top &rarr; bottom).</div>
                </div>
                <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
                  <span class="vcf-status-bubble vcf-status-running">${sum.running} Running</span>
                  ${Number(sum.maintenance || 0) > 0 ? `<span class="vcf-status-bubble vcf-status-maintenance">🔧 ${sum.maintenance} Maint. Mode</span>` : ""}
                  ${Number(sum.shutting_down || 0) > 0 ? `<span class="vcf-status-bubble vcf-status-shutting-down">${sum.shutting_down} Shutting Down</span>` : ""}
                  ${Number(sum.pending_host_shutdown || 0) > 0 ? `<span class="vcf-status-bubble vcf-status-pending-host">${sum.pending_host_shutdown} Pending Host Shutdown</span>` : ""}
                  <span class="vcf-status-bubble vcf-status-not-running">${sum.not_running} Not Running</span>
                  ${sum.error > 0 ? `<span class="vcf-status-bubble vcf-status-error">${sum.error} Error</span>` : ""}
                </div>
              </div>
              ${vksActionBar}
              <div class="vcf-domain-listbox" role="list" aria-label="${escapeHtml(dom.name)} VCF Shutdown Order">
                ${rowsHtml}
              </div>
              ${otherVmsHtml}
              ${hostStepsHtml}
            </div>
          `;
        })
        .join("")
    : `<div class="vlan-card"><div class="meta-badge">${appData.vcfShutdownLoading ? "Probing live VCF domains and components..." : "No VCF domains in catalog yet — add vCenters or import an Installer JSON on the Import & Classify tab."}</div></div>`;

  const fullShut = st.full_shutdown || { running: false, phase: "idle", step_index: 0, total_steps: 0, current_action: "", history: [] };
  const fullRunning = Boolean(fullShut.running);
  const fullPct = fullShut.total_steps > 0 ? Math.min(100, Math.round((Number(fullShut.step_index || 0) / Number(fullShut.total_steps || 1)) * 100)) : 0;
  const fullHist = Array.isArray(fullShut.history) ? fullShut.history : [];
  const fullStatusPill = fullRunning
    ? `<span class="vcf-status-bubble vcf-status-shutting-down">Running (${fullShut.step_index}/${fullShut.total_steps} &middot; ${fullPct}%)</span>`
    : fullShut.outcome === "completed"
      ? `<span class="vcf-status-bubble vcf-status-not-running">✓ Full Fleet Shut Down</span>`
      : fullShut.outcome === "cancelled"
        ? `<span class="vcf-status-bubble vcf-status-pending-host">Cancelled</span>`
        : fullShut.outcome === "error"
          ? `<span class="vcf-status-bubble vcf-status-error">Error</span>`
          : `<span class="meta-badge">Ready</span>`;

  const magicShutdownCardHtml = `
    <div class="vlan-card" style="margin-bottom:0; border-color:${fullRunning ? "rgba(245,158,11,0.7)" : "rgba(239,68,68,0.45)"};">
      <div class="rack-header" style="margin-bottom:8px;">
        <div>
          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:2px;">
            <strong style="font-size:1.02rem;">⚡ One-Click Full VCF Fleet Graceful Shutdown ("Magic Button")</strong>
            ${fullStatusPill}
          </div>
          <div class="subtitle">Hands-free ordered shutdown: VKS &rarr; Workload Domain(s) (Non-VCF VMs &rarr; NSX &rarr; Consolidate to Lowest Host &rarr; Parallel Maint. Mode + Power Off &rarr; vCenter &rarr; Last Host) &rarr; Management Domain (Appliances &rarr; NSX &rarr; Consolidate to Lowest Host &rarr; Parallel Maint. Mode + Power Off &rarr; vCenter &rarr; Auto-Start + Last Host).</div>
        </div>
      </div>
      <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
        <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
          <label class="checkbox-inline" style="margin:0; font-size:0.82rem;">
            <input type="checkbox" id="vcfFullShutdownConfirmChk" ${fullRunning ? "checked disabled" : ""} />
            Confirm hands-free graceful shutdown of the <strong>ENTIRE VCF Fleet</strong> (VKS + Workload + Management + ESXi Hosts)
          </label>
          <button type="button" id="vcfFullShutdownStartBtn" class="btn btn-sm" style="border-color:var(--danger); color:var(--danger); font-weight:600;" ${fullRunning ? "disabled" : ""}>
            ${fullRunning ? "Shutting Down Fleet..." : "⚡ Shut Down Entire VCF Fleet"}
          </button>
          ${
            fullRunning
              ? `<button type="button" id="vcfFullShutdownCancelBtn" class="btn btn-sm" style="background:rgba(245,158,11,0.18); border-color:#f59e0b; color:#fbbf24;" ${fullShut.cancel_requested ? "disabled" : ""}>${fullShut.cancel_requested ? "Stopping After Current Step..." : "Abort / Stop"}</button>`
              : ""
          }
          ${
            fullRunning || fullHist.length > 0 || fullShut.outcome
              ? `<button type="button" id="vcfFullShutdownResetBtn" class="btn btn-sm" title="Cancel any stuck run and clear Magic Shutdown history so you can start fresh">Reset / Start Over</button>`
              : ""
          }
        </div>
        <span class="meta-badge" style="font-size:0.74rem;">Tip: Run VMSP KB 454795 script &amp; Take VCF Ops Offline first if desired.</span>
      </div>
      ${
        fullRunning || fullHist.length > 0
          ? `
          <div style="margin-top:10px;">
            <div style="display:flex; justify-content:space-between; font-size:0.78rem; margin-bottom:4px;">
              <strong>${escapeHtml(fullShut.current_action || fullShut.phase || "")}</strong>
              <span class="mono">${fullPct}%</span>
            </div>
            <div style="height:6px; background:var(--bg); border-radius:999px; overflow:hidden; border:1px solid var(--border); margin-bottom:8px;">
              <div style="height:100%; width:${fullPct}%; background:${fullShut.outcome === "error" ? "#ef4444" : fullShut.outcome === "completed" ? "#3b82f6" : "#f59e0b"}; transition:width 0.3s ease;"></div>
            </div>
            <div class="mono" style="max-height:130px; overflow:auto; font-size:0.74rem; padding:6px 8px; background:var(--bg); border:1px solid var(--border); border-radius:6px;">
              ${fullHist
                .slice()
                .reverse()
                .map((h) => `<div style="margin-bottom:2px; color:${h.level === "error" ? "#f87171" : h.level === "warning" ? "#fbbf24" : "var(--text)"};">[${escapeHtml(h.ts)}] ${escapeHtml(h.message)}</div>`)
                .join("")}
            </div>
          </div>
        `
          : ""
      }
    </div>
  `;

  el.vcfShutdownPageContainer.innerHTML = `
    <div class="vlan-card">
      <div class="rack-header" style="margin-bottom:10px;">
        <div>
          <strong>VCF 9.1.x Graceful Shutdown &amp; Startup Order</strong>
          <div class="subtitle">${escapeHtml(st.reference || "Broadcom VCF 9.1.x TechDocs — Shut down all VI Workload Domains first, then Management Domain last. Reverse order for startup.")}</div>
        </div>
        <div class="form-actions" style="margin-top:0; align-items:center; flex-wrap:wrap; gap:8px;">
          <button type="button" id="vcfShutdownRefreshBtn" class="btn btn-primary btn-sm" ${appData.vcfShutdownLoading ? "disabled" : ""}>${appData.vcfShutdownLoading ? "Probing..." : "Refresh Live Status"}</button>
          <button type="button" id="vcfShutdownAutoBtn" class="btn btn-sm vcf-shutdown-auto-sync ${autoOn ? "btn-primary" : ""}">${autoOn ? `Auto-Refresh ON (${autoSec}s)` : "Auto-Refresh (15s)"}</button>
          <button type="button" id="vcfShutdownPreflightBtn" class="btn btn-sm" title="Non-destructive dry-run: validates credentials, vSAN, anchor hosts, and planned shutdown order">Preflight / Dry-Run</button>
          <button type="button" id="vcfShutdownOpsOfflineBtn" class="btn btn-sm" title="Take VCF Operations cluster offline via CaSA API (requires VCF_OPS_PASSWORD in .env)">VCF Ops Offline</button>
          <button type="button" id="vcfShutdownVmspSshBtn" class="btn btn-sm" title="Run Broadcom KB 454795 vcf_services_runtime_shutdown.sh on SDDC Manager via SSH (requires SDDC SSH passwords & paramiko)">Run VMSP KB 454795</button>
        </div>
      </div>
      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; font-size:0.82rem;">
        <strong>Status Legend:</strong>
        <span class="vcf-status-bubble vcf-status-running">Running</span>
        <span class="vcf-status-bubble vcf-status-maintenance">🔧 Maintenance Mode</span>
        <span class="vcf-status-bubble vcf-status-shutting-down">Shutting Down</span>
        <span class="vcf-status-bubble vcf-status-pending-host">Pending Host Shutdown</span>
        <span class="vcf-status-bubble vcf-status-not-running">Not Running</span>
        <span class="vcf-status-bubble vcf-status-error">Error</span>
        ${st.sddc_note ? `<span class="meta-badge" style="margin-left:auto;">${escapeHtml(st.sddc_note)}</span>` : ""}
      </div>
      <div id="vcfShutdownPreflightBox" style="display:none; margin-top:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px; font-size:0.78rem;"></div>
    </div>

    <div class="vcf-shutdown-grid">
      ${magicShutdownCardHtml}
      ${domainBoxesHtml}
    </div>
  `;

  const refBtn = document.getElementById("vcfShutdownRefreshBtn");
  if (refBtn) refBtn.addEventListener("click", () => loadVcfShutdownState(false));
  const shutPreBtn = document.getElementById("vcfShutdownPreflightBtn");
  if (shutPreBtn) {
    shutPreBtn.addEventListener("click", async () => {
      const box = document.getElementById("vcfShutdownPreflightBox");
      shutPreBtn.disabled = true;
      shutPreBtn.textContent = "Running Preflight...";
      try {
        const res = await postJson("/api/vcf/preflight", { mode: "shutdown" });
        if (box) {
          box.style.display = "block";
          const rows = (res.checks || [])
            .map((c) => `<div><strong>[${escapeHtml(String(c.status || "").toUpperCase())}]</strong> ${escapeHtml(c.category)} (${escapeHtml(c.target)}): ${escapeHtml(c.detail)}</div>`)
            .join("");
          box.innerHTML = `<div style="margin-bottom:4px;"><strong>${escapeHtml(res.summary || "Preflight Complete")}</strong></div><div class="mono">${rows}</div>`;
        }
        showToast(res.summary || "Preflight check complete.");
      } catch (err) {
        showToast(err.message);
      } finally {
        shutPreBtn.disabled = false;
        shutPreBtn.textContent = "Preflight / Dry-Run";
      }
    });
  }
  const opsOffBtn = document.getElementById("vcfShutdownOpsOfflineBtn");
  if (opsOffBtn) {
    opsOffBtn.addEventListener("click", async () => {
      opsOffBtn.disabled = true;
      opsOffBtn.textContent = "Taking Offline...";
      try {
        const res = await postJson("/api/vcf/ops/online-state", { online: false });
        showToast(res.detail || "VCF Operations cluster set OFFLINE.");
      } catch (err) {
        showToast(err.message);
      } finally {
        opsOffBtn.disabled = false;
        opsOffBtn.textContent = "VCF Ops Offline";
      }
    });
  }
  const vmspSshBtn = document.getElementById("vcfShutdownVmspSshBtn");
  if (vmspSshBtn) {
    vmspSshBtn.addEventListener("click", async () => {
      vmspSshBtn.disabled = true;
      vmspSshBtn.textContent = "Running KB 454795...";
      try {
        const res = await postJson("/api/vcf/vmsp/shutdown", {});
        showToast(res.detail || "VMSP KB 454795 shutdown script completed.");
        await loadVcfShutdownState(true);
      } catch (err) {
        showToast(err.message);
      } finally {
        vmspSshBtn.disabled = false;
        vmspSshBtn.textContent = "Run VMSP KB 454795";
      }
    });
  }
  const toggleShutdownAuto = () => {
    if (appData.vcfShutdownAutoRefreshEnabled) {
      stopVcfShutdownAutoRefresh();
      renderVcfShutdownPage();
    } else {
      startVcfShutdownAutoRefresh();
    }
  };
  document.querySelectorAll(".vcf-shutdown-auto-sync").forEach((btn) => {
    btn.addEventListener("click", toggleShutdownAuto);
  });

  document.querySelectorAll(".vcf-shutdown-dom-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const domName = String(btn.dataset.dom || "").trim();
      const chk = Array.from(document.querySelectorAll(".vcf-shutdown-dom-chk")).find(
        (c) => String(c.dataset.dom || "").trim() === domName
      );
      if (!chk || !chk.checked) {
        showToast(`Check 'Confirm ordered appliance shutdown for ${domName}' first.`);
        return;
      }
      btn.disabled = true;
      btn.textContent = `Shutting Down ${domName}...`;
      try {
        const res = await postJson("/api/vcf/shutdown/domain", { domain_name: domName });
        if (!appData.vcfShutdownDomainsInProgress) appData.vcfShutdownDomainsInProgress = {};
        appData.vcfShutdownDomainsInProgress[domName] = true;
        showToast(res.summary || `Submitted shutdown for ${domName} — check Logs & watch Auto-Refresh!`);
        startVksShutdownPoll();
      } catch (err) {
        showToast(err.message);
        btn.disabled = false;
        btn.textContent = `Shut Down ${domName} Appliances`;
      }
    });
  });

  document.querySelectorAll(".vcf-shutdown-dom-nsx-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const domName = String(btn.dataset.dom || "").trim();
      const chk = Array.from(document.querySelectorAll(".vcf-shutdown-dom-chk")).find(
        (c) => String(c.dataset.dom || "").trim() === domName
      );
      if (!chk || !chk.checked) {
        showToast(`Check the confirmation box for ${domName} before shutting down NSX.`);
        return;
      }
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = `Shutting Down ${domName} NSX...`;
      try {
        const res = await postJson("/api/vcf/shutdown/domain", { domain_name: domName, mode: "nsx" });
        showToast(res.summary || `Submitted NSX shutdown for ${domName} — check Logs & watch Auto-Refresh!`);
        startVksShutdownPoll();
      } catch (err) {
        showToast(err.message);
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  });

  const fullStartBtn = document.getElementById("vcfFullShutdownStartBtn");
  if (fullStartBtn) {
    fullStartBtn.addEventListener("click", async () => {
      if (!document.getElementById("vcfFullShutdownConfirmChk")?.checked) {
        showToast("Check the confirmation box before starting Full VCF Fleet Shutdown.");
        return;
      }
      fullStartBtn.disabled = true;
      fullStartBtn.textContent = "Starting Full Shutdown...";
      try {
        await postJson("/api/vcf/shutdown/full/start", {});
        showToast("Started hands-free Full VCF Fleet Graceful Shutdown! Auto-refresh enabled.");
        startVksShutdownPoll();
      } catch (err) {
        showToast(err.message);
        fullStartBtn.disabled = false;
        fullStartBtn.textContent = "⚡ Shut Down Entire VCF Fleet";
      }
    });
  }

  const fullCancelBtn = document.getElementById("vcfFullShutdownCancelBtn");
  if (fullCancelBtn) {
    fullCancelBtn.addEventListener("click", async () => {
      fullCancelBtn.disabled = true;
      fullCancelBtn.textContent = "Stopping After Current Step...";
      try {
        await postJson("/api/vcf/shutdown/full/cancel", {});
        showToast("Cancellation requested — orchestrator will stop cleanly after the current step.");
        await loadVcfShutdownState(true);
      } catch (err) {
        showToast(err.message);
        fullCancelBtn.disabled = false;
      }
    });
  }

  const fullResetBtn = document.getElementById("vcfFullShutdownResetBtn");
  if (fullResetBtn) {
    fullResetBtn.addEventListener("click", async () => {
      fullResetBtn.disabled = true;
      fullResetBtn.textContent = "Resetting...";
      try {
        await postJson("/api/vcf/shutdown/full/reset", {});
        showToast("Reset Magic Shutdown state — ready to start over.");
        await loadVcfShutdownState(true);
      } catch (err) {
        showToast(err.message);
        fullResetBtn.disabled = false;
        fullResetBtn.textContent = "Reset / Start Over";
      }
    });
  }

  const vksShutBtn = document.getElementById("vcfShutdownVksBtn");
  if (vksShutBtn) {
    vksShutBtn.addEventListener("click", async () => {
      if (!document.getElementById("vcfShutdownVksConfirmChk")?.checked) {
        showToast("Check 'Confirm graceful shutdown of VKS' first.");
        return;
      }
      vksShutBtn.disabled = true;
      vksShutBtn.textContent = "Shutting Down VKS...";
      try {
        const res = await postJson("/api/vcf/shutdown/vks", {});
        appData.vcfShutdownVksInProgress = true;
        showToast(res.summary || "Submitted graceful VKS shutdown — check Logs & watch Auto-Refresh!");
        startVksShutdownPoll();
      } catch (err) {
        showToast(err.message);
        appData.vcfShutdownVksInProgress = false;
        vksShutBtn.disabled = false;
        vksShutBtn.textContent = "Shut Down VKS";
      }
    });
  }

  document.querySelectorAll(".vcf-shutdown-other-vm-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const vmId = String(btn.dataset.vmid || "").trim();
      const vmName = String(btn.dataset.vmname || vmId).trim();
      const vcHost = String(btn.dataset.vchost || "").trim();
      const action = String(btn.dataset.action || "guest_shutdown").trim();
      const origLabel = btn.textContent.trim();
      btn.disabled = true;
      btn.textContent = action === "power_off" ? "Powering Off..." : "Shutting Down...";
      try {
        await postJson("/api/vcf/shutdown/vm", { vm_id: vmId, vm_name: vmName, vcenter_host: vcHost, action });
        showToast(
          action === "power_off"
            ? `Sent Power Off to '${vmName}'! Auto-refresh enabled.`
            : `Sent Guest OS Shutdown to '${vmName}'! Auto-refresh enabled.`
        );
        startVksShutdownPoll();
      } catch (err) {
        const msg = String(err.message || err);
        if (action === "guest_shutdown" && (msg.includes("Tools") || msg.includes("503"))) {
          showToast(`'${vmName}' does not have VMware Tools running — click 'Power Off' next to it instead.`);
        } else {
          showToast(msg);
        }
        btn.disabled = false;
        btn.textContent = origLabel;
      }
    });
  });

  document.querySelectorAll(".vcf-host-step-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const domName = String(btn.dataset.dom || "").trim();
      const step = String(btn.dataset.step || "").trim();
      const noConfirm = btn.dataset.noConfirm === "1";
      const chk = Array.from(document.querySelectorAll(".vcf-host-step-chk")).find(
        (c) => String(c.dataset.dom || "").trim() === domName && String(c.dataset.step || "").trim() === step
      );
      if (!noConfirm && (!chk || !chk.checked)) {
        showToast(`Check the confirmation box before running '${btn.textContent.trim()}' on ${domName}.`);
        return;
      }
      const autoShutChk = Array.from(document.querySelectorAll(".vcf-host-step-autoshut-chk")).find(
        (c) => String(c.dataset.dom || "").trim() === domName && String(c.dataset.step || "").trim() === step
      );
      const autoShutdownHosts = Boolean(autoShutChk && autoShutChk.checked);
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Submitting...";
      try {
        const res = await postJson("/api/vcf/shutdown/domain-hosts", {
          domain_name: domName,
          step,
          auto_shutdown_hosts: autoShutdownHosts,
        });
        showToast(res.summary || `Submitted ${step} for ${domName} — check Logs & watch Auto-Refresh!`);
        startVksShutdownPoll();
      } catch (err) {
        showToast(err.message);
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  });

  _restoreVcfPageUiState(el.vcfShutdownPageContainer, uiSnap);
}

function startVksShutdownPoll() {
  startVcfShutdownAutoRefresh();
  loadVcfShutdownState(true);
}

async function loadVcfStartupState(silent = false) {
  appData.vcfStartupLoading = true;
  const refBtnEl = document.getElementById("vcfStartupRefreshBtn");
  if (refBtnEl) {
    refBtnEl.disabled = true;
    refBtnEl.textContent = "Probing...";
  } else if (!silent && appData.activePage === "vcf_startup") {
    renderVcfStartupPage();
  }
  try {
    appData.vcfStartupState = await fetchJson("/api/vcf/startup/state");
    const rdy = appData.vcfStartupState?.readiness || {};
    const fullStartRunning = Boolean(appData.vcfStartupState?.full_startup?.running);
    const needsWatch =
      fullStartRunning ||
      (Number(rdy.hosts_total || 0) > 0 && !rdy.all_hosts_online) ||
      (Number(rdy.vcenters_total || 0) > 0 && !rdy.all_vcenters_online);
    if (needsWatch && !appData.vcfStartupAutoRefreshEnabled && !appData.vcfStartupUserStoppedAuto && appData.activePage === "vcf_startup") {
      startVcfStartupAutoRefresh();
    }
    if (!silent) {
      const doms = Array.isArray(appData.vcfStartupState?.domains) ? appData.vcfStartupState.domains : [];
      showToast(`Checked ${rdy.hosts_online || 0}/${rdy.hosts_total || 0} ESXi host(s) & ${rdy.vcenters_online || 0}/${rdy.vcenters_total || 0} vCenter(s) across ${doms.length} stages`);
    }
  } catch (err) {
    if (!silent) showToast(err.message);
  } finally {
    appData.vcfStartupLoading = false;
    if (appData.activePage === "vcf_startup") renderVcfStartupPage();
  }
}

function stopVcfStartupAutoRefresh() {
  appData.vcfStartupAutoRefreshEnabled = false;
  if (appData.vcfStartupAutoRefreshTimer) {
    clearInterval(appData.vcfStartupAutoRefreshTimer);
    appData.vcfStartupAutoRefreshTimer = null;
  }
  appData.vcfStartupAutoRefreshCountdown = 15;
}

function startVcfStartupAutoRefresh() {
  stopVcfStartupAutoRefresh();
  appData.vcfStartupAutoRefreshEnabled = true;
  appData.vcfStartupAutoRefreshCountdown = 15;
  appData.vcfStartupAutoRefreshTimer = setInterval(async () => {
    if (appData.activePage !== "vcf_startup") {
      stopVcfStartupAutoRefresh();
      return;
    }
    if (appData.vcfStartupLoading) return;
    appData.vcfStartupAutoRefreshCountdown = Math.max(0, Number(appData.vcfStartupAutoRefreshCountdown || 15) - 1);
    document.querySelectorAll(".vcf-startup-auto-sync").forEach((btn) => {
      btn.textContent = `Auto-Refresh ON (${appData.vcfStartupAutoRefreshCountdown}s)`;
    });
    if (appData.vcfStartupAutoRefreshCountdown <= 0) {
      appData.vcfStartupAutoRefreshCountdown = 15;
      await loadVcfStartupState(true);
    }
  }, 1000);
  renderVcfStartupPage();
}

function renderVcfStartupPage() {
  if (!el.vcfStartupPageContainer) return;
  const uiSnap = _captureVcfPageUiState(el.vcfStartupPageContainer);
  const st = appData.vcfStartupState || {};
  const domains = Array.isArray(st.domains) ? st.domains : [];
  const rdy = st.readiness || { mgmt_hosts: [], wld_hosts: [], vcenters: [], hosts_online: 0, hosts_total: 0, vcenters_online: 0, vcenters_total: 0 };
  const autoOn = Boolean(appData.vcfStartupAutoRefreshEnabled);
  const autoSec = Number(appData.vcfStartupAutoRefreshCountdown || 15);
  const planJsonText = st.startup_plan ? JSON.stringify(st.startup_plan, null, 2) : "";

  const rdyPill = (entry) => {
    const cls =
      entry.status === "running"
        ? "vcf-status-running"
        : entry.status === "maintenance"
          ? "vcf-status-maintenance"
          : entry.status === "booting"
            ? "vcf-status-shutting-down"
            : "vcf-status-not-running";
    const icon = entry.status === "maintenance" ? "🔧 " : "";
    const shortName = String(entry.name || "").split(".")[0];
    return `<span class="vcf-status-bubble ${cls}" title="${escapeHtml(`${entry.name} (${entry.ip || "—"}) — ${entry.detail || entry.status_label}`)}" style="font-size:0.74rem;">${icon}${escapeHtml(shortName)}: ${escapeHtml(entry.status_label)}</span>`;
  };
  const readinessCardHtml =
    (rdy.hosts_total || 0) > 0 || (rdy.vcenters_total || 0) > 0
      ? `
      <div class="vlan-card" style="margin-bottom:0;">
        <div class="rack-header" style="margin-bottom:8px;">
          <div>
            <strong>Live Host &amp; vCenter Readiness Monitor (ICMP Ping + HTTPS 443)</strong>
            <div class="subtitle">Automatically pings Management &amp; Workload ESXi hosts and checks vCenter status until all come online.</div>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
            <span class="vcf-status-bubble ${rdy.all_hosts_online ? "vcf-status-running" : "vcf-status-shutting-down"}">ESXi Hosts: ${rdy.hosts_online || 0}/${rdy.hosts_total || 0} Online</span>
            <span class="vcf-status-bubble ${rdy.all_vcenters_online ? "vcf-status-running" : "vcf-status-shutting-down"}">vCenters: ${rdy.vcenters_online || 0}/${rdy.vcenters_total || 0} Online</span>
          </div>
        </div>
        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap:10px;">
          <div class="bridge-port-item" style="padding:8px 10px;">
            <div class="meta-badge" style="margin-bottom:6px;">Management ESXi Hosts (${(rdy.mgmt_hosts || []).filter((h) => h.tcp_ok).length}/${(rdy.mgmt_hosts || []).length})</div>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              ${(rdy.mgmt_hosts || []).map(rdyPill).join("") || '<span class="meta-badge">None</span>'}
            </div>
          </div>
          <div class="bridge-port-item" style="padding:8px 10px;">
            <div class="meta-badge" style="margin-bottom:6px;">Workload ESXi Hosts (${(rdy.wld_hosts || []).filter((h) => h.tcp_ok).length}/${(rdy.wld_hosts || []).length})</div>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              ${(rdy.wld_hosts || []).map(rdyPill).join("") || '<span class="meta-badge">None</span>'}
            </div>
          </div>
          <div class="bridge-port-item" style="padding:8px 10px;">
            <div class="meta-badge" style="margin-bottom:6px;">vCenter Servers (${(rdy.vcenters || []).filter((v) => v.tcp_ok).length}/${(rdy.vcenters || []).length})</div>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              ${(rdy.vcenters || []).map(rdyPill).join("") || '<span class="meta-badge">None</span>'}
            </div>
          </div>
        </div>
      </div>
    `
      : "";

  const bubbleHtml = (status, label) => {
    const cls =
      status === "running"
        ? "vcf-status-running"
        : status === "maintenance"
          ? "vcf-status-maintenance"
          : status === "shutting_down"
            ? "vcf-status-shutting-down"
            : status === "pending_host_shutdown"
              ? "vcf-status-pending-host"
              : status === "not_running"
                ? "vcf-status-not-running"
                : "vcf-status-error";
    const icon = status === "maintenance" ? "🔧 " : "";
    const displayLabel =
      status === "shutting_down" && (!label || String(label).toLowerCase() === "shutting down")
        ? "Booting"
        : label || status;
    return `<span class="vcf-status-bubble ${cls}">${icon}${escapeHtml(displayLabel)}</span>`;
  };
  const rowStatusCls = (stVal) =>
    stVal === "running"
      ? "vcf-shutdown-row-running"
      : stVal === "maintenance"
        ? "vcf-shutdown-row-maintenance"
        : stVal === "shutting_down"
          ? "vcf-shutdown-row-shutting-down"
          : stVal === "pending_host_shutdown"
            ? "vcf-shutdown-row-pending-host"
            : stVal === "not_running"
              ? "vcf-shutdown-row-not-running"
              : "vcf-shutdown-row-error";

  const domainBoxesHtml = domains.length
    ? domains
        .map((dom) => {
          const isVks = dom.type === "VKS";
          const isMgmt = dom.type === "MANAGEMENT";
          const sum = dom.summary || { running: 0, not_running: 0, error: 0, total: 0 };
          const items = Array.isArray(dom.items) ? dom.items : [];
          const stageLabel = isMgmt
            ? `Stage #${dom.startup_priority} · Management Domain (Start FIRST)`
            : isVks
              ? `Stage #${dom.startup_priority} · VKS Supervisors, Namespaces & Clusters (Start LAST)`
              : `Stage #${dom.startup_priority} · VI Workload Domain (Start After Management)`;
          const stagePillCls = isMgmt ? "vlan-status-deployed" : isVks ? "vlan-status-missing" : "vlan-status-missing";
          const rowsHtml = items.length
            ? items
                .map(
                  (it) => `
                    <div class="vcf-shutdown-row ${rowStatusCls(it.status)}" role="listitem">
                      <div style="display:flex; align-items:flex-start; gap:10px; min-width:0;">
                        <span class="vcf-shutdown-step" title="VCF 9.1.x Startup Step #${escapeHtml(it.order)}">${escapeHtml(it.order)}</span>
                        <div style="min-width:0;">
                          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                            <strong class="mono" style="word-break:break-all;">${escapeHtml(it.name || it.fqdn)}</strong>
                            <span class="meta-badge">${escapeHtml(it.category || "")}</span>
                            ${it.runtime_hosted || it.monitor_only ? `<span class="vcf-status-bubble vcf-status-pending-host" style="font-size:0.7rem; padding:1px 7px;">VMSP Pod &middot; Monitor Only</span>` : ""}
                            ${it.is_anchor_host ? `<span class="vcf-status-bubble vcf-status-pending-host" style="font-size:0.7rem; padding:1px 7px;">Lowest-Order Host &middot; Consolidates All VMs (Last Off / First On)</span>` : ""}
                            ${it.hosts_vcenter && !it.is_anchor_host ? `<span class="vcf-status-bubble vcf-status-shutting-down" style="font-size:0.7rem; padding:1px 7px;">Currently Hosts vCenter</span>` : ""}
                          </div>
                          <div class="switch-meta mono" style="margin-top:2px;">
                            ${escapeHtml(it.ip || it.fqdn || "")}${it.port && !it.skip_tcp_probe ? `:${escapeHtml(it.port)}` : ""}
                            ${it.detail ? ` &middot; ${escapeHtml(it.detail)}` : ""}
                          </div>
                        </div>
                      </div>
                      <div>${bubbleHtml(it.status, it.status_label)}</div>
                    </div>
                  `
                )
                .join("")
            : '<div class="meta-badge" style="padding:12px;">No items in this stage.</div>';

          const anchorInfo = dom.anchor_esxi_host || dom.vcenter_esxi_host || null;
          const anchorName = anchorInfo ? String(anchorInfo.fqdn || anchorInfo.name || "") : "";
          const vcItem = items.find((i) => i.category_key === "vcenter") || null;
          const vcNameLabel = vcItem ? String(vcItem.name || vcItem.fqdn || "vCenter") : "vCenter";
          const vcIsRunning = Boolean(vcItem && vcItem.status === "running");
          const opsNode = isMgmt ? items.find((i) => i.category_key === "vcf_ops_node") : null;
          const hasCoreApps = items.some(
            (i) =>
              !["esxi_host", "vcenter", "nsx_manager", "nsx_edge", "vcf_services_runtime"].includes(i.category_key) &&
              !i.runtime_hosted &&
              !i.monitor_only
          );
          const hasVmsp = items.some((i) => i.category_key === "vcf_services_runtime");
          const vmspServiceItems = items.filter((i) => i.runtime_hosted || i.monitor_only);
          const hasVmspServices = vmspServiceItems.length > 0;
          const hostCount = items.filter((i) => i.category_key === "esxi_host").length;
          const stSteps = dom.startup_step_statuses || {};
          const startBadgeHtml = (key) => {
            const s = stSteps[key] || { status: "pending", label: "Pending" };
            const cls =
              s.status === "done"
                ? "vcf-status-running"
                : s.status === "in_progress"
                  ? "vcf-status-shutting-down"
                  : s.status === "skipped"
                    ? "vcf-status-not-running"
                    : "";
            const prefix = s.status === "done" || s.status === "skipped" ? "✓ " : "";
            return cls
              ? `<span class="vcf-status-bubble ${cls}" style="font-size:0.7rem; padding:1px 7px;">${prefix}${escapeHtml(s.label || s.status)}</span>`
              : `<span class="meta-badge" style="font-size:0.7rem;">${escapeHtml(s.label || "Pending")}</span>`;
          };
          const startCardStyle = (key) => {
            const v = (stSteps[key] || {}).status || "pending";
            if (v === "done") return "padding:10px; border-color:rgba(34,197,94,0.55); background:rgba(22,163,74,0.07);";
            if (v === "in_progress") return "padding:10px; border-color:rgba(245,158,11,0.65); background:rgba(245,158,11,0.07);";
            return "padding:10px;";
          };
          const vcStartHint =
            anchorInfo && anchorName
              ? `<div class="meta-badge" style="width:100%; white-space:normal; margin-top:4px;"><strong>Consolidated Lowest-Order Host:</strong> All ${escapeHtml(dom.name)} VMs (including vCenter) live on <code class="mono">${escapeHtml(anchorName)}</code>${anchorInfo.ip ? ` (<code class="mono">${escapeHtml(anchorInfo.ip)}</code>)` : ""}. Expects all ${hostCount} ESXi hosts powered on; run Steps S1 &rarr; ${hasVmsp ? "S5" : hasCoreApps ? "S4" : "S3"} in order.</div>`
              : "";
          const opsBringOnlineHint =
            isMgmt && opsNode
              ? `<div class="meta-badge" style="width:100%; white-space:normal; margin-top:4px;">VCF 9.1.x TechDocs: After VCF Operations boots, bring the cluster online at <a href="https://${escapeHtml(opsNode.fqdn || opsNode.ip)}/admin" target="_blank" rel="noopener" style="color:var(--accent); text-decoration:underline;">https://${escapeHtml(opsNode.fqdn || opsNode.ip)}/admin</a> &rarr; System Status &rarr; Bring Online.</div>`
              : "";

          const startupStepCardsHtml = !isVks
            ? `
              <div style="margin-bottom:10px; padding:10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
                <strong style="display:block; font-size:0.86rem; margin-bottom:8px;">VCF 9.1.x TechDocs Ordered Startup Sequence for ${escapeHtml(dom.name)} (Lowest-Order Host First &rarr; vCenter &rarr; NSX${hasCoreApps ? " &rarr; Core Appliances" : ""}${hasVmsp ? " &rarr; VMSP" : ""}${hasVmspServices ? " &rarr; VMSP Hosted Services (Monitor)" : ""})</strong>
                <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap:10px;">
                  <div class="bridge-port-item" style="${startCardStyle("exit_maintenance")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step S1 &middot; Exit Maint. Mode</span>
                      ${startBadgeHtml("exit_maintenance")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">Exit Maintenance Mode on all ${hostCount} powered-on ESXi host(s) in parallel (lowest &rarr; highest) via ESXi API.</div>
                    <button type="button" class="btn btn-primary btn-sm vcf-startup-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="exit_maintenance">Exit Maint. Mode (All Hosts)</button>
                  </div>

                  <div class="bridge-port-item" style="${startCardStyle("start_vcenter")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step S2 &middot; Start vCenter</span>
                      ${startBadgeHtml("start_vcenter")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">Power on <strong>${escapeHtml(vcNameLabel)}</strong> ${isMgmt ? `directly on lowest-order host <code class="mono">${escapeHtml((anchorName || "mgmt-esx01").split(".")[0])}</code>` : "via Management vCenter"} and wait until Green.</div>
                    <button type="button" class="btn btn-primary btn-sm vcf-startup-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="start_vcenter" ${vcIsRunning ? "disabled" : ""}>${vcIsRunning ? "✓ vCenter Running" : `Start ${escapeHtml(vcNameLabel.split(".")[0])}`}</button>
                  </div>

                  <div class="bridge-port-item" style="${startCardStyle("start_nsx")}">
                    <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                      <span class="meta-badge">Step S3 &middot; Start NSX</span>
                      ${startBadgeHtml("start_nsx")}
                    </div>
                    <div class="switch-meta" style="margin-bottom:8px;">Once vCenter is Green, power on NSX Manager nodes (and NSX Edges) first via vCenter.</div>
                    <button type="button" class="btn btn-primary btn-sm vcf-startup-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="start_nsx" ${vcIsRunning ? "" : "disabled"}>Start ${escapeHtml(dom.name)} NSX</button>
                  </div>

                  ${
                    hasCoreApps
                      ? `
                        <div class="bridge-port-item" style="${startCardStyle("start_core_appliances")}">
                          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                            <span class="meta-badge">Step S4 &middot; Core Appliances</span>
                            ${startBadgeHtml("start_core_appliances")}
                          </div>
                          <div class="switch-meta" style="margin-bottom:8px;">Power on standalone VMs (SDDC Manager &rarr; VCF Ops &rarr; Licensing &rarr; Collectors) in TechDocs order. VMSP-hosted pod services are excluded.</div>
                          <button type="button" class="btn btn-primary btn-sm vcf-startup-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="start_core_appliances" ${vcIsRunning ? "" : "disabled"}>Start Core Appliances</button>
                        </div>
                      `
                      : ""
                  }

                  ${
                    hasVmsp
                      ? `
                        <div class="bridge-port-item" style="${startCardStyle("start_vmsp")}">
                          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                            <span class="meta-badge">Step S5 &middot; VMSP Services Runtime</span>
                            ${startBadgeHtml("start_vmsp")}
                          </div>
                          <div class="switch-meta" style="margin-bottom:8px;">Power on <strong>Control Plane VMs first</strong> (smaller CPU/RAM), wait 5 min, then power on <strong>Worker VMs</strong>.</div>
                          <div style="display:flex; gap:6px; flex-wrap:wrap;">
                            <button type="button" class="btn btn-primary btn-sm vcf-startup-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="start_vmsp_cp" ${vcIsRunning ? "" : "disabled"}>S5a. VMSP Control Plane</button>
                            <button type="button" class="btn btn-sm vcf-startup-step-btn" data-dom="${escapeHtml(dom.name)}" data-step="start_vmsp_workers" ${vcIsRunning ? "" : "disabled"}>S5b. VMSP Workers (+5m)</button>
                          </div>
                        </div>
                      `
                      : ""
                  }

                  ${
                    hasVmspServices
                      ? `
                        <div class="bridge-port-item" style="${startCardStyle("monitor_vmsp_services")}">
                          <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:4px;">
                            <span class="meta-badge">Step S6 &middot; VMSP Hosted Services</span>
                            ${startBadgeHtml("monitor_vmsp_services")}
                          </div>
                          <div class="switch-meta" style="margin-bottom:8px;">Container/pod services (${vmspServiceItems.map((s) => `<code class="mono">${escapeHtml(String(s.name || s.fqdn || "").split(".")[0])}</code>`).join(", ")}) start automatically inside VMSP &mdash; monitored for HTTPS availability only (no VM power-on).</div>
                          <button type="button" class="btn btn-sm vcf-startup-check-avail-btn">Check Availability</button>
                        </div>
                      `
                      : ""
                  }
                </div>
                ${vcStartHint}
                ${opsBringOnlineHint}
              </div>
            `
            : "";

          const vmspStartupGuideHtml = isMgmt
            ? `
              <details style="margin-top:10px; border:1px solid var(--border); border-radius:8px; padding:8px 10px; background:var(--bg);">
                <summary style="cursor:pointer; font-weight:600; font-size:0.86rem;">VCF Services Runtime (VMSP / mgmt-vsp01-*) Startup &amp; Recovery Guide</summary>
                <div style="margin-top:8px; font-size:0.82rem; line-height:1.5;">
                  <ol style="margin:0 0 8px 18px; padding:0;">
                    <li><strong>Power on Control Plane VMs first</strong> (in <code>vcf-management-services</code> folder — look for VMs with less CPU &amp; Memory; for VCF Automation all nodes are CP+Worker). <strong>Wait 5 minutes</strong>, then power on Worker Node VMs.</li>
                    <li><strong>Wait 15&ndash;20 minutes</strong> for automatic recovery (<code>service-startup.service</code> scales pods back to their original replica counts).</li>
                    <li><strong>Validate UI Access:</strong> Open Fleet Lifecycle Manager UI (and VCF Automation UI if deployed).</li>
                    <li><strong>Troubleshoot if recovery stalls after 20 minutes:</strong> SSH to a Control Plane node as <code>vmware-system-user</code>:
                      <pre class="mono" style="margin:6px 0; padding:8px; background:var(--surface); border:1px solid var(--border); border-radius:6px; overflow-x:auto; font-size:0.75rem;">sudo -i
export KUBECONFIG=/etc/kubernetes/admin.conf
kubectl get nodes                                              # Check for Ready,SchedulingDisabled
kubectl get configmap power-off-marker -n vmsp-platform        # Exists if recovery has not finished
kubectl get pods -A | grep -v "Completed\\|Running"             # Empty once healthy</pre>
                    </li>
                    <li><strong>Manual Recovery (if nodes stay SchedulingDisabled &amp; marker exists):</strong> Upload KB <code>cluster-manual-recovery.sh</code>, <code>chmod +x cluster-manual-recovery.sh</code>, and run <code>./cluster-manual-recovery.sh</code> as <code>root</code>.</li>
                    <li><strong>If <code>power-off-marker</code> was deleted prematurely:</strong> Uncordon nodes and recover original replica counts via:
                      <pre class="mono" style="margin:6px 0; padding:8px; background:var(--surface); border:1px solid var(--border); border-radius:6px; overflow-x:auto; font-size:0.75rem;">journalctl -u service-startup.service --no-pager | grep -E "Scaling up (StatefulSet|Deployment)|Scaling .* to [0-9]+ replicas"
# Or from oldest shutdown workflow logs:
for wf in $(kubectl get workflows -n vmsp-platform --sort-by=.metadata.creationTimestamp -o name | grep -i shutdown); do
  echo "=== \${wf}"
  kubectl logs -n vmsp-platform -l workflows.argoproj.io/workflow="\${wf#*/}" --all-containers --tail=-1 2&gt;/dev/null | grep -E "ConfigMap content found|MARKER TENANT_DATA|TENANT_DATA:|VMSP MARKER DATA|Entry data"
done</pre>
                    </li>
                  </ol>
                </div>
              </details>
            `
            : "";

          const vksStartBar = isVks
            ? `
              <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <label class="checkbox-inline" style="margin:0; font-size:0.8rem;"><input type="checkbox" id="vcfStartupVksConfirmChk" /> Confirm power-on of VKS Supervisor &amp; Workload Cluster VMs</label>
                  <button type="button" id="vcfStartupVksBtn" class="btn btn-primary btn-sm">Start VKS</button>
                </div>
                <button type="button" id="vcfStartupVksAutoBtn" class="btn btn-sm vcf-startup-auto-sync ${autoOn ? "btn-primary" : ""}">${autoOn ? `Auto-Refresh ON (${autoSec}s)` : "Auto-Refresh (15s)"}</button>
              </div>
            `
            : `
              <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
                <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
                  <label class="checkbox-inline" style="margin:0; font-size:0.8rem;"><input type="checkbox" class="vcf-startup-dom-chk" data-dom="${escapeHtml(dom.name)}" /> Confirm ordered appliance startup for <strong>${escapeHtml(dom.name)}</strong></label>
                  <button type="button" class="btn btn-primary btn-sm vcf-startup-dom-btn" data-dom="${escapeHtml(dom.name)}">Start ${escapeHtml(dom.name)} Appliances</button>
                </div>
                <button type="button" class="btn btn-sm vcf-startup-auto-sync ${autoOn ? "btn-primary" : ""}">${autoOn ? `Auto-Refresh ON (${autoSec}s)` : "Auto-Refresh (15s)"}</button>
                ${vcStartHint}
              </div>
            `;

          return `
            <div class="vlan-card" style="margin-bottom:0;">
              <div class="rack-header" style="margin-bottom:10px;">
                <div>
                  <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:4px;">
                    <span class="vlan-status-pill ${stagePillCls}">${escapeHtml(stageLabel)}</span>
                    <span class="meta-badge">${escapeHtml(dom.source || "")}</span>
                  </div>
                  <strong style="font-size:1.05rem;">${escapeHtml(dom.name)}</strong>
                  <div class="subtitle">${sum.total} VCF component(s) listed in reverse startup order (top &rarr; bottom).</div>
                </div>
                <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
                  <span class="vcf-status-bubble vcf-status-running">${sum.running} Running</span>
                  ${Number(sum.maintenance || 0) > 0 ? `<span class="vcf-status-bubble vcf-status-maintenance">🔧 ${sum.maintenance} Maint. Mode</span>` : ""}
                  ${Number(sum.shutting_down || 0) > 0 ? `<span class="vcf-status-bubble vcf-status-shutting-down">${sum.shutting_down} Booting</span>` : ""}
                  ${Number(sum.pending_host_shutdown || 0) > 0 ? `<span class="vcf-status-bubble vcf-status-pending-host">${sum.pending_host_shutdown} Pending Host Shutdown</span>` : ""}
                  <span class="vcf-status-bubble vcf-status-not-running">${sum.not_running} Not Running</span>
                  ${sum.error > 0 ? `<span class="vcf-status-bubble vcf-status-error">${sum.error} Error</span>` : ""}
                </div>
              </div>
              ${vksStartBar}
              ${startupStepCardsHtml}
              <div class="vcf-domain-listbox" role="list" aria-label="${escapeHtml(dom.name)} VCF Startup Order">
                ${rowsHtml}
              </div>
              ${vmspStartupGuideHtml}
            </div>
          `;
        })
        .join("")
    : `<div class="vlan-card"><div class="meta-badge">${appData.vcfStartupLoading ? "Building VCF 9.1.x Startup Plan..." : "No VCF domains in catalog yet — add vCenters or import an Installer JSON on the Import & Classify tab."}</div></div>`;

  const fullStart = st.full_startup || { running: false, phase: "idle", step_index: 0, total_steps: 0, current_action: "", history: [] };
  const fullStartRun = Boolean(fullStart.running);
  const fullStartPct = fullStart.total_steps > 0 ? Math.min(100, Math.round((Number(fullStart.step_index || 0) / Number(fullStart.total_steps || 1)) * 100)) : 0;
  const fullStartHist = Array.isArray(fullStart.history) ? fullStart.history : [];
  const fullStartPill = fullStartRun
    ? `<span class="vcf-status-bubble vcf-status-shutting-down">Starting (${fullStart.step_index}/${fullStart.total_steps} &middot; ${fullStartPct}%)</span>`
    : fullStart.outcome === "completed"
      ? `<span class="vcf-status-bubble vcf-status-running">✓ Full Fleet Started</span>`
      : fullStart.outcome === "cancelled"
        ? `<span class="vcf-status-bubble vcf-status-pending-host">Cancelled</span>`
        : fullStart.outcome === "error"
          ? `<span class="vcf-status-bubble vcf-status-error">Error</span>`
          : `<span class="meta-badge">Ready</span>`;

  const magicStartupCardHtml = `
    <div class="vlan-card" style="margin-bottom:0; border-color:${fullStartRun ? "rgba(34,197,94,0.65)" : "rgba(59,130,246,0.45)"};">
      <div class="rack-header" style="margin-bottom:8px;">
        <div>
          <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:2px;">
            <strong style="font-size:1.02rem;">⚡ One-Click Full VCF Fleet Startup ("Magic Start" — Bypasses HA Autostart Lock)</strong>
            ${fullStartPill}
          </div>
          <div class="subtitle">Waits for ESXi hosts to come online, exits Maintenance Mode, starts Management vCenter on lowest-order host (<code>mgmt-esx01</code>), then brings up NSX &rarr; Core Appliances &rarr; VMSP (CP + 5m + Workers) &rarr; Workload Domain &rarr; VKS in strict VCF 9.1.x TechDocs order.</div>
        </div>
      </div>
      <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px;">
        <div style="display:flex; align-items:center; gap:10px; flex-wrap:wrap;">
          <label class="checkbox-inline" style="margin:0; font-size:0.82rem;">
            <input type="checkbox" id="vcfFullStartupConfirmChk" ${fullStartRun ? "checked disabled" : ""} />
            Confirm hands-free ordered startup of the <strong>ENTIRE VCF Fleet</strong> (Management &rarr; Workload &rarr; VKS)
          </label>
          <button type="button" id="vcfFullStartupStartBtn" class="btn btn-primary btn-sm" ${fullStartRun ? "disabled" : ""}>
            ${fullStartRun ? "Starting VCF Fleet..." : "⚡ Start Entire VCF Fleet"}
          </button>
          ${
            fullStartRun
              ? `<button type="button" id="vcfFullStartupCancelBtn" class="btn btn-sm" style="background:rgba(245,158,11,0.18); border-color:#f59e0b; color:#fbbf24;" ${fullStart.cancel_requested ? "disabled" : ""}>${fullStart.cancel_requested ? "Stopping After Current Step..." : "Abort / Stop"}</button>`
              : ""
          }
          ${
            fullStartRun || fullStartHist.length > 0 || fullStart.outcome
              ? `<button type="button" id="vcfFullStartupResetBtn" class="btn btn-sm" title="Cancel any stuck run and clear Magic Start history so you can start fresh">Reset / Start Over</button>`
              : ""
          }
        </div>
      </div>
      ${
        fullStartRun || fullStartHist.length > 0
          ? `
          <div style="margin-top:10px;">
            <div style="display:flex; justify-content:space-between; font-size:0.78rem; margin-bottom:4px;">
              <strong>${escapeHtml(fullStart.current_action || fullStart.phase || "")}</strong>
              <span class="mono">${fullStartPct}%</span>
            </div>
            <div style="height:6px; background:var(--bg); border-radius:999px; overflow:hidden; border:1px solid var(--border); margin-bottom:8px;">
              <div style="height:100%; width:${fullStartPct}%; background:${fullStart.outcome === "error" ? "#ef4444" : fullStart.outcome === "completed" ? "#22c55e" : "#3b82f6"}; transition:width 0.3s ease;"></div>
            </div>
            <div class="mono" style="max-height:130px; overflow:auto; font-size:0.74rem; padding:6px 8px; background:var(--bg); border:1px solid var(--border); border-radius:6px;">
              ${fullStartHist
                .slice()
                .reverse()
                .map((h) => `<div style="margin-bottom:2px; color:${h.level === "error" ? "#f87171" : h.level === "warning" ? "#fbbf24" : "var(--text)"};">[${escapeHtml(h.ts)}] ${escapeHtml(h.message)}</div>`)
                .join("")}
            </div>
          </div>
        `
          : ""
      }
    </div>
  `;

  el.vcfStartupPageContainer.innerHTML = `
    <div class="vlan-card">
      <div class="rack-header" style="margin-bottom:10px;">
        <div>
          <strong>VCF 9.1.x Graceful Startup Order &amp; Startup Plan JSON</strong>
          <div class="subtitle">${escapeHtml(st.reference || "Start Management Domain FIRST, VI Workload Domains SECOND, VKS LAST (exact reverse of VCF Shutdown).")}</div>
        </div>
        <div class="form-actions" style="margin-top:0; align-items:center; flex-wrap:wrap; gap:8px;">
          <button type="button" id="vcfStartupRefreshBtn" class="btn btn-primary btn-sm" ${appData.vcfStartupLoading ? "disabled" : ""}>${appData.vcfStartupLoading ? "Probing..." : "Refresh Live Status"}</button>
          <button type="button" id="vcfStartupAutoBtn" class="btn btn-sm vcf-startup-auto-sync ${autoOn ? "btn-primary" : ""}">${autoOn ? `Auto-Refresh ON (${autoSec}s)` : "Auto-Refresh (15s)"}</button>
          <button type="button" id="vcfStartupPreflightBtn" class="btn btn-sm" title="Non-destructive dry-run: validates credentials, vSAN, startup plan, and planned startup order">Preflight / Dry-Run</button>
          <button type="button" id="vcfStartupOpsOnlineBtn" class="btn btn-sm" title="Bring VCF Operations cluster online via CaSA API (requires VCF_OPS_PASSWORD in .env)">VCF Ops Online</button>
          <button type="button" id="vcfStartupVmspHealthBtn" class="btn btn-sm" title="Experimental: SSH to VMSP Control Plane node to check kubectl nodes, power-off-marker, and pod health">Check VMSP Pods (Exp.)</button>
          <button type="button" id="vcfStartupTestWebhookBtn" class="btn btn-sm" title="Send a test notification to WEBHOOK_URL configured in .env">Test Webhook</button>
          <button type="button" id="vcfStartupCopyJsonBtn" class="btn btn-sm">Copy Startup JSON</button>
        </div>
      </div>
      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center; font-size:0.82rem;">
        <strong>Status Legend:</strong>
        <span class="vcf-status-bubble vcf-status-running">Running</span>
        <span class="vcf-status-bubble vcf-status-maintenance">🔧 Maintenance Mode</span>
        <span class="vcf-status-bubble vcf-status-shutting-down">Booting / Starting</span>
        <span class="vcf-status-bubble vcf-status-pending-host">Pending Host Shutdown</span>
        <span class="vcf-status-bubble vcf-status-not-running">Not Running</span>
        <span class="vcf-status-bubble vcf-status-error">Error</span>
        ${st.startup_plan_exists ? `<span class="meta-badge mono" style="margin-left:auto;">Startup Plan Ready: ${escapeHtml(st.startup_plan_file || "vcf-startup-plan.json")}</span>` : `<span class="vcf-status-bubble vcf-status-error" style="margin-left:auto;">Startup Plan Missing (vcf-startup-plan.json)</span>`}
      </div>
      <div id="vcfStartupDiagBox" style="display:none; margin-top:10px; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px; font-size:0.78rem;"></div>
    </div>

    ${
      st.startup_plan_exists === false
        ? `
          <div class="vlan-card" style="margin-bottom:14px; border-color:rgba(239,68,68,0.65); background:rgba(239,68,68,0.08);">
            <strong style="color:#f87171; display:block; margin-bottom:4px;">Startup Blocked &mdash; <code>vcf-startup-plan.json</code> Not Found</strong>
            <div class="subtitle" style="color:var(--text);">Startup requires <code class="mono">vcf-startup-plan.json</code>, which is generated automatically during <strong>VCF Shutdown</strong> to record the reversed power-on order and lowest-order anchor host for each domain. Startup actions remain disabled until that file exists.</div>
          </div>
        `
        : ""
    }

    <div class="vcf-shutdown-grid" style="margin-bottom:16px;">
      ${magicStartupCardHtml}
      ${readinessCardHtml}
      ${domainBoxesHtml}
    </div>

    <div class="vlan-card">
      <div class="rack-header" style="margin-bottom:8px;">
        <div>
          <strong>VCF 9.1.x Startup Plan JSON (<code>vcf-startup-plan.json</code>)</strong>
          <div class="subtitle">Generated when <strong>VCF Shutdown</strong> runs so you always have the exact reversed power-on order even when VCF is offline.</div>
        </div>
      </div>
      <pre id="vcfStartupJsonPre" class="mono" style="margin:0; max-height:320px; overflow:auto; font-size:0.75rem; background:var(--bg); padding:10px; border-radius:8px;">${escapeHtml(planJsonText || "Click Refresh Live Status to generate vcf-startup-plan.json.")}</pre>
    </div>
  `;

  const refBtn = document.getElementById("vcfStartupRefreshBtn");
  if (refBtn) refBtn.addEventListener("click", () => loadVcfStartupState(false));
  const startPreBtn = document.getElementById("vcfStartupPreflightBtn");
  if (startPreBtn) {
    startPreBtn.addEventListener("click", async () => {
      const box = document.getElementById("vcfStartupDiagBox");
      startPreBtn.disabled = true;
      startPreBtn.textContent = "Running Preflight...";
      try {
        const res = await postJson("/api/vcf/preflight", { mode: "startup" });
        if (box) {
          box.style.display = "block";
          const rows = (res.checks || [])
            .map((c) => `<div><strong>[${escapeHtml(String(c.status || "").toUpperCase())}]</strong> ${escapeHtml(c.category)} (${escapeHtml(c.target)}): ${escapeHtml(c.detail)}</div>`)
            .join("");
          box.innerHTML = `<div style="margin-bottom:4px;"><strong>${escapeHtml(res.summary || "Preflight Complete")}</strong></div><div class="mono">${rows}</div>`;
        }
        showToast(res.summary || "Preflight check complete.");
      } catch (err) {
        showToast(err.message);
      } finally {
        startPreBtn.disabled = false;
        startPreBtn.textContent = "Preflight / Dry-Run";
      }
    });
  }
  const opsOnBtn = document.getElementById("vcfStartupOpsOnlineBtn");
  if (opsOnBtn) {
    opsOnBtn.addEventListener("click", async () => {
      opsOnBtn.disabled = true;
      opsOnBtn.textContent = "Bringing Online...";
      try {
        const res = await postJson("/api/vcf/ops/online-state", { online: true });
        showToast(res.detail || "VCF Operations cluster set ONLINE.");
      } catch (err) {
        showToast(err.message);
      } finally {
        opsOnBtn.disabled = false;
        opsOnBtn.textContent = "VCF Ops Online";
      }
    });
  }
  const vmspHealthBtn = document.getElementById("vcfStartupVmspHealthBtn");
  if (vmspHealthBtn) {
    vmspHealthBtn.addEventListener("click", async () => {
      const box = document.getElementById("vcfStartupDiagBox");
      vmspHealthBtn.disabled = true;
      vmspHealthBtn.textContent = "Checking VMSP Pods...";
      try {
        const res = await postJson("/api/vcf/vmsp/health", {});
        if (box) {
          box.style.display = "block";
          const pods = (res.unhealthy_pods || []).map((p) => `<div>${escapeHtml(p)}</div>`).join("");
          box.innerHTML = `<div style="margin-bottom:4px;"><strong>${escapeHtml(res.summary || "VMSP Pod Health")}</strong></div><div class="mono">Nodes: ${escapeHtml((res.nodes || []).length)} | power-off-marker: ${res.power_off_marker_present ? "PRESENT" : "absent"} | Unhealthy pods: ${escapeHtml(res.unhealthy_pod_count || 0)}${pods ? `<div style="margin-top:4px;">${pods}</div>` : ""}</div>`;
        }
        showToast(res.summary || "VMSP pod health checked.");
      } catch (err) {
        showToast(err.message);
      } finally {
        vmspHealthBtn.disabled = false;
        vmspHealthBtn.textContent = "Check VMSP Pods (Exp.)";
      }
    });
  }
  const whBtn = document.getElementById("vcfStartupTestWebhookBtn");
  if (whBtn) {
    whBtn.addEventListener("click", async () => {
      whBtn.disabled = true;
      whBtn.textContent = "Sending Test...";
      try {
        const res = await postJson("/api/vcf/webhook/test", {});
        showToast(res.detail || "Test webhook sent!");
      } catch (err) {
        showToast(err.message);
      } finally {
        whBtn.disabled = false;
        whBtn.textContent = "Test Webhook";
      }
    });
  }
  const toggleStartupAuto = () => {
    if (appData.vcfStartupAutoRefreshEnabled) {
      appData.vcfStartupUserStoppedAuto = true;
      stopVcfStartupAutoRefresh();
      renderVcfStartupPage();
    } else {
      appData.vcfStartupUserStoppedAuto = false;
      startVcfStartupAutoRefresh();
    }
  };
  document.querySelectorAll(".vcf-startup-auto-sync").forEach((btn) => {
    btn.addEventListener("click", toggleStartupAuto);
  });

  const fullStartBtn = document.getElementById("vcfFullStartupStartBtn");
  if (fullStartBtn) {
    fullStartBtn.addEventListener("click", async () => {
      if (!document.getElementById("vcfFullStartupConfirmChk")?.checked) {
        showToast("Check the confirmation box before starting Full VCF Fleet Startup.");
        return;
      }
      fullStartBtn.disabled = true;
      fullStartBtn.textContent = "Starting Full Startup...";
      try {
        await postJson("/api/vcf/startup/full/start", {});
        appData.vcfStartupUserStoppedAuto = false;
        showToast("Started hands-free Full VCF Fleet Startup! Auto-refresh enabled.");
        startVcfStartupAutoRefresh();
        await loadVcfStartupState(true);
      } catch (err) {
        showToast(err.message);
        fullStartBtn.disabled = false;
        fullStartBtn.textContent = "⚡ Start Entire VCF Fleet";
      }
    });
  }

  const fullStartCancelBtn = document.getElementById("vcfFullStartupCancelBtn");
  if (fullStartCancelBtn) {
    fullStartCancelBtn.addEventListener("click", async () => {
      fullStartCancelBtn.disabled = true;
      fullStartCancelBtn.textContent = "Stopping After Current Step...";
      try {
        await postJson("/api/vcf/startup/full/cancel", {});
        showToast("Cancellation requested — Magic Start will stop cleanly after the current step.");
        await loadVcfStartupState(true);
      } catch (err) {
        showToast(err.message);
        fullStartCancelBtn.disabled = false;
      }
    });
  }

  const fullStartResetBtn = document.getElementById("vcfFullStartupResetBtn");
  if (fullStartResetBtn) {
    fullStartResetBtn.addEventListener("click", async () => {
      fullStartResetBtn.disabled = true;
      fullStartResetBtn.textContent = "Resetting...";
      try {
        await postJson("/api/vcf/startup/full/reset", {});
        showToast("Reset Magic Start state — ready to start over.");
        await loadVcfStartupState(true);
      } catch (err) {
        showToast(err.message);
        fullStartResetBtn.disabled = false;
        fullStartResetBtn.textContent = "Reset / Start Over";
      }
    });
  }

  document.querySelectorAll(".vcf-startup-step-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const domName = String(btn.dataset.dom || "").trim();
      const step = String(btn.dataset.step || "").trim();
      const orig = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Starting...";
      try {
        const res = await postJson("/api/vcf/startup/domain-step", { domain_name: domName, step });
        showToast(res.summary || `Submitted ${step} for ${domName} — watch Auto-Refresh!`);
        startVcfStartupAutoRefresh();
        await loadVcfStartupState(true);
      } catch (err) {
        showToast(err.message);
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  });

  document.querySelectorAll(".vcf-startup-check-avail-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Checking...";
      try {
        await loadVcfStartupState(true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Check Availability";
      }
    });
  });

  document.querySelectorAll(".vcf-startup-dom-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const domName = String(btn.dataset.dom || "").trim();
      const chk = Array.from(document.querySelectorAll(".vcf-startup-dom-chk")).find(
        (c) => String(c.dataset.dom || "").trim() === domName
      );
      if (!chk || !chk.checked) {
        showToast(`Check 'Confirm ordered appliance startup for ${domName}' first.`);
        return;
      }
      btn.disabled = true;
      btn.textContent = `Starting ${domName}...`;
      try {
        const res = await postJson("/api/vcf/startup/domain", { domain_name: domName });
        showToast(res.summary || `Submitted power-on for ${domName} — check Logs & watch Auto-Refresh!`);
        startVcfStartupAutoRefresh();
        await loadVcfStartupState(true);
      } catch (err) {
        showToast(err.message);
        btn.disabled = false;
        btn.textContent = `Start ${domName} Appliances`;
      }
    });
  });

  const copyJsonBtn = document.getElementById("vcfStartupCopyJsonBtn");
  if (copyJsonBtn) {
    copyJsonBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(document.getElementById("vcfStartupJsonPre")?.textContent || "");
        showToast("Copied VCF Startup Plan JSON to clipboard");
      } catch {
        showToast("Copy failed — select from the JSON box manually");
      }
    });
  }

  const vksStartBtn = document.getElementById("vcfStartupVksBtn");
  if (vksStartBtn) {
    vksStartBtn.addEventListener("click", async () => {
      if (!document.getElementById("vcfStartupVksConfirmChk")?.checked) {
        showToast("Check 'Confirm power-on of VKS' first.");
        return;
      }
      vksStartBtn.disabled = true;
      vksStartBtn.textContent = "Starting VKS...";
      try {
        const res = await postJson("/api/vcf/startup/vks", {});
        showToast(res.summary || "Submitted VKS power-on — check Logs & watch Auto-Refresh!");
        startVcfStartupAutoRefresh();
        await loadVcfStartupState(true);
      } catch (err) {
        showToast(err.message);
        vksStartBtn.disabled = false;
        vksStartBtn.textContent = "Start VKS";
      }
    });
  }
  if (st.startup_plan_exists === false) {
    el.vcfStartupPageContainer
      .querySelectorAll("#vcfFullStartupStartBtn, .vcf-startup-step-btn, .vcf-startup-dom-btn, #vcfStartupVksBtn")
      .forEach((btn) => {
        btn.disabled = true;
        btn.title = "Blocked: vcf-startup-plan.json is missing. Run VCF Shutdown at least once first.";
      });
  }
  _restoreVcfPageUiState(el.vcfStartupPageContainer, uiSnap);
}


async function loadVcfCatalog(silent = false) {
  appData.vcfCatalogLoading = true;
  if (!silent && appData.activePage === "vcf_import") renderVcfImportPage();
  try {
    appData.vcfCatalog = await fetchJson("/api/vcf/catalog");
  } catch (err) {
    if (!silent) showBanner(err.message);
  } finally {
    appData.vcfCatalogLoading = false;
    if (appData.activePage === "vcf_import") renderVcfImportPage();
  }
}

function renderVcfImportPage() {
  if (!el.vcfImportPageContainer) return;
  const cat = appData.vcfCatalog || { domains: [], items: [], counts: { total: 0, mgmt_domains: 0, wld_domains: 0, management: 0, workload: 0, vks: 0, unclassified: 0, online: 0, offline: 0 }, domain_classifications: [], system_types: [] };
  const domains = Array.isArray(cat.domains) ? cat.domains : [];
  const mgmtDomains = domains.filter((d) => d.type === "MANAGEMENT");
  const wldDomains = domains.filter((d) => d.type === "WORKLOAD");
  const items = Array.isArray(cat.items) ? cat.items : [];
  const counts = cat.counts || { total: items.length, mgmt_domains: mgmtDomains.length, wld_domains: wldDomains.length, management: 0, workload: 0, vks: 0, unclassified: 0, online: 0, offline: 0 };
  const domClasses = cat.domain_classifications?.length
    ? cat.domain_classifications
    : [
        { key: "MANAGEMENT", label: "Management Domain" },
        { key: "WORKLOAD", label: "Workload Domain" },
        { key: "VKS", label: "VKS / Supervisor" },
        { key: "UNCLASSIFIED", label: "Unclassified" },
      ];
  const sysTypes = cat.system_types?.length
    ? cat.system_types
    : [
        { key: "esxi_host", label: "ESXi Host" },
        { key: "vcenter", label: "vCenter Server" },
        { key: "nsx_manager", label: "NSX Manager" },
        { key: "nsx_edge", label: "NSX Edge Node" },
        { key: "sddc_manager", label: "SDDC Manager" },
        { key: "vcf_ops_node", label: "VCF Operations" },
        { key: "vcf_ops_collector", label: "VCF Operations Collector" },
        { key: "vcf_ops_fleet", label: "VCF Operations Fleet Mgmt (VMSP Pod)" },
        { key: "vcf_services_runtime", label: "VCF Services Runtime (VMSP VM)" },
        { key: "vcf_license", label: "VCF Licensing" },
        { key: "vcf_automation", label: "VCF Automation" },
        { key: "vcf_logs", label: "VCF Operations for Logs" },
        { key: "vks_supervisor", label: "VKS Supervisor" },
        { key: "vmsp_hosted_service", label: "VMSP Hosted Service (Pod)" },
        { key: "other_vm", label: "Other / Non-VCF VM" },
        { key: "unknown", label: "Unknown" },
      ];

  const filterVal = appData.vcfCatalogFilter || "ALL";
  const visibleItems = items.filter((it) => {
    if (filterVal === "ALL") return true;
    if (filterVal.startsWith("DOM:")) {
      return String(it.domain_name || "").toLowerCase() === filterVal.slice(4).toLowerCase();
    }
    return String(it.domain_type || "UNCLASSIFIED").toUpperCase() === filterVal;
  });

  const mgmtOptionsHtml = (selectedId) =>
    `<option value="">— Unlinked (Select Mgmt Domain) —</option>` +
    mgmtDomains
      .map((m) => `<option value="${escapeHtml(m.id)}" ${String(selectedId || "").toLowerCase() === String(m.id || "").toLowerCase() ? "selected" : ""}>${escapeHtml(m.name)}</option>`)
      .join("");

  const domainRowsHtml = domains.length
    ? domains
        .map((d) => {
          const isMgmt = d.type === "MANAGEMENT";
          const linkedWlds = isMgmt ? wldDomains.filter((w) => String(w.parent_mgmt_domain || "").toLowerCase() === String(d.id || "").toLowerCase()) : [];
          const domItemCnt = items.filter((i) => String(i.domain_name || "").toLowerCase() === String(d.name || "").toLowerCase()).length;
          return `
            <div class="bridge-port-item" style="padding:10px; display:flex; flex-direction:column; gap:6px; border-color:${isMgmt ? "rgba(34,197,94,0.45)" : "rgba(59,130,246,0.45)"};">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; flex-wrap:wrap;">
                <div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                  <span class="vlan-status-pill ${isMgmt ? "vlan-status-deployed" : "vlan-status-missing"}">${isMgmt ? "Management Domain" : "Workload Domain"}</span>
                  <strong class="mono">${escapeHtml(d.name)}</strong>
                  <span class="meta-badge">${domItemCnt} item(s)</span>
                </div>
                <div style="display:flex; gap:4px;">
                  <button type="button" class="btn btn-xs btn-primary vcf-cat-discover-dom-btn" data-dom="${escapeHtml(d.name)}" ${appData.vcfCatalogDiscovering || !d.vcenter_host ? "disabled" : ""} title="${d.vcenter_host ? `Query ${escapeHtml(d.vcenter_host)} API` : "No vCenter in this domain yet"}">Discover vCenter</button>
                  <button type="button" class="btn btn-xs vcf-cat-del-dom-btn" data-dom-id="${escapeHtml(d.id)}">Remove</button>
                </div>
              </div>
              <div class="switch-meta mono" style="font-size:0.75rem;">
                vCenter: <strong>${escapeHtml(d.vcenter_host || "Not assigned yet")}</strong>
              </div>
              ${
                isMgmt
                  ? `<div class="switch-meta" style="font-size:0.76rem;">Connected Workload Domains: ${linkedWlds.length ? linkedWlds.map((w) => `<code class="mono">${escapeHtml(w.name)}</code>`).join(", ") : "<em>None linked yet</em>"}</div>`
                  : `<div style="display:flex; align-items:center; gap:6px; flex-wrap:wrap;">
                      <label style="font-size:0.75rem; font-weight:600;">Connected Management Domain:</label>
                      <select class="input-select vcf-cat-parent-mgmt-sel" data-dom-id="${escapeHtml(d.id)}" data-dom-name="${escapeHtml(d.name)}" data-vc="${escapeHtml(d.vcenter_host || "")}" style="font-size:0.76rem; padding:3px 6px;">${mgmtOptionsHtml(d.parent_mgmt_domain)}</select>
                    </div>`
              }
            </div>
          `;
        })
        .join("")
    : `<div class="meta-badge" style="padding:8px;">No Management or Workload domains defined yet. Import an Installer JSON above or add domains below.</div>`;

  const domainDatalistOpts = domains.map((d) => `<option value="${escapeHtml(d.name)}"></option>`).join("");

  const probeBadgesHtml = (it) => {
    if (it.live_status === "not_probed") {
      return `<span class="meta-badge">Not probed yet</span>`;
    }
    const pingPill =
      it.ping_ok === true
        ? `<span class="vcf-status-bubble vcf-status-running" style="font-size:0.7rem; padding:1px 6px;">Ping ${it.ping_ms != null ? `${it.ping_ms}ms` : "OK"}</span>`
        : `<span class="vcf-status-bubble vcf-status-not-running" style="font-size:0.7rem; padding:1px 6px;">Ping ✗</span>`;
    const httpPill = it.http_reachable
      ? `<span class="vcf-status-bubble vcf-status-running" style="font-size:0.7rem; padding:1px 6px;">HTTP ${escapeHtml(it.http_status)}</span>`
      : `<span class="meta-badge" style="font-size:0.7rem;">HTTP —</span>`;
    const httpsCls =
      it.https_reachable && [502, 503, 504].includes(Number(it.https_status))
        ? "vcf-status-shutting-down"
        : it.https_reachable
          ? "vcf-status-running"
          : "vcf-status-not-running";
    const httpsPill = it.https_reachable
      ? `<span class="vcf-status-bubble ${httpsCls}" style="font-size:0.7rem; padding:1px 6px;">HTTPS ${escapeHtml(it.https_status)}</span>`
      : `<span class="meta-badge" style="font-size:0.7rem;">HTTPS —</span>`;
    return `
      <div style="display:flex; gap:4px; flex-wrap:wrap; margin-bottom:3px;">${pingPill}${httpPill}${httpsPill}</div>
      ${it.probe_evidence ? `<div class="switch-meta" style="font-size:0.72rem;">${escapeHtml(it.probe_evidence)}</div>` : ""}
    `;
  };

  const rowsHtml = visibleItems.length
    ? visibleItems
        .map((it) => {
          const domOpts = domClasses
            .map((dc) => `<option value="${escapeHtml(dc.key)}" ${it.domain_type === dc.key ? "selected" : ""}>${escapeHtml(dc.label)}</option>`)
            .join("");
          const sysOpts = sysTypes
            .map((st) => `<option value="${escapeHtml(st.key)}" ${it.system_type === st.key ? "selected" : ""}>${escapeHtml(st.label)}</option>`)
            .join("");
          const dnsBadge =
            it.dns_ip && it.dns_ip !== it.json_ip && it.json_ip
              ? `<div class="switch-meta" style="font-size:0.7rem; color:#f59e0b;">JSON IP: ${escapeHtml(it.json_ip)}</div>`
              : it.dns_note
                ? `<div class="switch-meta" style="font-size:0.7rem;">${escapeHtml(it.dns_note)}</div>`
                : "";
          const detBadge =
            it.detected_system_label && it.detected_system_type && it.detected_system_type !== it.system_type
              ? `<div class="switch-meta" style="font-size:0.72rem; margin-top:4px;">Detected: <strong>${escapeHtml(it.detected_system_label)}</strong></div>`
              : "";
          const matchingDoms =
            it.domain_type === "MANAGEMENT"
              ? mgmtDomains
              : it.domain_type === "WORKLOAD" || it.domain_type === "VKS"
                ? wldDomains
                : domains;
          const curDomName = String(it.domain_name || "").trim();
          const hasCurInList = matchingDoms.some((d) => String(d.name || "").toLowerCase() === curDomName.toLowerCase());
          const domNameOpts =
            `<option value="">— Select ${it.domain_type === "MANAGEMENT" ? "Mgmt" : it.domain_type === "WORKLOAD" || it.domain_type === "VKS" ? "Workload" : ""} Domain —</option>` +
            matchingDoms
              .map((d) => `<option value="${escapeHtml(d.name)}" ${String(d.name || "").toLowerCase() === curDomName.toLowerCase() ? "selected" : ""}>${escapeHtml(d.name)}</option>`)
              .join("") +
            (curDomName && !hasCurInList ? `<option value="${escapeHtml(curDomName)}" selected>${escapeHtml(curDomName)}</option>` : "");
          return `
            <tr data-item-id="${escapeHtml(it.id)}">
              <td class="mono" style="vertical-align:top;">
                <strong>${escapeHtml(it.hostname || "")}</strong>
                <div class="switch-meta" style="font-size:0.7rem;">${escapeHtml(it.source_section || it.source_file || "")}</div>
              </td>
              <td class="mono" style="vertical-align:top; word-break:break-all;">${escapeHtml(it.fqdn || "")}</td>
              <td class="mono" style="vertical-align:top; white-space:nowrap;">
                ${escapeHtml(it.ip_address || "—")}
                ${dnsBadge}
              </td>
              <td style="vertical-align:top; min-width:215px;">
                <select class="input-select vcf-cat-dom-select" data-id="${escapeHtml(it.id)}" style="width:100%; margin-bottom:4px;">${domOpts}</select>
                <select class="input-select vcf-cat-domname-select" data-id="${escapeHtml(it.id)}" style="width:100%; font-size:0.78rem; padding:3px 6px;">${domNameOpts}</select>
              </td>
              <td style="vertical-align:top; min-width:245px;">
                <select class="input-select vcf-cat-systype-select" data-id="${escapeHtml(it.id)}" style="width:100%;">${sysOpts}</select>
                ${detBadge}
                ${
                  it.system_type === "esxi_host"
                    ? `
                      <details style="margin-top:5px; font-size:0.74rem;" ${it.power_on_method ? "open" : ""}>
                        <summary style="cursor:pointer; color:var(--muted);">Power-On Hook (Exp.)${it.power_on_method ? `: <strong>${escapeHtml(it.power_on_method.toUpperCase())}</strong>` : ""}</summary>
                        <div style="display:flex; flex-direction:column; gap:4px; margin-top:4px; padding:6px; background:var(--bg); border:1px solid var(--border); border-radius:6px;">
                          <select class="input-select vcf-cat-pwrmethod-sel" data-id="${escapeHtml(it.id)}" style="font-size:0.74rem; padding:2px 4px;">
                            <option value="" ${!it.power_on_method ? "selected" : ""}>None (Manual Power-On)</option>
                            <option value="wol" ${it.power_on_method === "wol" ? "selected" : ""}>Wake-on-LAN (MAC)</option>
                            <option value="redfish" ${it.power_on_method === "redfish" ? "selected" : ""}>Redfish BMC (iDRAC/iLO)</option>
                            <option value="custom_cmd" ${it.power_on_method === "custom_cmd" ? "selected" : ""}>Custom Command</option>
                          </select>
                          <input type="text" class="input-text vcf-cat-mac-inp" data-id="${escapeHtml(it.id)}" placeholder="MAC (AA:BB:CC:DD:EE:FF)" value="${escapeHtml(it.mac_address || "")}" style="font-size:0.72rem; padding:2px 5px; display:${it.power_on_method === "wol" ? "block" : "none"};" />
                          <input type="text" class="input-text vcf-cat-bmc-inp" data-id="${escapeHtml(it.id)}" placeholder="BMC Host/IP (e.g. 10.0.0.51)" value="${escapeHtml(it.bmc_host || "")}" style="font-size:0.72rem; padding:2px 5px; display:${it.power_on_method === "redfish" ? "block" : "none"};" />
                          <input type="text" class="input-text vcf-cat-pwrcmd-inp" data-id="${escapeHtml(it.id)}" placeholder="Command ({host}, {ip})" value="${escapeHtml(it.power_on_cmd || "")}" style="font-size:0.72rem; padding:2px 5px; display:${it.power_on_method === "custom_cmd" ? "block" : "none"};" />
                        </div>
                      </details>
                    `
                    : ""
                }
              </td>
              <td style="vertical-align:top; min-width:220px;">${probeBadgesHtml(it)}</td>
              <td style="vertical-align:top; white-space:nowrap;">
                <div style="display:flex; gap:4px; flex-wrap:wrap;">
                  <button type="button" class="btn btn-xs btn-primary vcf-cat-probe-one-btn" data-id="${escapeHtml(it.id)}">Probe</button>
                  <button type="button" class="btn btn-xs vcf-cat-del-btn" data-id="${escapeHtml(it.id)}">Remove</button>
                </div>
              </td>
            </tr>
          `;
        })
        .join("")
    : `<tr><td colspan="7" style="text-align:center; padding:18px;" class="switch-meta">No systems in catalog yet. Upload or paste a VCF Installer JSON above to populate the table.</td></tr>`;

  el.vcfImportPageContainer.innerHTML = `
    <div style="display:flex; flex-direction:column; gap:14px;">
      <div class="vlan-card" style="margin-bottom:0;">
        <div class="rack-header" style="margin-bottom:10px;">
          <div>
            <strong style="font-size:1.08rem;">Import VCF Installer JSON (Standalone Catalog)</strong>
            <div class="subtitle">Imports hosts &amp; appliances directly from a Broadcom VCF 9.x Installer / Workload Domain / NSX Edge JSON into <code class="mono">vcf-catalog.json</code> (independent of old <code class="mono">inventory.json</code>).</div>
          </div>
          <span class="meta-badge">${escapeHtml(counts.total)} item(s) in catalog</span>
        </div>

        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap:10px; padding:10px; background:var(--bg); border:1px solid var(--border); border-radius:8px; margin-bottom:10px;">
          <div>
            <label style="display:block; font-size:0.78rem; font-weight:600; margin-bottom:4px;">1. Select Installer JSON File</label>
            <input type="file" id="vcfCatFileInput" accept=".json,application/json" style="width:100%; font-size:0.8rem;" />
          </div>
          <div>
            <label style="display:block; font-size:0.78rem; font-weight:600; margin-bottom:4px;">2. Default Domain Classification</label>
            <select id="vcfCatImportDomType" class="input-select" style="width:100%;">
              <option value="">Auto-Detect from JSON</option>
              <option value="MANAGEMENT">Management Domain</option>
              <option value="WORKLOAD">Workload Domain</option>
              <option value="VKS">VKS / Supervisor</option>
              <option value="UNCLASSIFIED">Unclassified</option>
            </select>
          </div>
          <div>
            <label style="display:block; font-size:0.78rem; font-weight:600; margin-bottom:4px;">3. Domain Name (Optional)</label>
            <input type="text" id="vcfCatImportDomName" class="input-text" placeholder="Auto (e.g. vcf-m01 or wld-01)" style="width:100%;" />
          </div>
          <div style="display:flex; flex-direction:column; justify-content:flex-end; gap:6px;">
            <label class="checkbox-inline" style="margin:0; font-size:0.78rem;"><input type="checkbox" id="vcfCatReplaceChk" /> Replace existing catalog</label>
            <button type="button" id="vcfCatImportBtn" class="btn btn-primary btn-sm">Import Installer JSON &amp; Lookup IPs</button>
          </div>
        </div>

        <details style="border:1px solid var(--border); border-radius:8px; padding:8px 10px; background:var(--bg);">
          <summary style="cursor:pointer; font-size:0.82rem; font-weight:600;">Or Paste Raw Installer JSON Directly</summary>
          <textarea id="vcfCatPasteArea" class="mono" rows="6" placeholder='{"sddcId": "vcf-m01", "dnsSpec": {"subdomain": "example.local"}, ...}' style="width:100%; margin-top:8px; padding:8px; border-radius:6px; border:1px solid var(--border); background:var(--surface); color:var(--text); font-size:0.76rem;"></textarea>
        </details>
      </div>

      <div class="vlan-card" style="margin-bottom:0;">
        <div class="rack-header" style="margin-bottom:10px; flex-wrap:wrap; gap:8px;">
          <div>
            <strong style="font-size:1.05rem;">VCF Fleet Domains &amp; Management &harr; Workload Relationships</strong>
            <div class="subtitle">Supports multiple Management Domains and multiple Workload Domains. Link each Workload Domain to its parent Management Domain and discover VKS Supervisors, Namespaces &amp; VMs directly from vCenter API (no DNS required).</div>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <span class="meta-badge">${mgmtDomains.length} Mgmt Domain(s)</span>
            <span class="meta-badge">${wldDomains.length} Workload Domain(s)</span>
          </div>
        </div>

        <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px; margin-bottom:10px;">
          <strong style="font-size:0.78rem;">Add Domain:</strong>
          <input type="text" id="vcfCatNewDomName" class="input-text" placeholder="Name (e.g. vcf-m02 or wld-02)" style="width:180px;" />
          <select id="vcfCatNewDomType" class="input-select">
            <option value="MANAGEMENT">Management Domain</option>
            <option value="WORKLOAD">Workload Domain</option>
          </select>
          <select id="vcfCatNewDomParent" class="input-select" title="Parent Management Domain (for Workload Domains)">${mgmtOptionsHtml("")}</select>
          <input type="text" id="vcfCatNewDomVc" class="input-text" placeholder="vCenter FQDN/IP (optional)" style="width:200px;" />
          <button type="button" id="vcfCatAddDomBtn" class="btn btn-sm btn-primary">Add Domain</button>
        </div>

        <div style="display:grid; grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); gap:10px;">
          ${domainRowsHtml}
        </div>
        <datalist id="vcfCatDomainList">${domainDatalistOpts}</datalist>
      </div>

      <div class="vlan-card" style="margin-bottom:0;">
        <div class="rack-header" style="margin-bottom:10px; flex-wrap:wrap; gap:8px;">
          <div>
            <strong style="font-size:1.05rem;">Classified VCF Systems &amp; Live System Detection</strong>
            <div class="subtitle">DNS IP resolution + Ping / HTTP / HTTPS GET fingerprinting + direct vCenter API discovery (VKS Supervisors, Namespaces, Supervisor/Cluster VMs, VMSP/Licensing VMs).</div>
          </div>
          <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center;">
            <button type="button" id="vcfCatDiscoverAllBtn" class="btn btn-primary btn-sm" ${appData.vcfCatalogDiscovering || (!items.some((i) => i.system_type === "vcenter") && !domains.some((d) => d.vcenter_host)) ? "disabled" : ""}>${appData.vcfCatalogDiscovering ? "Discovering from vCenter..." : "Discover VMs & VKS from vCenter"}</button>
            <button type="button" id="vcfCatProbeAllBtn" class="btn btn-primary btn-sm" ${appData.vcfCatalogProbing || !items.length ? "disabled" : ""}>${appData.vcfCatalogProbing ? "Probing (DNS + Ping + HTTP/S)..." : "Probe All (Ping + HTTP/HTTPS)"}</button>
            <label class="checkbox-inline" style="margin:0; font-size:0.76rem;"><input type="checkbox" id="vcfCatClearConfirmChk" /> Confirm</label>
            <button type="button" id="vcfCatClearBtn" class="btn btn-sm" ${!items.length && !domains.length ? "disabled" : ""}>Clear All Data</button>
          </div>
        </div>

        <div style="display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:8px; margin-bottom:10px;">
          <div style="display:flex; gap:6px; flex-wrap:wrap;">
            <button type="button" class="btn btn-xs vcf-cat-filter-btn ${filterVal === "ALL" ? "btn-primary" : ""}" data-filter="ALL">All (${counts.total})</button>
            <button type="button" class="btn btn-xs vcf-cat-filter-btn ${filterVal === "MANAGEMENT" ? "btn-primary" : ""}" data-filter="MANAGEMENT">Management (${counts.management})</button>
            <button type="button" class="btn btn-xs vcf-cat-filter-btn ${filterVal === "WORKLOAD" ? "btn-primary" : ""}" data-filter="WORKLOAD">Workload (${counts.workload})</button>
            <button type="button" class="btn btn-xs vcf-cat-filter-btn ${filterVal === "VKS" ? "btn-primary" : ""}" data-filter="VKS">VKS (${counts.vks})</button>
            <button type="button" class="btn btn-xs vcf-cat-filter-btn ${filterVal === "UNCLASSIFIED" ? "btn-primary" : ""}" data-filter="UNCLASSIFIED">Unclassified (${counts.unclassified})</button>
            ${domains.map((d) => `<button type="button" class="btn btn-xs vcf-cat-filter-btn ${filterVal === `DOM:${d.name}` ? "btn-primary" : ""}" data-filter="DOM:${escapeHtml(d.name)}">${escapeHtml(d.name)}</button>`).join("")}
          </div>
          <div style="display:flex; gap:6px; align-items:center; flex-wrap:wrap;">
            <span class="vcf-status-bubble vcf-status-running">${counts.online} Online</span>
            <span class="vcf-status-bubble vcf-status-not-running">${counts.offline} Offline</span>
          </div>
        </div>

        <div style="display:flex; gap:6px; flex-wrap:wrap; align-items:center; padding:8px 10px; background:var(--bg); border:1px solid var(--border); border-radius:8px; margin-bottom:10px;">
          <strong style="font-size:0.78rem;">Add Host Manually:</strong>
          <input type="text" id="vcfCatManualFqdn" class="input-text" placeholder="FQDN (e.g. mgmt-license.example.local)" style="min-width:240px; flex:1;" />
          <select id="vcfCatManualDom" class="input-select">
            <option value="MANAGEMENT">Management Domain</option>
            <option value="WORKLOAD">Workload Domain</option>
            <option value="VKS">VKS / Supervisor</option>
            <option value="UNCLASSIFIED">Unclassified</option>
          </select>
          <input type="text" id="vcfCatManualDomName" class="input-text" placeholder="Domain name (vcf-m01)" style="width:140px;" />
          <button type="button" id="vcfCatManualAddBtn" class="btn btn-sm">Add &amp; Probe</button>
        </div>

        <div style="overflow-x:auto;">
          <table class="vcf-catalog-table">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Extended FQDN</th>
                <th>IP Address</th>
                <th>Domain Classification</th>
                <th>System Type</th>
                <th>Ping / HTTP / HTTPS Probe</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>${rowsHtml}</tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  // Wire Import JSON button (file upload or pasted JSON)
  const importBtn = document.getElementById("vcfCatImportBtn");
  if (importBtn) {
    importBtn.addEventListener("click", async () => {
      const fileInp = document.getElementById("vcfCatFileInput");
      const pasteArea = document.getElementById("vcfCatPasteArea");
      const domType = document.getElementById("vcfCatImportDomType")?.value || "";
      const domName = document.getElementById("vcfCatImportDomName")?.value || "";
      const replaceExisting = Boolean(document.getElementById("vcfCatReplaceChk")?.checked);

      let rawText = String(pasteArea?.value || "").trim();
      let sourceName = "pasted-installer.json";
      if (fileInp?.files?.length) {
        const f = fileInp.files[0];
        sourceName = f.name || "installer.json";
        rawText = await f.text();
      }
      if (!rawText) {
        showToast("Select a VCF Installer JSON file or paste JSON text first.");
        return;
      }
      importBtn.disabled = true;
      importBtn.textContent = "Importing & Looking Up IPs...";
      try {
        const res = await postJson("/api/vcf/catalog/import", {
          raw_json: rawText,
          source_name: sourceName,
          default_domain_type: domType,
          default_domain_name: domName,
          replace_existing: replaceExisting,
        });
        appData.vcfCatalog = res;
        const s = res.import_summary || {};
        showToast(`Imported ${s.parsed_count || 0} item(s) from ${sourceName} (+${s.added || 0} new, ${s.updated || 0} updated)`);
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
        importBtn.disabled = false;
        importBtn.textContent = "Import Installer JSON & Lookup IPs";
      }
    });
  }

  // Wire Add Domain
  const addDomBtn = document.getElementById("vcfCatAddDomBtn");
  if (addDomBtn) {
    addDomBtn.addEventListener("click", async () => {
      const name = String(document.getElementById("vcfCatNewDomName")?.value || "").trim();
      const type = document.getElementById("vcfCatNewDomType")?.value || "WORKLOAD";
      const parent_mgmt_domain = document.getElementById("vcfCatNewDomParent")?.value || "";
      const vcenter_host = String(document.getElementById("vcfCatNewDomVc")?.value || "").trim();
      if (!name) {
        showToast("Enter a domain name first (e.g. vcf-m02 or wld-02).");
        return;
      }
      addDomBtn.disabled = true;
      addDomBtn.textContent = vcenter_host ? "Adding & Discovering..." : "Adding...";
      try {
        const res = await postJson("/api/vcf/catalog/domain", { name, type, parent_mgmt_domain, vcenter_host, auto_discover: true });
        appData.vcfCatalog = res;
        const rep = res.discovery_report;
        showToast(
          rep
            ? `Saved ${type} domain '${name}' & auto-discovered ${rep.discovered_count || 0} object(s) from ${vcenter_host}`
            : `Saved ${type} domain '${name}'`
        );
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
        addDomBtn.disabled = false;
        addDomBtn.textContent = "Add Domain";
      }
    });
  }

  // Wire Workload -> Parent Management Domain link changes
  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-pwrmethod-sel").forEach((sel) => {
    sel.addEventListener("change", async () => {
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/item", { id: sel.dataset.id, power_on_method: sel.value });
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });
  const _bindPowerField = (cls, fieldName) => {
    el.vcfImportPageContainer.querySelectorAll(cls).forEach((inp) => {
      inp.addEventListener("change", async () => {
        try {
          appData.vcfCatalog = await postJson("/api/vcf/catalog/item", { id: inp.dataset.id, [fieldName]: inp.value.trim() });
          showToast(`Saved ${fieldName} for ${inp.dataset.id}`);
        } catch (err) {
          showToast(err.message);
        }
      });
    });
  };
  _bindPowerField(".vcf-cat-mac-inp", "mac_address");
  _bindPowerField(".vcf-cat-bmc-inp", "bmc_host");
  _bindPowerField(".vcf-cat-pwrcmd-inp", "power_on_cmd");

  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-parent-mgmt-sel").forEach((sel) => {
    sel.addEventListener("change", async () => {
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/domain", {
          id: sel.dataset.domId,
          name: sel.dataset.domName,
          type: "WORKLOAD",
          parent_mgmt_domain: sel.value,
          vcenter_host: sel.dataset.vc || "",
          auto_discover: false,
        });
        showToast(`Linked '${sel.dataset.domName}' to Management Domain '${sel.value || "none"}'`);
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  // Wire Delete Domain
  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-del-dom-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/domain/delete", { id: btn.dataset.domId });
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  // Wire Discover from vCenter (All or per-domain)
  const runDiscoverVc = async (domainName = "") => {
    appData.vcfCatalogDiscovering = true;
    renderVcfImportPage();
    try {
      const res = await postJson("/api/vcf/catalog/discover-vcenter", domainName ? { domain_name: domainName } : {});
      appData.vcfCatalog = res;
      const rep = res.discovery_report || {};
      const errs = Array.isArray(rep.errors) ? rep.errors : [];
      if (errs.length) {
        showBanner(`vCenter Discovery Warning: ${errs.join(" | ")}`);
      } else {
        clearBanner();
      }
      showToast(
        `Discovered ${rep.discovered_count || 0} object(s) (+${rep.added || 0} new, ${rep.updated || 0} updated) from vCenter API` +
          (errs.length ? ` (${errs.length} error(s) — see banner/Logs)` : "")
      );
    } catch (err) {
      showToast(err.message);
    } finally {
      appData.vcfCatalogDiscovering = false;
      renderVcfImportPage();
    }
  };

  const discAllBtn = document.getElementById("vcfCatDiscoverAllBtn");
  if (discAllBtn) discAllBtn.addEventListener("click", () => runDiscoverVc(""));
  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-discover-dom-btn").forEach((btn) => {
    btn.addEventListener("click", () => runDiscoverVc(btn.dataset.dom || ""));
  });

  // Wire Probe All
  const probeAllBtn = document.getElementById("vcfCatProbeAllBtn");
  if (probeAllBtn) {
    probeAllBtn.addEventListener("click", async () => {
      appData.vcfCatalogProbing = true;
      renderVcfImportPage();
      try {
        const res = await postJson("/api/vcf/catalog/probe", {});
        appData.vcfCatalog = res;
        const rep = res.discovery_report;
        showToast(
          `Probed ${res.counts?.total || 0} system(s)` +
            (rep ? ` & auto-discovered ${rep.discovered_count || 0} object(s) from vCenter API` : "")
        );
      } catch (err) {
        showToast(err.message);
      } finally {
        appData.vcfCatalogProbing = false;
        renderVcfImportPage();
      }
    });
  }

  // Wire Clear All Data
  const clearBtn = document.getElementById("vcfCatClearBtn");
  if (clearBtn) {
    clearBtn.addEventListener("click", async () => {
      if (!document.getElementById("vcfCatClearConfirmChk")?.checked) {
        showToast("Check 'Confirm' before clearing all data.");
        return;
      }
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/clear", {});
        appData.vcfCatalogFilter = "ALL";
        appData.vcfShutdownState = null;
        appData.vcfStartupState = null;
        showToast("Cleared all catalog domains, items, and cached shutdown/startup state.");
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  // Wire Filter buttons
  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-filter-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      appData.vcfCatalogFilter = btn.dataset.filter || "ALL";
      renderVcfImportPage();
    });
  });

  // Wire Manual Add & Probe
  const manualAddBtn = document.getElementById("vcfCatManualAddBtn");
  if (manualAddBtn) {
    manualAddBtn.addEventListener("click", async () => {
      const fqdn = String(document.getElementById("vcfCatManualFqdn")?.value || "").trim();
      const domain_type = document.getElementById("vcfCatManualDom")?.value || "UNCLASSIFIED";
      const domain_name = String(document.getElementById("vcfCatManualDomName")?.value || "").trim();
      if (!fqdn) {
        showToast("Enter a hostname or FQDN first.");
        return;
      }
      manualAddBtn.disabled = true;
      manualAddBtn.textContent = "Adding...";
      try {
        await postJson("/api/vcf/catalog/update", { fqdn, domain_type, domain_name });
        appData.vcfCatalog = await postJson("/api/vcf/catalog/probe", { item_ids: [fqdn.toLowerCase()] });
        showToast(`Added & probed ${fqdn}`);
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
        manualAddBtn.disabled = false;
        manualAddBtn.textContent = "Add & Probe";
      }
    });
  }

  // Wire inline Domain Classification, Domain Name, and System Type edits
  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-dom-select").forEach((sel) => {
    sel.addEventListener("change", async () => {
      const newDomType = sel.value;
      const pool =
        newDomType === "MANAGEMENT"
          ? mgmtDomains
          : newDomType === "WORKLOAD" || newDomType === "VKS"
            ? wldDomains
            : [];
      const autoDomName = pool.length ? String(pool[0].name || "") : "";
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/update", {
          id: sel.dataset.id,
          domain_type: newDomType,
          domain_name: autoDomName,
        });
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-domname-select").forEach((sel) => {
    sel.addEventListener("change", async () => {
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/update", { id: sel.dataset.id, domain_name: sel.value });
        showToast("Saved domain assignment");
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-systype-select").forEach((sel) => {
    sel.addEventListener("change", async () => {
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/update", { id: sel.dataset.id, system_type: sel.value });
        showToast("Saved system type");
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });

  // Wire single-row Probe & Remove buttons
  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-probe-one-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "...";
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/probe", { item_ids: [btn.dataset.id] });
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
        btn.disabled = false;
        btn.textContent = "Probe";
      }
    });
  });

  el.vcfImportPageContainer.querySelectorAll(".vcf-cat-del-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      try {
        appData.vcfCatalog = await postJson("/api/vcf/catalog/delete", { id: btn.dataset.id });
        renderVcfImportPage();
      } catch (err) {
        showToast(err.message);
      }
    });
  });
}

async function refreshActivePage() {
  if (appData.activePage === "vcf_import") {
    await loadVcfCatalog(false);
  } else if (appData.activePage === "vcf_shutdown") {
    await loadVcfShutdownState(false);
  } else if (appData.activePage === "vcf_startup") {
    await loadVcfStartupState(false);
  } else if (appData.activePage === "setup") {
    await loadSetupState();
  } else if (appData.activePage === "logs") {
    await loadLogs();
  }
}

function initApp() {
  const navMap = [
    [el.navVcfImportBtn, "vcf_import"],
    [el.navVcfShutdownBtn, "vcf_shutdown"],
    [el.navVcfStartupBtn, "vcf_startup"],
    [el.navSetupBtn, "setup"],
    [el.navLogsBtn, "logs"],
  ];
  for (const [btn, page] of navMap) {
    if (btn) btn.addEventListener("click", () => setActivePage(page));
  }
  if (el.refreshBtn) {
    el.refreshBtn.addEventListener("click", () => refreshActivePage());
  }
  loadLogs().catch(() => {});
  setActivePage("vcf_import");
}

document.addEventListener("DOMContentLoaded", initApp);
