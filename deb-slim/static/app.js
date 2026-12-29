(function () {
  "use strict";

  const VALID_TABS = new Set([
    "overview",
    "diagnostics",
    "storage",
    "packages",
    "security",
    "snapshots",
    "maintenance",
    "history",
    "config",
  ]);

  const TAB_LABELS = {
    overview: "Vue d'ensemble",
    diagnostics: "Diagnostic système",
    storage: "Stockage et nettoyage",
    packages: "Gestion des paquets",
    security: "Sécurité et protections",
    snapshots: "Snapshots et restauration",
    maintenance: "Maintenance planifiée",
    history: "Historique et rapports",
    config: "Configuration",
  };

  const state = {
    activeTab: "overview",
    storageSubtab: "scan",
    historySubtab: "manual",
    rules: [],
    selected: new Set(),
    searchQuery: "",
    securityFilter: "",
    scanStack: [],
    csrfToken: null,
    authenticated: false,
    applyPlanToken: null,
    applyPlanKey: "",
    restorePlanToken: null,
    restoreSnapshotTs: null,
    diagReport: null,
    diagStatusFilter: "ALL",
    diagSelectedId: null,
    securityData: null,
    overviewData: null,
    manualHistory: [],
    maintenanceHistory: null,
    lastFocusedEl: null,
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      return d.toLocaleString("fr-FR", {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return String(iso);
    }
  }

  function fmtBytes(bytes) {
    if (bytes === null || bytes === undefined || Number.isNaN(Number(bytes))) return "Indisponible";
    let v = Math.max(0, Number(bytes));
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${units[i]}`;
  }

  function statusClass(status) {
    const s = String(status || "").toUpperCase();
    if (s === "OK" || s === "SÛR" || s === "SUCCESS" || s === "RECENT") return "status-safe";
    if (s === "WARNING" || s === "WARN" || s === "ATTENTION" || s === "OLD" || s === "PARTIAL" || s === "DEFERRED") return "status-warn";
    if (s === "FAIL" || s === "ERROR" || s === "CRITICAL" || s === "BLOQUÉ" || s === "EXPIRED" || s === "BLOCKED") return "status-danger";
    return "status-muted";
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
    if (!container) return;
    const toast = document.createElement("div");
    toast.className = `toast toast-${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => toast.remove(), 4500);
  }

  function setButtonLoading(btnId, loading) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.disabled = loading;
    const spinner = btn.querySelector(".spinner");
    if (spinner) spinner.classList.toggle("hidden", !loading);
  }

  function setPanelBusy(tab, busy) {
    const panel = document.getElementById(`tab-${tab}`);
    if (panel) panel.setAttribute("aria-busy", busy ? "true" : "false");
  }

  function setWorkerUnavailable(unavailable) {
    const banner = document.getElementById("worker-banner");
    if (banner) banner.classList.toggle("hidden", !unavailable);
  }

  function setAuthenticatedUI(authenticated) {
    state.authenticated = authenticated;
    const overlay = document.getElementById("auth-overlay");
    const logoutBtn = document.getElementById("btn-logout");
    if (overlay) overlay.classList.toggle("hidden", authenticated);
    if (logoutBtn) logoutBtn.classList.toggle("hidden", !authenticated);
    if (!authenticated) {
      state.csrfToken = null;
      state.applyPlanToken = null;
      state.applyPlanKey = "";
      state.restorePlanToken = null;
      state.restoreSnapshotTs = null;
      updateSelectedCounter();
    }
  }

  function selectionKey() {
    return Array.from(state.selected).sort().join("|");
  }

  function invalidateApplyToken() {
    state.applyPlanToken = null;
    state.applyPlanKey = "";
    updateSelectedCounter();
  }

  function updateSelectedCounter() {
    const counter = document.getElementById("selected-counter");
    if (counter) counter.textContent = `${state.selected.size} règle(s) cochée(s)`;
    const applyBtn = document.getElementById("btn-apply-real");
    const hasFreshToken =
      Boolean(state.applyPlanToken) &&
      state.selected.size > 0 &&
      state.applyPlanKey === selectionKey();
    if (applyBtn) applyBtn.disabled = !hasFreshToken;
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = { ...(options.headers || {}) };
    if (method !== "GET") {
      headers["X-Requested-With"] = "deb-slim";
      if (state.csrfToken) {
        headers["X-CSRF-Token"] = state.csrfToken;
      }
      if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }
    const res = await fetch(url, { ...options, method, headers, credentials: "same-origin" });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = {};
    }

    if (res.status === 503 && url !== "/api/auth/login") {
      setWorkerUnavailable(true);
    } else if (res.ok) {
      setWorkerUnavailable(false);
    }

    if (res.status === 401 && url !== "/api/auth/login") {
      setAuthenticatedUI(false);
    }

    if (!res.ok) {
      const detail = data?.detail || `Erreur HTTP ${res.status}`;
      if (!options.silentError) showToast(detail, "error");
      const err = new Error(detail);
      err.status = res.status;
      throw err;
    }
    return data;
  }

  async function pollJob(jobId, timeoutMs = 300000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const job = await apiFetch(`/api/jobs/${encodeURIComponent(jobId)}`);
      if (job.status !== "RUNNING") return job;
      await new Promise((resolve) => setTimeout(resolve, 600));
    }
    throw new Error("Délai dépassé en attente du job privilégié.");
  }

  /* Drawer mobile */
  function setMobileNav(open) {
    const sidebar = document.getElementById("sidebar");
    const backdrop = document.getElementById("nav-backdrop");
    const toggle = document.getElementById("btn-nav-toggle");
    if (!sidebar || !backdrop) return;
    sidebar.classList.toggle("open", open);
    backdrop.classList.toggle("hidden", !open);
    if (toggle) toggle.setAttribute("aria-expanded", open ? "true" : "false");
    if (!open && toggle && document.activeElement && sidebar.contains(document.activeElement)) {
      toggle.focus();
    }
  }

  /* Navigation */
  function resolveRoute(rawTab) {
    const clean = String(rawTab || "").replace(/^#/, "").trim().toLowerCase();
    if (clean === "dashboard" || clean === "") return { tab: "overview", sub: null };
    if (clean === "scan" || clean === "rules" || clean === "dryrun") {
      return { tab: "storage", sub: clean };
    }
    if (VALID_TABS.has(clean)) return { tab: clean, sub: null };
    return { tab: "overview", sub: null };
  }

  function switchStorageSubtab(sub) {
    state.storageSubtab = sub;
    document.querySelectorAll("[data-storage-subtab]").forEach((btn) => {
      const active = btn.dataset.storageSubtab === sub;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["scan", "rules", "dryrun"].forEach((name) => {
      const el = document.getElementById(`storage-sub-${name}`);
      if (el) el.classList.toggle("active", name === sub);
    });
  }

  function switchHistorySubtab(sub) {
    state.historySubtab = sub;
    document.querySelectorAll("[data-history-subtab]").forEach((btn) => {
      const active = btn.dataset.historySubtab === sub;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    ["manual", "scheduled", "export"].forEach((name) => {
      const el = document.getElementById(`history-sub-${name}`);
      if (el) el.classList.toggle("active", name === sub);
    });
  }

  function switchTab(rawTab, opts = {}) {
    const route = resolveRoute(rawTab);
    const tab = route.tab;
    state.activeTab = tab;

    document.querySelectorAll(".nav button[data-tab]").forEach((b) => {
      const active = b.dataset.tab === tab;
      b.classList.toggle("active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    document.querySelectorAll(".panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${tab}`);
    });
    if (route.sub) switchStorageSubtab(route.sub);

    const breadcrumb = document.getElementById("breadcrumb");
    if (breadcrumb) breadcrumb.textContent = `deb-slim / ${TAB_LABELS[tab] || tab}`;
    if (!opts.skipHash && window.location.hash !== `#${tab}`) {
      window.history.replaceState(null, "", `#${tab}`);
    }
    setMobileNav(false);

    if (!state.authenticated) return;
    loadTabData(tab);
  }

  function loadTabData(tab) {
    if (tab === "overview") loadOverview();
    else if (tab === "diagnostics") {
      if (!state.diagReport) loadDiagnostics(false);
    } else if (tab === "storage") {
      if (!state.rules.length) loadRules();
    } else if (tab === "packages") {
      loadPackagesView();
    } else if (tab === "security") {
      loadSecurityStatus();
    } else if (tab === "snapshots") {
      loadSnapshots();
      loadNativeProviders();
    } else if (tab === "maintenance") {
      loadMaintenanceStatus();
    } else if (tab === "history") {
      loadHistory();
      loadMaintenanceHistory();
    } else if (tab === "config") {
      const editor = document.getElementById("yaml-editor");
      if (editor && !editor.value) loadRawYaml();
      loadNativeProviders();
      loadAdminSettings();
      loadAdminServices();
    }
  }

  function refreshCurrentTab() {
    if (!state.authenticated) return;
    if (state.activeTab === "diagnostics") {
      loadDiagnostics(true);
      return;
    }
    if (state.activeTab === "config") {
      loadRawYaml();
      loadNativeProviders();
      loadAdminSettings();
      loadAdminServices();
      return;
    }
    if (state.activeTab === "storage") {
      loadRules();
      return;
    }
    loadTabData(state.activeTab);
  }

  /* Auth */
  async function checkAuthStatus() {
    try {
      const data = await apiFetch("/api/auth/status", { silentError: true });
      if (data.authenticated && data.csrf_token) {
        state.csrfToken = data.csrf_token;
        setAuthenticatedUI(true);
        const initial = resolveRoute(window.location.hash);
        switchTab(initial.tab, { skipHash: true });
        if (initial.sub) switchStorageSubtab(initial.sub);
        await loadInitialData();
      } else {
        setAuthenticatedUI(false);
        const errEl = document.getElementById("auth-error");
        if (!data.auth_configured && errEl) {
          errEl.textContent = "Authentification non configurée (/etc/deb-slim/web-auth.hash absent).";
          errEl.classList.remove("hidden");
        }
      }
    } catch {
      setAuthenticatedUI(false);
    }
  }

  async function loadInitialData() {
    await Promise.all([
      loadOverview(),
      loadRules(),
      loadMetaPackages(),
    ]);
    if (state.activeTab !== "overview") {
      loadTabData(state.activeTab);
    }
  }

  async function handleLogin(ev) {
    ev.preventDefault();
    const input = document.getElementById("auth-token-input");
    const errEl = document.getElementById("auth-error");
    const token = (input.value || "").trim();
    if (!token) return;
    errEl.classList.add("hidden");
    setButtonLoading("btn-auth-submit", true);
    try {
      const data = await apiFetch("/api/auth/login", {
        method: "POST",
        body: JSON.stringify({ token }),
        silentError: true,
      });
      input.value = "";
      state.csrfToken = data.csrf_token;
      setAuthenticatedUI(true);
      showToast("Session ouverte", "success");
      await loadInitialData();
    } catch (err) {
      errEl.textContent = err.message || "Connexion refusée.";
      errEl.classList.remove("hidden");
    } finally {
      setButtonLoading("btn-auth-submit", false);
    }
  }

  async function handleLogout() {
    try {
      await apiFetch("/api/auth/logout", { method: "POST" });
    } catch {
      // Déconnexion locale même si 401
    }
    setAuthenticatedUI(false);
    showToast("Session fermée", "info");
  }

  /* Helper KPI card */
  function setKpi(id, value, sub, statusCls = "") {
    const el = document.getElementById(id);
    if (!el) return;
    const valEl = el.querySelector(".metric-value");
    const subEl = el.querySelector(".metric-sub");
    if (valEl) {
      valEl.textContent = value;
      valEl.classList.remove("status-safe", "status-warn", "status-danger", "status-muted");
      if (statusCls) valEl.classList.add(statusCls);
    }
    if (subEl && sub !== undefined) subEl.textContent = sub;
  }

  /* 1. Vue d'ensemble */
  async function loadOverview() {
    setPanelBusy("overview", true);
    try {
      const data = await apiFetch("/api/overview");
      state.overviewData = data;
      const tsEl = document.getElementById("overview-collected-at");
      if (tsEl) tsEl.textContent = formatDate(data.collected_at);

      // Missing sources
      const missingWrap = document.getElementById("overview-missing");
      const missingList = document.getElementById("overview-missing-list");
      const missing = Array.isArray(data.missing_sources) ? data.missing_sources : [];
      if (missingWrap && missingList) {
        if (missing.length > 0) {
          missingList.innerHTML = missing
            .map((m) => `<li><span class="mono">${escapeHtml(m.source)}</span> : ${escapeHtml(m.reason)}</li>`)
            .join("");
          missingWrap.classList.remove("hidden");
        } else {
          missingWrap.classList.add("hidden");
          missingList.innerHTML = "";
        }
      }

      // Santé générale
      const health = data.overall_health || "UNKNOWN";
      const healthLabels = {
        OK: "OK",
        WARNING: "Vigilance",
        FAIL: "Anomalie",
        CRITICAL: "Critique",
        UNKNOWN: "Indéterminé",
      };
      setKpi(
        "kpi-health",
        healthLabels[health] || health,
        data.os ? data.os.detail || (data.os.supported ? "Debian 13" : "OS non validé") : "OS non collecté",
        statusClass(health)
      );

      // Disque
      if (data.disk && data.disk.used_percent !== undefined) {
        const pct = Number(data.disk.used_percent);
        const cls = pct >= 92 ? "status-danger" : pct >= 85 ? "status-warn" : "status-safe";
        setKpi(
          "kpi-disk",
          `${pct}%`,
          `${data.disk.used_human || "—"} utilisés · ${data.disk.free_human || "—"} libres`,
          cls
        );
      } else {
        setKpi("kpi-disk", "Indisponible", "Collecte disque échouée", "status-muted");
      }

      // RAM & Charge
      if (data.memory && data.memory.used_percent !== undefined) {
        const memPct = Number(data.memory.used_percent);
        const loadTxt = data.load
          ? `Charge ${data.load.load_1m} / ${data.load.load_5m} / ${data.load.load_15m}`
          : "Charge indisponible";
        setKpi(
          "kpi-memory",
          `${memPct}% RAM`,
          `${fmtBytes(data.memory.used_bytes)} / ${fmtBytes(data.memory.total_bytes)} · ${loadTxt}`,
          memPct >= 90 ? "status-danger" : memPct >= 80 ? "status-warn" : "status-safe"
        );
      } else if (data.load) {
        setKpi("kpi-memory", `Charge ${data.load.load_1m}`, "RAM indisponible", "status-muted");
      } else {
        setKpi("kpi-memory", "Indisponible", "RAM et charge non collectées", "status-muted");
      }

      // Alertes
      if (data.alerts && typeof data.alerts.count === "number") {
        const n = data.alerts.count;
        setKpi(
          "kpi-alerts",
          String(n),
          n === 0
            ? data.alerts.state_present
              ? "Aucune alerte active"
              : "Aucun état d'alerte émis"
            : "Consultez Maintenance planifiée",
          n > 0 ? "status-warn" : "status-safe"
        );
      } else {
        setKpi("kpi-alerts", "Indisponible", "État des alertes inaccessible", "status-muted");
      }

      // Anomalies
      if (data.anomalies && typeof data.anomalies.count === "number") {
        const a = data.anomalies;
        const src = a.from_cache ? "Cache diagnostic" : "Dernier historique";
        setKpi(
          "kpi-anomalies",
          String(a.count),
          `${a.fail_count || 0} échec(s) · ${a.warning_count || 0} alerte(s) · ${src}`,
          (a.fail_count || 0) > 0 ? "status-danger" : a.count > 0 ? "status-warn" : "status-safe"
        );
      } else {
        setKpi("kpi-anomalies", "Non collecté", "Lancez Diagnostic système", "status-muted");
      }

      // Récupérable
      if (data.home_totals && data.home_totals.cleanable_bytes !== undefined) {
        setKpi(
          "kpi-reclaimable",
          fmtBytes(data.home_totals.cleanable_bytes),
          "Cibles NETTOYABLE du Top 10",
          "status-safe"
        );
      } else {
        setKpi("kpi-reclaimable", "Indisponible", "Analyse /home indisponible", "status-muted");
      }

      // Dernier snapshot logique
      if (data.latest_snapshot && data.latest_snapshot.timestamp) {
        const s = data.latest_snapshot;
        setKpi(
          "kpi-snapshot",
          s.timestamp,
          `${s.schema_version || "v1"} · ${s.age_days ?? "?"}j · dpkg uniquement`,
          statusClass(s.badge)
        );
      } else if (data.snapshots_count === 0) {
        setKpi("kpi-snapshot", "Aucun", "Aucun snapshot logique dpkg", "status-muted");
      } else {
        setKpi("kpi-snapshot", "Indisponible", "Lecture snapshots impossible", "status-muted");
      }

      // Prochaine maintenance
      if (data.maintenance) {
        const m = data.maintenance;
        if (m.next_task) {
          setKpi(
            "kpi-maintenance",
            m.next_task.name || m.next_task.id,
            m.next_task.next_elapse || m.next_task.on_calendar || "Planifié",
            "status-safe"
          );
        } else {
          setKpi(
            "kpi-maintenance",
            "Aucune active",
            `${m.enabled_count || 0}/${m.total_tasks || 0} activée(s) · ${m.paused_count || 0} en pause`,
            m.paused_count > 0 ? "status-warn" : "status-muted"
          );
        }
      } else {
        setKpi("kpi-maintenance", "Indisponible", "État maintenance inaccessible", "status-muted");
      }

      // Volume Top 10
      const homeSummaryEl = document.getElementById("home-summary");
      const homeCardsEl = document.getElementById("home-summary-cards");
      const body = document.getElementById("top-home-body");
      if (Array.isArray(data.top_home)) {
        const totals = data.home_totals || {};
        const totalBytes =
          Number(totals.total_bytes) ||
          data.top_home.reduce((sum, item) => sum + (Number(item.size_bytes) || 0), 0);
        const cleanableBytes = Number(totals.cleanable_bytes) || 0;
        const protectedBytes = Number(totals.protected_bytes) || 0;
        const neutralBytes =
          Number(totals.neutral_bytes) || Math.max(0, totalBytes - cleanableBytes - protectedBytes);

        if (homeSummaryEl) {
          homeSummaryEl.textContent =
            data.home_summary || "Volumes calculés pour les dossiers du Top 10 uniquement.";
        }
        if (homeCardsEl) {
          homeCardsEl.innerHTML = `
            <div class="metric-card"><div class="metric-label">Récupérable selon les règles</div><div class="metric-value status-safe">${escapeHtml(fmtBytes(cleanableBytes))}</div></div>
            <div class="metric-card"><div class="metric-label">Protégé</div><div class="metric-value status-danger">${escapeHtml(fmtBytes(protectedBytes))}</div></div>
            <div class="metric-card"><div class="metric-label">À analyser</div><div class="metric-value status-warn">${escapeHtml(fmtBytes(neutralBytes))}</div></div>
            <div class="metric-card"><div class="metric-label">Total du Top 10</div><div class="metric-value">${escapeHtml(fmtBytes(totalBytes))}</div></div>
          `;
        }
        if (body) {
          body.innerHTML =
            data.top_home
              .map((item) => {
                const status = item.protection_status || "NEUTRE";
                const cls =
                  status === "NETTOYABLE"
                    ? "status-safe"
                    : status === "PROTÉGÉ"
                    ? "status-danger"
                    : "status-warn";
                const reason =
                  item.protection_reason || "Aucune règle correspondante.";
                return `<tr>
                  <td class="mono">${escapeHtml(item.path)}</td>
                  <td>${escapeHtml(item.user)}</td>
                  <td class="right">${escapeHtml(item.item_count)}</td>
                  <td class="right">${escapeHtml(fmtBytes(item.size_bytes))}</td>
                  <td><span class="status-text ${cls}" title="${escapeHtml(reason)}">${escapeHtml(status)}</span></td>
                </tr>`;
              })
              .join("") || `<tr><td colspan="5" class="empty-cell">Aucun dossier /home/* détecté.</td></tr>`;
        }
      } else {
        if (homeSummaryEl) homeSummaryEl.textContent = "Analyse /home indisponible.";
        if (homeCardsEl) homeCardsEl.innerHTML = "";
        if (body) {
          body.innerHTML = `<tr><td colspan="5" class="empty-cell">Collecte /home indisponible — aucune valeur estimée.</td></tr>`;
        }
      }
    } catch {
      const tsEl = document.getElementById("overview-collected-at");
      if (tsEl) tsEl.textContent = "Erreur de collecte";
    } finally {
      setPanelBusy("overview", false);
    }
  }

  /* 2. Diagnostic système */
  async function loadDiagnostics(refresh = false) {
    setPanelBusy("diagnostics", true);
    setButtonLoading("btn-diag-run", true);
    try {
      const url = refresh ? "/api/diagnostics?refresh=true" : "/api/diagnostics";
      const data = await apiFetch(url);
      state.diagReport = data;
      renderDiagnostics();
    } catch {
      // Toast déjà affiché
    } finally {
      setButtonLoading("btn-diag-run", false);
      setPanelBusy("diagnostics", false);
    }
  }

  function renderDiagnostics() {
    const data = state.diagReport;
    const summaryEl = document.getElementById("diag-summary");
    const listEl = document.getElementById("diag-modules-list");
    const tsEl = document.getElementById("diag-collected-at");
    if (!data || !listEl) return;

    if (tsEl) tsEl.textContent = `Collecté : ${formatDate(data.generated_at)}`;
    const dash = data.dashboard || {};
    if (summaryEl) {
      summaryEl.innerHTML = `
        <div class="metric-card"><div class="metric-label">Statut global</div><div class="metric-value ${statusClass(dash.status || data.overall_status)}">${escapeHtml(dash.status || data.overall_status || "UNKNOWN")}</div></div>
        <div class="metric-card"><div class="metric-label">Échecs</div><div class="metric-value status-danger">${escapeHtml(dash.errors ?? 0)}</div></div>
        <div class="metric-card"><div class="metric-label">Alertes</div><div class="metric-value status-warn">${escapeHtml(dash.warnings ?? 0)}</div></div>
        <div class="metric-card"><div class="metric-label">Inconnus</div><div class="metric-value status-muted">${escapeHtml(dash.unknown ?? 0)}</div></div>
      `;
    }

    const filter = state.diagStatusFilter;
    const modules = Array.isArray(data.modules) ? data.modules : [];
    const blocks = [];
    for (const mod of modules) {
      const checks = (mod.checks || []).filter((c) => {
        if (filter === "ALL") return true;
        return String(c.status || "").toUpperCase() === filter;
      });
      if (!checks.length) continue;
      const rows = checks
        .map((c) => {
          const active = state.diagSelectedId === c.id ? " active" : "";
          return `<button type="button" class="diag-check-btn${active}" data-check-id="${escapeHtml(c.id)}">
            <div>
              <div class="mono">${escapeHtml(c.id)}</div>
              <div class="meta-line">${escapeHtml(c.summary || c.title || "")}</div>
            </div>
            <span class="status-text ${statusClass(c.status)}">${escapeHtml(c.status || "UNKNOWN")}</span>
          </button>`;
        })
        .join("");
      blocks.push(`<div class="diag-module">
        <div class="diag-module-head">
          <span>${escapeHtml(mod.title || mod.module)}</span>
          <span class="status-text ${statusClass(mod.status)}">${escapeHtml(mod.status || "UNKNOWN")}</span>
        </div>
        ${rows}
      </div>`);
    }

    listEl.innerHTML =
      blocks.join("") || `<div class="empty-card">Aucun contrôle ne correspond au filtre sélectionné.</div>`;

    listEl.querySelectorAll("button[data-check-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        loadDiagnosticDetail(btn.dataset.checkId);
      });
    });
  }

  async function loadDiagnosticDetail(checkId) {
    state.diagSelectedId = checkId;
    renderDiagnostics();
    const panel = document.getElementById("diag-detail-panel");
    if (!panel) return;
    panel.innerHTML = `<h2>Détail du contrôle</h2><p class="meta-line">Chargement de <span class="mono">${escapeHtml(checkId)}</span>…</p>`;
    try {
      const data = await apiFetch(`/api/diagnostics/${encodeURIComponent(checkId)}`);
      const chk = data.check || {};
      const rec = chk.recommendation
        ? `<p><strong>Recommandation :</strong> ${escapeHtml(chk.recommendation)}</p>`
        : "";
      const metricsJson = JSON.stringify(chk.metrics || chk.details || {}, null, 2);
      panel.innerHTML = `
        <h2>${escapeHtml(chk.id || checkId)}</h2>
        <p><span class="status-text ${statusClass(chk.status)}">${escapeHtml(chk.status || "UNKNOWN")}</span> · <span class="meta-line">${escapeHtml(formatDate(data.generated_at))}</span></p>
        <p>${escapeHtml(chk.summary || chk.message || "Aucun résumé.")}</p>
        ${rec}
        <pre class="detail-pre">${escapeHtml(metricsJson)}</pre>
      `;
    } catch {
      panel.innerHTML = `<h2>Détail du contrôle</h2><p class="meta-line status-danger">Impossible de charger ce contrôle.</p>`;
    }
  }

  async function loadDiagnosticsHistory() {
    const wrap = document.getElementById("diag-history-wrap");
    const body = document.getElementById("diag-history-body");
    if (!wrap || !body) return;
    wrap.classList.remove("hidden");
    try {
      const data = await apiFetch("/api/diagnostics/history?limit=20");
      const entries = data.entries || [];
      body.innerHTML =
        entries
          .map(
            (e) => `<tr>
              <td class="mono">${escapeHtml(formatDate(e.generated_at))}</td>
              <td>${escapeHtml(e.actor_channel || "—")}</td>
              <td><span class="status-text ${statusClass(e.status)}">${escapeHtml(e.status || "UNKNOWN")}</span></td>
              <td class="right">${escapeHtml(e.warnings ?? 0)}</td>
              <td class="right">${escapeHtml(e.errors ?? 0)}</td>
              <td class="right">${escapeHtml(e.duration_ms != null ? `${e.duration_ms} ms` : "—")}</td>
            </tr>`
          )
          .join("") || `<tr><td colspan="6" class="empty-cell">Aucun diagnostic historisé.</td></tr>`;
    } catch {
      body.innerHTML = `<tr><td colspan="6" class="empty-cell">Historique inaccessible.</td></tr>`;
    }
  }

  /* 3. Stockage & nettoyage */
  async function loadRules() {
    try {
      const data = await apiFetch("/api/rules");
      state.rules = data.rules || [];
      if (data.rules_sha256) {
        const el = document.getElementById("sidebar-rules-sha");
        if (el) el.textContent = `sha256: ${data.rules_sha256.slice(0, 16)}…`;
      }
      if (data.rules_path) {
        const el = document.getElementById("sidebar-rules-path");
        if (el) el.textContent = data.rules_path;
      }
      renderRules();
    } catch {
      // Toast déjà affiché
    }
  }

  function renderRules() {
    const container = document.getElementById("rules-container");
    if (!container) return;
    const q = state.searchQuery.trim().toLowerCase();
    const visibleRules = state.rules.filter((r) => {
      if (!q) return true;
      return (
        String(r.target).toLowerCase().includes(q) ||
        String(r.description).toLowerCase().includes(q) ||
        String(r.category).toLowerCase().includes(q)
      );
    });

    const groups = new Map();
    for (const r of visibleRules) {
      if (!groups.has(r.category)) groups.set(r.category, []);
      groups.get(r.category).push(r);
    }
    const labels = {
      gnome_minimal: "0. Mode GNOME minimal",
      caches_users: "1. Caches utilisateurs",
      duplicate_apps: "1b. Doublons AppImage / .deb",
      apt: "3. Paquets APT",
      kernel: "4. Anciens noyaux",
      system: "5. Post-traitement système",
      desktop: "6. Raccourcis globaux GNOME",
    };

    if (groups.size === 0) {
      container.innerHTML = `<div class="empty-card">Aucune règle ne correspond à la recherche.</div>`;
      updateSelectedCounter();
      return;
    }

    container.innerHTML = Array.from(groups.entries())
      .map(([cat, items]) => {
        const rows = items
          .map((r) => {
            const cls =
              r.risk === "SÛR"
                ? "risk-safe"
                : r.risk === "ATTENTION"
                ? "risk-warn"
                : "risk-blocked";
            const disabled = r.risk === "BLOQUÉ" ? "disabled" : "";
            const checked = state.selected.has(r.id) ? "checked" : "";
            const titleText = r.description + (r.blocked_reason ? ` — ${r.blocked_reason}` : "");
            return `<label class="rule-row" title="${escapeHtml(titleText)}">
              <input type="checkbox" data-rule-id="${escapeHtml(r.id)}" ${checked} ${disabled}>
              <div>
                <div class="mono">${escapeHtml(r.target)}</div>
                <div class="meta-line">${escapeHtml(r.description)}${
                  r.blocked_reason ? ` — ${escapeHtml(r.blocked_reason)}` : ""
                }</div>
              </div>
              <div class="${cls}">${escapeHtml(r.risk)}</div>
              <div class="right">${escapeHtml(r.reclaim_estimate)}</div>
            </label>`;
          })
          .join("");
        return `<div class="rule-group"><h2>${escapeHtml(labels[cat] || cat)}</h2>${rows}</div>`;
      })
      .join("");

    container.querySelectorAll("input[data-rule-id]").forEach((cb) => {
      cb.addEventListener("change", (ev) => {
        const id = ev.target.dataset.ruleId;
        if (ev.target.checked) state.selected.add(id);
        else state.selected.delete(id);
        invalidateApplyToken();
      });
    });
    updateSelectedCounter();
  }

  async function runScan() {
    const path = document.getElementById("scan-path").value.trim() || "/home";
    document.getElementById("scan-meta").textContent = "Scan en cours…";
    setButtonLoading("btn-scan", true);
    try {
      const data = await apiFetch("/api/scan", {
        method: "POST",
        body: JSON.stringify({ path, max_depth: 3, prefer_ncdu: true }),
      });
      const truncNote = data.truncated ? " · (arbre tronqué)" : "";
      document.getElementById("scan-meta").textContent =
        `Moteur : ${data.engine} · Racine : ${data.root}${truncNote}`;
      state.scanStack = [data.tree];
      renderScanNode();
      showToast(`Scan terminé (${data.engine})`, "success");
    } catch {
      document.getElementById("scan-meta").textContent = "Scan interrompu.";
    } finally {
      setButtonLoading("btn-scan", false);
    }
  }

  function renderScanNode() {
    const current = state.scanStack[state.scanStack.length - 1];
    if (!current) return;
    document.getElementById("scan-breadcrumb").innerHTML = state.scanStack
      .map((n, idx) => `<button type="button" data-idx="${idx}">${escapeHtml(n.name || n.path)}</button>`)
      .join(" / ");
    document.querySelectorAll("#scan-breadcrumb button").forEach((b) => {
      b.addEventListener("click", () => {
        state.scanStack = state.scanStack.slice(0, Number(b.dataset.idx) + 1);
        renderScanNode();
      });
    });
    const body = document.getElementById("scan-body");
    body.innerHTML =
      (current.children || [])
        .map(
          (c, idx) => `<tr data-child-idx="${idx}" class="${c.is_dir ? "clickable" : ""}">
            <td class="mono">${c.is_dir ? "[DIR] " : ""}${escapeHtml(c.name)}</td>
            <td class="right">${escapeHtml(c.item_count)}</td>
            <td class="right">${escapeHtml(fmtBytes(c.size_bytes))}</td>
          </tr>`
        )
        .join("") || `<tr><td colspan="3" class="empty-cell">Dossier vide.</td></tr>`;

    body.querySelectorAll("tr[data-child-idx]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const child = current.children[Number(tr.dataset.childIdx)];
        if (child && child.is_dir && child.children && child.children.length) {
          state.scanStack.push(child);
          renderScanNode();
        }
      });
    });
  }

  function renderReport(report, dryRun) {
    const hasErrors =
      report.status === "ERROR" ||
      report.status === "PARTIAL_ERROR" ||
      Number(report.error_count) > 0;
    const errLabel = hasErrors ? ` · ${escapeHtml(report.error_count || 1)} erreur(s)` : "";
    document.getElementById("dryrun-summary").innerHTML = `
      <div class="metric-card"><div class="metric-label">Mode</div><div class="metric-value">${escapeHtml(report.mode)}</div></div>
      <div class="metric-card"><div class="metric-label">Traités</div><div class="metric-value">${escapeHtml(report.removed_count)}</div></div>
      <div class="metric-card"><div class="metric-label">Ignorés / Protégés</div><div class="metric-value">${escapeHtml(report.skipped_count)}${errLabel}</div></div>
      <div class="metric-card"><div class="metric-label">Volume mesuré</div><div class="metric-value">${escapeHtml(report.reclaimed_human)}</div></div>
    `;
    document.getElementById("dryrun-body").innerHTML =
      (report.items || [])
        .map(
          (it) => `<tr>
            <td>${escapeHtml(it.decision)}</td>
            <td class="mono">${escapeHtml(it.target)}</td>
            <td>${escapeHtml(it.status)}</td>
            <td class="right">${escapeHtml(it.size_human)}</td>
          </tr>`
        )
        .join("") ||
      (report.error
        ? `<tr><td colspan="4" class="status-danger">${escapeHtml(report.error)}</td></tr>`
        : `<tr><td colspan="4" class="empty-cell">Aucun élément.</td></tr>`);
    if (hasErrors) {
      showToast(report.error || `Exécution terminée avec ${report.error_count || 1} erreur(s)`, "error");
    } else {
      showToast(
        dryRun
          ? `Dry-run terminé (${report.reclaimed_human})`
          : `Application terminée (${report.reclaimed_human})`,
        dryRun ? "info" : "success"
      );
    }
  }

  async function runApply(dryRun) {
    if (dryRun && state.selected.size === 0) {
      showToast("Cochez au moins une règle dans Stockage et nettoyage → Règles.", "warning");
      switchTab("storage");
      switchStorageSubtab("rules");
      return;
    }
    setButtonLoading("btn-run-dryrun", true);
    try {
      if (dryRun) {
        const currentKey = selectionKey();
        const report = await apiFetch("/api/apply", {
          method: "POST",
          body: JSON.stringify({ selected_ids: Array.from(state.selected), dry_run: true }),
        });
        state.applyPlanToken = report.plan_token || null;
        state.applyPlanKey = state.applyPlanToken ? currentKey : "";
        switchTab("storage");
        switchStorageSubtab("dryrun");
        renderReport(report, true);
        updateSelectedCounter();
      } else {
        const token = state.applyPlanToken;
        if (!token) {
          showToast("Lancez d'abord un dry-run pour obtenir un jeton de validation.", "warning");
          return;
        }
        invalidateApplyToken();
        const started = await apiFetch("/api/apply", {
          method: "POST",
          body: JSON.stringify({
            selected_ids: Array.from(state.selected),
            dry_run: false,
            plan_token: token,
            confirm_irreversible: true,
          }),
        });
        showToast("Exécution privilégiée en cours…", "info");
        const finished = await pollJob(started.job_id);
        switchTab("storage");
        switchStorageSubtab("dryrun");
        if (finished.report) renderReport(finished.report, false);
        else if (finished.error) showToast(finished.error.message || "Échec de l'exécution.", "error");
        loadOverview();
        loadSnapshots();
      }
    } catch {
      // Toast déjà affiché
    } finally {
      setButtonLoading("btn-run-dryrun", false);
      updateSelectedCounter();
    }
  }

  /* Modales avec gestion focus + Escape */
  function openApplyModal() {
    if (!state.applyPlanToken || state.applyPlanKey !== selectionKey()) {
      showToast("Relancez un dry-run correspondant à votre sélection avant d'appliquer.", "warning");
      return;
    }
    state.lastFocusedEl = document.activeElement;
    const list = document.getElementById("apply-modal-list");
    const chosen = state.rules.filter((r) => state.selected.has(r.id));
    list.innerHTML = chosen
      .map((r) => `<div>• [${escapeHtml(r.risk)}] ${escapeHtml(r.target)} (${escapeHtml(r.reclaim_estimate)})</div>`)
      .join("");
    const chk = document.getElementById("apply-confirm-check");
    const confirmBtn = document.getElementById("btn-modal-confirm");
    chk.checked = false;
    confirmBtn.disabled = true;
    document.getElementById("apply-modal").classList.remove("hidden");
    chk.focus();
  }

  function closeApplyModal() {
    document.getElementById("apply-modal").classList.add("hidden");
    if (state.lastFocusedEl && typeof state.lastFocusedEl.focus === "function") {
      state.lastFocusedEl.focus();
      state.lastFocusedEl = null;
    }
  }

  function openRestoreModal(data, timestamp) {
    state.lastFocusedEl = document.activeElement;
    state.restorePlanToken = data.plan_token || null;
    state.restoreSnapshotTs = timestamp;
    document.getElementById("restore-modal-reason").textContent =
      data.reason || `${data.count || 0} paquet(s) seraient réinstallés depuis ${timestamp}.`;
    const pkgs = (data.packages || []).slice(0, 30);
    const extra =
      (data.packages || []).length > 30
        ? `<div class="meta-line">… et ${(data.packages || []).length - 30} autre(s)</div>`
        : "";
    document.getElementById("restore-modal-list").innerHTML =
      pkgs.map((p) => `<div>• ${escapeHtml(p)}</div>`).join("") + extra;
    const chk = document.getElementById("restore-confirm-check");
    const btn = document.getElementById("btn-restore-confirm");
    chk.checked = false;
    btn.disabled = true;
    document.getElementById("restore-modal").classList.remove("hidden");
    chk.focus();
  }

  function closeRestoreModal() {
    document.getElementById("restore-modal").classList.add("hidden");
    state.restorePlanToken = null;
    state.restoreSnapshotTs = null;
    if (state.lastFocusedEl && typeof state.lastFocusedEl.focus === "function") {
      state.lastFocusedEl.focus();
      state.lastFocusedEl = null;
    }
  }

  /* 4. Paquets & méta-paquets */
  async function loadMetaPackages() {
    try {
      const data = await apiFetch("/api/meta-packages");
      const banner = document.getElementById("meta-warning-banner");
      if (banner) {
        if (data.installed && data.installed.length > 0 && data.has_gnome_meta) {
          const versions = data.installed_with_versions || [];
          const versionStr = versions.map((v) => `${v.name} (v${v.version})`).join(", ");
          const blockedCount = (data.blocked_rules || []).length;
          if (!data.gnome_minimal_enabled) {
            banner.className = "dash-banner dash-banner-danger";
            banner.innerHTML = `
              <strong>Méta-paquet détecté : ${escapeHtml(versionStr)}</strong> —
              ${escapeHtml(blockedCount)} règle(s) APT dépendante(s) sont <strong>BLOQUÉES</strong> par défaut pour protéger GNOME.
              Activez le mode « GNOME minimal » via <code class="mono">sudo</code> dans <code class="mono">/etc/deb-slim/rules.yaml</code> si nécessaire.
            `;
          } else {
            banner.className = "dash-banner dash-banner-warn";
            banner.innerHTML = `
              <strong>Mode GNOME minimal ACTIVÉ</strong> — Méta-paquets : ${escapeHtml(versionStr)}.
              Un redémarrage est requis après application.
            `;
          }
          banner.classList.remove("hidden");
        } else {
          banner.classList.add("hidden");
        }
      }
      return data;
    } catch {
      return null;
    }
  }

  async function loadPackagesView() {
    setPanelBusy("packages", true);
    try {
      const meta = await loadMetaPackages();
      const summary = document.getElementById("packages-summary");
      const metaBody = document.getElementById("packages-meta-body");
      const blockedBody = document.getElementById("packages-blocked-body");

      if (meta) {
        if (summary) {
          summary.innerHTML = `
            <div class="metric-card"><div class="metric-label">Méta-paquets détectés</div><div class="metric-value">${escapeHtml((meta.installed || []).length)}</div></div>
            <div class="metric-card"><div class="metric-label">Mode GNOME minimal</div><div class="metric-value ${meta.gnome_minimal_enabled ? "status-warn" : "status-safe"}">${meta.gnome_minimal_enabled ? "Activé" : "Désactivé"}</div></div>
            <div class="metric-card"><div class="metric-label">Règles APT bloquées</div><div class="metric-value">${escapeHtml((meta.blocked_rules || []).length)}</div></div>
          `;
        }
        const versions = meta.installed_with_versions || [];
        if (metaBody) {
          metaBody.innerHTML =
            versions
              .map(
                (v) => `<tr>
                  <td class="mono">${escapeHtml(v.name)}</td>
                  <td class="mono">${escapeHtml(v.version || "—")}</td>
                  <td>Protection des dépendances bureau</td>
                </tr>`
              )
              .join("") || `<tr><td colspan="3" class="empty-cell">Aucun méta-paquet critique détecté.</td></tr>`;
        }
        const blocked = meta.blocked_rules || [];
        if (blockedBody) {
          blockedBody.innerHTML =
            blocked
              .map(
                (b) => `<tr>
                  <td class="mono">${escapeHtml(b.package)}</td>
                  <td class="mono">${escapeHtml(b.blocked_by)}</td>
                </tr>`
              )
              .join("") || `<tr><td colspan="2" class="empty-cell">Aucune règle APT bloquée.</td></tr>`;
        }
      }

      const diagContainer = document.getElementById("packages-diag-checks");
      if (diagContainer) {
        const blocks = [];
        for (const cat of ["apt", "kernel"]) {
          try {
            const catData = await apiFetch(`/api/diagnostics/${cat}`, { silentError: true });
            const rows = (catData.checks || [])
              .map(
                (c) => `<div class="diag-check-btn">
                  <div>
                    <div class="mono">${escapeHtml(c.id)}</div>
                    <div class="meta-line">${escapeHtml(c.summary || c.title || "")}</div>
                  </div>
                  <span class="status-text ${statusClass(c.status)}">${escapeHtml(c.status || "UNKNOWN")}</span>
                </div>`
              )
              .join("");
            blocks.push(`<div class="diag-module">
              <div class="diag-module-head">
                <span>${escapeHtml(catData.title || cat.toUpperCase())}</span>
                <span class="status-text ${statusClass(catData.status)}">${escapeHtml(catData.status || "UNKNOWN")}</span>
              </div>
              ${rows}
            </div>`);
          } catch {
            blocks.push(`<div class="empty-card">Module ${escapeHtml(cat)} indisponible.</div>`);
          }
        }
        diagContainer.innerHTML = blocks.join("");
      }
    } finally {
      setPanelBusy("packages", false);
    }
  }

  /* 5. Sécurité et protections */
  async function loadSecurityStatus() {
    setPanelBusy("security", true);
    try {
      const data = await apiFetch("/api/security/status");
      state.securityData = data;
      const ts = document.getElementById("security-collected-at");
      if (ts) ts.textContent = formatDate(data.collected_at);
      const summary = document.getElementById("security-summary");
      if (summary) {
        summary.innerHTML = `
          <div class="metric-card"><div class="metric-label">Interface web</div><div class="metric-value status-safe">Lecture seule</div></div>
          <div class="metric-card"><div class="metric-label">Chemins protégés</div><div class="metric-value">${escapeHtml((data.protected_paths || []).length)}</div></div>
          <div class="metric-card"><div class="metric-label">Paquets protégés</div><div class="metric-value">${escapeHtml((data.protected_packages || []).length)}</div></div>
        `;
      }
      const modelBody = document.getElementById("security-model-body");
      if (modelBody) {
        modelBody.innerHTML = (data.privileges_model || [])
          .map(
            (m) => `<tr>
              <td class="mono">${escapeHtml(m.component)}</td>
              <td>${escapeHtml(m.role)}</td>
              <td><span class="status-text ${m.can_modify_system ? "status-warn" : "status-safe"}">${m.can_modify_system ? "Sur jeton HMAC" : "Non"}</span></td>
            </tr>`
          )
          .join("");
      }
      renderSecurityLists();
    } catch {
      // Toast déjà affiché
    } finally {
      setPanelBusy("security", false);
    }
  }

  function renderSecurityLists() {
    const data = state.securityData;
    if (!data) return;
    const q = state.securityFilter.trim().toLowerCase();
    const paths = (data.protected_paths || []).filter((p) => !q || String(p).toLowerCase().includes(q));
    const pkgs = (data.protected_packages || []).filter((p) => !q || String(p).toLowerCase().includes(q));
    const pathsBody = document.getElementById("security-paths-body");
    const pkgsBody = document.getElementById("security-pkgs-body");
    if (pathsBody) {
      pathsBody.innerHTML =
        paths.map((p) => `<tr><td class="mono">${escapeHtml(p)}</td></tr>`).join("") ||
        `<tr><td class="empty-cell">Aucun chemin correspondant.</td></tr>`;
    }
    if (pkgsBody) {
      pkgsBody.innerHTML =
        pkgs.map((p) => `<tr><td class="mono">${escapeHtml(p)}</td></tr>`).join("") ||
        `<tr><td class="empty-cell">Aucun paquet correspondant.</td></tr>`;
    }
  }

  /* 6. Snapshots & fournisseurs natifs */
  async function loadSnapshots() {
    setPanelBusy("snapshots", true);
    try {
      const data = await apiFetch("/api/snapshots");
      const tbody = document.getElementById("snapshots-body");
      const summary = document.getElementById("snapshots-summary");
      const snapshots = data.snapshots || [];

      if (summary) {
        summary.innerHTML = `
          <div class="metric-card"><div class="metric-label">Snapshots logiques dpkg</div><div class="metric-value">${escapeHtml(snapshots.length)}</div></div>
          <div class="metric-card"><div class="metric-label">Plus récent</div><div class="metric-value metric-value-sm">${escapeHtml(data.latest || "Aucun")}</div></div>
          <div class="metric-card"><div class="metric-label">Restauration complète</div><div class="metric-value metric-value-sm status-warn">Non prise en charge</div></div>
        `;
      }
      if (!tbody) return;
      if (snapshots.length === 0) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty-cell">Aucun snapshot logique disponible. Un snapshot est créé automatiquement avant chaque application réelle.</td></tr>`;
        return;
      }

      const baseSel = document.getElementById("snap-compare-base");
      const targetSel = document.getElementById("snap-compare-target");
      if (baseSel && targetSel) {
        const opts = snapshots
          .map((s) => `<option value="${escapeHtml(s.snapshot_id || s.timestamp)}">${escapeHtml(s.timestamp)}</option>`)
          .join("");
        baseSel.innerHTML = opts;
        targetSel.innerHTML = opts;
        if (snapshots.length >= 2) {
          baseSel.selectedIndex = 1;
          targetSel.selectedIndex = 0;
        }
      }

      tbody.innerHTML = snapshots
        .map((s) => {
          const sid = s.snapshot_id || s.timestamp;
          const badgeLabel = { recent: "Récent", old: "Ancien", expired: "Expiré" }[s.badge] || s.badge || "Inconnu";
          const fmt = s.schema_version || (s.manifest_version ? `v${s.manifest_version}` : "v1");
          const rulesStr = (s.rules_applied || []).join(", ") || "—";
          const canRestore = s.badge !== "expired" && s.packages_file;
          return `<tr>
            <td class="mono">${escapeHtml(s.timestamp)}</td>
            <td class="mono">${escapeHtml(fmt)}</td>
            <td>${escapeHtml(s.deb_slim_version || "—")}</td>
            <td class="right">${escapeHtml(s.age_days ?? "?")}j</td>
            <td><span class="status-text ${statusClass(s.badge)}">${escapeHtml(badgeLabel)}</span></td>
            <td>${escapeHtml(rulesStr)}</td>
            <td class="actions-cell">
              <button type="button" class="btn-secondary btn-verify-snap" data-snapshot-id="${escapeHtml(sid)}">Vérifier</button>
              ${
                canRestore
                  ? `<button type="button" class="btn-secondary btn-restore" data-timestamp="${escapeHtml(s.timestamp)}">Restaurer</button>`
                  : ""
              }
            </td>
          </tr>`;
        })
        .join("");

      tbody.querySelectorAll(".btn-verify-snap").forEach((btn) => {
        btn.addEventListener("click", () => verifySnapshotById(btn.dataset.snapshotId));
      });
      tbody.querySelectorAll(".btn-restore").forEach((btn) => {
        btn.addEventListener("click", () => simulateRestore(btn.dataset.timestamp));
      });
    } catch {
      // Toast déjà affiché
    } finally {
      setPanelBusy("snapshots", false);
    }
  }

  async function verifySnapshotById(snapshotId) {
    const panel = document.getElementById("snapshot-verify-result");
    if (!panel || !snapshotId) return;
    panel.classList.remove("hidden");
    panel.innerHTML = `<p class="meta-line">Vérification d'intégrité de <span class="mono">${escapeHtml(snapshotId)}</span>…</p>`;
    try {
      const data = await apiFetch(`/api/snapshots/verify?snapshot_id=${encodeURIComponent(snapshotId)}`);
      const valid = Boolean(data.valid);
      const errs = Array.isArray(data.errors) ? data.errors : [];
      panel.innerHTML = `
        <h2>Vérification : <span class="mono">${escapeHtml(snapshotId)}</span></h2>
        <p><span class="status-text ${valid ? "status-safe" : "status-danger"}">${valid ? "INTÈGRE" : "INVALIDE"}</span> · Format <span class="mono">${escapeHtml(data.schema_version || "—")}</span></p>
        ${errs.length ? `<ul class="diff-list">${errs.map((e) => `<li>${escapeHtml(e)}</li>`).join("")}</ul>` : `<p class="meta-line">Toutes les empreintes SHA-256 et artefacts obligatoires correspondent.</p>`}
      `;
    } catch {
      panel.innerHTML = `<p class="status-danger">Impossible de vérifier ce snapshot.</p>`;
    }
  }

  async function compareSelectedSnapshots() {
    const baseSel = document.getElementById("snap-compare-base");
    const targetSel = document.getElementById("snap-compare-target");
    const out = document.getElementById("snap-compare-result");
    if (!baseSel || !targetSel || !out) return;
    const baseId = baseSel.value;
    const targetId = targetSel.value;
    if (!baseId || !targetId) {
      showToast("Sélectionnez deux snapshots à comparer.", "warning");
      return;
    }
    out.className = "detail-panel";
    out.innerHTML = `<p class="meta-line">Comparaison en cours…</p>`;
    try {
      const data = await apiFetch(
        `/api/snapshots/compare?base=${encodeURIComponent(baseId)}&target=${encodeURIComponent(targetId)}`
      );
      const pkgs = data.packages || {};
      const sel = data.selections || {};
      const meta = data.metadata_changes || {};
      const cfg = data.configs || {};
      const changedLines = (pkgs.changed || [])
        .map((c) => `<li>${escapeHtml(c.package)}: ${escapeHtml(c.from_version)} → ${escapeHtml(c.to_version)}</li>`)
        .join("");
      const addedLines = (pkgs.added || [])
        .map((p) => `<li>+ ${escapeHtml(p.package)} (${escapeHtml(p.version)})</li>`)
        .join("");
      const removedLines = (pkgs.removed || [])
        .map((p) => `<li>- ${escapeHtml(p.package)} (${escapeHtml(p.version)})</li>`)
        .join("");
      out.innerHTML = `
        <div class="diff-grid">
          <div class="metric-card"><div class="metric-label">Paquets ajoutés</div><div class="metric-value status-safe">${escapeHtml(pkgs.added_count ?? 0)}</div></div>
          <div class="metric-card"><div class="metric-label">Paquets retirés</div><div class="metric-value status-danger">${escapeHtml(pkgs.removed_count ?? 0)}</div></div>
          <div class="metric-card"><div class="metric-label">Versions modifiées</div><div class="metric-value status-warn">${escapeHtml(pkgs.changed_count ?? 0)}</div></div>
          <div class="metric-card"><div class="metric-label">Configs modifiées</div><div class="metric-value">${escapeHtml((cfg.modified || []).length)}</div></div>
        </div>
        <p class="meta-line">
          Noyau : ${meta.kernel_changed ? "Modifié" : "Identique"} ·
          rules.yaml : ${meta.rules_sha256_changed ? "Modifié" : "Identique"} ·
          Sources APT Δ : ${escapeHtml(meta.apt_sources_delta ?? 0)} ·
          Sélections manuelles +${escapeHtml((sel.manual_added || []).length)}/-${escapeHtml((sel.manual_removed || []).length)}
        </p>
        ${(addedLines || removedLines || changedLines) ? `<ul class="diff-list">${addedLines}${removedLines}${changedLines}</ul>` : `<p class="meta-line">Aucune différence de paquet détectée.</p>`}
      `;
    } catch {
      out.innerHTML = `<p class="status-danger">Comparaison impossible.</p>`;
    }
  }

  async function loadNativeProviders() {
    const grid = document.getElementById("native-providers-grid");
    const cfgState = document.getElementById("config-providers-state");
    try {
      const data = await apiFetch("/api/snapshots/providers", { silentError: true });
      const providers = data.providers || {};
      const entries = Object.entries(providers);
      if (cfgState) {
        const activeCount = entries.filter(([, p]) => p.enabled).length;
        cfgState.textContent = `${activeCount} actif(s) / ${entries.length} (désactivés par défaut)`;
      }
      if (!grid) return;
      grid.innerHTML =
        entries
          .map(([id, p]) => {
            const caps = p.capabilities || {};
            return `<div class="provider-card">
              <h3>
                <span class="mono">${escapeHtml(id.toUpperCase())}</span>
                <span class="status-text ${p.enabled ? "status-warn" : "status-muted"}">${escapeHtml(p.status || "DISABLED_BY_DEFAULT")}</span>
              </h3>
              <p class="meta-line">${escapeHtml(p.reason || "Fournisseur natif strictement séparé des snapshots dpkg.")}</p>
              <dl class="provider-kv">
                <dt>Activé par défaut</dt><dd>Non</dd>
                <dt>Validé en réel</dt><dd>${caps.live_tested ? "Oui" : "Non (désactivé par défaut)"}</dd>
                <dt>Outils détectés</dt><dd>${caps.tools_available ? "Oui" : "Non"}</dd>
                <dt>Catégorie</dt><dd class="mono">${escapeHtml(data.snapshot_category || "native_system")}</dd>
              </dl>
            </div>`;
          })
          .join("") || `<div class="empty-card">Aucun fournisseur natif détecté.</div>`;
    } catch {
      if (grid) grid.innerHTML = `<div class="empty-card">État des fournisseurs natifs indisponible.</div>`;
      if (cfgState) cfgState.textContent = "Indisponible";
    }
  }

  async function simulateRestore(timestamp) {
    const restoreButtons = document.querySelectorAll(".btn-restore");
    restoreButtons.forEach((b) => { b.disabled = true; });
    showToast(`Simulation de restauration pour ${timestamp}…`, "info");
    try {
      const data = await apiFetch("/api/restore", {
        method: "POST",
        body: JSON.stringify({ snapshot: timestamp, dry_run: true }),
      });
      if (data.status === "DRY_RUN_OK" && data.plan_token) {
        showToast(`Simulation OK : ${data.count} paquet(s) à réinstaller`, "success");
        openRestoreModal(data, timestamp);
      } else if (data.status === "NOTHING_TO_DO") {
        showToast(data.reason || "Aucun paquet à réinstaller", "info");
      } else {
        showToast(`${data.status} : ${data.reason || "Simulation impossible."}`, "error");
      }
    } catch {
      // Toast déjà affiché
    } finally {
      restoreButtons.forEach((b) => { b.disabled = false; });
    }
  }

  async function confirmRestoreExecute() {
    const token = state.restorePlanToken;
    const ts = state.restoreSnapshotTs;
    closeRestoreModal();
    if (!token) return;
    showToast(`Restauration privilégiée en cours (${ts})…`, "info");
    try {
      const started = await apiFetch("/api/restore", {
        method: "POST",
        body: JSON.stringify({
          snapshot: ts,
          dry_run: false,
          plan_token: token,
          confirm_irreversible: true,
        }),
      });
      const finished = await pollJob(started.job_id);
      const rep = finished.report || {};
      if (finished.status === "OK") {
        showToast(`Restauration terminée : ${rep.count || 0} paquet(s) réinstallé(s)`, "success");
        loadSnapshots();
      } else {
        showToast(
          (finished.error && finished.error.message) || rep.reason || "Échec de restauration.",
          "error"
        );
      }
    } catch {
      // Toast déjà affiché
    }
  }

  /* 7. Maintenance planifiée */
  async function loadMaintenanceStatus() {
    setPanelBusy("maintenance", true);
    try {
      const data = await apiFetch("/api/maintenance/status");
      const ts = document.getElementById("maintenance-collected-at");
      if (ts) ts.textContent = formatDate(data.collected_at);
      const st = data.status;
      const alerts = data.alerts;

      const summary = document.getElementById("maintenance-summary");
      if (summary) {
        summary.innerHTML = `
          <div class="metric-card"><div class="metric-label">Tâches définies</div><div class="metric-value">${escapeHtml(st ? st.tasks_count : "Indisponible")}</div></div>
          <div class="metric-card"><div class="metric-label">Activées</div><div class="metric-value status-safe">${escapeHtml(st ? st.enabled_count : "—")}</div></div>
          <div class="metric-card"><div class="metric-label">En pause</div><div class="metric-value ${st && st.paused_count > 0 ? "status-warn" : "status-muted"}">${escapeHtml(st ? st.paused_count : "—")}</div></div>
          <div class="metric-card"><div class="metric-label">Alertes actives</div><div class="metric-value ${alerts && alerts.count > 0 ? "status-warn" : "status-safe"}">${escapeHtml(alerts ? alerts.count : "Indisponible")}</div></div>
        `;
      }

      const alertsEl = document.getElementById("maintenance-alerts-list");
      if (alertsEl) {
        if (!alerts) {
          alertsEl.innerHTML = `<div class="empty-card">État des alertes locales indisponible.</div>`;
        } else if (!alerts.items || alerts.items.length === 0) {
          alertsEl.innerHTML = `<div class="empty-card">Aucune alerte active.</div>`;
        } else {
          alertsEl.innerHTML = alerts.items
            .map(
              (a) => `<div class="alert-row">
                <div class="alert-row-head">
                  <strong>${escapeHtml(a.title || a.trigger || a.key)}</strong>
                  <span class="status-text ${statusClass(a.severity)}">${escapeHtml(a.severity || "WARNING")}</span>
                </div>
                <div class="meta-line">${escapeHtml(a.message || "")}</div>
                ${a.recommendation ? `<div class="meta-line">${escapeHtml(a.recommendation)}</div>` : ""}
              </div>`
            )
            .join("");
        }
      }

      const tbody = document.getElementById("maintenance-tasks-body");
      if (tbody) {
        const tasks = st && Array.isArray(st.tasks) ? st.tasks : [];
        tbody.innerHTML =
          tasks
            .map((t) => {
              const statusTxt = t.paused
                ? "En pause"
                : t.enabled
                ? "Activée"
                : "Désactivée";
              const statusCls = t.paused ? "status-warn" : t.enabled ? "status-safe" : "status-muted";
              const actionCell = t.destructive
                ? `<span class="meta-line">CLI root uniquement</span>`
                : `<button type="button" class="btn-secondary btn-toggle-task" data-task-id="${escapeHtml(t.id)}" data-next-enabled="${t.enabled ? "false" : "true"}">${t.enabled ? "Désactiver" : "Activer"}</button>`;
              return `<tr>
                <td><div class="mono">${escapeHtml(t.id)}</div><div class="meta-line">${escapeHtml(t.name)}</div></td>
                <td>${escapeHtml(t.destructive ? "Nettoyage (verrouillé)" : "Lecture seule")}</td>
                <td class="mono">${escapeHtml(t.on_calendar || "—")}</td>
                <td class="mono">${escapeHtml(t.user || "—")}</td>
                <td><span class="status-text ${statusCls}">${escapeHtml(statusTxt)}</span></td>
                <td class="mono">${escapeHtml(t.last_run_at ? `${formatDate(t.last_run_at)} · ${t.last_status || ""}` : "Jamais")}</td>
                <td>${actionCell}</td>
              </tr>`;
            })
            .join("") || `<tr><td colspan="7" class="empty-cell">Aucune tâche configurée.</td></tr>`;
        tbody.querySelectorAll(".btn-toggle-task").forEach((btn) => {
          btn.addEventListener("click", () =>
            toggleMaintenanceTask(btn.dataset.taskId, btn.dataset.nextEnabled === "true")
          );
        });
      }
    } catch {
      // Toast déjà affiché
    } finally {
      setPanelBusy("maintenance", false);
    }
  }

  async function toggleMaintenanceTask(taskId, enabled) {
    try {
      await apiFetch("/api/maintenance/tasks/toggle", {
        method: "POST",
        body: JSON.stringify({ task_id: taskId, enabled, confirm: false }),
      });
      showToast(`Tâche ${taskId} ${enabled ? "activée" : "désactivée"}.`, "success");
      loadMaintenanceStatus();
    } catch {
      // Toast déjà affiché
    }
  }

  /* 8. Historique & rapports */
  async function loadHistory() {
    try {
      const modeEl = document.getElementById("hist-filter-mode");
      const searchEl = document.getElementById("hist-filter-search");
      const qs = new URLSearchParams({ limit: "50" });
      if (modeEl && modeEl.value) qs.set("mode", modeEl.value);
      if (searchEl && searchEl.value.trim()) qs.set("search", searchEl.value.trim());
      const data = await apiFetch(`/api/history?${qs.toString()}`);
      state.manualHistory = data.entries || [];
      const body = document.getElementById("history-body");
      if (!body) return;
      body.innerHTML =
        state.manualHistory
          .map(
            (e) => `<tr>
              <td class="mono">${escapeHtml(e.timestamp)}</td>
              <td>${escapeHtml(e.mode)}</td>
              <td class="right">${escapeHtml(e.selected_count)}</td>
              <td class="right">${escapeHtml(e.removed_count)}</td>
              <td class="right">${escapeHtml(e.skipped_count)}</td>
              <td class="right">${escapeHtml(e.reclaimed_human)}</td>
            </tr>`
          )
          .join("") || `<tr><td colspan="6" class="empty-cell">Aucune exécution manuelle correspondante.</td></tr>`;
    } catch {
      // Toast déjà affiché
    }
  }

  async function loadMaintenanceHistory() {
    try {
      const taskEl = document.getElementById("mhist-filter-task");
      const statusEl = document.getElementById("mhist-filter-status");
      const qs = new URLSearchParams({ limit: "50" });
      if (taskEl && taskEl.value.trim()) qs.set("task_id", taskEl.value.trim());
      if (statusEl && statusEl.value) qs.set("status", statusEl.value);
      const data = await apiFetch(`/api/maintenance/history?${qs.toString()}`);
      state.maintenanceHistory = data;
      const runsBody = document.getElementById("maintenance-runs-body");
      if (runsBody) {
        runsBody.innerHTML =
          (data.runs || [])
            .map(
              (r) => `<tr>
                <td class="mono">${escapeHtml(formatDate(r.started_at || r.timestamp))}</td>
                <td class="mono">${escapeHtml(r.task_id || "—")}</td>
                <td><span class="status-text ${statusClass(r.status)}">${escapeHtml(r.status || "—")}</span></td>
                <td class="right">${escapeHtml(r.exit_code ?? "—")}</td>
                <td class="right">${escapeHtml(r.duration_ms != null ? `${r.duration_ms} ms` : "—")}</td>
                <td>${escapeHtml(r.summary || r.skipped_reason || "")}</td>
              </tr>`
            )
            .join("") || `<tr><td colspan="6" class="empty-cell">Aucune exécution planifiée correspondante.</td></tr>`;
      }
      const notifsBody = document.getElementById("maintenance-notifs-body");
      if (notifsBody) {
        notifsBody.innerHTML =
          (data.notifications || [])
            .map(
              (n) => `<tr>
                <td class="mono">${escapeHtml(formatDate(n.timestamp || n.created_at))}</td>
                <td><span class="status-text ${statusClass(n.severity)}">${escapeHtml(n.severity || "INFO")}</span></td>
                <td class="mono">${escapeHtml(n.trigger || n.task_id || "—")}</td>
                <td>${escapeHtml(n.message || n.title || "")}</td>
              </tr>`
            )
            .join("") || `<tr><td colspan="4" class="empty-cell">Aucune notification locale enregistrée.</td></tr>`;
      }
    } catch {
      // Toast déjà affiché
    }
  }

  function triggerBlobDownload(content, filename, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function exportServerReport(fmt) {
    const meta = document.getElementById("export-meta");
    try {
      const data = await apiFetch(`/api/reports/export?format=${encodeURIComponent(fmt)}`);
      const body =
        fmt === "html"
          ? String(data.content || "")
          : JSON.stringify(data.content || {}, null, 2);
      triggerBlobDownload(
        body,
        data.filename || `deb-slim-rapport.${fmt}`,
        data.content_type || (fmt === "html" ? "text/html; charset=utf-8" : "application/json")
      );
      if (meta) meta.textContent = `Rapport ${fmt.toUpperCase()} généré le ${formatDate(data.generated_at)} (expurgé).`;
      showToast(`Rapport ${fmt.toUpperCase()} téléchargé.`, "success");
    } catch {
      // Toast déjà affiché
    }
  }

  function exportLocalJson() {
    const payload = {
      exported_at: new Date().toISOString(),
      source: "deb-slim-dashboard-2.0",
      overview: state.overviewData,
      manual_history: state.manualHistory,
      maintenance_history: state.maintenanceHistory,
    };
    triggerBlobDownload(
      JSON.stringify(payload, null, 2),
      `deb-slim-synthese-${new Date().toISOString().slice(0, 10)}.json`,
      "application/json"
    );
    showToast("Synthèse JSON exportée localement.", "success");
  }

  /* 9. Configuration */
  function updateYamlLineCount() {
    const editor = document.getElementById("yaml-editor");
    const linesEl = document.getElementById("yaml-lines");
    if (!editor || !linesEl) return;
    const count = editor.value ? editor.value.split("\n").length : 0;
    linesEl.textContent = `${count} ligne(s)`;
  }

  async function loadRawYaml() {
    try {
      const data = await apiFetch("/api/rules/raw");
      document.getElementById("yaml-editor").value = data.content || "";
      document.getElementById("yaml-path").textContent = data.rules_path || "";
      document.getElementById("yaml-sha").textContent = `sha256: ${(data.sha256 || "").slice(0, 16)}…`;
      updateYamlLineCount();
    } catch {
      // Toast déjà affiché
    }
  }

  async function loadAdminSettings() {
    try {
      const data = await apiFetch("/api/admin/settings");
      const s = data.settings || {};
      const prof = document.getElementById("cfg-profile");
      const days = document.getElementById("cfg-retention-days");
      const keep = document.getElementById("cfg-min-keep");
      const quota = document.getElementById("cfg-max-total-mb");
      const diag = document.getElementById("cfg-diag-limit");
      const status = document.getElementById("cfg-settings-status");
      if (prof && s.cleaning_profile) prof.value = s.cleaning_profile;
      if (days) days.value = s.retention_days ?? 30;
      if (keep) keep.value = s.min_keep_healthy ?? 2;
      if (quota) quota.value = s.max_total_mb ?? "";
      if (diag) diag.value = s.diagnostics_history_limit ?? 200;
      if (status) {
        status.textContent = s.updated_at
          ? `Dernière mise à jour : ${formatDate(s.updated_at)}`
          : "Valeurs par défaut actives";
      }
    } catch {
      // Toast déjà affiché
    }
  }

  async function saveAdminSettings(ev) {
    ev.preventDefault();
    const prof = document.getElementById("cfg-profile").value;
    const days = parseInt(document.getElementById("cfg-retention-days").value, 10);
    const keep = parseInt(document.getElementById("cfg-min-keep").value, 10);
    const quotaRaw = document.getElementById("cfg-max-total-mb").value.trim();
    const diag = parseInt(document.getElementById("cfg-diag-limit").value, 10);
    const payload = {
      cleaning_profile: prof,
      retention_days: days,
      min_keep_healthy: keep,
      diagnostics_history_limit: diag,
    };
    if (quotaRaw) payload.max_total_mb = parseInt(quotaRaw, 10);
    setButtonLoading("btn-save-settings", true);
    try {
      const data = await apiFetch("/api/admin/settings", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      const status = document.getElementById("cfg-settings-status");
      if (status && data.settings) {
        status.textContent = `Enregistré le ${formatDate(data.settings.updated_at)}`;
      }
      showToast("Paramètres d'administration enregistrés.", "success");
    } catch {
      // Toast déjà affiché
    } finally {
      setButtonLoading("btn-save-settings", false);
    }
  }

  async function loadAdminServices() {
    try {
      const data = await apiFetch("/api/admin/services");
      const svcBody = document.getElementById("admin-services-body");
      if (svcBody) {
        svcBody.innerHTML =
          (data.services || [])
            .map((s) => {
              const cls =
                s.active_state === "active"
                  ? "status-safe"
                  : s.active_state === "failed"
                  ? "status-danger"
                  : "status-muted";
              return `<tr>
                <td class="mono">${escapeHtml(s.unit)}</td>
                <td><span class="status-text ${cls}">${escapeHtml(s.active_state)}</span></td>
                <td class="mono">${escapeHtml(s.enabled_state)}</td>
              </tr>`;
            })
            .join("") || `<tr><td colspan="3" class="empty-cell">Aucun service détecté.</td></tr>`;
      }
      const permBody = document.getElementById("admin-permissions-body");
      if (permBody) {
        permBody.innerHTML =
          (data.permissions || [])
            .map(
              (p) => `<tr>
                <td>${escapeHtml(p.action)}</td>
                <td class="meta-line">${escapeHtml(p.required_role)}</td>
              </tr>`
            )
            .join("") || `<tr><td colspan="2" class="empty-cell">Aucune matrice disponible.</td></tr>`;
      }
    } catch {
      // Toast déjà affiché
    }
  }

  /* Event bindings */
  document.querySelectorAll(".nav button[data-tab]").forEach((b) =>
    b.addEventListener("click", () => switchTab(b.dataset.tab))
  );
  document.querySelectorAll("[data-storage-subtab]").forEach((b) =>
    b.addEventListener("click", () => switchStorageSubtab(b.dataset.storageSubtab))
  );
  document.querySelectorAll("[data-history-subtab]").forEach((b) =>
    b.addEventListener("click", () => switchHistorySubtab(b.dataset.historySubtab))
  );
  document.querySelectorAll("[data-diag-status]").forEach((b) =>
    b.addEventListener("click", () => {
      state.diagStatusFilter = b.dataset.diagStatus;
      document.querySelectorAll("[data-diag-status]").forEach((x) =>
        x.classList.toggle("active", x === b)
      );
      renderDiagnostics();
    })
  );

  document.getElementById("btn-nav-toggle").addEventListener("click", () => setMobileNav(true));
  document.getElementById("btn-nav-close").addEventListener("click", () => setMobileNav(false));
  document.getElementById("nav-backdrop").addEventListener("click", () => setMobileNav(false));

  document.getElementById("auth-form").addEventListener("submit", handleLogin);
  document.getElementById("btn-logout").addEventListener("click", handleLogout);
  document.getElementById("btn-refresh-current").addEventListener("click", refreshCurrentTab);
  document.getElementById("btn-quick-dryrun").addEventListener("click", () => runApply(true));
  document.getElementById("btn-diag-run").addEventListener("click", () => loadDiagnostics(true));
  document.getElementById("btn-diag-history").addEventListener("click", loadDiagnosticsHistory);
  document.getElementById("btn-scan").addEventListener("click", runScan);
  document.getElementById("btn-run-dryrun").addEventListener("click", () => runApply(true));
  document.getElementById("btn-apply-real").addEventListener("click", openApplyModal);
  document.getElementById("btn-modal-cancel").addEventListener("click", closeApplyModal);
  document.getElementById("apply-confirm-check").addEventListener("change", (ev) => {
    document.getElementById("btn-modal-confirm").disabled = !ev.target.checked;
  });
  document.getElementById("btn-modal-confirm").addEventListener("click", () => {
    closeApplyModal();
    runApply(false);
  });

  document.getElementById("btn-restore-cancel").addEventListener("click", closeRestoreModal);
  document.getElementById("restore-confirm-check").addEventListener("change", (ev) => {
    document.getElementById("btn-restore-confirm").disabled = !ev.target.checked;
  });
  document.getElementById("btn-restore-confirm").addEventListener("click", confirmRestoreExecute);

  document.getElementById("btn-select-safe").addEventListener("click", () => {
    state.selected = new Set(state.rules.filter((r) => r.risk === "SÛR").map((r) => r.id));
    invalidateApplyToken();
    renderRules();
    showToast(`${state.selected.size} règle(s) SÛR cochée(s)`, "info");
  });
  document.getElementById("btn-clear-rules").addEventListener("click", () => {
    state.selected.clear();
    invalidateApplyToken();
    renderRules();
  });
  document.getElementById("rules-search").addEventListener("input", (ev) => {
    state.searchQuery = ev.target.value;
    renderRules();
  });
  document.getElementById("security-filter").addEventListener("input", (ev) => {
    state.securityFilter = ev.target.value;
    renderSecurityLists();
  });

  document.getElementById("btn-refresh-packages").addEventListener("click", loadPackagesView);
  document.getElementById("btn-reload-yaml").addEventListener("click", loadRawYaml);
  document.getElementById("btn-refresh-snapshots").addEventListener("click", () => {
    loadSnapshots();
    loadNativeProviders();
  });
  document.getElementById("btn-compare-snapshots").addEventListener("click", compareSelectedSnapshots);
  document.getElementById("btn-hist-filter").addEventListener("click", loadHistory);
  document.getElementById("btn-mhist-filter").addEventListener("click", loadMaintenanceHistory);
  document.getElementById("btn-export-report-json").addEventListener("click", () => exportServerReport("json"));
  document.getElementById("btn-export-report-html").addEventListener("click", () => exportServerReport("html"));
  document.getElementById("btn-export-json").addEventListener("click", exportLocalJson);
  document.getElementById("admin-settings-form").addEventListener("submit", saveAdminSettings);

  window.addEventListener("hashchange", () => {
    const r = resolveRoute(window.location.hash);
    if (r.tab !== state.activeTab) switchTab(r.tab, { skipHash: true });
    if (r.sub) switchStorageSubtab(r.sub);
  });

  document.addEventListener("keydown", (ev) => {
    if (ev.key !== "Escape") return;
    if (!document.getElementById("apply-modal").classList.contains("hidden")) {
      closeApplyModal();
    } else if (!document.getElementById("restore-modal").classList.contains("hidden")) {
      closeRestoreModal();
    } else {
      setMobileNav(false);
    }
  });

  checkAuthStatus();
})();
