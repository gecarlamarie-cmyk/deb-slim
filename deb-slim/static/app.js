(function () {
  const state = {
    rules: [],
    selected: new Set(),
    searchQuery: "",
    scanStack: [],
    csrfToken: null,
    authenticated: false,
    applyPlanToken: null,
    applyPlanKey: "",
    restorePlanToken: null,
    restoreSnapshotTs: null,
  };

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(message, type = "info") {
    const container = document.getElementById("toast-container");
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
      if (!options.silentError) {
        showToast(detail, "error");
      }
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
      if (job.status !== "RUNNING") {
        return job;
      }
      await new Promise((resolve) => setTimeout(resolve, 600));
    }
    throw new Error("Délai dépassé en attente du job privilégié.");
  }

  function fmtBytes(bytes) {
    let v = Math.max(0, Number(bytes) || 0);
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let i = 0;
    while (v >= 1024 && i < units.length - 1) {
      v /= 1024;
      i += 1;
    }
    return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${units[i]}`;
  }

  function updateSelectedCounter() {
    document.getElementById("selected-counter").textContent =
      `${state.selected.size} règle(s) cochée(s)`;
    const applyBtn = document.getElementById("btn-apply-real");
    const hasFreshToken =
      Boolean(state.applyPlanToken) &&
      state.selected.size > 0 &&
      state.applyPlanKey === selectionKey();
    if (applyBtn) applyBtn.disabled = !hasFreshToken;
  }

  function switchTab(tab) {
    document.querySelectorAll(".nav button").forEach((b) =>
      b.classList.toggle("active", b.dataset.tab === tab)
    );
    document.querySelectorAll(".panel").forEach((p) =>
      p.classList.toggle("active", p.id === `tab-${tab}`)
    );
    const labels = {
      dashboard: "Dashboard",
      scan: "Scan disque",
      rules: "Règles",
      dryrun: "Rapport dry-run",
      snapshots: "Snapshots",
      history: "Historique",
      config: "Configuration",
    };
    document.getElementById("breadcrumb").textContent = `deb-slim / ${labels[tab] || tab}`;
    if (!state.authenticated) return;
    if (tab === "history") loadHistory();
    if (tab === "snapshots") loadSnapshots();
    if (tab === "config" && !document.getElementById("yaml-editor").value) loadRawYaml();
  }

  async function loadAllData() {
    await Promise.all([
      loadDashboard(),
      loadRules(),
      loadMetaPackages(),
      loadSnapshots(),
    ]);
  }

  async function checkAuthStatus() {
    try {
      const data = await apiFetch("/api/auth/status", { silentError: true });
      if (data.authenticated && data.csrf_token) {
        state.csrfToken = data.csrf_token;
        setAuthenticatedUI(true);
        await loadAllData();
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
      await loadAllData();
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
      // Déconnexion locale immédiate même si le serveur renvoie 401
    }
    setAuthenticatedUI(false);
    showToast("Session fermée", "info");
  }

  async function loadDashboard() {
    try {
      const data = await apiFetch("/api/dashboard");
      const d = data.disk;
      document.getElementById("disk-summary").innerHTML = `
        <div class="metric-card"><div class="metric-label">Total (/)</div><div class="metric-value">${escapeHtml(d.total_human)}</div></div>
        <div class="metric-card"><div class="metric-label">Utilisé</div><div class="metric-value">${escapeHtml(d.used_human)}</div></div>
        <div class="metric-card"><div class="metric-label">Libre</div><div class="metric-value">${escapeHtml(d.free_human)}</div></div>
        <div class="metric-card"><div class="metric-label">Occupation</div><div class="metric-value">${escapeHtml(d.used_percent)}%</div></div>
      `;
      const body = document.getElementById("top-home-body");
      body.innerHTML =
        (data.top_home || [])
          .map((item) => {
            const status = item.protection_status || "NEUTRE";
            const details =
              {
                PROTÉGÉ: {
                  className: "protection-protected",
                  icon: "🔒",
                  action: "Ne jamais supprimer : ce dossier peut contenir des secrets et des données personnelles sensibles.",
                },
                NETTOYABLE: {
                  className: "protection-cleanable",
                  icon: "🧹",
                  action: "Pour le nettoyer, choisissez la règle dans l'onglet Règles puis vérifiez le rapport dry-run avant toute exécution.",
                },
                NEUTRE: {
                  className: "protection-neutral",
                  icon: "⚪",
                  action: "Analysez d'abord ce dossier dans l'onglet Scan disque; ne le supprimez pas à l'aveugle.",
                },
              }[status] || {
                className: "protection-neutral",
                icon: "⚪",
                action: "Analysez d'abord ce dossier dans l'onglet Scan disque; ne le supprimez pas à l'aveugle.",
              };
            const reason =
              item.protection_reason || "Aucune règle de protection ou de nettoyage ne correspond à ce dossier.";
            const tooltip = `${reason} ${details.action}`;
            const sizeClass =
              status === "NETTOYABLE" && reason.startsWith("Contient une cible")
                ? "status-size-neutral"
                : status === "NETTOYABLE"
                ? "status-size-cleanable"
                : status === "PROTÉGÉ"
                ? "status-size-protected"
                : "status-size-neutral";
            return `<tr>
              <td class="mono">${escapeHtml(item.path)}</td>
              <td>${escapeHtml(item.user)}</td>
              <td class="right">${escapeHtml(item.item_count)}</td>
              <td class="right ${sizeClass}">${escapeHtml(fmtBytes(item.size_bytes))}</td>
              <td><span class="protection-badge ${details.className}" title="${escapeHtml(tooltip)}" aria-label="${escapeHtml(`${status}. ${tooltip}`)}"><span aria-hidden="true">${escapeHtml(details.icon)}</span> ${escapeHtml(status)}</span></td>
            </tr>`;
          })
          .join("") || `<tr><td colspan="5" class="meta-line">Aucun dossier /home/* détecté.</td></tr>`;
      const totals = data.home_totals || {};
      const totalBytes =
        Number(totals.total_bytes) ||
        (data.top_home || []).reduce((sum, item) => sum + (Number(item.size_bytes) || 0), 0);
      const cleanableBytes = Number(totals.cleanable_bytes) || 0;
      const protectedBytes = Number(totals.protected_bytes) || 0;
      const neutralBytes =
        Number(totals.neutral_bytes) || Math.max(0, totalBytes - cleanableBytes - protectedBytes);
      document.getElementById("home-summary").textContent =
        data.home_summary || "Volumes calculés pour les dossiers du Top 10 uniquement.";
      document.getElementById("home-summary-cards").innerHTML = `
        <div class="metric-card summary-cleanable"><div class="metric-label">Récupérable selon les règles</div><div class="metric-value">${escapeHtml(fmtBytes(cleanableBytes))}</div></div>
        <div class="metric-card summary-protected"><div class="metric-label">Protégé</div><div class="metric-value">${escapeHtml(fmtBytes(protectedBytes))}</div></div>
        <div class="metric-card summary-neutral"><div class="metric-label">À analyser</div><div class="metric-value">${escapeHtml(fmtBytes(neutralBytes))}</div></div>
        <div class="metric-card"><div class="metric-label">Total du Top 10</div><div class="metric-value">${escapeHtml(fmtBytes(totalBytes))}</div></div>
      `;
    } catch {
      // Toast déjà affiché
    }
  }

  async function loadRules() {
    try {
      const data = await apiFetch("/api/rules");
      state.rules = data.rules || [];
      if (data.rules_sha256) {
        document.getElementById("sidebar-rules-sha").textContent =
          `sha256: ${data.rules_sha256.slice(0, 16)}…`;
      }
      if (data.rules_path) {
        document.getElementById("sidebar-rules-path").textContent = data.rules_path;
      }
      renderRules();
    } catch {
      // Toast déjà affiché
    }
  }

  function renderRules() {
    const container = document.getElementById("rules-container");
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
      container.innerHTML = `<p class="meta-line">Aucune règle ne correspond à la recherche.</p>`;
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
            const titleText = escapeHtml(r.description + (r.blocked_reason ? ` — ${r.blocked_reason}` : ""));
            return `<label class="rule-row" title="${titleText}">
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
      .map((n, idx) => `<button data-idx="${idx}">${escapeHtml(n.name || n.path)}</button>`)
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
          (c, idx) => `<tr data-child-idx="${idx}" style="cursor:${c.is_dir ? "pointer" : "default"}">
            <td class="mono">${c.is_dir ? "[DIR] " : ""}${escapeHtml(c.name)}</td>
            <td class="right">${escapeHtml(c.item_count)}</td>
            <td class="right">${escapeHtml(fmtBytes(c.size_bytes))}</td>
          </tr>`
        )
        .join("") || `<tr><td colspan="3" class="meta-line">Dossier vide.</td></tr>`;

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
    document.getElementById("dryrun-body").innerHTML = (report.items || [])
      .map(
        (it) => `<tr>
          <td>${escapeHtml(it.decision)}</td>
          <td class="mono">${escapeHtml(it.target)}</td>
          <td>${escapeHtml(it.status)}</td>
          <td class="right">${escapeHtml(it.size_human)}</td>
        </tr>`
      )
      .join("") || (report.error ? `<tr><td colspan="4" class="risk-blocked">${escapeHtml(report.error)}</td></tr>` : "");
    if (hasErrors) {
      showToast(
        report.error || `Exécution terminée avec ${report.error_count || 1} erreur(s)`,
        "error"
      );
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
      showToast("Cochez au moins une règle avant de lancer une simulation.", "warning");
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
        switchTab("dryrun");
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
        switchTab("dryrun");
        if (finished.report) {
          renderReport(finished.report, false);
        } else if (finished.error) {
          showToast(finished.error.message || "Échec de l'exécution.", "error");
        }
        loadDashboard();
        loadSnapshots();
      }
    } catch {
      // Toast déjà affiché
    } finally {
      setButtonLoading("btn-run-dryrun", false);
      updateSelectedCounter();
    }
  }

  function openApplyModal() {
    if (!state.applyPlanToken || state.applyPlanKey !== selectionKey()) {
      showToast("Relancez un dry-run correspondant à votre sélection avant d'appliquer.", "warning");
      return;
    }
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
  }

  function closeApplyModal() {
    document.getElementById("apply-modal").classList.add("hidden");
  }

  function openRestoreModal(data, timestamp) {
    state.restorePlanToken = data.plan_token || null;
    state.restoreSnapshotTs = timestamp;
    document.getElementById("restore-modal-reason").textContent =
      data.reason || `${data.count || 0} paquet(s) seraient réinstallés depuis ${timestamp}.`;
    const pkgs = (data.packages || []).slice(0, 30);
    const extra = (data.packages || []).length > 30
      ? `<div class="meta-line">… et ${(data.packages || []).length - 30} autre(s)</div>`
      : "";
    document.getElementById("restore-modal-list").innerHTML =
      pkgs.map((p) => `<div>• ${escapeHtml(p)}</div>`).join("") + extra;
    const chk = document.getElementById("restore-confirm-check");
    const btn = document.getElementById("btn-restore-confirm");
    chk.checked = false;
    btn.disabled = true;
    document.getElementById("restore-modal").classList.remove("hidden");
  }

  function closeRestoreModal() {
    document.getElementById("restore-modal").classList.add("hidden");
    state.restorePlanToken = null;
    state.restoreSnapshotTs = null;
  }

  async function loadHistory() {
    try {
      const data = await apiFetch("/api/history");
      document.getElementById("history-body").innerHTML =
        (data.entries || [])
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
          .join("") || `<tr><td colspan="6" class="meta-line">Aucune exécution enregistrée.</td></tr>`;
    } catch {
      // Toast déjà affiché
    }
  }

  function updateYamlLineCount() {
    const val = document.getElementById("yaml-editor").value;
    const count = val ? val.split("\n").length : 0;
    document.getElementById("yaml-lines").textContent = `${count} ligne(s)`;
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

  async function loadMetaPackages() {
    try {
      const data = await apiFetch("/api/meta-packages");
      const banner = document.getElementById("meta-warning-banner");
      if (!banner) return;

      if (data.installed && data.installed.length > 0 && data.has_gnome_meta) {
        const versions = data.installed_with_versions || [];
        const versionStr = versions.map((v) => `${v.name} (v${v.version})`).join(", ");
        const blockedCount = (data.blocked_rules || []).length;
        const gnomeMinimalEnabled = data.gnome_minimal_enabled;

        if (!gnomeMinimalEnabled) {
          banner.innerHTML = `
            <strong>⚠️ Méta-paquet détecté : ${escapeHtml(versionStr)}</strong><br>
            Les règles apt qui ciblent ses dépendances (${escapeHtml(blockedCount)} règle(s)) sont
            <strong>BLOQUÉES</strong> par défaut pour protéger GNOME.<br>
            Activez le mode <strong>« GNOME minimal »</strong> via <code>sudo</code> dans
            <code>/etc/deb-slim/rules.yaml</code> pour les débloquer (redémarrage requis).
          `;
          banner.classList.remove("hidden");
        } else {
          banner.innerHTML = `
            <strong>ℹ️ Mode GNOME minimal ACTIVÉ</strong><br>
            Méta-paquets détectés : ${escapeHtml(versionStr)}<br>
            Les règles apt dépendantes sont débloquées. ⚠️ Redémarrage requis après application.
          `;
          banner.style.background = "#fef3c7";
          banner.style.borderColor = "#d97706";
          banner.style.color = "#92400e";
          banner.classList.remove("hidden");
        }
      } else {
        banner.classList.add("hidden");
      }
    } catch {
      // Ignorer
    }
  }

  async function loadSnapshots() {
    try {
      const data = await apiFetch("/api/snapshots");
      const tbody = document.getElementById("snapshots-body");
      const summary = document.getElementById("snapshots-summary");
      if (!tbody) return;

      const snapshots = data.snapshots || [];
      if (summary) {
        summary.innerHTML = `
          <div class="metric-card"><div class="metric-value">${escapeHtml(snapshots.length)}</div><div class="metric-label">Snapshot(s)</div></div>
          <div class="metric-card"><div class="metric-value" style="font-size:0.9rem;">${escapeHtml(data.latest || "—")}</div><div class="metric-label">Plus récent</div></div>
        `;
      }

      if (snapshots.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#6b7280; padding: 24px;">
         Aucun snapshot disponible. Les snapshots sont créés automatiquement avant chaque application réelle.
        </td></tr>`;
        return;
      }

      tbody.innerHTML = snapshots.map((s) => {
        const badgeEmoji = { recent: "🟢", old: "🟡", expired: "🔴" }[s.badge] || "⚪";
        const badgeLabel = { recent: "Récent", old: "Ancien", expired: "Expiré" }[s.badge] || s.badge;
        const rulesStr = (s.rules_applied || []).join(", ") || "—";
        const canRestore = s.badge !== "expired" && s.packages_file;
        return `
          <tr>
            <td class="mono">${escapeHtml(s.timestamp)}</td>
            <td>${escapeHtml(s.deb_slim_version)}</td>
            <td class="right">${escapeHtml(s.age_days)}j</td>
            <td><span class="protection-badge">${escapeHtml(badgeEmoji)} ${escapeHtml(badgeLabel)}</span></td>
            <td>${escapeHtml(rulesStr)}</td>
            <td>
              ${canRestore ? `<button class="btn-secondary btn-restore" data-timestamp="${escapeHtml(s.timestamp)}">Simuler &amp; restaurer</button>` : "<span style='color:#9ca3af'>—</span>"}
            </td>
          </tr>
        `;
      }).join("");

      tbody.querySelectorAll(".btn-restore").forEach((btn) => {
        btn.addEventListener("click", () => {
          simulateRestore(btn.dataset.timestamp);
        });
      });
    } catch {
      // Toast déjà affiché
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

  // Navigation & bindings
  document.querySelectorAll(".nav button").forEach((b) =>
    b.addEventListener("click", () => switchTab(b.dataset.tab))
  );
  document.getElementById("auth-form").addEventListener("submit", handleLogin);
  document.getElementById("btn-logout").addEventListener("click", handleLogout);
  document.getElementById("btn-scan").addEventListener("click", runScan);
  document.getElementById("btn-quick-dryrun").addEventListener("click", () => runApply(true));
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

  document.getElementById("btn-reload-yaml").addEventListener("click", loadRawYaml);
  document.getElementById("btn-refresh-snapshots").addEventListener("click", loadSnapshots);

  checkAuthStatus();
})();
