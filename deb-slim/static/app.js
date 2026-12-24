(function () {
  const CSRF_HEADER = { "X-Requested-With": "deb-slim" };

  const state = {
    rules: [],
    selected: new Set(),
    searchQuery: "",
    scanStack: [],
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
    setTimeout(() => toast.remove(), 4200);
  }

  function setButtonLoading(btnId, loading) {
    const btn = document.getElementById(btnId);
    if (!btn) return;
    btn.disabled = loading;
    const spinner = btn.querySelector(".spinner");
    if (spinner) spinner.classList.toggle("hidden", !loading);
  }

  async function apiFetch(url, options = {}) {
    const headers = { ...(options.headers || {}) };
    if (options.method && options.method.toUpperCase() !== "GET") {
      Object.assign(headers, CSRF_HEADER);
      if (options.body && !headers["Content-Type"]) {
        headers["Content-Type"] = "application/json";
      }
    }
    const res = await fetch(url, { ...options, headers });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = {};
    }
    if (!res.ok) {
      const detail = data?.detail || `Erreur HTTP ${res.status}`;
      showToast(detail, "error");
      throw new Error(detail);
    }
    return data;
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
    if (applyBtn) applyBtn.disabled = state.selected.size === 0;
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
    if (tab === "history") loadHistory();
    if (tab === "snapshots") loadSnapshots();
    if (tab === "config" && !document.getElementById("yaml-editor").value) loadRawYaml();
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
        updateSelectedCounter();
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
      document.getElementById("scan-meta").textContent =
        `Moteur : ${data.engine} · Racine : ${data.root}`;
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

  async function runApply(dryRun) {
    setButtonLoading("btn-run-dryrun", true);
    try {
      const report = await apiFetch("/api/apply", {
        method: "POST",
        body: JSON.stringify({ selected_ids: Array.from(state.selected), dry_run: dryRun }),
      });
      switchTab("dryrun");
      document.getElementById("dryrun-summary").innerHTML = `
        <div class="metric-card"><div class="metric-label">Mode</div><div class="metric-value">${escapeHtml(report.mode)}</div></div>
        <div class="metric-card"><div class="metric-label">Traités</div><div class="metric-value">${escapeHtml(report.removed_count)}</div></div>
        <div class="metric-card"><div class="metric-label">Ignorés / Protégés</div><div class="metric-value">${escapeHtml(report.skipped_count)}</div></div>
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
        .join("");
      showToast(
        dryRun
          ? `Dry-run terminé (${report.reclaimed_human})`
          : `Application terminée (${report.reclaimed_human})`,
        dryRun ? "info" : "success"
      );
      if (!dryRun) loadDashboard();
    } catch {
      // Toast déjà affiché
    } finally {
      setButtonLoading("btn-run-dryrun", false);
    }
  }

  function openApplyModal() {
    if (state.selected.size === 0) {
      showToast("Cochez au moins une règle avant d'appliquer.", "warning");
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

  async function saveRawYaml() {
    const content = document.getElementById("yaml-editor").value;
    setButtonLoading("btn-save-yaml", true);
    try {
      const data = await apiFetch("/api/rules/raw", {
        method: "POST",
        body: JSON.stringify({ content }),
      });
      document.getElementById("yaml-sha").textContent = `sha256: ${(data.sha256 || "").slice(0, 16)}…`;
      showToast("rules.yaml validé et sauvegardé", "success");
      await loadRules();
    } catch {
      // Toast d'erreur déjà affiché
    } finally {
      setButtonLoading("btn-save-yaml", false);
    }
  }

  async function loadMetaPackages() {
    try {
      const data = await apiFetch("/api/meta-packages");
      const banner = document.getElementById("meta-warning-banner");
      if (!banner) return;

      if (data.installed && data.installed.length > 0 && data.has_gnome_meta) {
        const versions = data.installed_with_versions || [];
        const versionStr = versions.map(v => `${v.name} (v${v.version})`).join(", ");
        const blockedCount = (data.blocked_rules || []).length;
        const gnomeMinimalEnabled = data.gnome_minimal_enabled;

        if (!gnomeMinimalEnabled) {
          banner.innerHTML = `
            <strong>⚠️ Méta-paquet détecté : ${escapeHtml(versionStr)}</strong><br>
            Les règles apt qui ciblent ses dépendances (${blockedCount} règle(s)) sont
            <strong>BLOQUÉES</strong> par défaut pour protéger GNOME.<br>
            Activez le mode <strong>« GNOME minimal »</strong> dans la configuration
            pour les débloquer (nécessite un redémarrage).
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
      // Ignorer les erreurs de chargement du banner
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
          <div class="metric-card"><div class="metric-value">${snapshots.length}</div><div class="metric-label">Snapshot(s)</div></div>
          <div class="metric-card"><div class="metric-value" style="font-size:0.9rem;">${data.latest || "—"}</div><div class="metric-label">Plus récent</div></div>
        `;
      }

      if (snapshots.length === 0) {
        tbody.innerHTML = `<tr><td colspan="6" style="text-align:center; color:#6b7280; padding: 24px;">
         Aucun snapshot disponible. Les snapshots sont créés automatiquement avant chaque application réelle.
        </td></tr>`;
        return;
      }

      tbody.innerHTML = snapshots.map(s => {
        const badgeEmoji = { recent: "🟢", old: "🟡", expired: "🔴" }[s.badge] || "⚪";
        const badgeLabel = { recent: "Récent", old: "Ancien", expired: "Expiré" }[s.badge] || s.badge;
        const rulesStr = (s.rules_applied || []).join(", ") || "—";
        const canRestore = s.badge !== "expired" && s.packages_file;
        return `
          <tr>
            <td class="mono">${escapeHtml(s.timestamp)}</td>
            <td>${escapeHtml(s.deb_slim_version)}</td>
            <td class="right">${s.age_days}j</td>
            <td><span class="protection-badge">${badgeEmoji} ${badgeLabel}</span></td>
            <td>${escapeHtml(rulesStr)}</td>
            <td>
              ${canRestore ? `<button class="btn-secondary btn-restore" data-timestamp="${escapeHtml(s.timestamp)}" data-dry-run="true">Dry-run</button>
              <button class="btn-danger btn-restore" data-timestamp="${escapeHtml(s.timestamp)}" data-dry-run="false">Restaurer</button>` : "<span style='color:#9ca3af'>—</span>"}
            </td>
          </tr>
        `;
      }).join("");

      // Bind restore buttons
      tbody.querySelectorAll(".btn-restore").forEach(btn => {
        btn.addEventListener("click", () => {
          const timestamp = btn.dataset.timestamp;
          const dryRun = btn.dataset.dryRun === "true";
          restoreSnapshot(timestamp, dryRun);
        });
      });
    } catch {
      // Toast déjà affiché
    }
  }

  async function restoreSnapshot(timestamp, dryRun) {
    const action = dryRun ? "simulation" : "RESTAURATION RÉELLE";
    if (!dryRun) {
      const confirmed = confirm(
        `⚠️ CONFIRMATION\n\nVous allez RÉINSTALLER les paquets manquants depuis le snapshot ${timestamp}.\n\nCette action modifiera le système. Continuer ?`
      );
      if (!confirmed) return;
    }

    showToast(`Lancement de ${action} pour ${timestamp}…`, "info");
    try {
      const data = await apiFetch("/api/restore", {
        method: "POST",
        body: JSON.stringify({ snapshot: timestamp, dry_run: dryRun }),
      });

      if (data.status === "DRY_RUN_OK") {
        showToast(`Simulation OK : ${data.count} paquet(s) seraient réinstallés`, "success");
        alert(`Simulation de restauration\n\n${data.reason}\n\nPaquets à réinstaller (${data.count}) :\n${(data.packages || []).slice(0, 30).join("\n")}${(data.packages || []).length > 30 ? "\n... et " + (data.packages.length - 30) + " autres" : ""}`);
      } else if (data.status === "RESTORED") {
        showToast(`Restauration terminée : ${data.count} paquet(s) réinstallé(s)`, "success");
      } else if (data.status === "BLOCKED") {
        showToast(`BLOQUÉ : ${data.reason}`, "error");
      } else {
        showToast(`Erreur : ${data.reason || data.status}`, "error");
      }
    } catch {
      // Toast d'erreur déjà affiché
    }
  }

  // Navigation & bindings
  document.querySelectorAll(".nav button").forEach((b) =>
    b.addEventListener("click", () => switchTab(b.dataset.tab))
  );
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

  document.getElementById("btn-select-safe").addEventListener("click", () => {
    state.selected = new Set(state.rules.filter((r) => r.risk === "SÛR").map((r) => r.id));
    renderRules();
    showToast(`${state.selected.size} règle(s) SÛR cochée(s)`, "info");
  });
  document.getElementById("btn-clear-rules").addEventListener("click", () => {
    state.selected.clear();
    renderRules();
  });
  document.getElementById("rules-search").addEventListener("input", (ev) => {
    state.searchQuery = ev.target.value;
    renderRules();
  });

  document.getElementById("yaml-editor").addEventListener("input", updateYamlLineCount);
  document.getElementById("btn-reload-yaml").addEventListener("click", loadRawYaml);
  document.getElementById("btn-save-yaml").addEventListener("click", saveRawYaml);
  document.getElementById("btn-refresh-snapshots").addEventListener("click", loadSnapshots);

  loadDashboard();
  loadRules();
  loadMetaPackages();
  loadSnapshots();
})();
