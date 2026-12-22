(function () {
  const state = {
    rules: [],
    selected: new Set(),
    scanStack: [],
  };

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

  function switchTab(tab) {
    document.querySelectorAll(".nav button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `tab-${tab}`));
    const labels = {
      dashboard: "Dashboard",
      scan: "Scan disque",
      rules: "Règles",
      dryrun: "Rapport dry-run",
      history: "Historique",
    };
    document.getElementById("breadcrumb").textContent = `deb-slim / ${labels[tab] || tab}`;
    if (tab === "history") loadHistory();
  }

  async function loadDashboard() {
    const res = await fetch("/api/dashboard");
    const data = await res.json();
    const d = data.disk;
    document.getElementById("disk-summary").innerHTML = `
      <div class="metric-card"><div class="metric-label">Total (/)</div><div class="metric-value">${d.total_human}</div></div>
      <div class="metric-card"><div class="metric-label">Utilisé</div><div class="metric-value">${d.used_human}</div></div>
      <div class="metric-card"><div class="metric-label">Libre</div><div class="metric-value">${d.free_human}</div></div>
      <div class="metric-card"><div class="metric-label">Occupation</div><div class="metric-value">${d.used_percent}%</div></div>
    `;
    const body = document.getElementById("top-home-body");
    body.innerHTML = (data.top_home || [])
      .map(
        (item) => `<tr>
          <td class="mono">${item.path}</td>
          <td>${item.user}</td>
          <td class="right">${item.item_count}</td>
          <td class="right">${item.size_human}</td>
        </tr>`
      )
      .join("") || `<tr><td colspan="4" class="meta-line">Aucun dossier /home/* détecté.</td></tr>`;
  }

  async function loadRules() {
    const res = await fetch("/api/rules");
    const data = await res.json();
    state.rules = data.rules || [];
    renderRules();
  }

  function renderRules() {
    const container = document.getElementById("rules-container");
    const groups = new Map();
    for (const r of state.rules) {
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
    container.innerHTML = Array.from(groups.entries())
      .map(([cat, items]) => {
        const rows = items
          .map((r) => {
            const cls = r.risk === "SÛR" ? "risk-safe" : r.risk === "ATTENTION" ? "risk-warn" : "risk-blocked";
            const disabled = r.risk === "BLOQUÉ" ? "disabled" : "";
            const checked = state.selected.has(r.id) ? "checked" : "";
            return `<label class="rule-row">
              <input type="checkbox" data-rule-id="${r.id}" ${checked} ${disabled}>
              <div>
                <div class="mono">${r.target}</div>
                <div class="meta-line">${r.description}${r.blocked_reason ? ` — ${r.blocked_reason}` : ""}</div>
              </div>
              <div class="${cls}">${r.risk}</div>
              <div class="right">${r.reclaim_estimate}</div>
            </label>`;
          })
          .join("");
        return `<div class="rule-group"><h2>${labels[cat] || cat}</h2>${rows}</div>`;
      })
      .join("");

    container.querySelectorAll("input[data-rule-id]").forEach((cb) => {
      cb.addEventListener("change", (ev) => {
        const id = ev.target.dataset.ruleId;
        if (ev.target.checked) state.selected.add(id);
        else state.selected.delete(id);
        document.getElementById("selected-counter").textContent = `${state.selected.size} règle(s) cochée(s)`;
      });
    });
    document.getElementById("selected-counter").textContent = `${state.selected.size} règle(s) cochée(s)`;
  }

  async function runScan() {
    const path = document.getElementById("scan-path").value.trim() || "/home";
    document.getElementById("scan-meta").textContent = "Scan en cours…";
    const res = await fetch("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path, max_depth: 3, prefer_ncdu: true }),
    });
    const data = await res.json();
    document.getElementById("scan-meta").textContent = `Moteur : ${data.engine} · Racine : ${data.root}`;
    state.scanStack = [data.tree];
    renderScanNode();
  }

  function renderScanNode() {
    const current = state.scanStack[state.scanStack.length - 1];
    if (!current) return;
    document.getElementById("scan-breadcrumb").innerHTML = state.scanStack
      .map((n, idx) => `<button data-idx="${idx}">${n.name || n.path}</button>`)
      .join(" / ");
    document.querySelectorAll("#scan-breadcrumb button").forEach((b) => {
      b.addEventListener("click", () => {
        state.scanStack = state.scanStack.slice(0, Number(b.dataset.idx) + 1);
        renderScanNode();
      });
    });
    const body = document.getElementById("scan-body");
    body.innerHTML = (current.children || [])
      .map(
        (c, idx) => `<tr data-child-idx="${idx}" style="cursor:${c.is_dir ? "pointer" : "default"}">
          <td class="mono">${c.is_dir ? "[DIR] " : ""}${c.name}</td>
          <td class="right">${c.item_count}</td>
          <td class="right">${fmtBytes(c.size_bytes)}</td>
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
    const res = await fetch("/api/apply", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ selected_ids: Array.from(state.selected), dry_run: dryRun }),
    });
    const report = await res.json();
    switchTab("dryrun");
    document.getElementById("dryrun-summary").innerHTML = `
      <div class="metric-card"><div class="metric-label">Mode</div><div class="metric-value">${report.mode}</div></div>
      <div class="metric-card"><div class="metric-label">Traités</div><div class="metric-value">${report.removed_count}</div></div>
      <div class="metric-card"><div class="metric-label">Ignorés / Protégés</div><div class="metric-value">${report.skipped_count}</div></div>
      <div class="metric-card"><div class="metric-label">Volume mesuré</div><div class="metric-value">${report.reclaimed_human}</div></div>
    `;
    document.getElementById("dryrun-body").innerHTML = (report.items || [])
      .map(
        (it) => `<tr>
          <td>${it.decision}</td>
          <td class="mono">${it.target}</td>
          <td>${it.status}</td>
          <td class="right">${it.size_human}</td>
        </tr>`
      )
      .join("");
  }

  async function loadHistory() {
    const res = await fetch("/api/history");
    const data = await res.json();
    document.getElementById("history-body").innerHTML = (data.entries || [])
      .map(
        (e) => `<tr>
          <td class="mono">${e.timestamp}</td>
          <td>${e.mode}</td>
          <td class="right">${e.selected_count}</td>
          <td class="right">${e.removed_count}</td>
          <td class="right">${e.skipped_count}</td>
          <td class="right">${e.reclaimed_human}</td>
        </tr>`
      )
      .join("") || `<tr><td colspan="6" class="meta-line">Aucune exécution enregistrée.</td></tr>`;
  }

  document.querySelectorAll(".nav button").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab)));
  document.getElementById("btn-scan").addEventListener("click", runScan);
  document.getElementById("btn-quick-dryrun").addEventListener("click", () => runApply(true));
  document.getElementById("btn-run-dryrun").addEventListener("click", () => runApply(true));
  document.getElementById("btn-apply-real").addEventListener("click", () => {
    if (confirm("Confirmer l'exécution réelle des règles cochées ?")) runApply(false);
  });
  document.getElementById("btn-clear-rules").addEventListener("click", () => {
    state.selected.clear();
    renderRules();
  });

  loadDashboard();
  loadRules();
})();
