/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useMemo, useState } from 'react';
import { Menu } from 'lucide-react';
import { DashboardView } from './components/DashboardView';
import { DeliverablesView } from './components/DeliverablesView';
import { DryRunView } from './components/DryRunView';
import { HistoryView } from './components/HistoryView';
import { RulesView } from './components/RulesView';
import { ScanView } from './components/ScanView';
import { Sidebar } from './components/Sidebar';
import {
  DEFAULT_RULES,
  INITIAL_HISTORY,
  REFERENCE_DISK,
  REFERENCE_TOP_HOME,
} from './data/debianProfile';
import type {
  DryRunItem,
  DryRunReport,
  HistoryEntry,
  RepoMeta,
  TabId,
} from './types/debSlim';
import { formatBytes } from './types/debSlim';

const TAB_TITLES: Record<TabId, string> = {
  dashboard: 'Dashboard',
  scan: 'Scan disque',
  rules: 'Règles',
  dryrun: 'Rapport dry-run',
  history: 'Historique',
  deliverables: 'Livrables & .deb',
};

function buildReport(
  selectedIds: Set<string>,
  mode: 'DRY-RUN' | 'APPLY'
): DryRunReport {
  let removedCount = 0;
  let skippedCount = 0;
  let keptCount = 0;
  let reclaimedBytes = 0;

  const items: DryRunItem[] = DEFAULT_RULES.map((rule) => {
    if (!selectedIds.has(rule.id)) {
      keptCount += 1;
      return {
        id: rule.id,
        category: rule.category,
        target: rule.target,
        decision: 'CONSERVÉ',
        status: 'Non cochée',
        bytes: 0,
        sizeLabel: '0 B',
        detail: rule.description,
      };
    }

    if (rule.risk === 'BLOQUÉ') {
      skippedCount += 1;
      return {
        id: rule.id,
        category: rule.category,
        target: rule.target,
        decision: 'BLOQUÉ',
        status: 'SKIPPED (protégé)',
        bytes: 0,
        sizeLabel: '0 B',
        detail: rule.blockedReason ?? 'Chemin ou paquet protégé',
      };
    }

    if (rule.aptConflictGnome) {
      skippedCount += 1;
      return {
        id: rule.id,
        category: rule.category,
        target: rule.target,
        decision: 'SKIPPED',
        status: 'SKIPPED (protège GNOME)',
        bytes: 0,
        sizeLabel: '0 B',
        detail: 'La simulation APT menace gnome-shell — règle automatiquement bloquée.',
        simulationOutput: rule.aptSimulateOutput,
      };
    }

    if (rule.action === 'desktop') {
      removedCount += 1;
      return {
        id: rule.id,
        category: rule.category,
        target: rule.target,
        decision: mode === 'APPLY' ? 'APPLIQUÉ' : 'SIMULÉ',
        status: 'Raccourci validé',
        bytes: 0,
        sizeLabel: '0 B',
        detail: rule.description,
      };
    }

    removedCount += 1;
    reclaimedBytes += rule.estimateBytes;
    return {
      id: rule.id,
      category: rule.category,
      target: rule.target,
      decision: mode === 'APPLY' ? 'SUPPRIMÉ' : 'À SUPPRIMER',
      status:
        rule.action === 'apt'
          ? rule.replaceWith
            ? `Simulé OK (remplacé par ${rule.replaceWith})`
            : 'Simulé OK (sans impact GNOME)'
          : rule.matchedCount !== undefined
          ? `${rule.matchedCount} élément(s)`
          : 'Post-traitement',
      bytes: rule.estimateBytes,
      sizeLabel: rule.estimateLabel,
      detail: rule.description,
      simulationOutput: rule.aptSimulateOutput,
    };
  });

  return {
    mode,
    timestamp: new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC',
    selectedCount: selectedIds.size,
    removedCount,
    skippedCount,
    keptCount,
    reclaimedBytes,
    items,
  };
}

export default function App() {
  const [activeTab, setActiveTab] = useState<TabId>('dashboard');
  const [mobileOpen, setMobileOpen] = useState(false);
  // Politique conservatrice : AUCUNE règle cochée au premier lancement
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [history, setHistory] = useState<HistoryEntry[]>(INITIAL_HISTORY);
  const [reclaimedAppliedBytes, setReclaimedAppliedBytes] = useState(0);
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmChecked, setConfirmChecked] = useState(false);
  const [toast, setToast] = useState<{ message: string; type: 'info' | 'success' | 'error' } | null>(null);
  const [meta, setMeta] = useState<RepoMeta | null>(null);
  const [lastReport, setLastReport] = useState<DryRunReport>(() =>
    buildReport(new Set(), 'DRY-RUN')
  );

  const pushToast = (message: string, type: 'info' | 'success' | 'error' = 'info') => {
    setToast({ message, type });
    setTimeout(() => {
      setToast((prev) => (prev?.message === message ? null : prev));
    }, 3600);
  };

  useEffect(() => {
    fetch('/api/meta')
      .then((r) => r.json())
      .then((data: RepoMeta) => setMeta(data))
      .catch(() => {});
  }, []);

  const handleToggleRule = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleSelectSafe = () => {
    const safeIds = DEFAULT_RULES.filter((r) => r.risk === 'SÛR').map((r) => r.id);
    setSelectedIds(new Set(safeIds));
  };

  const handleClearAll = () => {
    setSelectedIds(new Set());
  };

  const runSimulation = (mode: 'DRY-RUN' | 'APPLY') => {
    const report = buildReport(selectedIds, mode);
    setLastReport(report);
    if (mode === 'APPLY') {
      setReclaimedAppliedBytes((prev) => prev + report.reclaimedBytes);
    }
    const entry: HistoryEntry = {
      id: `run-${Date.now()}`,
      timestamp: report.timestamp,
      mode,
      selectedCount: report.selectedCount,
      removedCount: report.removedCount,
      skippedCount: report.skippedCount,
      reclaimedBytes: report.reclaimedBytes,
      summary: `${mode === 'APPLY' ? 'Exécution simulée' : 'Pré-vérification dry-run'} — ${report.removedCount} action(s), ${report.skippedCount} ignorée(s), ${formatBytes(report.reclaimedBytes)}.`,
      lines: report.items
        .filter((i) => i.decision !== 'CONSERVÉ')
        .map(
          (i) =>
            `${report.timestamp} | ${i.decision === 'SKIPPED' || i.decision === 'BLOQUÉ' ? 'WARN   ' : 'INFO   '} | [${i.decision}] ${i.target} (${i.sizeLabel})`
        ),
    };
    setHistory((prev) => [entry, ...prev]);
    setActiveTab('dryrun');
    pushToast(
      mode === 'APPLY'
        ? `Exécution simulée terminée (${formatBytes(report.reclaimedBytes)})`
        : `Rapport dry-run mis à jour (${formatBytes(report.reclaimedBytes)})`,
      mode === 'APPLY' ? 'success' : 'info'
    );
  };

  const effectiveSelectedCount = useMemo(() => selectedIds.size, [selectedIds]);

  return (
    <div className="flex min-h-screen bg-[#0B0F17] text-[#F1F5F9]">
      <Sidebar
        activeTab={activeTab}
        onSelect={setActiveTab}
        selectedCount={effectiveSelectedCount}
        meta={meta}
        mobileOpen={mobileOpen}
        onCloseMobile={() => setMobileOpen(false)}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-14 shrink-0 items-center justify-between gap-4 border-b border-slate-800 bg-[#0B0F17] px-4 lg:px-8">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
              aria-label="Ouvrir la navigation"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="truncate text-sm text-slate-400">
              <span className="text-slate-200">deb-slim</span>
              <span className="mx-2 text-slate-600">/</span>
              <span>{TAB_TITLES[activeTab]}</span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => runSimulation('DRY-RUN')}
            className="rounded-md bg-sky-600 px-4 py-1.5 text-xs font-medium text-white transition-colors hover:bg-sky-500 whitespace-nowrap shrink-0"
          >
            Simuler (dry-run)
          </button>
        </header>

        <main className="mx-auto w-full max-w-[1160px] flex-1 px-4 py-7 lg:px-8">
          {activeTab === 'dashboard' && (
            <DashboardView
              disk={REFERENCE_DISK}
              topHome={REFERENCE_TOP_HOME}
              reclaimedAppliedBytes={reclaimedAppliedBytes}
              onNavigate={setActiveTab}
            />
          )}
          {activeTab === 'scan' && <ScanView />}
          {activeTab === 'rules' && (
            <RulesView
              rules={DEFAULT_RULES}
              selectedIds={selectedIds}
              onToggleRule={handleToggleRule}
              onSelectSafe={handleSelectSafe}
              onClearAll={handleClearAll}
              onRulesSaved={(sha256) =>
                setMeta((prev) => (prev ? { ...prev, rulesSha256: sha256 } : prev))
              }
            />
          )}
          {activeTab === 'dryrun' && (
            <DryRunView
              report={lastReport}
              selectedCount={effectiveSelectedCount}
              onRefreshDryRun={() => runSimulation('DRY-RUN')}
              onRequestApply={() => {
                setConfirmChecked(false);
                setConfirmOpen(true);
              }}
            />
          )}
          {activeTab === 'history' && <HistoryView entries={history} />}
          {activeTab === 'deliverables' && <DeliverablesView meta={meta} />}
        </main>
      </div>

      {/* Toast notification */}
      {toast && (
        <div
          role="status"
          className={`fixed right-4 top-4 z-50 rounded-lg border bg-[#111827] px-4 py-2.5 text-xs font-medium shadow-xl ${
            toast.type === 'success'
              ? 'border-emerald-500/40 text-emerald-300'
              : toast.type === 'error'
              ? 'border-red-500/40 text-red-300'
              : 'border-sky-500/40 text-sky-300'
          }`}
        >
          {toast.message}
        </div>
      )}

      {/* 2-step confirmation dialog before APPLY */}
      {confirmOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-lg rounded-lg border border-slate-700 bg-[#111827] p-6">
            <h2 className="text-lg font-semibold text-slate-100">
              Confirmer l’application
            </h2>
            <p className="mt-2 text-sm text-slate-400">
              Vérifiez les{' '}
              <span className="font-mono text-slate-100">{effectiveSelectedCount}</span>{' '}
              règle(s) cochée(s). Les chemins protégés (~/.config, keyrings, .ssh) et les
              paquets GNOME restent strictement bloqués.
            </p>
            <div className="mt-3 max-h-40 overflow-y-auto rounded-md border border-slate-800 bg-[#0b0f17] p-3 font-mono text-[11px] text-slate-300">
              {DEFAULT_RULES.filter((r) => selectedIds.has(r.id)).map((r) => (
                <div key={r.id} className="py-0.5">
                  [{r.risk}] {r.target} ({r.estimateLabel})
                </div>
              ))}
            </div>
            <label className="mt-4 flex cursor-pointer items-center gap-2.5 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={confirmChecked}
                onChange={(e) => setConfirmChecked(e.target.checked)}
                className="h-4 w-4 rounded border-slate-600 bg-slate-900 accent-red-500"
              />
              <span>Je comprends que cette action est irréversible</span>
            </label>
            <div className="mt-5 flex justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setConfirmOpen(false)}
                className="rounded-md border border-slate-700 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
              >
                Annuler
              </button>
              <button
                type="button"
                disabled={!confirmChecked}
                onClick={() => {
                  setConfirmOpen(false);
                  setConfirmChecked(false);
                  runSimulation('APPLY');
                }}
                className="rounded-md bg-red-600 px-4 py-2 text-xs font-semibold text-white hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-40"
              >
                Confirmer APPLIQUER
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
