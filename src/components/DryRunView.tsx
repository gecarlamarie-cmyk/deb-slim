import { Fragment, useState } from 'react';
import { ChevronDown, ChevronRight, RefreshCw, ShieldAlert } from 'lucide-react';
import type { DryRunReport } from '../types/debSlim';
import { formatBytes } from '../types/debSlim';

interface DryRunViewProps {
  report: DryRunReport;
  selectedCount: number;
  onRefreshDryRun: () => void;
  onRequestApply: () => void;
}

export function DryRunView({
  report,
  selectedCount,
  onRefreshDryRun,
  onRequestApply,
}: DryRunViewProps) {
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [showKept, setShowKept] = useState(false);

  const visibleItems = showKept
    ? report.items
    : report.items.filter((i) => i.decision !== 'CONSERVÉ');

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Rapport {report.mode === 'APPLY' ? 'd’exécution' : 'dry-run'}
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Aucune suppression n’a lieu tant que vous n’avez pas validé le bouton APPLIQUER.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={onRefreshDryRun}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#111827] px-3.5 py-2 text-xs font-medium text-slate-100 transition-colors hover:bg-slate-800 whitespace-nowrap"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Actualiser dry-run
          </button>
          <button
            type="button"
            onClick={onRequestApply}
            disabled={selectedCount === 0}
            className="rounded-md bg-red-600/90 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap"
          >
            APPLIQUER
          </button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Mode actif</div>
          <div className="mt-1.5 font-mono text-xl font-semibold text-slate-100">
            {report.mode}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Actions prévues / traitées</div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-sky-400">
            {report.removedCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Ignorées / protégées</div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-amber-400">
            {report.skippedCount}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Espace récupérable</div>
          <div className="mt-1.5 font-mono text-xl font-semibold tabular-nums text-emerald-400">
            {formatBytes(report.reclaimedBytes)}
          </div>
        </div>
      </div>

      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>
          {report.keptCount} règle(s) non cochée(s) conservée(s) intacte(s)
        </span>
        <button
          type="button"
          onClick={() => setShowKept((v) => !v)}
          className="text-sky-400 hover:underline"
        >
          {showKept ? 'Masquer les règles non cochées' : 'Afficher aussi les règles non cochées'}
        </button>
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
        <table className="w-full min-w-[680px] border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs text-slate-400">
              <th className="px-4 py-2.5 font-medium">Décision</th>
              <th className="px-4 py-2.5 font-medium">Cible</th>
              <th className="px-4 py-2.5 font-medium">Statut</th>
              <th className="px-4 py-2.5 text-right font-medium">Estimation</th>
            </tr>
          </thead>
          <tbody>
            {visibleItems.map((item) => {
              const decisionColor =
                item.decision === 'SUPPRIMÉ' || item.decision === 'À SUPPRIMER'
                  ? 'text-sky-400'
                  : item.decision === 'SKIPPED' || item.decision === 'BLOQUÉ'
                  ? 'text-red-400'
                  : item.decision === 'APPLIQUÉ' || item.decision === 'SIMULÉ'
                  ? 'text-emerald-400'
                  : 'text-slate-400';
              const isOpen = expandedId === item.id;
              return (
                <Fragment key={item.id}>
                  <tr className="border-b border-slate-800/80 last:border-b-0 hover:bg-slate-800/40">
                    <td className={`px-4 py-2.5 text-xs font-semibold ${decisionColor}`}>
                      {item.decision}
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="flex items-center gap-2">
                        {item.simulationOutput && (
                          <button
                            type="button"
                            onClick={() => setExpandedId(isOpen ? null : item.id)}
                            className="text-slate-400 hover:text-slate-100"
                            aria-label="Voir la simulation APT"
                          >
                            {isOpen ? (
                              <ChevronDown className="h-3.5 w-3.5" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5" />
                            )}
                          </button>
                        )}
                        <div>
                          <div className="font-mono text-xs text-slate-100">{item.target}</div>
                          <div className="text-[11px] text-slate-400">{item.detail}</div>
                        </div>
                      </div>
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-300">{item.status}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-slate-100">
                      {item.sizeLabel}
                    </td>
                  </tr>
                  {isOpen && item.simulationOutput && (
                    <tr key={`${item.id}-sim`} className="border-b border-slate-800 bg-[#0b0f17]">
                      <td colSpan={4} className="px-6 py-3">
                        <div className="mb-1 flex items-center gap-1.5 text-[11px] font-medium text-slate-400">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Sortie simulée : apt-get remove --simulate {item.target}
                        </div>
                        <pre className="whitespace-pre-wrap font-mono text-xs text-slate-300">
                          {item.simulationOutput}
                        </pre>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
            {visibleItems.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-10 text-center text-sm text-slate-400">
                  Aucune règle sélectionnée. Ouvrez l’onglet Règles pour cocher les catégories à
                  simuler.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
