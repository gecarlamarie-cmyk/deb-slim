import { PRESERVED_APPS, PROTECTED_PACKAGES, PROTECTED_PATHS } from '../data/debianProfile';
import type { DiskUsageSummary, HomeDirUsage, TabId } from '../types/debSlim';
import { formatBytes } from '../types/debSlim';

interface DashboardViewProps {
  disk: DiskUsageSummary;
  topHome: HomeDirUsage[];
  reclaimedAppliedBytes: number;
  onNavigate: (tab: TabId) => void;
}

export function DashboardView({
  disk,
  topHome,
  reclaimedAppliedBytes,
  onNavigate,
}: DashboardViewProps) {
  const effectiveUsed = Math.max(0, disk.usedBytes - reclaimedAppliedBytes);
  const effectiveFree = disk.freeBytes + reclaimedAppliedBytes;
  const usedPct = (effectiveUsed / disk.totalBytes) * 100;
  const maxDirSize = Math.max(...topHome.map((d) => d.sizeBytes), 1);

  return (
    <div className="space-y-8">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Espace disque et protection GNOME
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm text-slate-400">
          Profil de référence Debian 13 (trixie) multi-utilisateurs pour valider le parcours
          complet avant déploiement. Le paquet .deb réel et le code Python sont disponibles
          dans Livrables &amp; .deb.
        </p>
      </div>

      {/* 4-column flat metric strip */}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Partition / (total)</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-100">
            {formatBytes(disk.totalBytes)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Espace utilisé</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-slate-100">
            {formatBytes(effectiveUsed)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Espace libre</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-emerald-400">
            {formatBytes(effectiveFree)}
          </div>
        </div>
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="text-xs text-slate-400">Récupéré (session)</div>
          <div className="mt-1.5 font-mono text-2xl font-semibold tabular-nums text-sky-400">
            {formatBytes(reclaimedAppliedBytes)}
          </div>
        </div>
      </div>

      {/* Global df usage bar */}
      <div className="rounded-lg border border-slate-800 bg-[#111827] p-5">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <h2 className="text-sm font-semibold text-slate-100">Occupation globale (df -h /)</h2>
          <span className="font-mono text-xs tabular-nums text-slate-400">
            {usedPct.toFixed(1)}% utilisé · {formatBytes(effectiveFree)} disponibles
          </span>
        </div>
        <div className="mt-3 h-2.5 w-full overflow-hidden rounded-sm bg-slate-800">
          <div
            className="h-full bg-sky-500 transition-[width] duration-300"
            style={{ width: `${Math.min(100, usedPct)}%` }}
          />
        </div>
        <div className="mt-4 flex flex-wrap gap-3">
          <button
            type="button"
            onClick={() => onNavigate('scan')}
            className="rounded-md border border-slate-700 bg-slate-800/60 px-3.5 py-2 text-xs font-medium text-slate-100 transition-colors hover:bg-slate-800 whitespace-nowrap"
          >
            Ouvrir le scanner
          </button>
          <button
            type="button"
            onClick={() => onNavigate('rules')}
            className="rounded-md bg-sky-600 px-3.5 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 whitespace-nowrap"
          >
            Configurer les règles
          </button>
        </div>
      </div>

      {/* Top 10 /home/* directories */}
      <section>
        <div className="mb-3 flex items-baseline justify-between">
          <h2 className="text-base font-semibold text-slate-100">Top 10 dossiers /home/*</h2>
          <span className="text-xs text-slate-400">Équivalent du trié décroissant</span>
        </div>
        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
          <table className="w-full min-w-[640px] border-collapse text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs text-slate-400">
                <th className="px-4 py-2.5 font-medium">Chemin</th>
                <th className="px-4 py-2.5 font-medium">Utilisateur</th>
                <th className="px-4 py-2.5 font-medium">Classification</th>
                <th className="px-4 py-2.5 text-right font-medium">Éléments</th>
                <th className="px-4 py-2.5 text-right font-medium">Taille</th>
              </tr>
            </thead>
            <tbody>
              {topHome.map((entry) => {
                const barPct = (entry.sizeBytes / maxDirSize) * 100;
                const catClass =
                  entry.category === 'Données / Config'
                    ? 'text-red-400'
                    : entry.category === 'Cache jetable'
                    ? 'text-emerald-400'
                    : entry.category === 'Doublon'
                    ? 'text-amber-400'
                    : 'text-slate-300';
                return (
                  <tr
                    key={entry.path}
                    className="border-b border-slate-800/80 last:border-b-0 hover:bg-slate-800/40"
                  >
                    <td className="px-4 py-2.5">
                      <div className="font-mono text-xs text-slate-100">{entry.path}</div>
                      <div className="mt-1 h-1 w-36 overflow-hidden rounded-sm bg-slate-800">
                        <div className="h-full bg-slate-500" style={{ width: `${barPct}%` }} />
                      </div>
                    </td>
                    <td className="px-4 py-2.5 text-xs text-slate-300">{entry.user}</td>
                    <td className={`px-4 py-2.5 text-xs font-medium ${catClass}`}>
                      {entry.category}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-slate-400">
                      {entry.itemCount.toLocaleString('fr-FR')}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs font-medium tabular-nums text-slate-100">
                      {formatBytes(entry.sizeBytes)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Preserved apps & strict guard summary */}
      <div className="grid gap-6 lg:grid-cols-2">
        <section>
          <h2 className="mb-3 text-base font-semibold text-slate-100">
            Applications conservées pour tous les utilisateurs
          </h2>
          <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-[#111827]">
            {PRESERVED_APPS.map((app) => (
              <div key={app.name} className="flex items-center justify-between gap-4 px-4 py-3">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-100">{app.name}</div>
                  <div className="truncate font-mono text-xs text-slate-400">{app.location}</div>
                </div>
                <span className="shrink-0 text-xs text-slate-400">{app.scope}</span>
              </div>
            ))}
          </div>
        </section>

        <section>
          <h2 className="mb-3 text-base font-semibold text-slate-100">
            Interdictions strictes actives ({PROTECTED_PATHS.length} chemins · {PROTECTED_PACKAGES.length} paquets)
          </h2>
          <div className="space-y-3 rounded-lg border border-slate-800 bg-[#111827] p-4 text-xs">
            <div>
              <div className="text-slate-400">Chemins jamais touchés :</div>
              <div className="mt-1 font-mono leading-relaxed text-red-300/90">
                {PROTECTED_PATHS.join(' · ')}
              </div>
            </div>
            <div className="border-t border-slate-800 pt-3">
              <div className="text-slate-400">Paquets système et GNOME protégés :</div>
              <div className="mt-1 font-mono leading-relaxed text-slate-300">
                {PROTECTED_PACKAGES.join(' · ')}
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
