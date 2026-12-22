import {
  FileCode2,
  FolderSearch,
  History,
  LayoutDashboard,
  ListChecks,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { RepoMeta, TabId } from '../types/debSlim';

interface SidebarProps {
  activeTab: TabId;
  onSelect: (tab: TabId) => void;
  selectedCount: number;
  meta: RepoMeta | null;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

const NAV_ITEMS: Array<{ id: TabId; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'scan', label: 'Scan disque', icon: FolderSearch },
  { id: 'rules', label: 'Règles', icon: ListChecks },
  { id: 'dryrun', label: 'Rapport dry-run', icon: ShieldCheck },
  { id: 'history', label: 'Historique', icon: History },
  { id: 'deliverables', label: 'Livrables & .deb', icon: FileCode2 },
];

export function Sidebar({
  activeTab,
  onSelect,
  selectedCount,
  meta,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const navContent = (
    <div className="flex h-full flex-col justify-between p-5">
      <div>
        <div className="flex items-center justify-between">
          <span className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap">
            deb-slim
          </span>
          <button
            type="button"
            onClick={onCloseMobile}
            className="rounded-md p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100 lg:hidden"
            aria-label="Fermer la navigation"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <p className="mt-1 text-xs text-slate-400">
          Debian 13 (trixie) · GNOME
        </p>

        <nav className="mt-7 flex flex-col gap-1" aria-label="Navigation principale">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelect(item.id);
                  onCloseMobile();
                }}
                className={`flex w-full items-center justify-between rounded-md px-3 py-2.5 text-left text-sm font-medium transition-colors whitespace-nowrap shrink-0 ${
                  isActive
                    ? 'bg-sky-500/15 text-sky-300'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </span>
                {item.id === 'rules' && selectedCount > 0 && (
                  <span className="font-mono text-xs tabular-nums text-sky-300">
                    {selectedCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="border-t border-slate-800 pt-4 text-xs text-slate-400">
        <div className="truncate font-mono text-[11px] text-slate-300">
          {meta?.rulesPath ?? '/etc/deb-slim/rules.yaml'}
        </div>
        <div className="mt-1 font-mono text-[11px] tabular-nums text-slate-500">
          v{meta?.version ?? '1.0.0'} · {(meta?.rulesSha256 ?? '').slice(0, 12) || 'chargement'}
        </div>
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden w-[248px] shrink-0 border-r border-slate-800 bg-[#111827] lg:block">
        {navContent}
      </aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-40 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <aside className="relative z-50 h-full w-[260px] border-r border-slate-800 bg-[#111827]">
            {navContent}
          </aside>
        </div>
      )}
    </>
  );
}
