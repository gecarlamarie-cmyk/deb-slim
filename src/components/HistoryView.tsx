import { Fragment, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';
import type { HistoryEntry } from '../types/debSlim';
import { formatBytes } from '../types/debSlim';

interface HistoryViewProps {
  entries: HistoryEntry[];
}

export function HistoryView({ entries }: HistoryViewProps) {
  const [openId, setOpenId] = useState<string | null>(entries[0]?.id ?? null);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
          Historique des exécutions
        </h1>
        <p className="mt-1.5 text-sm text-slate-400">
          Journal des simulations et applications conservé dans /var/log/deb-slim.log.
        </p>
      </div>

      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
        <table className="w-full min-w-[640px] border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs text-slate-400">
              <th className="px-4 py-2.5 font-medium">Horodatage</th>
              <th className="px-4 py-2.5 font-medium">Mode</th>
              <th className="px-4 py-2.5 text-right font-medium">Sélection</th>
              <th className="px-4 py-2.5 text-right font-medium">Traités</th>
              <th className="px-4 py-2.5 text-right font-medium">Ignorés</th>
              <th className="px-4 py-2.5 text-right font-medium">Volume</th>
            </tr>
          </thead>
          <tbody>
            {entries.map((entry) => {
              const isOpen = openId === entry.id;
              return (
                <Fragment key={entry.id}>
                  <tr
                    onClick={() => setOpenId(isOpen ? null : entry.id)}
                    className="cursor-pointer border-b border-slate-800/80 last:border-b-0 hover:bg-slate-800/40"
                  >
                    <td className="px-4 py-2.5 font-mono text-xs text-slate-200">
                      <span className="inline-flex items-center gap-1.5">
                        {isOpen ? (
                          <ChevronDown className="h-3.5 w-3.5 text-slate-400" />
                        ) : (
                          <ChevronRight className="h-3.5 w-3.5 text-slate-400" />
                        )}
                        {entry.timestamp}
                      </span>
                    </td>
                    <td
                      className={`px-4 py-2.5 text-xs font-semibold ${
                        entry.mode === 'APPLY' ? 'text-emerald-400' : 'text-sky-400'
                      }`}
                    >
                      {entry.mode}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-slate-300">
                      {entry.selectedCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-slate-300">
                      {entry.removedCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-slate-300">
                      {entry.skippedCount}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-xs font-medium tabular-nums text-slate-100">
                      {formatBytes(entry.reclaimedBytes)}
                    </td>
                  </tr>
                  {isOpen && (
                    <tr key={`${entry.id}-log`} className="border-b border-slate-800 bg-[#0b0f17]">
                      <td colSpan={6} className="px-6 py-3">
                        <div className="mb-1.5 text-xs text-slate-400">{entry.summary}</div>
                        <pre className="whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-300">
                          {entry.lines.join('\n')}
                        </pre>
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
