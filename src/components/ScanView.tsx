import { useState } from 'react';
import { ChevronRight, File, Folder, Play } from 'lucide-react';
import { REFERENCE_SCAN_TREE } from '../data/debianProfile';
import type { ScanNode } from '../types/debSlim';
import { formatBytes } from '../types/debSlim';

export function ScanView() {
  const [scanPath, setScanPath] = useState('/home');
  const [engine, setEngine] = useState<'python-threadpool' | 'ncdu-json'>('python-threadpool');
  const [isScanning, setIsScanning] = useState(false);
  const [stack, setStack] = useState<ScanNode[]>([REFERENCE_SCAN_TREE]);

  const current = stack[stack.length - 1];
  const children = [...(current.children ?? [])].sort((a, b) => b.sizeBytes - a.sizeBytes);
  const parentSize = Math.max(current.sizeBytes, 1);

  const handleScan = () => {
    setIsScanning(true);
    setTimeout(() => {
      setStack([REFERENCE_SCAN_TREE]);
      setIsScanning(false);
    }, 320);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Scan hiérarchique
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Exploration façon ncdu. Cliquez sur un dossier pour descendre dans l’arborescence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="flex items-center rounded-md border border-slate-800 bg-[#111827] p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setEngine('python-threadpool')}
              className={`rounded px-2.5 py-1.5 font-medium transition-colors whitespace-nowrap ${
                engine === 'python-threadpool'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Python pur
            </button>
            <button
              type="button"
              onClick={() => setEngine('ncdu-json')}
              className={`rounded px-2.5 py-1.5 font-medium transition-colors whitespace-nowrap ${
                engine === 'ncdu-json'
                  ? 'bg-slate-800 text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              ncdu -o JSON
            </button>
          </div>
          <input
            type="text"
            value={scanPath}
            onChange={(e) => setScanPath(e.target.value)}
            aria-label="Chemin à scanner"
            className="w-36 rounded-md border border-slate-700 bg-[#111827] px-3 py-2 font-mono text-xs text-slate-100"
          />
          <button
            type="button"
            onClick={handleScan}
            disabled={isScanning}
            className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:opacity-60 whitespace-nowrap"
          >
            <Play className="h-3.5 w-3.5" />
            {isScanning ? 'Scan en cours...' : 'Scanner'}
          </button>
        </div>
      </div>

      {/* Breadcrumb & metadata */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3 text-xs">
        <div className="flex flex-wrap items-center gap-1 font-mono">
          {stack.map((node, idx) => (
            <span key={node.path} className="inline-flex items-center gap-1">
              {idx > 0 && <ChevronRight className="h-3.5 w-3.5 text-slate-600" />}
              <button
                type="button"
                onClick={() => setStack(stack.slice(0, idx + 1))}
                className={`${
                  idx === stack.length - 1
                    ? 'font-semibold text-slate-100'
                    : 'text-sky-400 hover:underline'
                }`}
              >
                {node.name}
              </button>
            </span>
          ))}
        </div>
        <div className="font-mono text-slate-400 tabular-nums">
          Moteur : {engine} · {current.itemCount.toLocaleString('fr-FR')} éléments · {formatBytes(current.sizeBytes)}
        </div>
      </div>

      {/* Interactive ncdu table */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-[#111827]">
        <table className="w-full min-w-[600px] border-collapse text-left text-sm">
          <thead>
            <tr className="border-b border-slate-800 text-xs text-slate-400">
              <th className="px-4 py-2.5 font-medium">Nom</th>
              <th className="px-4 py-2.5 font-medium">Part relative</th>
              <th className="px-4 py-2.5 text-right font-medium">Éléments</th>
              <th className="px-4 py-2.5 text-right font-medium">Taille disque</th>
            </tr>
          </thead>
          <tbody>
            {stack.length > 1 && (
              <tr
                onClick={() => setStack(stack.slice(0, -1))}
                className="cursor-pointer border-b border-slate-800/80 text-slate-300 hover:bg-slate-800/50"
              >
                <td className="px-4 py-2.5 font-mono text-xs" colSpan={4}>
                  .. (dossier parent)
                </td>
              </tr>
            )}
            {children.map((node) => {
              const pct = Math.min(100, (node.sizeBytes / parentSize) * 100);
              const drillable = Boolean(node.isDir && node.children && node.children.length > 0);
              const isProtected =
                node.path.includes('/.config') || node.path.includes('/keyrings');
              return (
                <tr
                  key={node.path}
                  onClick={() => {
                    if (drillable) setStack([...stack, node]);
                  }}
                  className={`border-b border-slate-800/80 last:border-b-0 ${
                    drillable ? 'cursor-pointer hover:bg-slate-800/50' : ''
                  }`}
                >
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2">
                      {node.isDir ? (
                        <Folder className="h-4 w-4 shrink-0 text-sky-400" />
                      ) : (
                        <File className="h-4 w-4 shrink-0 text-slate-500" />
                      )}
                      <span className="font-mono text-xs text-slate-100">{node.name}</span>
                      {isProtected && (
                        <span className="text-[11px] font-medium text-red-400">
                          · protégé
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="px-4 py-2.5">
                    <div className="flex items-center gap-2.5">
                      <div className="h-1.5 w-28 overflow-hidden rounded-sm bg-slate-800">
                        <div className="h-full bg-sky-500" style={{ width: `${pct}%` }} />
                      </div>
                      <span className="font-mono text-xs tabular-nums text-slate-400">
                        {pct.toFixed(1)}%
                      </span>
                    </div>
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono text-xs tabular-nums text-slate-400">
                    {node.itemCount.toLocaleString('fr-FR')}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono text-xs font-medium tabular-nums text-slate-100">
                    {formatBytes(node.sizeBytes)}
                  </td>
                </tr>
              );
            })}
            {children.length === 0 && (
              <tr>
                <td colSpan={4} className="px-4 py-8 text-center text-xs text-slate-400">
                  Aucun sous-élément supplémentaire à ce niveau de profondeur.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
