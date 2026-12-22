import { useEffect, useState } from 'react';
import { Check, Copy, Download, Play } from 'lucide-react';
import type { RepoFileEntry, RepoMeta } from '../types/debSlim';
import { formatBytes } from '../types/debSlim';

interface DeliverablesViewProps {
  meta: RepoMeta | null;
}

const ONE_LINER =
  'curl -fsSL https://raw.githubusercontent.com/gecarlamarie-cmyk/deb-slim/main/install.sh | sudo bash';

export function DeliverablesView({ meta }: DeliverablesViewProps) {
  const [files, setFiles] = useState<RepoFileEntry[]>([]);
  const [activePath, setActivePath] = useState('rules/rules.yaml');
  const [fileContent, setFileContent] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; output: string } | null>(null);
  const [runningTests, setRunningTests] = useState(false);

  useEffect(() => {
    fetch('/api/repo/files')
      .then((r) => r.json())
      .then((data) => {
        const list = (data.files || []) as RepoFileEntry[];
        setFiles(list);
      })
      .catch(() => setFiles([]));
  }, []);

  useEffect(() => {
    if (!activePath) return;
    fetch(`/api/repo/file?path=${encodeURIComponent(activePath)}`)
      .then((r) => r.json())
      .then((data) => setFileContent(data.content || ''))
      .catch(() => setFileContent('Erreur de lecture du fichier.'));
  }, [activePath]);

  const copyText = (key: string, value: string) => {
    navigator.clipboard.writeText(value).catch(() => {});
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleRunTests = async () => {
    setRunningTests(true);
    try {
      const res = await fetch('/api/repo/run-tests', { method: 'POST' });
      const data = await res.json();
      setTestResult(data);
    } catch {
      setTestResult({ ok: false, output: 'Impossible d’exécuter la suite de tests.' });
    } finally {
      setRunningTests(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Livrables, paquet .deb et tests Python
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Téléchargez le dépôt complet, le paquet Debian amd64 vérifiable par SHA256 ou
            parcourez chaque fichier source.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <a
            href="/api/repo/download-tar"
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#111827] px-3.5 py-2 text-xs font-medium text-slate-100 transition-colors hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Dépôt .tar.gz
          </a>
          <a
            href="/api/repo/download-deb-sha256"
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-700 bg-[#111827] px-3.5 py-2 text-xs font-medium text-slate-100 transition-colors hover:bg-slate-800 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            SHA256
          </a>
          <a
            href="/api/repo/download-deb"
            className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 whitespace-nowrap"
          >
            <Download className="h-3.5 w-3.5" />
            Télécharger .deb ({meta ? formatBytes(meta.debSizeBytes) : '…'})
          </a>
        </div>
      </div>

      {/* Installer one-liner & SHA256 summary */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-300">
              Installation one-liner (vérification SHA256 + systemd)
            </span>
            <button
              type="button"
              onClick={() => copyText('oneliner', ONE_LINER)}
              className="inline-flex items-center gap-1 text-xs text-sky-400 hover:underline"
            >
              {copiedKey === 'oneliner' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'oneliner' ? 'Copié' : 'Copier'}
            </button>
          </div>
          <pre className="mt-2 overflow-x-auto rounded bg-[#0b0f17] p-2.5 font-mono text-xs text-slate-200">
            {ONE_LINER}
          </pre>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium text-slate-300">
              Paquet {meta?.debFilename ?? 'deb-slim_1.0.0_amd64.deb'}
            </span>
            <button
              type="button"
              onClick={handleRunTests}
              disabled={runningTests}
              className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400 hover:underline disabled:opacity-60"
            >
              <Play className="h-3.5 w-3.5" />
              {runningTests ? 'Exécution...' : 'Lancer les tests Python'}
            </button>
          </div>
          <div className="mt-2 break-all rounded bg-[#0b0f17] p-2.5 font-mono text-[11px] text-slate-300">
            SHA256 : {meta?.debSha256 ?? 'calcul en cours…'}
          </div>
        </div>
      </div>

      {testResult && (
        <div className="rounded-lg border border-slate-800 bg-[#111827] p-4">
          <div
            className={`mb-2 text-xs font-semibold ${
              testResult.ok ? 'text-emerald-400' : 'text-red-400'
            }`}
          >
            Suite de tests Python : {testResult.ok ? 'PASS' : 'ÉCHEC'}
          </div>
          <pre className="max-h-48 overflow-auto whitespace-pre-wrap font-mono text-[11px] leading-relaxed text-slate-300">
            {testResult.output}
          </pre>
        </div>
      )}

      {/* Repository file browser */}
      <div className="grid gap-4 lg:grid-cols-[280px_1fr]">
        <div className="max-h-[540px] overflow-y-auto rounded-lg border border-slate-800 bg-[#111827] p-2">
          {files.map((file) => {
            const isActive = file.path === activePath;
            return (
              <button
                key={file.path}
                type="button"
                onClick={() => setActivePath(file.path)}
                className={`flex w-full items-center justify-between gap-2 rounded px-2.5 py-1.5 text-left text-xs transition-colors ${
                  isActive
                    ? 'bg-sky-500/15 text-sky-300'
                    : 'text-slate-300 hover:bg-slate-800/70'
                }`}
              >
                <span className="truncate font-mono">{file.path}</span>
                <span className="shrink-0 font-mono text-[10px] tabular-nums text-slate-500">
                  {formatBytes(file.sizeBytes)}
                </span>
              </button>
            );
          })}
        </div>

        <div className="flex min-w-0 flex-col rounded-lg border border-slate-800 bg-[#111827]">
          <div className="flex items-center justify-between border-b border-slate-800 px-4 py-2.5">
            <span className="truncate font-mono text-xs text-slate-200">{activePath}</span>
            <button
              type="button"
              onClick={() => copyText('file', fileContent)}
              className="inline-flex shrink-0 items-center gap-1 text-xs text-sky-400 hover:underline"
            >
              {copiedKey === 'file' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'file' ? 'Copié' : 'Copier'}
            </button>
          </div>
          <pre className="max-h-[490px] overflow-auto p-4 font-mono text-xs leading-relaxed text-slate-200">
            {fileContent}
          </pre>
        </div>
      </div>
    </div>
  );
}
