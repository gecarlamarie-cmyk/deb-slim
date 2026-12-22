import { useEffect, useState } from 'react';
import { Save, Search } from 'lucide-react';
import { CATEGORY_LABELS } from '../data/debianProfile';
import type { CleanupRule, RuleCategory, RuleRisk } from '../types/debSlim';
import { formatBytes } from '../types/debSlim';

interface RulesViewProps {
  rules: CleanupRule[];
  selectedIds: Set<string>;
  onToggleRule: (id: string) => void;
  onSelectSafe: () => void;
  onClearAll: () => void;
  onRulesSaved: (sha256: string) => void;
}

const CATEGORY_ORDER: RuleCategory[] = [
  'caches_users',
  'duplicate_apps',
  'apt',
  'kernel',
  'system',
  'desktop',
];

export function RulesView({
  rules,
  selectedIds,
  onToggleRule,
  onSelectSafe,
  onClearAll,
  onRulesSaved,
}: RulesViewProps) {
  const [subMode, setSubMode] = useState<'list' | 'yaml'>('list');
  const [query, setQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState<'ALL' | RuleRisk>('ALL');
  const [yamlContent, setYamlContent] = useState('');
  const [yamlSha, setYamlSha] = useState('');
  const [yamlStatus, setYamlStatus] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    if (subMode === 'yaml' && !yamlContent) {
      fetch('/api/repo/rules')
        .then((r) => r.json())
        .then((data) => {
          setYamlContent(data.content || '');
          setYamlSha(data.sha256 || '');
        })
        .catch(() => setYamlStatus('Impossible de charger rules/rules.yaml'));
    }
  }, [subMode, yamlContent]);

  const handleSaveYaml = async () => {
    setSaving(true);
    setYamlStatus(null);
    try {
      const res = await fetch('/api/repo/rules', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Requested-With': 'deb-slim',
        },
        body: JSON.stringify({ content: yamlContent }),
      });
      const data = await res.json();
      if (!res.ok) {
        setYamlStatus(data.error || 'Erreur de sauvegarde.');
      } else {
        setYamlSha(data.sha256);
        onRulesSaved(data.sha256);
        setYamlStatus(`Enregistré — sha256: ${data.sha256.slice(0, 16)}…`);
      }
    } catch {
      setYamlStatus('Erreur réseau lors de la sauvegarde.');
    } finally {
      setSaving(false);
    }
  };

  const selectedBytes = rules
    .filter((r) => selectedIds.has(r.id) && r.risk !== 'BLOQUÉ' && !r.aptConflictGnome)
    .reduce((sum, r) => sum + r.estimateBytes, 0);

  const normalizedQuery = query.trim().toLowerCase();
  const filtered = rules.filter((r) => {
    if (riskFilter !== 'ALL' && r.risk !== riskFilter) return false;
    if (!normalizedQuery) return true;
    return (
      r.target.toLowerCase().includes(normalizedQuery) ||
      r.description.toLowerCase().includes(normalizedQuery) ||
      r.id.toLowerCase().includes(normalizedQuery)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            Règles de nettoyage
          </h1>
          <p className="mt-1.5 text-sm text-slate-400">
            Au premier lancement, aucune règle n’est cochée. Activez manuellement chaque règle
            avant de lancer la simulation dry-run.
          </p>
        </div>

        <div className="flex items-center rounded-md border border-slate-800 bg-[#111827] p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setSubMode('list')}
            className={`rounded px-3 py-1.5 font-medium transition-colors whitespace-nowrap ${
              subMode === 'list' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Liste interactive
          </button>
          <button
            type="button"
            onClick={() => setSubMode('yaml')}
            className={`rounded px-3 py-1.5 font-medium transition-colors whitespace-nowrap ${
              subMode === 'yaml' ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Éditer rules.yaml
          </button>
        </div>
      </div>

      {subMode === 'yaml' ? (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="font-mono text-xs text-slate-400">
              /deb-slim/rules/rules.yaml · sha256: {yamlSha ? yamlSha.slice(0, 16) : '…'}
            </div>
            <button
              type="button"
              onClick={handleSaveYaml}
              disabled={saving}
              className="inline-flex items-center gap-1.5 rounded-md bg-sky-600 px-4 py-2 text-xs font-medium text-white transition-colors hover:bg-sky-500 disabled:opacity-60 whitespace-nowrap"
            >
              <Save className="h-3.5 w-3.5" />
              {saving ? 'Sauvegarde...' : 'Enregistrer rules.yaml'}
            </button>
          </div>
          {yamlStatus && (
            <div className="text-xs font-medium text-sky-300">{yamlStatus}</div>
          )}
          <textarea
            value={yamlContent}
            onChange={(e) => setYamlContent(e.target.value)}
            spellCheck={false}
            className="h-[540px] w-full rounded-lg border border-slate-800 bg-[#0d131f] p-4 font-mono text-xs leading-relaxed text-slate-200"
          />
        </div>
      ) : (
        <>
          {/* Filter toolbar */}
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-[#111827] p-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filtrer un chemin ou paquet..."
                  className="w-56 rounded-md border border-slate-700 bg-[#0b0f17] py-1.5 pl-8 pr-3 text-xs text-slate-100 placeholder:text-slate-500"
                />
              </div>
              <div className="flex items-center rounded-md border border-slate-800 bg-[#0b0f17] p-0.5 text-xs">
                {(['ALL', 'SÛR', 'ATTENTION', 'BLOQUÉ'] as const).map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => setRiskFilter(r)}
                    className={`rounded px-2.5 py-1 font-medium transition-colors whitespace-nowrap ${
                      riskFilter === r
                        ? 'bg-slate-800 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {r === 'ALL' ? 'Toutes' : r}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="font-mono tabular-nums text-slate-300">
                {selectedIds.size} cochée(s) · ~{formatBytes(selectedBytes)}
              </span>
              <button
                type="button"
                onClick={onSelectSafe}
                className="rounded-md border border-slate-700 px-3 py-1.5 font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap"
              >
                Cocher SÛR
              </button>
              <button
                type="button"
                onClick={onClearAll}
                className="rounded-md border border-slate-700 px-3 py-1.5 font-medium text-slate-300 transition-colors hover:bg-slate-800 whitespace-nowrap"
              >
                Tout décocher
              </button>
            </div>
          </div>

          {/* Grouped rules */}
          <div className="space-y-6">
            {CATEGORY_ORDER.map((category) => {
              const items = filtered.filter((r) => r.category === category);
              if (items.length === 0) return null;
              const info = CATEGORY_LABELS[category];
              return (
                <section key={category}>
                  <div className="mb-2.5">
                    <h2 className="text-base font-semibold text-slate-100">{info.title}</h2>
                    <p className="text-xs text-slate-400">{info.subtitle}</p>
                  </div>
                  <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-[#111827]">
                    {items.map((rule) => {
                      const isBlocked = rule.risk === 'BLOQUÉ';
                      const checked = selectedIds.has(rule.id);
                      const riskColor =
                        rule.risk === 'SÛR'
                          ? 'text-emerald-400'
                          : rule.risk === 'ATTENTION'
                          ? 'text-amber-400'
                          : 'text-red-400';
                      return (
                        <label
                          key={rule.id}
                          className={`grid grid-cols-[24px_1fr_auto] items-start gap-3 px-4 py-3 text-sm transition-colors sm:grid-cols-[24px_1fr_100px_90px] ${
                            isBlocked ? 'cursor-not-allowed opacity-75' : 'cursor-pointer hover:bg-slate-800/40'
                          }`}
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            disabled={isBlocked}
                            onChange={() => onToggleRule(rule.id)}
                            className="mt-1 h-4 w-4 rounded border-slate-600 bg-slate-900 accent-sky-500 disabled:opacity-40"
                          />
                          <div className="min-w-0">
                            <div className="break-all font-mono text-xs font-medium text-slate-100">
                              {rule.target}
                            </div>
                            <div className="mt-0.5 text-xs text-slate-400">
                              {rule.description}
                              {rule.blockedReason && (
                                <span className="text-red-400"> — {rule.blockedReason}</span>
                              )}
                            </div>
                          </div>
                          <span className={`text-xs font-semibold ${riskColor}`}>
                            {rule.risk}
                          </span>
                          <span className="hidden text-right font-mono text-xs tabular-nums text-slate-300 sm:block">
                            {rule.estimateLabel}
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </section>
              );
            })}
            {filtered.length === 0 && (
              <div className="rounded-lg border border-slate-800 bg-[#111827] px-4 py-10 text-center text-sm text-slate-400">
                Aucune règle ne correspond à ce filtre.
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
