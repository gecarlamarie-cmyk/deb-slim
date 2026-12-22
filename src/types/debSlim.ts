export type TabId = 'dashboard' | 'scan' | 'rules' | 'dryrun' | 'history' | 'deliverables';

export type RuleRisk = 'SÛR' | 'ATTENTION' | 'BLOQUÉ';

export type RuleCategory =
  | 'caches_users'
  | 'duplicate_apps'
  | 'apt'
  | 'kernel'
  | 'system'
  | 'desktop';

export interface DiskUsageSummary {
  mountPoint: string;
  totalBytes: number;
  usedBytes: number;
  freeBytes: number;
  usedPercent: number;
}

export interface HomeDirUsage {
  path: string;
  user: string;
  itemCount: number;
  sizeBytes: number;
  category: 'Cache jetable' | 'Doublon' | 'Données / Config' | 'Code';
}

export interface ScanNode {
  name: string;
  path: string;
  sizeBytes: number;
  apparentBytes: number;
  isDir: boolean;
  itemCount: number;
  children?: ScanNode[];
}

export interface CleanupRule {
  id: string;
  category: RuleCategory;
  action: 'file' | 'dir' | 'apt' | 'desktop' | 'journal' | 'kernel' | 'system';
  target: string;
  safe: boolean;
  risk: RuleRisk;
  description: string;
  estimateBytes: number;
  estimateLabel: string;
  matchedCount?: number;
  blockedReason?: string;
  aptSimulateOutput?: string;
  aptConflictGnome?: boolean;
  replaceWith?: string;
}

export interface DryRunItem {
  id: string;
  category: RuleCategory;
  target: string;
  decision: 'À SUPPRIMER' | 'SUPPRIMÉ' | 'CONSERVÉ' | 'SKIPPED' | 'BLOQUÉ' | 'SIMULÉ' | 'APPLIQUÉ';
  status: string;
  bytes: number;
  sizeLabel: string;
  detail: string;
  simulationOutput?: string;
}

export interface DryRunReport {
  mode: 'DRY-RUN' | 'APPLY';
  timestamp: string;
  selectedCount: number;
  removedCount: number;
  skippedCount: number;
  keptCount: number;
  reclaimedBytes: number;
  items: DryRunItem[];
}

export interface HistoryEntry {
  id: string;
  timestamp: string;
  mode: 'DRY-RUN' | 'APPLY';
  selectedCount: number;
  removedCount: number;
  skippedCount: number;
  reclaimedBytes: number;
  summary: string;
  lines: string[];
}

export interface RepoMeta {
  version: string;
  targetOs: string;
  rulesPath: string;
  rulesSha256: string;
  debFilename: string;
  debAvailable: boolean;
  debSizeBytes: number;
  debSha256: string;
}

export interface RepoFileEntry {
  path: string;
  sizeBytes: number;
  category: string;
}

export function formatBytes(bytes: number): string {
  const safe = Math.max(0, bytes);
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let val = safe;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i += 1;
  }
  return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(2)} ${units[i]}`;
}
