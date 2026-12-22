import type {
  CleanupRule,
  DiskUsageSummary,
  HistoryEntry,
  HomeDirUsage,
  RuleCategory,
  ScanNode,
} from '../types/debSlim';

const MiB = 1024 * 1024;
const GiB = 1024 * MiB;

export const REFERENCE_DISK: DiskUsageSummary = {
  mountPoint: '/',
  totalBytes: 64 * GiB,
  usedBytes: Math.round(41.6 * GiB),
  freeBytes: Math.round(22.4 * GiB),
  usedPercent: 65.0,
};

export const REFERENCE_TOP_HOME: HomeDirUsage[] = [
  { path: '/home/dev/.cache/ms-playwright', user: 'dev', itemCount: 4128, sizeBytes: Math.round(1.18 * GiB), category: 'Cache jetable' },
  { path: '/home/dev/.cache/uv', user: 'dev', itemCount: 9412, sizeBytes: Math.round(890 * MiB), category: 'Cache jetable' },
  { path: '/home/alice/.cache/BraveSoftware', user: 'alice', itemCount: 6821, sizeBytes: Math.round(640 * MiB), category: 'Cache jetable' },
  { path: '/home/dev/projets', user: 'dev', itemCount: 18420, sizeBytes: Math.round(2.45 * GiB), category: 'Code' },
  { path: '/home/dev/.config/BraveSoftware', user: 'dev', itemCount: 1940, sizeBytes: Math.round(412 * MiB), category: 'Données / Config' },
  { path: '/home/dev/.cache/pip', user: 'dev', itemCount: 1208, sizeBytes: Math.round(330 * MiB), category: 'Cache jetable' },
  { path: '/home/alice/.local/share/Trash', user: 'alice', itemCount: 314, sizeBytes: Math.round(285 * MiB), category: 'Cache jetable' },
  { path: '/home/dev/.cache/copilot-sdk', user: 'dev', itemCount: 742, sizeBytes: Math.round(256 * MiB), category: 'Cache jetable' },
  { path: '/home/alice/Téléchargements', user: 'alice', itemCount: 12, sizeBytes: Math.round(495 * MiB), category: 'Doublon' },
  { path: '/home/dev/.npm', user: 'dev', itemCount: 3810, sizeBytes: Math.round(218 * MiB), category: 'Cache jetable' },
];

export const REFERENCE_SCAN_TREE: ScanNode = {
  name: '/home',
  path: '/home',
  sizeBytes: Math.round(7.61 * GiB),
  apparentBytes: Math.round(7.48 * GiB),
  isDir: true,
  itemCount: 46887,
  children: [
    {
      name: 'dev',
      path: '/home/dev',
      sizeBytes: Math.round(5.68 * GiB),
      apparentBytes: Math.round(5.59 * GiB),
      isDir: true,
      itemCount: 37810,
      children: [
        {
          name: '.cache',
          path: '/home/dev/.cache',
          sizeBytes: Math.round(2.74 * GiB),
          apparentBytes: Math.round(2.71 * GiB),
          isDir: true,
          itemCount: 16480,
          children: [
            { name: 'ms-playwright', path: '/home/dev/.cache/ms-playwright', sizeBytes: Math.round(1.18 * GiB), apparentBytes: Math.round(1.17 * GiB), isDir: true, itemCount: 4128 },
            { name: 'uv', path: '/home/dev/.cache/uv', sizeBytes: Math.round(890 * MiB), apparentBytes: Math.round(882 * MiB), isDir: true, itemCount: 9412 },
            { name: 'pip', path: '/home/dev/.cache/pip', sizeBytes: Math.round(330 * MiB), apparentBytes: Math.round(326 * MiB), isDir: true, itemCount: 1208 },
            { name: 'copilot-sdk', path: '/home/dev/.cache/copilot-sdk', sizeBytes: Math.round(256 * MiB), apparentBytes: Math.round(252 * MiB), isDir: true, itemCount: 742 },
            { name: 'tracker3', path: '/home/dev/.cache/tracker3', sizeBytes: Math.round(108 * MiB), apparentBytes: Math.round(105 * MiB), isDir: true, itemCount: 642 },
            { name: 'thumbnails', path: '/home/dev/.cache/thumbnails', sizeBytes: Math.round(42 * MiB), apparentBytes: Math.round(40 * MiB), isDir: true, itemCount: 348 },
          ],
        },
        {
          name: 'projets',
          path: '/home/dev/projets',
          sizeBytes: Math.round(2.45 * GiB),
          apparentBytes: Math.round(2.4 * GiB),
          isDir: true,
          itemCount: 18420,
          children: [
            { name: 'deb-slim', path: '/home/dev/projets/deb-slim', sizeBytes: Math.round(24 * MiB), apparentBytes: Math.round(23 * MiB), isDir: true, itemCount: 84 },
            { name: 'platform-api', path: '/home/dev/projets/platform-api', sizeBytes: Math.round(1.4 * GiB), apparentBytes: Math.round(1.37 * GiB), isDir: true, itemCount: 12400 },
            { name: 'docs-site', path: '/home/dev/projets/docs-site', sizeBytes: Math.round(1.02 * GiB), apparentBytes: Math.round(1.0 * GiB), isDir: true, itemCount: 5936 },
          ],
        },
        {
          name: '.config',
          path: '/home/dev/.config',
          sizeBytes: Math.round(430 * MiB),
          apparentBytes: Math.round(426 * MiB),
          isDir: true,
          itemCount: 2048,
          children: [
            { name: 'BraveSoftware', path: '/home/dev/.config/BraveSoftware', sizeBytes: Math.round(412 * MiB), apparentBytes: Math.round(408 * MiB), isDir: true, itemCount: 1940 },
            { name: 'gh', path: '/home/dev/.config/gh', sizeBytes: 12288, apparentBytes: 8412, isDir: true, itemCount: 4 },
            { name: 'vibe', path: '/home/dev/.config/vibe', sizeBytes: Math.round(18 * MiB), apparentBytes: Math.round(18 * MiB), isDir: true, itemCount: 104 },
          ],
        },
        {
          name: '.npm',
          path: '/home/dev/.npm',
          sizeBytes: Math.round(218 * MiB),
          apparentBytes: Math.round(214 * MiB),
          isDir: true,
          itemCount: 3810,
        },
      ],
    },
    {
      name: 'alice',
      path: '/home/alice',
      sizeBytes: Math.round(1.93 * GiB),
      apparentBytes: Math.round(1.89 * GiB),
      isDir: true,
      itemCount: 9077,
      children: [
        {
          name: '.cache',
          path: '/home/alice/.cache',
          sizeBytes: Math.round(920 * MiB),
          apparentBytes: Math.round(905 * MiB),
          isDir: true,
          itemCount: 8400,
          children: [
            { name: 'BraveSoftware', path: '/home/alice/.cache/BraveSoftware', sizeBytes: Math.round(640 * MiB), apparentBytes: Math.round(630 * MiB), isDir: true, itemCount: 6821 },
            { name: 'mozilla', path: '/home/alice/.cache/mozilla', sizeBytes: Math.round(196 * MiB), apparentBytes: Math.round(192 * MiB), isDir: true, itemCount: 1120 },
            { name: 'fontconfig', path: '/home/alice/.cache/fontconfig', sizeBytes: Math.round(32 * MiB), apparentBytes: Math.round(32 * MiB), isDir: true, itemCount: 214 },
            { name: 'thumbnails', path: '/home/alice/.cache/thumbnails', sizeBytes: Math.round(52 * MiB), apparentBytes: Math.round(51 * MiB), isDir: true, itemCount: 245 },
          ],
        },
        {
          name: 'Téléchargements',
          path: '/home/alice/Téléchargements',
          sizeBytes: Math.round(495 * MiB),
          apparentBytes: Math.round(494 * MiB),
          isDir: true,
          itemCount: 12,
          children: [
            { name: 'GitHub-Copilot-linux-x64.AppImage', path: '/home/alice/Téléchargements/GitHub-Copilot-linux-x64.AppImage', sizeBytes: Math.round(192 * MiB), apparentBytes: Math.round(192 * MiB), isDir: false, itemCount: 1 },
            { name: 'Mistral-Vibe-1.4.AppImage', path: '/home/alice/Téléchargements/Mistral-Vibe-1.4.AppImage', sizeBytes: Math.round(168 * MiB), apparentBytes: Math.round(168 * MiB), isDir: false, itemCount: 1 },
            { name: 'le-chat-desktop_1.4.0_amd64.deb', path: '/home/alice/Téléchargements/le-chat-desktop_1.4.0_amd64.deb', sizeBytes: Math.round(135 * MiB), apparentBytes: Math.round(135 * MiB), isDir: false, itemCount: 1 },
          ],
        },
        {
          name: '.local',
          path: '/home/alice/.local',
          sizeBytes: Math.round(540 * MiB),
          apparentBytes: Math.round(535 * MiB),
          isDir: true,
          itemCount: 665,
          children: [
            { name: 'share/Trash', path: '/home/alice/.local/share/Trash', sizeBytes: Math.round(285 * MiB), apparentBytes: Math.round(282 * MiB), isDir: true, itemCount: 314 },
            { name: 'share/keyrings', path: '/home/alice/.local/share/keyrings', sizeBytes: 65536, apparentBytes: 61440, isDir: true, itemCount: 3 },
          ],
        },
      ],
    },
  ],
};

export const CATEGORY_LABELS: Record<RuleCategory, { title: string; subtitle: string }> = {
  caches_users: {
    title: '1. Caches utilisateurs',
    subtitle: 'Dossiers régénérables sous /home/*/.cache, Corbeille et historique Vibe. Ne touche jamais à ~/.config.',
  },
  duplicate_apps: {
    title: '1b. Doublons AppImage et .deb',
    subtitle: 'Installateurs présents dans Téléchargements / Downloads alors que les binaires sont déjà dans /opt.',
  },
  apt: {
    title: '3. Paquets APT optionnels',
    subtitle: 'Chaque paquet passe par apt-get remove --simulate avant toute suppression.',
  },
  kernel: {
    title: '4. Anciens noyaux Linux',
    subtitle: 'Conserve toujours le noyau courant (uname -r) et au moins un noyau de secours récent.',
  },
  system: {
    title: '5. Post-traitement global',
    subtitle: 'Dépendances orphelines, caches APT, rotation journald et mise à jour desktop-database.',
  },
  desktop: {
    title: '6. Raccourcis globaux GNOME',
    subtitle: 'Création idempotente pour GitHub Copilot et correction des doubles extensions Vibe.',
  },
};

export const PROTECTED_PATHS = [
  '~/.config/**',
  '~/.config/gh/**',
  '~/.config/BraveSoftware/**',
  '~/.config/vibe/**',
  '~/.vibe/config.toml',
  '~/.local/share/keyrings/**',
  '~/.local/share/pki/**',
  '~/.git-credentials',
  '~/.ssh/**',
];

export const PROTECTED_PACKAGES = [
  'gnome-shell',
  'gdm3',
  'nautilus',
  'nautilus-data',
  'gnome-control-center-data',
  'xserver-xorg-core',
  'libc6',
  'systemd',
  'bash',
  'coreutils',
  'network-manager',
  'seahorse',
  'libwebkit2gtk*',
  'libmozjs*',
  'libllvm*',
  'libicu*',
  'mesa-libgallium',
];

export const PRESERVED_APPS = [
  { name: 'GNOME Desktop', location: 'gnome-shell / gdm3', scope: 'Tous les utilisateurs' },
  { name: 'Brave Browser', location: '/usr/bin/brave-browser', scope: 'Cookies intacts (~/.config)' },
  { name: 'GitHub Copilot', location: '/opt/github-copilot/', scope: 'Raccourci global .desktop' },
  { name: 'Mistral Vibe', location: '/opt/Vibe/ · le-chat-desktop', scope: 'Config intacte (.vibe/config.toml)' },
];

export const DEFAULT_RULES: CleanupRule[] = [
  // Section 1: Caches utilisateurs
  { id: 'cache-playwright', category: 'caches_users', action: 'dir', target: '/home/*/.cache/ms-playwright', safe: true, risk: 'SÛR', description: 'Cache navigateurs Playwright, re-téléchargé si besoin', estimateBytes: Math.round(1.18 * GiB), estimateLabel: '1.18 GiB', matchedCount: 1 },
  { id: 'cache-uv', category: 'caches_users', action: 'dir', target: '/home/*/.cache/uv', safe: true, risk: 'SÛR', description: 'Cache Python uv, régénéré automatiquement', estimateBytes: Math.round(890 * MiB), estimateLabel: '890 MiB', matchedCount: 1 },
  { id: 'cache-brave-http', category: 'caches_users', action: 'dir', target: '/home/*/.cache/BraveSoftware', safe: true, risk: 'SÛR', description: 'Cache HTTP Brave uniquement (cookies intacts dans ~/.config/BraveSoftware)', estimateBytes: Math.round(640 * MiB), estimateLabel: '640 MiB', matchedCount: 1 },
  { id: 'cache-pip', category: 'caches_users', action: 'dir', target: '/home/*/.cache/pip', safe: true, risk: 'SÛR', description: 'Cache téléchargements pip Python', estimateBytes: Math.round(330 * MiB), estimateLabel: '330 MiB', matchedCount: 1 },
  { id: 'user-trash', category: 'caches_users', action: 'dir', target: '/home/*/.local/share/Trash/*', safe: true, risk: 'SÛR', description: 'Corbeille utilisateur', estimateBytes: Math.round(285 * MiB), estimateLabel: '285 MiB', matchedCount: 1 },
  { id: 'cache-copilot-sdk', category: 'caches_users', action: 'dir', target: '/home/*/.cache/copilot-sdk', safe: true, risk: 'SÛR', description: 'Cache Copilot SDK, re-téléchargé si besoin', estimateBytes: Math.round(256 * MiB), estimateLabel: '256 MiB', matchedCount: 1 },
  { id: 'user-npm-global', category: 'caches_users', action: 'dir', target: '/home/*/.npm', safe: true, risk: 'SÛR', description: 'Cache global npm', estimateBytes: Math.round(218 * MiB), estimateLabel: '218 MiB', matchedCount: 1 },
  { id: 'cache-mozilla', category: 'caches_users', action: 'dir', target: '/home/*/.cache/mozilla', safe: true, risk: 'SÛR', description: 'Cache Firefox / Thunderbird', estimateBytes: Math.round(196 * MiB), estimateLabel: '196 MiB', matchedCount: 1 },
  { id: 'cache-copilot-desktop', category: 'caches_users', action: 'dir', target: '/home/*/.cache/copilot-desktop-gh-*', safe: true, risk: 'SÛR', description: 'Cache binaire Copilot desktop', estimateBytes: Math.round(180 * MiB), estimateLabel: '180 MiB', matchedCount: 1 },
  { id: 'cache-npm', category: 'caches_users', action: 'dir', target: '/home/*/.cache/npm', safe: true, risk: 'SÛR', description: 'Cache HTTP npm', estimateBytes: Math.round(140 * MiB), estimateLabel: '140 MiB', matchedCount: 1 },
  { id: 'cache-copilot-git', category: 'caches_users', action: 'dir', target: '/home/*/.cache/github-copilot-git-*', safe: true, risk: 'SÛR', description: 'Cache binaire Copilot git', estimateBytes: Math.round(120 * MiB), estimateLabel: '120 MiB', matchedCount: 1 },
  { id: 'cache-tracker3', category: 'caches_users', action: 'dir', target: '/home/*/.cache/tracker3', safe: true, risk: 'SÛR', description: 'Index de recherche GNOME, reconstruit automatiquement', estimateBytes: Math.round(108 * MiB), estimateLabel: '108 MiB', matchedCount: 1 },
  { id: 'cache-thumbnails', category: 'caches_users', action: 'dir', target: '/home/*/.cache/thumbnails', safe: true, risk: 'SÛR', description: 'Miniatures GNOME, régénérées', estimateBytes: Math.round(94 * MiB), estimateLabel: '94 MiB', matchedCount: 2 },
  { id: 'cache-fontconfig', category: 'caches_users', action: 'dir', target: '/home/*/.cache/fontconfig', safe: true, risk: 'SÛR', description: 'Cache polices système, régénéré', estimateBytes: Math.round(32 * MiB), estimateLabel: '32 MiB', matchedCount: 1 },
  { id: 'vibe-history', category: 'caches_users', action: 'file', target: '/home/*/.vibe/vibehistory', safe: true, risk: 'SÛR', description: 'Historique conversations Vibe (préserve le code et config.toml)', estimateBytes: Math.round(12 * MiB), estimateLabel: '12 MiB', matchedCount: 1 },
  // Guard demonstration row: always blocked!
  { id: 'guard-config-gh', category: 'caches_users', action: 'file', target: '/home/*/.config/gh/hosts.yml', safe: false, risk: 'BLOQUÉ', description: 'Token GitHub CLI protégé par protected_paths', estimateBytes: 0, estimateLabel: 'Protégé', blockedReason: "Correspond au chemin protégé '~/.config/gh/**'" },

  // Section 1b: Doublons
  { id: 'dup-fr-copilot-appimage', category: 'duplicate_apps', action: 'file', target: '/home/*/Téléchargements/*[Cc]opilot*.AppImage', safe: true, risk: 'ATTENTION', description: 'Doublon AppImage Copilot déjà déployé dans /opt/github-copilot/', estimateBytes: Math.round(192 * MiB), estimateLabel: '192 MiB', matchedCount: 1 },
  { id: 'dup-fr-vibe-appimage', category: 'duplicate_apps', action: 'file', target: '/home/*/Téléchargements/*[Vv]ibe*.AppImage', safe: true, risk: 'ATTENTION', description: 'Doublon AppImage Vibe déjà déployé dans /opt/Vibe/', estimateBytes: Math.round(168 * MiB), estimateLabel: '168 MiB', matchedCount: 1 },
  { id: 'dup-fr-vibe-deb', category: 'duplicate_apps', action: 'file', target: '/home/*/Téléchargements/*[Vv]ibe*.deb', safe: true, risk: 'ATTENTION', description: 'Doublon paquet .deb Vibe déjà installé', estimateBytes: Math.round(135 * MiB), estimateLabel: '135 MiB', matchedCount: 1 },
  { id: 'dup-en-copilot-appimage', category: 'duplicate_apps', action: 'file', target: '/home/*/Downloads/*[Cc]opilot*.AppImage', safe: true, risk: 'ATTENTION', description: 'Doublon AppImage Copilot (dossier Downloads)', estimateBytes: 0, estimateLabel: '0 B', matchedCount: 0 },
  { id: 'dup-en-vibe-appimage', category: 'duplicate_apps', action: 'file', target: '/home/*/Downloads/*[Vv]ibe*.AppImage', safe: true, risk: 'ATTENTION', description: 'Doublon AppImage Vibe (dossier Downloads)', estimateBytes: 0, estimateLabel: '0 B', matchedCount: 0 },
  { id: 'dup-en-vibe-deb', category: 'duplicate_apps', action: 'file', target: '/home/*/Downloads/*[Vv]ibe*.deb', safe: true, risk: 'ATTENTION', description: 'Doublon paquet .deb Vibe (dossier Downloads)', estimateBytes: 0, estimateLabel: '0 B', matchedCount: 0 },

  // Section 3: APT packages
  { id: 'apt-locales-all', category: 'apt', action: 'apt', target: 'locales-all', safe: true, risk: 'ATTENTION', replaceWith: 'locales', description: 'Remplacer par locales ciblées (fr_FR.UTF-8, en_US.UTF-8)', estimateBytes: Math.round(230 * MiB), estimateLabel: '230 MiB', aptSimulateOutput: 'Reading package lists...\nThe following packages will be REMOVED:\n  locales-all\nRemv locales-all [2.41-4]' },
  { id: 'apt-ibus-data', category: 'apt', action: 'apt', target: 'ibus-data', safe: false, risk: 'ATTENTION', aptConflictGnome: true, description: 'Saisie CJK/arabe — testé par simulation APT avant suppression', estimateBytes: Math.round(145 * MiB), estimateLabel: '145 MiB', aptSimulateOutput: 'Reading package lists...\nThe following packages will be REMOVED:\n  gnome-shell ibus ibus-data\nRemv gnome-shell [48.0-1]\nRemv ibus [1.5.31-1]\nRemv ibus-data [1.5.31-1]' },
  { id: 'apt-gnome-user-docs', category: 'apt', action: 'apt', target: 'gnome-user-docs', safe: true, risk: 'ATTENTION', description: 'Documentation locale GNOME', estimateBytes: Math.round(68 * MiB), estimateLabel: '68 MiB', aptSimulateOutput: 'Remv gnome-user-docs [48.0-1]' },
  { id: 'apt-pocketsphinx-en-us', category: 'apt', action: 'apt', target: 'pocketsphinx-en-us', safe: true, risk: 'ATTENTION', description: 'Reconnaissance vocale anglaise', estimateBytes: Math.round(42 * MiB), estimateLabel: '42 MiB', aptSimulateOutput: 'Remv pocketsphinx-en-us [0.8-2]' },
  { id: 'apt-libflite1', category: 'apt', action: 'apt', target: 'libflite1', safe: true, risk: 'ATTENTION', description: 'Synthèse vocale Flite', estimateBytes: Math.round(28 * MiB), estimateLabel: '28 MiB', aptSimulateOutput: 'Remv libflite1 [2.2-6]' },
  { id: 'apt-samba-libs', category: 'apt', action: 'apt', target: 'samba-libs', safe: true, risk: 'ATTENTION', description: 'Bibliothèques de partage réseau SMB', estimateBytes: Math.round(26 * MiB), estimateLabel: '26 MiB', aptSimulateOutput: 'Remv samba-libs [2:4.21.4+dfsg-1]' },
  { id: 'apt-orca', category: 'apt', action: 'apt', target: 'orca', safe: true, risk: 'ATTENTION', description: "Lecteur d'écran d'accessibilité", estimateBytes: Math.round(24 * MiB), estimateLabel: '24 MiB', aptSimulateOutput: 'Remv orca [48.0-1]' },
  { id: 'apt-fonts-urw-base35', category: 'apt', action: 'apt', target: 'fonts-urw-base35', safe: true, risk: 'ATTENTION', description: 'Polices PostScript URW Base35', estimateBytes: Math.round(22 * MiB), estimateLabel: '22 MiB', aptSimulateOutput: 'Remv fonts-urw-base35 [20200910-8]' },
  { id: 'apt-mythes-en-us', category: 'apt', action: 'apt', target: 'mythes-en-us', safe: true, risk: 'ATTENTION', description: 'Thésaurus anglais', estimateBytes: Math.round(19 * MiB), estimateLabel: '19 MiB', aptSimulateOutput: 'Remv mythes-en-us [1:25.2.0-1]' },
  { id: 'apt-liblouis-data', category: 'apt', action: 'apt', target: 'liblouis-data', safe: true, risk: 'ATTENTION', description: 'Données braille', estimateBytes: Math.round(18 * MiB), estimateLabel: '18 MiB', aptSimulateOutput: 'Remv liblouis-data [3.32.0-1]' },
  { id: 'apt-espeak-ng-data', category: 'apt', action: 'apt', target: 'espeak-ng-data', safe: true, risk: 'ATTENTION', description: 'Données synthèse vocale eSpeak', estimateBytes: Math.round(16 * MiB), estimateLabel: '16 MiB', aptSimulateOutput: 'Remv espeak-ng-data [1.51+dfsg-12]' },
  { id: 'apt-fonts-droid-fallback', category: 'apt', action: 'apt', target: 'fonts-droid-fallback', safe: true, risk: 'ATTENTION', description: 'Polices Android fallback', estimateBytes: Math.round(14 * MiB), estimateLabel: '14 MiB', aptSimulateOutput: 'Remv fonts-droid-fallback [1:6.0.1r16-1.1]' },
  { id: 'apt-speech-dispatcher', category: 'apt', action: 'apt', target: 'speech-dispatcher', safe: true, risk: 'ATTENTION', description: 'Démon de synthèse vocale', estimateBytes: Math.round(12 * MiB), estimateLabel: '12 MiB', aptSimulateOutput: 'Remv speech-dispatcher [0.12.0-1]' },
  { id: 'apt-libsane1', category: 'apt', action: 'apt', target: 'libsane1', safe: true, risk: 'ATTENTION', description: 'Pilotes scanner SANE', estimateBytes: Math.round(11 * MiB), estimateLabel: '11 MiB', aptSimulateOutput: 'Remv libsane1 [1.3.1-2]' },
  { id: 'apt-fonts-dejavu-extra', category: 'apt', action: 'apt', target: 'fonts-dejavu-extra', safe: true, risk: 'ATTENTION', description: 'Variantes DejaVu supplémentaires', estimateBytes: Math.round(11 * MiB), estimateLabel: '11 MiB', aptSimulateOutput: 'Remv fonts-dejavu-extra [2.37-8]' },
  { id: 'apt-ipp-usb', category: 'apt', action: 'apt', target: 'ipp-usb', safe: true, risk: 'ATTENTION', description: 'Impression IPP via USB', estimateBytes: Math.round(9 * MiB), estimateLabel: '9 MiB', aptSimulateOutput: 'Remv ipp-usb [0.9.28-1]' },
  { id: 'apt-xfonts-base', category: 'apt', action: 'apt', target: 'xfonts-base', safe: true, risk: 'ATTENTION', description: 'Polices X11 basiques', estimateBytes: Math.round(9 * MiB), estimateLabel: '9 MiB', aptSimulateOutput: 'Remv xfonts-base [1:1.0.5+nmu1]' },
  { id: 'apt-mythes-fr', category: 'apt', action: 'apt', target: 'mythes-fr', safe: true, risk: 'ATTENTION', description: 'Thésaurus français', estimateBytes: Math.round(8 * MiB), estimateLabel: '8 MiB', aptSimulateOutput: 'Remv mythes-fr [1:25.2.0-1]' },
  { id: 'apt-perl-tk', category: 'apt', action: 'apt', target: 'perl-tk', safe: true, risk: 'ATTENTION', description: 'Interface graphique Perl', estimateBytes: Math.round(7 * MiB), estimateLabel: '7 MiB', aptSimulateOutput: 'Remv perl-tk [1:804.036-1]' },
  { id: 'apt-libsane-common', category: 'apt', action: 'apt', target: 'libsane-common', safe: true, risk: 'ATTENTION', description: 'Fichiers communs scanner', estimateBytes: Math.round(6 * MiB), estimateLabel: '6 MiB', aptSimulateOutput: 'Remv libsane-common [1.3.1-2]' },
  { id: 'apt-7zip', category: 'apt', action: 'apt', target: '7zip', safe: true, risk: 'ATTENTION', description: 'Archiveur 7z (si zip/unzip suffisent)', estimateBytes: Math.round(5 * MiB), estimateLabel: '5 MiB', aptSimulateOutput: 'Remv 7zip [24.09+dfsg-2]' },
  { id: 'apt-ifrench-gut', category: 'apt', action: 'apt', target: 'ifrench-gut', safe: true, risk: 'ATTENTION', description: 'Ancien dictionnaire français ispell', estimateBytes: Math.round(4 * MiB), estimateLabel: '4 MiB', aptSimulateOutput: 'Remv ifrench-gut [1:1.0-32]' },

  // Section 4: Kernels
  {
    id: 'kernels-prune-old',
    category: 'kernel',
    action: 'kernel',
    target: 'linux-image-6.12.1-amd64, linux-image-6.12.5-amd64',
    safe: true,
    risk: 'ATTENTION',
    description: 'Conserve le noyau courant (6.12.10-amd64) et 1 secours (6.12.8-amd64). Purge les anciens.',
    estimateBytes: Math.round(650 * MiB),
    estimateLabel: '650 MiB',
  },

  // Section 5: Post-cleanup
  { id: 'apt-autoremove', category: 'system', action: 'system', target: 'apt-get autoremove --purge -y', safe: true, risk: 'ATTENTION', description: 'Supprime les dépendances APT orphelines', estimateBytes: Math.round(180 * MiB), estimateLabel: '180 MiB' },
  { id: 'apt-clean', category: 'system', action: 'system', target: 'apt-get clean', safe: true, risk: 'SÛR', description: 'Vide /var/cache/apt/archives', estimateBytes: Math.round(420 * MiB), estimateLabel: '420 MiB' },
  { id: 'apt-lists', category: 'system', action: 'system', target: 'rm -rf /var/lib/apt/lists/*', safe: true, risk: 'ATTENTION', description: 'Supprime les index APT (re-téléchargés au prochain apt update)', estimateBytes: Math.round(95 * MiB), estimateLabel: '95 MiB' },
  { id: 'journal-vacuum', category: 'system', action: 'journal', target: 'journalctl --vacuum-time=7d', safe: true, risk: 'SÛR', description: 'Réduit les logs systemd au-delà de 7 jours', estimateBytes: Math.round(310 * MiB), estimateLabel: '310 MiB' },
  { id: 'desktop-db', category: 'system', action: 'system', target: 'update-desktop-database /usr/share/applications', safe: true, risk: 'SÛR', description: 'Actualise la base des raccourcis GNOME pour tous les users', estimateBytes: 0, estimateLabel: '0 B' },

  // Section 6: Desktop shortcuts
  { id: 'desktop-github-copilot', category: 'desktop', action: 'desktop', target: '/usr/share/applications/github-copilot.desktop', safe: true, risk: 'SÛR', description: 'Copie l’icône vers /usr/share/pixmaps/github-copilot.png et valide le .desktop global', estimateBytes: 0, estimateLabel: '0 B' },
  { id: 'desktop-vibe-fix', category: 'desktop', action: 'desktop', target: 'ai.mistral.lechat.desktop', safe: true, risk: 'SÛR', description: 'Corrige les fichiers Vibe avec double extension (.desktop.desktop) ou espace', estimateBytes: 0, estimateLabel: '0 B' },
];

export const INITIAL_HISTORY: HistoryEntry[] = [
  {
    id: 'run-init-01',
    timestamp: '2026-12-22 10:14:02 UTC',
    mode: 'DRY-RUN',
    selectedCount: 0,
    removedCount: 0,
    skippedCount: 0,
    reclaimedBytes: 0,
    summary: 'Vérification initiale — mode conservateur (0 règle sélectionnée).',
    lines: [
      '2026-12-22 10:14:02 | INFO    | OS vérifié : Debian 13 (trixie)',
      '2026-12-22 10:14:02 | INFO    | rules.yaml chargé avec succès (0 case cochée par défaut)',
      '2026-12-22 10:14:02 | INFO    | 9 chemins protégés et 17 paquets critiques actifs',
    ],
  },
];
