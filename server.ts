import express from 'express';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, 'deb-slim');
const RULES_PATH = path.join(REPO_ROOT, 'rules', 'rules.yaml');
const VERSION_PY_PATH = path.join(REPO_ROOT, 'deb_slim', 'version.py');

function readDebSlimVersion(): string {
  try {
    const content = fs.readFileSync(VERSION_PY_PATH, 'utf-8');
    const match = content.match(/^VERSION\s*=\s*["']([^"']+)["']/m);
    if (match && match[1]) return match[1];
  } catch {
    // Fallback below if version.py is unavailable
  }
  return '1.1.0';
}

const DEB_SLIM_VERSION = readDebSlimVersion();
const DEB_FILENAME = `deb-slim_${DEB_SLIM_VERSION}_amd64.deb`;
const DEB_SHA_FILENAME = `${DEB_FILENAME}.sha256`;
const TAR_FILENAME = `deb-slim-${DEB_SLIM_VERSION}.tar.gz`;
const DEB_PATH = path.join(REPO_ROOT, 'dist', DEB_FILENAME);
const DEB_SHA_PATH = path.join(REPO_ROOT, 'dist', DEB_SHA_FILENAME);
const PORT = Number(process.env.PORT || 3000);

const IGNORED_DIRS = new Set(['build', '__pycache__', '.pytest_cache', '.git']);
const ROOT_EXTRA_FILES = new Set([
  'install.sh',
  'release.sh',
  'test_integration.sh',
  'Makefile',
  'README.md',
  'CONTEXT.md',
  'CHANGELOG.md',
  'CONTRIBUTING.md',
]);

interface RepoFileEntry {
  path: string;
  sizeBytes: number;
  category: string;
}

function categorizeFile(relPath: string): string {
  if (relPath.startsWith('rules/')) return 'Règles YAML';
  if (relPath.startsWith('app/')) return 'Backend FastAPI';
  if (relPath.startsWith('deb_slim/')) return 'Moteur Python';
  if (relPath.startsWith('scanner/')) return 'Scanner disque';
  if (relPath.startsWith('templates/') || relPath.startsWith('static/')) return 'Frontend Jinja2';
  if (relPath.startsWith('tests/')) return 'Tests pytest';
  if (relPath.startsWith('packaging/') || relPath === 'install.sh') return 'Packaging .deb';
  if (relPath.startsWith('dist/')) return 'Artefacts compilés';
  return 'Projet';
}

function walkRepo(dir: string, base: string, acc: RepoFileEntry[]): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    const rel = path.relative(base, full).replace(/\\/g, '/');
    if (entry.isDirectory()) {
      walkRepo(full, base, acc);
    } else if (entry.isFile()) {
      const stat = fs.statSync(full);
      acc.push({
        path: rel,
        sizeBytes: stat.size,
        category: categorizeFile(rel),
      });
    }
  }
}

function resolveSafeRepoFile(relPath: string): string | null {
  if (!relPath || relPath.includes('\0')) return null;
  const resolved = path.resolve(REPO_ROOT, relPath);
  if (resolved !== REPO_ROOT && !resolved.startsWith(REPO_ROOT + path.sep)) {
    return null;
  }
  return resolved;
}

function sha256OfFile(filePath: string): string {
  if (!fs.existsSync(filePath)) return 'missing';
  return crypto.createHash('sha256').update(fs.readFileSync(filePath)).digest('hex');
}

async function createServer() {
  const app = express();
  app.use(express.json({ limit: '1mb' }));

  app.get('/api/meta', (_req, res) => {
    const rulesHash = sha256OfFile(RULES_PATH);
    const debExists = fs.existsSync(DEB_PATH);
    const debSize = debExists ? fs.statSync(DEB_PATH).size : 0;
    const debShaRaw = fs.existsSync(DEB_SHA_PATH)
      ? fs.readFileSync(DEB_SHA_PATH, 'utf-8').trim().split(/\s+/)[0]
      : sha256OfFile(DEB_PATH);

    res.json({
      version: DEB_SLIM_VERSION,
      targetOs: 'Debian 13 (trixie)',
      rulesPath: '/etc/deb-slim/rules.yaml',
      rulesSha256: rulesHash,
      debFilename: DEB_FILENAME,
      debAvailable: debExists,
      debSizeBytes: debSize,
      debSha256: debShaRaw,
    });
  });

  app.get('/api/repo/files', (_req, res) => {
    const files: RepoFileEntry[] = [];
    for (const rootFile of ROOT_EXTRA_FILES) {
      const fullRoot = path.join(__dirname, rootFile);
      if (fs.existsSync(fullRoot) && fs.statSync(fullRoot).isFile()) {
        files.push({
          path: rootFile,
          sizeBytes: fs.statSync(fullRoot).size,
          category: 'Racine dépôt',
        });
      }
    }
    walkRepo(REPO_ROOT, REPO_ROOT, files);
    files.sort((a, b) => a.path.localeCompare(b.path));
    res.json({ files });
  });

  app.get('/api/repo/file', (req, res) => {
    const relPath = String(req.query.path || '');
    const safePath = ROOT_EXTRA_FILES.has(relPath)
      ? path.join(__dirname, relPath)
      : resolveSafeRepoFile(relPath);
    if (!safePath || !fs.existsSync(safePath) || !fs.statSync(safePath).isFile()) {
      res.status(404).json({ error: 'Fichier introuvable' });
      return;
    }
    if (relPath.endsWith('.deb')) {
      res.json({
        path: relPath,
        binary: true,
        sizeBytes: fs.statSync(safePath).size,
        content: `[Archive binaire Debian — ${fs.statSync(safePath).size} octets]\nSHA256: ${sha256OfFile(safePath)}\nUtilisez le bouton « Télécharger .deb » pour récupérer ce paquet.`,
      });
      return;
    }
    const content = fs.readFileSync(safePath, 'utf-8');
    res.json({
      path: relPath,
      binary: false,
      sizeBytes: Buffer.byteLength(content, 'utf-8'),
      sha256: sha256OfFile(safePath),
      content,
    });
  });

  app.get('/api/repo/rules', (_req, res) => {
    if (!fs.existsSync(RULES_PATH)) {
      res.status(404).json({ error: 'rules.yaml introuvable' });
      return;
    }
    const content = fs.readFileSync(RULES_PATH, 'utf-8');
    res.json({
      path: 'rules/rules.yaml',
      sha256: sha256OfFile(RULES_PATH),
      content,
    });
  });

  app.post('/api/repo/rules', (req, res) => {
    const csrfHeader = String(req.headers['x-requested-with'] || '').trim().toLowerCase();
    if (csrfHeader !== 'deb-slim') {
      res.status(403).json({
        error: "Protection CSRF : en-tête 'X-Requested-With: deb-slim' requis.",
      });
      return;
    }
    const content = typeof req.body?.content === 'string' ? req.body.content : '';
    if (!content.trim() || content.length > 200_000) {
      res.status(400).json({ error: 'Contenu YAML invalide ou trop volumineux.' });
      return;
    }
    if (!content.includes('protected_paths') || !content.includes('protected_packages')) {
      res.status(400).json({
        error: 'Sécurité : les sections protected_paths et protected_packages doivent rester présentes.',
      });
      return;
    }
    fs.writeFileSync(RULES_PATH, content, 'utf-8');
    res.json({
      saved: true,
      sha256: sha256OfFile(RULES_PATH),
    });
  });

  app.get('/api/repo/download-deb', (_req, res) => {
    if (!fs.existsSync(DEB_PATH)) {
      res.status(404).json({ error: 'Paquet .deb non généré.' });
      return;
    }
    res.download(DEB_PATH, DEB_FILENAME);
  });

  app.get('/api/repo/download-deb-sha256', (_req, res) => {
    if (!fs.existsSync(DEB_SHA_PATH)) {
      res.status(404).json({ error: 'Fichier SHA256 introuvable.' });
      return;
    }
    res.download(DEB_SHA_PATH, DEB_SHA_FILENAME);
  });

  app.get('/api/repo/download-tar', (_req, res) => {
    res.setHeader('Content-Type', 'application/gzip');
    res.setHeader('Content-Disposition', `attachment; filename="${TAR_FILENAME}"`);
    const args = [
      '--exclude=deb-slim/build',
      '--exclude=__pycache__',
      '--exclude=.pytest_cache',
      '-czf',
      '-',
      'install.sh',
      'release.sh',
      'test_integration.sh',
      'Makefile',
      'README.md',
      'CONTEXT.md',
      'CHANGELOG.md',
      'CONTRIBUTING.md',
      'deb-slim',
    ];
    const child = execFile('tar', args, { cwd: __dirname, maxBuffer: 20 * 1024 * 1024 });
    child.stdout?.pipe(res);
    child.on('error', () => {
      if (!res.headersSent) res.status(500).end('Erreur tar');
    });
  });

  app.post('/api/repo/run-tests', async (_req, res) => {
    try {
      const output = await new Promise<string>((resolve, reject) => {
        execFile(
          'python3',
          ['-B', '-m', 'unittest', 'discover', '-s', 'deb-slim/tests', '-v'],
          {
            cwd: __dirname,
            maxBuffer: 4 * 1024 * 1024,
            env: {
              ...process.env,
              PYTHONPATH: process.env.PYTHONPATH
                ? `${REPO_ROOT}${path.delimiter}${process.env.PYTHONPATH}`
                : REPO_ROOT,
              PYTHONDONTWRITEBYTECODE: '1',
            },
          },
          (err, stdout, stderr) => {
            const combined = `${stdout}${stderr}`;
            if (err) {
              reject(new Error(combined || err.message));
              return;
            }
            resolve(combined);
          }
        );
      });
      res.json({ ok: true, output });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Erreur unittest';
      res.json({ ok: false, output: message });
    }
  });

  // Frontend Vite en dev ou static dist/ en production
  const isProd = process.env.NODE_ENV === 'production';
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`deb-slim workbench listening on http://localhost:${PORT}`);
  });
}

createServer();
