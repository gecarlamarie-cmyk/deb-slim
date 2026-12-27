# Moteur de recommandations deb-slim L3.2

Le module `deb_slim/analysis/` implémente le moteur de recommandations intelligent conçu dans `docs/architecture/L3_1_CLEANING_DESIGN.md`. Il fonctionne **strictement en lecture seule** et ne déclenche jamais aucune suppression.

## Profils de nettoyage

| Profil | Rôle | Règles `rules.yaml` v1 |
| --- | --- | --- |
| **`PRUDENT`** *(défaut initial)* | Caches purement régénérables, archive APT, rotation des journaux (> 7 j), mise à jour de l'index `.desktop`. | 11 règles |
| **`ÉQUILIBRÉ`** | `PRUDENT` + caches dev lourds (`playwright`, `copilot-*`, `~/.npm`), corbeille, doublons **vérifiés**, paquets orphelins APT simulés. | 24 règles cumulées |
| **`AVANCÉ`** | `ÉQUILIBRÉ` + `vibe-history`, `apt-lists`, anciens noyaux (actif + 1 secours conservés), paquets APT optionnels non bloqués. | 49 règles cumulées |
| **Exclus (manuels)** | `gnome-minimal` (opt-in manuel + redémarrage), raccourcis `desktop-github-copilot` et `desktop-vibe-fix`. | 3 règles |

## Garanties de sécurité

- **Aucune exécution automatique** : `auto_executable` et `auto_execution_allowed` valent toujours `False`.
- **Règles bloquées inviolables** : tout chemin protégé (`DEFAULT_PROTECTED_PATHS`), paquet critique (`DEFAULT_PROTECTED_PACKAGES`, `GNOME_CRITICAL_PACKAGES` incluant `libmutter-*`) ou dépendance d'un méta-paquet GNOME reste exclu de tous les profils.
- **Protections immuables** : un `rules.yaml` personnalisé ne peut pas supprimer les protections intégrées ni désactiver `requires_simulation` sur une règle destructive.
- **Règles inconnues prudentes** : toute règle ajoutée manuellement reçoit `profiles = []` et `requires_simulation = True`.
- **Zéro double comptage** : `InodeTracker` suit globalement `(st_dev, st_ino)` sur toutes les règles fichiers/dossiers/doublons.
- **Taille de dossier ≠ espace récupérable** :
  - Mesure disque réelle via `lstat().st_blocks * 512` (gestion correcte des fichiers creux, pas de suivi des liens symboliques).
  - Les dossiers `PROTÉGÉ`, `NEUTRE`, les règles `BLOQUÉ`, les doublons non vérifiés et les simulations APT non fiables affichent `reclaimable_bytes = 0`.
  - Les journaux systemd (`journalctl --disk-usage`) sont exprimés en fourchette prudente `[0, 80 %]`.

## Contrôles APT stricts

- Parse toutes les lignes de `apt-get --simulate` (`Remv`, `Purg`, `Inst`, `Conf`, `Del`, résumé chiffré, espace disque, marqueurs d'erreur).
- Détecte les paquets protégés sur les suppressions **et** les installations.
- Signale les suppressions en cascade (`OK_CASCADE`) et refuse les installations/mises à niveau inattendues (`CHANGEMENTS_INATTENDUS`, hors `replace_with` explicitement prévu).
- Refuse toute opération dont la simulation échoue, expire, est tronquée ou présente un résumé incohérent (`SIMULATION_INCOMPLETE`, `reclaimable_bytes = 0`).
- Gèle toutes les recommandations APT si le diagnostic L2 `apt.broken_packages` signale un état dpkg cassé.
- Pour `replace_with` (ex. `locales-all` → `locales`), bloque tant que le paquet de remplacement n'est pas installé ou vérifiable.

## Modules et API publique

- `deb_slim.analysis.build_recommendations(config=None, *, profile="PRUDENT", scan_result=None, diagnostic_report=None, rules=None, run_apt_simulations=True, run_detectors=True)` → `RecommendationReport`
- `deb_slim.analysis.explain_recommendation(item)` → `str`
- `deb_slim.analysis.summarize_profiles(...)` → comparaison des 3 profils sans double comptage
- `deb_slim.analysis.measure_paths_disk_usage(paths, inode_tracker=...)` → `EstimationDetail`
- `deb_slim.analysis.simulate_apt_package_removal(...)` → `(simulation, estimation)`
- `deb_slim.analysis.analyze_orphan_packages(...)` → `(DetectorResult, simulation, estimation)`
- `deb_slim.analysis.detect_app_caches(...)` / `detect_old_kernels(...)` / `detect_duplicate_installers(...)` / `detect_large_directories(...)`

## Exemple d'utilisation

```python
from deb_slim.analysis import build_recommendations
from scanner.disk_scanner import top_home_directories

scan = top_home_directories(include_summary=True)
report = build_recommendations(profile="PRUDENT", scan_result=scan)
print(report.profile, report.total_reclaimable_human, report.proposed_count)
for item in report.recommendations:
    if item.proposed:
        print(f"- {item.rule_id}: {item.explanation}")
```

## Exécution intelligente & CLI (L3.3)

Toutes les commandes `recommend` sont en **lecture seule / simulation par défaut** :

```bash
deb-slim recommend --profile prudent
deb-slim recommend --profile balanced
deb-slim recommend --profile advanced
```

Options disponibles :
- `--json` : sortie JSON structurée du rapport avant exécution (actions proposées/sélectionnées, gains estimés, risques, paquets/fichiers concernés, résultats de simulation, éléments protégés, motifs de blocage).
- `--rule <id>` : restreindre la sélection à certains identifiants (répétable).
- `--no-apt-sim` : aperçu hors ligne sans exécution des simulations APT.
- `--execute --confirm` : exécution réelle après revalidation immédiate, verrou exclusif, snapshot `dpkg` préalable si nécessaire et vérification post-exécution (sur Debian 13 uniquement).
- `--confirm-sensitive` : obligatoire dès qu'une opération sensible (`ATTENTION`, APT, noyau, `gnome_minimal`, irréversible) est sélectionnée.
- `--expect-digest <sha256>` : refuse l'exécution si l'état du système a changé depuis le rapport simulé.

