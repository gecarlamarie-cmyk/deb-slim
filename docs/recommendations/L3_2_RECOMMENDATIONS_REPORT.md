# Rapport de validation — deb-slim L3.2 : Moteur de recommandations

**Statut** : Validé  
**Référence de conception** : `docs/architecture/L3_1_CLEANING_DESIGN.md`  
**Documentation** : `docs/recommendations/README.md`

---

## 1. Livrables créés / mis à jour

### Code métier
- `deb-slim/deb_slim/meta_detector.py` : ajout du motif dynamique `"libmutter-*"` à `GNOME_CRITICAL_PACKAGES` (couverture des transitions ABI Debian 13 Trixie).
- `deb-slim/deb_slim/rules_engine.py` :
  - Profils cumulatifs `PRUDENT` (défaut initial), `ÉQUILIBRÉ`, `AVANCÉ` (`CleaningProfile`, `normalize_profile`, `VALID_PROFILES`, `DEFAULT_PROFILE`).
  - Table `RULE_METADATA_DEFAULTS` couvrant les **52 règles** existantes de `rules/rules.yaml` (répartition : 11 `PRUDENT`, 24 `ÉQUILIBRÉ`, 49 `AVANCÉ`, 3 manuelles/utilitaires exclues).
  - Enrichissement rétrocompatible de `RuleItem` (`profiles`, `justification`, `consequences`, `protection_conditions`, `requires_simulation`, `requires_explicit_opt_in`, `requires_reboot`, `detector_id`).
  - Fusion immuable des protections intégrées (`_union_protections`) : un fichier YAML vide ne peut jamais désactiver une protection.
  - Règles personnalisées inconnues : `profiles = []` et `requires_simulation = True` par défaut.
  - Analyse complète de `apt-get --simulate` (`parse_apt_simulate_details`, `analyze_apt_remove_simulation`) détectant `Remv`, `Purg`, `Inst`, `Conf`, `Del`, cohérence du résumé chiffré, erreurs et troncature.
  - Comparaison exacte des versions Debian via `dpkg --compare-versions` (`compare_debian_versions`, `sort_kernel_packages_desc`).
- `deb-slim/deb_slim/analysis/` :
  - `models.py` : `EstimationConfidence`, `EstimationDetail`, `DetectorResult`, `RecommendationItem`, `RecommendationReport`.
  - `size_estimator.py` : mesure disque réelle `st_blocks * 512`, support fichiers creux, déduplication globale par `(st_dev, st_ino)` (`InodeTracker`), pas de suivi des liens symboliques, mesures APT archives/listes et fourchette prudente `journalctl --disk-usage`.
  - `apt_analyzer.py` : simulations APT strictes, détection des paquets protégés et changements inattendus, gel en cas d'état `apt.broken_packages`, vérification `replace_with`, analyse des orphelins (`apt-get autoremove --simulate`) et séparation informative des résidus `rc`.
  - `detectors.py` : `detect_app_caches` (alertes processus actifs via `/proc/*/comm`), `detect_old_kernels` (noyau actif + 1 secours + paquets compagnons `headers`/`modules`), `detect_duplicate_installers` (vérification `/opt` ou `dpkg`, empreinte SHA-256, âge minimal 24 h), `detect_large_directories` (`PROTÉGÉ` / `NETTOYABLE` / `NEUTRE`).
  - `recommender.py` : `build_recommendations`, `explain_recommendation`, `summarize_profiles`.
  - `__init__.py` : exports publics du package.

### Tests et documentation
- `deb-slim/tests/test_recommendations.py` : tests unitaires et de non-régression L3.2 (23 tests).
- `docs/recommendations/README.md` : guide du moteur L3.2 et exemples d'utilisation.
- `docs/recommendations/L3_2_RECOMMENDATIONS_REPORT.md` : présent rapport.

---

## 2. Garanties vérifiées

1. **Profil initial `PRUDENT`** : `DEFAULT_PROFILE == "PRUDENT"`, `normalize_profile(None) == "PRUDENT"`.
2. **Aucune exécution automatique** : `auto_executable=False` et `auto_execution_allowed=False` sur tous les rapports et éléments.
3. **Inviolabilité des règles bloquées** : les chemins protégés, paquets critiques (incluant `libmutter-16-0`), dépendances méta-paquets GNOME et `gnome-minimal` ne sont jamais proposés quel que soit le profil.
4. **Rigueur APT** :
   - Toute simulation échouée, expirée, vide, tronquée ou au résumé incohérent est refusée (`SIMULATION_INCOMPLETE`, `reclaimable_bytes = 0`).
   - Les installations/mises à niveau inattendues (`Inst`) sont refusées (`CHANGEMENTS_INATTENDUS`).
   - Les suppressions en cascade sont signalées (`OK_CASCADE`) et bloquées si elles touchent un paquet protégé.
   - Un état dpkg cassé issu du diagnostic L2 gèle l'ensemble des recommandations APT.
   - Le remplacement `replace_with` (ex. `locales-all` → `locales`) est bloqué tant que le paquet cible n'est pas installé.
5. **Pas de confusion taille de dossier / espace récupérable** :
   - Déduplication des chemins parents/enfants et des liens durs par `(st_dev, st_ino)`.
   - `reclaimable_bytes = 0` pour les règles `BLOQUÉ`, les doublons non vérifiés et les simulations APT non fiables.
   - Dossiers `NEUTRE` volumineux classés dans `manual_items` (jamais sélectionnés).
   - Journaux systemd estimés par fourchette prudente `[0, 80 %]`.

---

## 3. Résultats des tests et vérification syntaxique

- **Commande** : `PYTHONPATH=deb-slim python3 -m unittest discover -s deb-slim/tests -q`
- **Résultat** : **`Ran 187 tests in 21.490s — OK (skipped=2)`** (164 tests existants tous verts + 23 nouveaux tests L3.2 dont 1 ignoré car `PyYAML` n'est pas installé dans l'environnement d'exécution ; les 52 identifiants de `rules/rules.yaml` ont néanmoins été vérifiés directement par analyse textuelle).
- **Vérification AST** : **`AST OK: 58 files`** sur l'ensemble des fichiers Python de `deb-slim/`.

---

## 4. Points de vigilance pour Debian 13 (L3.3+)

- Tester en conditions réelles sur une VM Debian 13 avec `PyYAML` installé le chargement complet de `rules/rules.yaml` via `build_rules_list()` et les sorties réelles de `apt-get --simulate`, `dpkg-query` et `journalctl --disk-usage`.
- L'intégration IPC/worker, API web, CLI (`analyze`, `plan`) et interface graphique est prévue dans l'étape suivante.
