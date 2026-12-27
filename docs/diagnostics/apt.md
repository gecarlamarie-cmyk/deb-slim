# Diagnostic `apt`

Sous-module : `deb_slim.diagnostics.apt` (`run_apt_diagnostics(timeout=15.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `apt.broken_packages` | Paquets `dpkg` dans un état incohérent (`half-installed`, `half-configured`, etc., max 100 listés). | `dpkg-query -W` | `>= 1` : `FAIL`/`CRITICAL` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `apt.residual_configs` | Paquets supprimés conservant des fichiers de configuration (`rc`, max 100 listés). | `dpkg-query -W` | `>= 10` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`FUTURE_ACTION`) |
| `apt.dependency_health` | Vérification locale non destructive des dépendances. | `apt-get check -s` | Échec : `FAIL`/`CRITICAL` ; sinon `OK`/`INFO` | Non (`NONE`) si OK, sinon `MANUAL` |
| `apt.pending_updates` | Estimation des mises à jour et correctifs de sécurité à partir du **cache local uniquement**. | `apt-get -s -o Debug::NoLocking=1 upgrade` + mtime `/var/lib/apt/lists` | `security_count > 0` : `WARNING`/`CRITICAL` ; `upgradable > 0` ou cache `> 14j` : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |
| `apt.held_packages` | Paquets bloqués via `apt-mark hold` (max 100 listés). | `apt-mark showhold` | `OK`/`INFO` | Non (`NONE`) |
| `apt.meta_packages` | Détection des méta-paquets bureau GNOME/KDE protégeant la session graphique. | `deb_slim.meta_detector` | `OK`/`INFO` | `DEB_SLIM_RULE` (`gnome_minimal`, informative) |

## Garanties

- **Aucun accès réseau** : `apt-get update` n'est jamais exécuté.
- **Aucun verrou pris** : la simulation de mise à jour utilise `-o Debug::NoLocking=1`.
- Aucun paquet n'est installé, supprimé ou purgé.
