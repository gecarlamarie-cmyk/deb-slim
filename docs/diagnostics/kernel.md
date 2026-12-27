# Diagnostic `kernel`

Sous-module : `deb_slim.diagnostics.kernel` (`run_kernel_diagnostics(timeout=5.0)`).

## Contrôles

| ID | Description | Source | Seuils / gravité | Remédiation possible |
| :--- | :--- | :--- | :--- | :--- |
| `kernel.running` | Version, build et architecture du noyau Linux actif. | `platform.release`, `platform.version`, `platform.machine` | `OK`/`INFO` | Non (`NONE`) |
| `kernel.installed_images` | Inventaire des paquets `linux-image-*` et comptage des `linux-headers-*` (max 32 images). | `dpkg-query -W linux-image-* linux-headers-*` | `>= 5` images : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui si `>= 3` (`DEB_SLIM_RULE`: `old-kernels`) |
| `kernel.reboot_required` | Détecte `/run/reboot-required` (ou `/var/run/reboot-required`) ou une image noyau installée plus récente que le noyau actif. | Fichiers drapeau + `dpkg-query` | Requis : `WARNING`/`WARNING` ; sinon `OK`/`INFO` | Oui (`MANUAL`, `requires_reboot=true`) |
| `kernel.modules_present` | Vérifie la présence de `/lib/modules/<release>`, `/boot/vmlinuz-<release>` et `/boot/initrd.img-<release>`. | Système de fichiers (métadonnées) | Élément manquant : `WARNING`/`CRITICAL` ; sinon `OK`/`INFO` | Oui (`MANUAL`) |

## Limites

- En conteneur, `/boot` et `/lib/modules/<release>` sont généralement absents (car le noyau appartient à l'hôte) : `kernel.modules_present` signale alors explicitement cet état.
