"""Sous-module diagnostic : vérifications de sécurité locales non intrusives."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

from deb_slim.diagnostics.exec_utils import read_text_bounded, run_readonly_command
from deb_slim.diagnostics.models import (
    CheckStatus,
    DiagnosticCheck,
    RemediationInfo,
    RemediationKind,
    Severity,
    SubmoduleReport,
    make_check,
    make_incomplete_check,
    summarize_module,
)

MODULE = "security"
_MAX_LISTENERS = 64


def _is_loopback_addr(addr: str) -> bool:
    cleaned = addr.strip("[]")
    return cleaned in ("127.0.0.1", "::1") or cleaned.startswith("127.")


def _check_listening_ports(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["ss", "-H", "-tuln"], timeout=min(timeout, 5.0))
    if not res.ok:
        st = CheckStatus.TIMEOUT if res.status == "TIMEOUT" else (
            CheckStatus.UNAVAILABLE if res.status == "UNAVAILABLE" else CheckStatus.ERROR
        )
        return make_incomplete_check(
            check_id="security.listening_ports", module=MODULE, title="Ports réseau en écoute",
            description="Inventaire passif des sockets TCP/UDP en écoute.",
            status=st, source="ss -H -tuln", error_detail=res.error or "ss indisponible",
            duration_ms=res.duration_ms,
        )
    listeners: list[dict[str, object]] = []
    external_count = 0
    deb_slim_exposed = False
    for line in res.stdout.splitlines():
        cols = line.split()
        if len(cols) < 5:
            continue
        proto, local = cols[0], cols[4]
        if ":" in local:
            addr, port_str = local.rsplit(":", 1)
        else:
            addr, port_str = local, ""
        port = int(port_str) if port_str.isdigit() else None
        loopback = _is_loopback_addr(addr)
        if not loopback:
            external_count += 1
            if port == 8000:
                deb_slim_exposed = True
        if len(listeners) < _MAX_LISTENERS:
            listeners.append({"proto": proto, "addr": addr, "port": port, "is_loopback": loopback})

    if deb_slim_exposed:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = "Le port 8000 semble exposé en dehors du loopback (127.0.0.1)."
        rec = "Restreignez immédiatement deb-slim-web à --host 127.0.0.1."
    elif external_count > 0:
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = f"{external_count} socket(s) écoutent sur une interface externe."
        rec = "Vérifiez que chaque service exposé hors loopback est intentionnel et protégé."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Tous les sockets détectés écoutent uniquement en loopback."
        rec = "Aucune action requise."
    return make_check(
        check_id="security.listening_ports",
        module=MODULE,
        title="Ports réseau en écoute",
        description="Vérifie quels services écoutent sur localhost vs toutes les interfaces.",
        status=status,
        severity=sev,
        metrics={
            "listeners": listeners,
            "external_count": external_count,
            "deb_slim_exposed": deb_slim_exposed,
        },
        explanation=expl,
        recommendation=rec,
        remediation=RemediationInfo(possible=external_count > 0, kind=RemediationKind.MANUAL if external_count > 0 else RemediationKind.NONE),
        source="ss -H -tuln",
        duration_ms=res.duration_ms,
        truncated=res.truncated or len(listeners) >= _MAX_LISTENERS,
    )


def _check_ssh_config(timeout: float) -> DiagnosticCheck:
    res = run_readonly_command(["sshd", "-T"], timeout=min(timeout, 4.0))
    permit_root: str | None = None
    password_auth: str | None = None
    pubkey_auth: str | None = None
    source = "sshd -T"

    if res.ok:
        for line in res.stdout.splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            k, v = parts[0].lower(), parts[1].strip().lower()
            if k == "permitrootlogin":
                permit_root = v
            elif k == "passwordauthentication":
                password_auth = v
            elif k == "pubkeyauthentication":
                pubkey_auth = v
    else:
        cfg_text, _, err = read_text_bounded("/etc/ssh/sshd_config", max_bytes=32768)
        if cfg_text is None:
            return make_check(
                check_id="security.ssh_config",
                module=MODULE,
                title="Configuration SSH",
                description="Contrôle passif des directives PermitRootLogin et PasswordAuthentication.",
                status=CheckStatus.OK if not Path("/usr/sbin/sshd").exists() else CheckStatus.UNAVAILABLE,
                severity=Severity.INFO,
                metrics={"ssh_installed": Path("/usr/sbin/sshd").exists(), "permit_root_login": None, "password_auth": None, "pubkey_auth": None},
                explanation=(
                    "Serveur SSH non installé."
                    if not Path("/usr/sbin/sshd").exists() else f"Configuration SSH non lisible ({err or res.error})."
                ),
                recommendation="Aucune action requise si SSH n'est pas utilisé.",
                remediation=RemediationInfo(possible=False, kind=RemediationKind.NONE, requires_root=False),
                source="/etc/ssh/sshd_config",
                duration_ms=res.duration_ms,
                error_detail=None if not Path("/usr/sbin/sshd").exists() else (err or res.error),
            )
        source = "/etc/ssh/sshd_config"
        for line in cfg_text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split(None, 1)
            if len(parts) != 2:
                continue
            k, v = parts[0].lower(), parts[1].strip().lower()
            if k == "permitrootlogin" and permit_root is None:
                permit_root = v
            elif k == "passwordauthentication" and password_auth is None:
                password_auth = v
            elif k == "pubkeyauthentication" and pubkey_auth is None:
                pubkey_auth = v

    if permit_root == "yes":
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = "La connexion SSH directe de root par mot de passe est autorisée (PermitRootLogin yes)."
    elif password_auth == "yes":
        status, sev = CheckStatus.WARNING, Severity.WARNING
        expl = "L'authentification SSH par mot de passe est activée."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = "Aucun paramètre SSH permissif majeur détecté."
    return make_check(
        check_id="security.ssh_config",
        module=MODULE,
        title="Configuration SSH",
        description="Lecture passive des directives SSH de sécurité (sans clés privées).",
        status=status,
        severity=sev,
        metrics={
            "ssh_installed": True,
            "permit_root_login": permit_root,
            "password_auth": password_auth,
            "pubkey_auth": pubkey_auth,
        },
        explanation=expl,
        recommendation="Privilégiez l'authentification par clé et désactivez PermitRootLogin yes.",
        remediation=RemediationInfo(possible=status != CheckStatus.OK, kind=RemediationKind.MANUAL if status != CheckStatus.OK else RemediationKind.NONE),
        source=source,
        duration_ms=res.duration_ms,
    )


def _check_firewall(timeout: float) -> DiagnosticCheck:
    start = time.monotonic()
    nft_res = run_readonly_command(["systemctl", "is-active", "nftables"], timeout=min(timeout, 4.0))
    ufw_res = run_readonly_command(["systemctl", "is-active", "ufw"], timeout=min(timeout, 4.0))
    if nft_res.status == "UNAVAILABLE" and ufw_res.status == "UNAVAILABLE":
        return make_incomplete_check(
            check_id="security.firewall_status", module=MODULE, title="Pare-feu local",
            description="État passif de nftables et ufw.",
            status=CheckStatus.UNAVAILABLE, source="systemctl is-active nftables ufw",
            error_detail="systemctl indisponible",
        )
    nft_active = nft_res.stdout.strip() == "active"
    ufw_active = ufw_res.stdout.strip() == "active"
    cfg_present = Path("/etc/nftables.conf").exists()
    active = nft_active or ufw_active
    return make_check(
        check_id="security.firewall_status",
        module=MODULE,
        title="Pare-feu local",
        description="Vérifie si nftables ou ufw est actif sur la machine.",
        status=CheckStatus.OK if active else CheckStatus.WARNING,
        severity=Severity.INFO if active else Severity.WARNING,
        metrics={"nftables_active": nft_active, "ufw_active": ufw_active, "nftables_config_present": cfg_present},
        explanation="Un pare-feu local est actif." if active else "Aucun pare-feu local (nftables/ufw) actif détecté.",
        recommendation="Activez nftables ou ufw si la VM est accessible sur un réseau partagé." if not active else "Aucune action requise.",
        remediation=RemediationInfo(possible=not active, kind=RemediationKind.MANUAL if not active else RemediationKind.NONE),
        source="systemctl is-active nftables ufw",
        duration_ms=int((time.monotonic() - start) * 1000),
    )


def _check_unattended_upgrades(timeout: float) -> DiagnosticCheck:
    pkg_res = run_readonly_command(
        ["dpkg-query", "-W", "-f=${Status}", "unattended-upgrades"],
        timeout=min(timeout, 4.0),
    )
    if pkg_res.status in ("UNAVAILABLE", "TIMEOUT"):
        return make_incomplete_check(
            check_id="security.unattended_upgrades", module=MODULE, title="Mises à jour automatiques",
            description="Vérifie la présence et l'état de unattended-upgrades.",
            status=CheckStatus.TIMEOUT if pkg_res.status == "TIMEOUT" else CheckStatus.UNAVAILABLE,
            source="dpkg-query unattended-upgrades", error_detail=pkg_res.error or "Indisponible",
            duration_ms=pkg_res.duration_ms,
        )
    installed = pkg_res.ok and "install ok installed" in pkg_res.stdout
    active = False
    if installed:
        svc_res = run_readonly_command(["systemctl", "is-active", "unattended-upgrades"], timeout=min(timeout, 4.0))
        active = svc_res.stdout.strip() == "active"
    return make_check(
        check_id="security.unattended_upgrades",
        module=MODULE,
        title="Mises à jour automatiques",
        description="Vérifie si unattended-upgrades est installé et actif.",
        status=CheckStatus.OK if (installed and active) else CheckStatus.WARNING,
        severity=Severity.INFO if (installed and active) else Severity.WARNING,
        metrics={"installed": installed, "active": active},
        explanation=(
            "unattended-upgrades est installé et actif."
            if (installed and active) else "unattended-upgrades n'est pas installé ou pas actif."
        ),
        recommendation="Activez unattended-upgrades pour appliquer automatiquement les correctifs de sécurité." if not (installed and active) else "Aucune action requise.",
        remediation=RemediationInfo(possible=not (installed and active), kind=RemediationKind.MANUAL if not (installed and active) else RemediationKind.NONE),
        source="dpkg-query + systemctl is-active",
        duration_ms=pkg_res.duration_ms,
    )


def _check_deb_slim_permissions() -> DiagnosticCheck:
    targets: tuple[tuple[str, int], ...] = (
        ("/etc/deb-slim", 0o750),
        ("/etc/deb-slim/rules.yaml", 0o640),
        ("/etc/deb-slim/auth.token", 0o640),
        ("/etc/deb-slim/web-auth.hash", 0o640),
        ("/var/backups/deb-slim", 0o750),
        ("/run/deb-slim/worker.sock", 0o660),
    )
    rows: list[dict[str, object]] = []
    issues = 0
    for raw_path, max_mode in targets:
        p = Path(raw_path)
        try:
            st = p.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            rows.append({"path": raw_path, "accessible": False, "ok": True})
            continue
        mode = stat.S_IMODE(st.st_mode)
        is_sym = stat.S_ISLNK(st.st_mode)
        # Vérifie qu'aucun bit excédant max_mode n'est actif.
        ok = (not is_sym) and ((mode & ~max_mode) == 0)
        if not ok:
            issues += 1
        rows.append({"path": raw_path, "mode": oct(mode), "uid": st.st_uid, "gid": st.st_gid, "is_symlink": is_sym, "ok": ok})

    if issues > 0:
        status, sev = CheckStatus.FAIL, Severity.CRITICAL
        expl = f"{issues} chemin(s) deb-slim présente(nt) des permissions trop larges ou un lien symbolique."
    else:
        status, sev = CheckStatus.OK, Severity.INFO
        expl = f"Permissions deb-slim conformes sur {len(rows)} chemin(s) présent(s)."
    return make_check(
        check_id="security.deb_slim_permissions",
        module=MODULE,
        title="Permissions des fichiers deb-slim",
        description="Vérifie les droits d'accès (lstat uniquement) sur les fichiers sensibles deb-slim.",
        status=status,
        severity=sev,
        metrics={"checks": rows, "issues_count": issues},
        explanation=expl,
        recommendation="Restaurez les permissions recommandées (0750/0640/0660) via le paquet deb-slim." if issues else "Aucune action requise.",
        remediation=RemediationInfo(possible=issues > 0, kind=RemediationKind.MANUAL if issues > 0 else RemediationKind.NONE),
        source="lstat /etc/deb-slim, /var/backups/deb-slim, /run/deb-slim",
        duration_ms=0,
    )


def _check_core_files_perms() -> DiagnosticCheck:
    # lstat uniquement : ne lit jamais le contenu de /etc/shadow ni /etc/sudoers.
    rules: tuple[tuple[str, int], ...] = (
        ("/etc/passwd", 0o644),
        ("/etc/group", 0o644),
        ("/etc/shadow", 0o640),
        ("/etc/sudoers", 0o440),
    )
    rows: list[dict[str, object]] = []
    issues = 0
    for raw_path, max_mode in rules:
        p = Path(raw_path)
        try:
            st = p.lstat()
        except OSError:
            continue
        mode = stat.S_IMODE(st.st_mode)
        is_sym = stat.S_ISLNK(st.st_mode)
        bad = is_sym or ((mode & ~max_mode) != 0) or (st.st_uid != 0)
        if bad:
            issues += 1
        rows.append({"path": raw_path, "mode": oct(mode), "uid": st.st_uid, "gid": st.st_gid, "ok": not bad})
    return make_check(
        check_id="security.core_files_perms",
        module=MODULE,
        title="Permissions système critiques",
        description="Contrôle lstat (sans lecture de contenu) sur passwd, group, shadow et sudoers.",
        status=CheckStatus.FAIL if issues else CheckStatus.OK,
        severity=Severity.CRITICAL if issues else Severity.INFO,
        metrics={"files": rows, "issues_count": issues},
        explanation=(
            f"{issues} fichier(s) système critique(s) avec permissions inattendues."
            if issues else "Les permissions des fichiers système critiques vérifiés sont conformes."
        ),
        recommendation="Corrigez immédiatement les droits d'accès avec prudence en tant que root." if issues else "Aucune action requise.",
        remediation=RemediationInfo(possible=issues > 0, kind=RemediationKind.MANUAL if issues > 0 else RemediationKind.NONE),
        source="lstat /etc/{passwd,group,shadow,sudoers}",
        duration_ms=0,
    )


def run_security_diagnostics(*, timeout: float = 10.0, apt_pending_metrics: dict[str, object] | None = None) -> SubmoduleReport:
    start = time.monotonic()
    checks = [
        _check_listening_ports(timeout),
        _check_ssh_config(timeout),
        _check_firewall(timeout),
        _check_unattended_upgrades(timeout),
        _check_deb_slim_permissions(),
        _check_core_files_perms(),
    ]

    # Réutilisation de apt.pending_updates si déjà exécuté pour éviter un double appel APT.
    if apt_pending_metrics is not None:
        sec_count = int(apt_pending_metrics.get("security_count") or 0)
        cache_age = apt_pending_metrics.get("cache_age_days")
        checks.append(make_check(
            check_id="security.pending_security_updates",
            module=MODULE,
            title="Correctifs de sécurité en attente",
            description="Synthèse des mises à jour de sécurité détectées localement par le module APT.",
            status=CheckStatus.WARNING if sec_count > 0 else CheckStatus.OK,
            severity=Severity.CRITICAL if sec_count > 0 else Severity.INFO,
            metrics={"security_count": sec_count, "cache_age_days": cache_age},
            explanation=(
                f"{sec_count} mise(s) à jour de sécurité disponible(s) dans le cache APT local."
                if sec_count > 0 else "Aucune mise à jour de sécurité détectée dans le cache APT local."
            ),
            recommendation="Appliquez les mises à jour de sécurité manuellement (`sudo apt update && sudo apt upgrade`)." if sec_count > 0 else "Aucune action requise.",
            remediation=RemediationInfo(possible=sec_count > 0, kind=RemediationKind.MANUAL if sec_count > 0 else RemediationKind.NONE),
            source="apt.pending_updates (cache local)",
            duration_ms=0,
        ))
    else:
        checks.append(make_incomplete_check(
            check_id="security.pending_security_updates",
            module=MODULE,
            title="Correctifs de sécurité en attente",
            description="Synthèse des mises à jour de sécurité détectées localement.",
            status=CheckStatus.UNAVAILABLE,
            source="apt.pending_updates",
            error_detail="Module apt non exécuté ou résultat indisponible",
        ))

    return summarize_module(MODULE, checks, duration_ms=int((time.monotonic() - start) * 1000))
