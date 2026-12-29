"""Modèles déclaratifs et garde-fous de sécurité du moteur de maintenance L5.2."""

from __future__ import annotations

import copy
import re
from dataclasses import asdict, dataclass, field
from typing import Any

SCHEMA_VERSION = "1.0"

KIND_READ_ONLY = "read_only"
KIND_CLEANUP = "cleanup"
VALID_KINDS = frozenset({KIND_READ_ONLY, KIND_CLEANUP})

# Codes de sortie alignés sur L5.1 (SuccessExitStatus=75 dans les unités systemd)
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG_ERROR = 2
EXIT_BLOCKED = 3
EXIT_PARTIAL = 4
EXIT_DEFERRED = 75
EXIT_TIMEOUT = 124
EXIT_INTERRUPTED = 130

TASK_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
UNIT_NAME_RE = re.compile(r"^deb-slim-[a-z0-9][a-z0-9-]{1,48}$")
# Caractères sûrs pour OnCalendar= / RandomizedDelaySec= / AccuracySec= (pas de saut de ligne ni injection)
SYSTEMD_VALUE_RE = re.compile(r"^[A-Za-z0-9*.,:/ _-]+$")
DURATION_RE = re.compile(r"^[0-9]+(s|min|m|h|d)?$")

# Liste blanche FERMÉE des règles admissibles en tâche de nettoyage programmée.
ALLOWED_CLEANUP_RULES: frozenset[str] = frozenset({
    "cache-thumbnails",
    "cache-fontconfig",
    "apt-clean",
})

# Catégories et règles formellement interdites en exécution programmée.
FORBIDDEN_CLEANUP_ACTIONS: tuple[str, ...] = (
    "rule:apt-autoremove",
    "rule:apt-lists",
    "rule:user-trash",
    "rule:user-npm-global",
    "rule:vibe-history",
    "rule:dup-*",
    "rule:cache-brave-http",
    "rule:cache-mozilla",
    "rule:cache-pip",
    "rule:cache-npm",
    "rule:cache-uv",
    "rule:cache-playwright",
    "rule:cache-copilot-*",
    "kernel-purge",
    "native-snapshot-delete",
)

FORBIDDEN_CLEANUP_RULE_PREFIXES: tuple[str, ...] = (
    "dup-",
    "cache-copilot-",
)

FORBIDDEN_CLEANUP_RULE_IDS: frozenset[str] = frozenset({
    "apt-autoremove",
    "apt-lists",
    "user-trash",
    "user-npm-global",
    "vibe-history",
    "cache-brave-http",
    "cache-mozilla",
    "cache-pip",
    "cache-npm",
    "cache-uv",
    "cache-playwright",
    "desktop-db",
})

ALLOWED_READ_ONLY_ACTIONS: frozenset[str] = frozenset({
    "diagnostics.run",
    "diagnostics.category:apt",
    "diagnostics.category:kernel",
    "diagnostics.category:storage",
    "diagnostics.category:security",
    "diagnostics.category:services",
    "diagnostics.category:logs",
    "diagnostics.category:boot",
    "diagnostics.category:memory",
    "diagnostics.category:cpu",
    "meta_packages.status",
    "disk.usage",
    "disk.top_home",
    "disk.scan",
    "report.monthly",
    "snapshots.list",
    "history.list",
})

DEFAULT_SCHEDULER_USER = "deb-slim-sched"
DEFAULT_IPC_GROUP = "deb-slim-ipc"
DEFAULT_STATE_DIR = "/var/lib/deb-slim/scheduler"
DEFAULT_CIRCUIT_BREAKER_THRESHOLD = 3
DEFAULT_NOTIFICATION_COOLDOWN_SEC = 86_400
DEFAULT_DISK_WARN_PERCENT = 80.0
DEFAULT_DISK_CRIT_PERCENT = 90.0
DEFAULT_DISK_HYSTERESIS_PERCENT = 5.0
DEFAULT_INODE_WARN_PERCENT = 85.0


def is_rule_allowed_for_scheduled_cleanup(rule_id: str) -> tuple[bool, str]:
    """Vérifie si une règle est autorisée dans une tâche ``cleanup`` programmée."""
    rid = str(rule_id or "").strip()
    if not rid:
        return False, "Identifiant de règle vide."
    if "*" in rid or "?" in rid:
        return False, f"Wildcard interdit dans les règles planifiées : {rid!r}"
    if rid in FORBIDDEN_CLEANUP_RULE_IDS or any(
        rid.startswith(prefix) for prefix in FORBIDDEN_CLEANUP_RULE_PREFIXES
    ):
        return False, f"Règle formellement interdite en maintenance programmée : {rid!r}"
    if rid not in ALLOWED_CLEANUP_RULES:
        return (
            False,
            f"Règle '{rid}' absente de la liste blanche de nettoyage programmé "
            f"({', '.join(sorted(ALLOWED_CLEANUP_RULES))}).",
        )
    return True, ""


def extract_rule_id(action: str) -> str | None:
    text = str(action or "").strip()
    if text.startswith("rule:"):
        return text[len("rule:"):].strip()
    return None


@dataclass
class ScheduleConfig:
    on_calendar: str
    randomized_delay_sec: str = "30m"
    persistent: bool = True
    accuracy_sec: str = "15m"


@dataclass
class ExecutionConfig:
    user: str = DEFAULT_SCHEDULER_USER
    group: str = DEFAULT_IPC_GROUP
    via_worker: bool = True
    timeout_sec: int = 120
    nice: int = 15
    io_class: str = "idle"


@dataclass
class ConditionsConfig:
    require_ac_power: bool = False
    require_no_apt_lock: bool = False
    require_no_deb_slim_lock: bool = False
    min_free_percent_root: float = 0.0
    require_valid_rules_checksum: bool = False
    dry_run_only_by_default: bool = True


@dataclass
class FailurePolicyConfig:
    on_conflict: str = "defer"  # defer | skip
    max_retries: int = 0
    backoff_sec: int = 30
    pause_after_consecutive_failures: int = DEFAULT_CIRCUIT_BREAKER_THRESHOLD


@dataclass
class NotificationConfig:
    min_severity: str = "warning"  # info | warning | critical | error | none
    channels: list[str] = field(default_factory=lambda: ["journal"])
    cooldown_sec: int = DEFAULT_NOTIFICATION_COOLDOWN_SEC


@dataclass
class ScheduledTaskSpec:
    """Contrat déclaratif versionné d'une tâche de maintenance (L5.1)."""

    id: str
    name: str
    kind: str
    unit_name: str
    schedule: ScheduleConfig
    execution: ExecutionConfig
    allowed_actions: list[str]
    description: str = ""
    version: str = "1.0"
    enabled: bool = False
    enabled_by_default: bool = False
    destructive: bool = False
    confirm_scheduled_cleanup: bool = False
    forbidden_actions: list[str] = field(default_factory=lambda: list(FORBIDDEN_CLEANUP_ACTIONS))
    conditions: ConditionsConfig = field(default_factory=ConditionsConfig)
    failure_policy: FailurePolicyConfig = field(default_factory=FailurePolicyConfig)
    notifications: NotificationConfig = field(default_factory=NotificationConfig)
    options: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        """Valide strictement le modèle de tâche ; lève ``ValueError`` si non conforme."""
        if not TASK_ID_RE.match(self.id):
            raise ValueError(f"Identifiant de tâche invalide : {self.id!r}")
        if self.kind not in VALID_KINDS:
            raise ValueError(f"Type de tâche invalide : {self.kind!r} (attendu : read_only ou cleanup)")
        if not UNIT_NAME_RE.match(self.unit_name):
            raise ValueError(f"Nom d'unité systemd invalide : {self.unit_name!r}")
        if not self.name.strip() or "\n" in self.name or "\r" in self.name:
            raise ValueError("Le nom de la tâche doit être une chaîne non vide sur une seule ligne.")
        if "\n" in self.description or "\r" in self.description:
            raise ValueError("La description ne doit pas contenir de saut de ligne.")

        cal = self.schedule.on_calendar.strip()
        if not cal or not SYSTEMD_VALUE_RE.match(cal):
            raise ValueError(f"Expression OnCalendar invalide ou non sûre : {cal!r}")
        for field_name, val in (
            ("randomized_delay_sec", self.schedule.randomized_delay_sec),
            ("accuracy_sec", self.schedule.accuracy_sec),
        ):
            if not DURATION_RE.match(str(val or "").strip()):
                raise ValueError(f"Durée systemd invalide pour {field_name} : {val!r}")

        if not self.execution.user.strip() or not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", self.execution.user):
            raise ValueError(f"Utilisateur d'exécution invalide : {self.execution.user!r}")
        if not self.execution.group.strip() or not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", self.execution.group):
            raise ValueError(f"Groupe d'exécution invalide : {self.execution.group!r}")
        if not (10 <= int(self.execution.timeout_sec) <= 3600):
            raise ValueError(f"TimeoutStartSec hors plage [10, 3600] : {self.execution.timeout_sec}")
        if not (0 <= int(self.execution.nice) <= 19):
            raise ValueError(f"Valeur Nice hors plage [0, 19] : {self.execution.nice}")
        if self.execution.io_class not in ("idle", "best-effort"):
            raise ValueError(f"IOSchedulingClass invalide : {self.execution.io_class!r}")

        if self.failure_policy.on_conflict not in ("defer", "skip"):
            raise ValueError(f"on_conflict invalide : {self.failure_policy.on_conflict!r}")
        if int(self.failure_policy.max_retries) < 0 or int(self.failure_policy.max_retries) > 3:
            raise ValueError("max_retries doit être compris entre 0 et 3.")
        if int(self.failure_policy.pause_after_consecutive_failures) < 1:
            raise ValueError("pause_after_consecutive_failures doit être >= 1.")

        if self.notifications.min_severity not in ("info", "warning", "critical", "error", "none"):
            raise ValueError(f"min_severity invalide : {self.notifications.min_severity!r}")
        for ch in self.notifications.channels:
            if ch not in ("journal", "desktop", "mail_local"):
                raise ValueError(f"Canal de notification non supporté : {ch!r}")

        if not self.allowed_actions:
            raise ValueError("allowed_actions ne peut pas être vide.")

        for action in self.allowed_actions:
            if "*" in action or "?" in action:
                raise ValueError(f"Wildcard interdit dans allowed_actions : {action!r}")

        if self.kind == KIND_CLEANUP:
            if self.enabled_by_default:
                raise ValueError("Une tâche de nettoyage ne peut jamais avoir enabled_by_default=True.")
            if not self.destructive:
                raise ValueError("Une tâche de type 'cleanup' doit déclarer destructive=True.")
            if int(self.failure_policy.max_retries) != 0:
                raise ValueError("max_retries doit valoir 0 pour une tâche de nettoyage programmée.")
            for action in self.allowed_actions:
                rid = extract_rule_id(action)
                if rid is None:
                    raise ValueError(
                        f"Action de nettoyage non conforme (format attendu 'rule:<id>') : {action!r}"
                    )
                allowed, reason = is_rule_allowed_for_scheduled_cleanup(rid)
                if not allowed:
                    raise ValueError(reason)
        else:
            if self.destructive:
                raise ValueError("Une tâche 'read_only' ne peut pas être marquée destructive=True.")
            for action in self.allowed_actions:
                if action not in ALLOWED_READ_ONLY_ACTIONS:
                    raise ValueError(
                        f"Action lecture seule non autorisée : {action!r}"
                    )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScheduledTaskSpec:
        if not isinstance(data, dict):
            raise ValueError("Spécification de tâche invalide (dictionnaire attendu).")
        sched_raw = data.get("schedule") or {}
        exec_raw = data.get("execution") or {}
        cond_raw = data.get("conditions") or {}
        fail_raw = data.get("failure_policy") or {}
        notif_raw = data.get("notifications") or {}

        spec = cls(
            id=str(data.get("id") or "").strip(),
            name=str(data.get("name") or "").strip(),
            kind=str(data.get("kind") or "").strip(),
            unit_name=str(data.get("unit_name") or "").strip(),
            description=str(data.get("description") or "").strip(),
            version=str(data.get("version") or "1.0"),
            enabled=bool(data.get("enabled", False)),
            enabled_by_default=bool(data.get("enabled_by_default", False)),
            destructive=bool(data.get("destructive", data.get("kind") == KIND_CLEANUP)),
            confirm_scheduled_cleanup=bool(data.get("confirm_scheduled_cleanup", False)),
            schedule=ScheduleConfig(
                on_calendar=str(sched_raw.get("on_calendar") or ""),
                randomized_delay_sec=str(sched_raw.get("randomized_delay_sec") or "30m"),
                persistent=bool(sched_raw.get("persistent", True)),
                accuracy_sec=str(sched_raw.get("accuracy_sec") or "15m"),
            ),
            execution=ExecutionConfig(
                user=str(exec_raw.get("user") or DEFAULT_SCHEDULER_USER),
                group=str(exec_raw.get("group") or DEFAULT_IPC_GROUP),
                via_worker=bool(exec_raw.get("via_worker", True)),
                timeout_sec=int(exec_raw.get("timeout_sec", 120)),
                nice=int(exec_raw.get("nice", 15)),
                io_class=str(exec_raw.get("io_class") or "idle"),
            ),
            allowed_actions=[str(a) for a in (data.get("allowed_actions") or [])],
            forbidden_actions=[str(a) for a in (data.get("forbidden_actions") or FORBIDDEN_CLEANUP_ACTIONS)],
            conditions=ConditionsConfig(
                require_ac_power=bool(cond_raw.get("require_ac_power", False)),
                require_no_apt_lock=bool(cond_raw.get("require_no_apt_lock", False)),
                require_no_deb_slim_lock=bool(cond_raw.get("require_no_deb_slim_lock", False)),
                min_free_percent_root=float(cond_raw.get("min_free_percent_root", 0.0)),
                require_valid_rules_checksum=bool(cond_raw.get("require_valid_rules_checksum", False)),
                dry_run_only_by_default=bool(cond_raw.get("dry_run_only_by_default", True)),
            ),
            failure_policy=FailurePolicyConfig(
                on_conflict=str(fail_raw.get("on_conflict") or "defer"),
                max_retries=int(fail_raw.get("max_retries", 0)),
                backoff_sec=int(fail_raw.get("backoff_sec", 30)),
                pause_after_consecutive_failures=int(
                    fail_raw.get("pause_after_consecutive_failures", DEFAULT_CIRCUIT_BREAKER_THRESHOLD)
                ),
            ),
            notifications=NotificationConfig(
                min_severity=str(notif_raw.get("min_severity") or "warning"),
                channels=[str(c) for c in (notif_raw.get("channels") or ["journal"])],
                cooldown_sec=int(notif_raw.get("cooldown_sec", DEFAULT_NOTIFICATION_COOLDOWN_SEC)),
            ),
            options=dict(data.get("options") or {}),
        )
        spec.validate()
        return spec


def build_default_tasks() -> list[ScheduledTaskSpec]:
    """Retourne les 6 tâches standard validées en L5.1 (toutes désactivées par défaut)."""
    tasks = [
        ScheduledTaskSpec(
            id="daily-diagnose",
            name="Diagnostic quotidien",
            description="Exécute le diagnostic système L2 complet en lecture seule.",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-daily-diagnose",
            enabled=False,
            enabled_by_default=False,
            destructive=False,
            schedule=ScheduleConfig(on_calendar="*-*-* 09:15:00", randomized_delay_sec="30m", persistent=True, accuracy_sec="15m"),
            execution=ExecutionConfig(user=DEFAULT_SCHEDULER_USER, via_worker=True, timeout_sec=120, nice=15, io_class="idle"),
            allowed_actions=["diagnostics.run"],
            conditions=ConditionsConfig(require_ac_power=False, require_no_apt_lock=False, require_no_deb_slim_lock=False),
            failure_policy=FailurePolicyConfig(on_conflict="skip", max_retries=1, backoff_sec=30),
            notifications=NotificationConfig(min_severity="warning", channels=["journal"]),
        ),
        ScheduledTaskSpec(
            id="weekly-storage",
            name="Analyse hebdomadaire du stockage",
            description="Mesure l'occupation disque et suit les tendances sans jamais scanner '/'.",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-weekly-storage",
            enabled=False,
            enabled_by_default=False,
            destructive=False,
            schedule=ScheduleConfig(on_calendar="Mon *-*-* 10:00:00", randomized_delay_sec="45m", persistent=True, accuracy_sec="15m"),
            execution=ExecutionConfig(user=DEFAULT_SCHEDULER_USER, via_worker=True, timeout_sec=240, nice=15, io_class="idle"),
            allowed_actions=["disk.usage", "disk.top_home", "disk.scan"],
            conditions=ConditionsConfig(require_ac_power=False, require_no_apt_lock=False, require_no_deb_slim_lock=True),
            failure_policy=FailurePolicyConfig(on_conflict="defer", max_retries=1, backoff_sec=30),
            notifications=NotificationConfig(min_severity="warning", channels=["journal"]),
            options={"scan_roots": ["/var", "/usr", "/opt"], "max_depth": 2},
        ),
        ScheduledTaskSpec(
            id="monthly-report",
            name="Rapport mensuel",
            description="Agrège les diagnostics, tendances disque, historique et état des snapshots v2.",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-monthly-report",
            enabled=False,
            enabled_by_default=False,
            destructive=False,
            schedule=ScheduleConfig(on_calendar="*-*-01 10:30:00", randomized_delay_sec="1h", persistent=True, accuracy_sec="15m"),
            execution=ExecutionConfig(user=DEFAULT_SCHEDULER_USER, via_worker=False, timeout_sec=120, nice=15, io_class="idle"),
            allowed_actions=["report.monthly", "snapshots.list", "history.list"],
            conditions=ConditionsConfig(),
            failure_policy=FailurePolicyConfig(on_conflict="skip", max_retries=1, backoff_sec=30),
            notifications=NotificationConfig(min_severity="info", channels=["journal"]),
        ),
        ScheduledTaskSpec(
            id="package-check",
            name="Contrôle des paquets",
            description="Vérifie l'état APT, les noyaux et les méta-paquets GNOME sans lancer apt-get update.",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-package-check",
            enabled=False,
            enabled_by_default=False,
            destructive=False,
            schedule=ScheduleConfig(on_calendar="Wed,Sat *-*-* 08:45:00", randomized_delay_sec="30m", persistent=True, accuracy_sec="15m"),
            execution=ExecutionConfig(user=DEFAULT_SCHEDULER_USER, via_worker=True, timeout_sec=120, nice=15, io_class="idle"),
            allowed_actions=["diagnostics.category:apt", "diagnostics.category:kernel", "meta_packages.status"],
            conditions=ConditionsConfig(require_no_apt_lock=True),
            failure_policy=FailurePolicyConfig(on_conflict="skip", max_retries=0),
            notifications=NotificationConfig(min_severity="warning", channels=["journal"]),
        ),
        ScheduledTaskSpec(
            id="disk-thresholds",
            name="Détection des seuils d'espace disque",
            description="Surveille les seuils d'occupation (80 % / 90 %) et d'inodes (85 %) avec hystérésis.",
            kind=KIND_READ_ONLY,
            unit_name="deb-slim-disk-thresholds",
            enabled=False,
            enabled_by_default=False,
            destructive=False,
            schedule=ScheduleConfig(on_calendar="*-*-* 00/6:20:00", randomized_delay_sec="10m", persistent=False, accuracy_sec="15m"),
            execution=ExecutionConfig(user=DEFAULT_SCHEDULER_USER, via_worker=False, timeout_sec=60, nice=15, io_class="idle"),
            allowed_actions=["disk.usage"],
            conditions=ConditionsConfig(),
            failure_policy=FailurePolicyConfig(on_conflict="skip", max_retries=0),
            notifications=NotificationConfig(min_severity="warning", channels=["journal", "desktop"], cooldown_sec=DEFAULT_NOTIFICATION_COOLDOWN_SEC),
            options={
                "mountpoints": ["/", "/var", "/boot", "/boot/efi", "/home"],
                "warn_percent": DEFAULT_DISK_WARN_PERCENT,
                "critical_percent": DEFAULT_DISK_CRIT_PERCENT,
                "hysteresis_percent": DEFAULT_DISK_HYSTERESIS_PERCENT,
                "inode_warn_percent": DEFAULT_INODE_WARN_PERCENT,
            },
        ),
        ScheduledTaskSpec(
            id="cache-clean",
            name="Nettoyage des caches autorisés",
            description="Nettoie uniquement les caches SÛR explicitement approuvés (désactivé par défaut).",
            kind=KIND_CLEANUP,
            unit_name="deb-slim-cache-clean",
            enabled=False,
            enabled_by_default=False,
            destructive=True,
            confirm_scheduled_cleanup=False,
            schedule=ScheduleConfig(on_calendar="Sun *-*-* 11:30:00", randomized_delay_sec="45m", persistent=False, accuracy_sec="15m"),
            execution=ExecutionConfig(user="root", via_worker=True, timeout_sec=300, nice=19, io_class="idle"),
            allowed_actions=["rule:cache-thumbnails", "rule:cache-fontconfig", "rule:apt-clean"],
            conditions=ConditionsConfig(
                require_ac_power=True,
                require_no_apt_lock=True,
                require_no_deb_slim_lock=True,
                min_free_percent_root=2.0,
                require_valid_rules_checksum=True,
                dry_run_only_by_default=True,
            ),
            failure_policy=FailurePolicyConfig(on_conflict="skip", max_retries=0, pause_after_consecutive_failures=DEFAULT_CIRCUIT_BREAKER_THRESHOLD),
            notifications=NotificationConfig(min_severity="warning", channels=["journal", "desktop"], cooldown_sec=DEFAULT_NOTIFICATION_COOLDOWN_SEC),
        ),
    ]
    for task in tasks:
        task.validate()
    return copy.deepcopy(tasks)
