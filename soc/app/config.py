"""Configuration du SOC : variables d'environnement + fichier .env (lu a la main).

Le .env accepte l'UTF-8 avec BOM et l'UTF-16 (fichiers crees par PowerShell).
"""
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

SOC_DIR = Path(__file__).resolve().parent.parent
SOURCES = ("auth", "relay", "crypto", "phishing", "client")
CONTRACT_VERSION = "1.0"


def utcnow() -> datetime:
    """Heure UTC 'naive' (sans fuseau) : c'est ce que SQLite stocke et relit."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _lire_texte(chemin: Path) -> str:
    brut = chemin.read_bytes()
    if brut.startswith((b"\xff\xfe", b"\xfe\xff")):
        return brut.decode("utf-16")
    return brut.decode("utf-8-sig")


def charger_env() -> None:
    for dossier in (SOC_DIR, SOC_DIR.parent):
        fichier = dossier / ".env"
        if not fichier.is_file():
            continue
        for ligne in _lire_texte(fichier).splitlines():
            ligne = ligne.strip().lstrip("\ufeff")
            if not ligne or ligne.startswith("#") or "=" not in ligne:
                continue
            cle, valeur = ligne.split("=", 1)
            cle, valeur = cle.strip(), valeur.strip().strip('"').strip("'")
            if cle:
                os.environ.setdefault(cle, valeur)


@dataclass
class Settings:
    database_url: str = f"sqlite:///{(SOC_DIR / 'securetalk_soc.db').as_posix()}"
    source_keys: dict = field(default_factory=dict)            # {"auth": "...", ...} (hachees au demarrage)
    internal_key: str = ""                                     # INTERNAL_KEY_SOC_TO_BACKEND
    backend_url: str = "http://127.0.0.1:8000"
    analyst_username: str = "analyst"
    analyst_password: str = ""                                 # vide => dashboard et API analyste desactives
    secret_key: str = ""                                       # signature des cookies (aleatoire si vide)
    rules_file: str = str(SOC_DIR / "rules" / "rules.yaml")
    playbooks_file: str = str(SOC_DIR / "playbooks" / "playbooks.yaml")
    protected_users: tuple = ("admin",)                        # jamais verrouilles automatiquement (noms ou ids)
    max_auto_locks_per_hour: int = 5
    dry_run: bool = False                                      # simulation : aucune commande envoyee au backend
    playbook_async: bool = True                                # False = execution immediate (tests)
    playbook_retries: int = 2                                  # nouvelles tentatives si le backend ne repond pas
    playbook_backoff: float = 0.5
    max_body_bytes: int = 16 * 1024
    events_per_second: int = 200                               # limite par source
    absence_check_seconds: int = 30                            # tache periodique (regle R012)
    fast_hash: bool = False                                    # Argon2 allege (tests)
    clock: Callable[[], datetime] = field(default=utcnow)

    @classmethod
    def from_env(cls) -> "Settings":
        charger_env()
        e = os.environ
        s = cls()
        s.database_url = e.get("SOC_DATABASE_URL", s.database_url)
        s.source_keys = {src: e.get(f"SOC_KEY_{src.upper()}", "") for src in SOURCES}
        s.internal_key = e.get("INTERNAL_KEY_SOC_TO_BACKEND", "")
        s.backend_url = e.get("BACKEND_URL", s.backend_url)
        s.analyst_username = e.get("SOC_ANALYST_USER", s.analyst_username)
        s.analyst_password = e.get("SOC_ANALYST_PASSWORD", "")
        s.secret_key = e.get("SOC_SECRET_KEY", "")
        if e.get("SOC_PROTECTED_USERS"):
            s.protected_users = tuple(x.strip().lower() for x in e["SOC_PROTECTED_USERS"].split(",") if x.strip())
        s.max_auto_locks_per_hour = int(e.get("SOC_MAX_AUTO_LOCKS_PER_HOUR", s.max_auto_locks_per_hour))
        s.dry_run = e.get("SOC_DRY_RUN", "0").lower() in ("1", "true", "yes")
        return s
