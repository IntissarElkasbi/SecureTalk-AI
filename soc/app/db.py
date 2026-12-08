"""Base de donnees, cles API hachees, journal d'audit chaine."""
import hashlib
import json
import threading

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import utcnow
from app.models import ApiKey, AuditLog, Base

_audit_lock = threading.Lock()


def make_engine(url):
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False, "timeout": 15}
        if ":memory:" in url or url in ("sqlite://", "sqlite:///"):
            kwargs["poolclass"] = StaticPool
    return create_engine(url, **kwargs)


def make_session_factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


def init_db(engine):
    Base.metadata.create_all(engine)


def hash_key(cle: str) -> str:
    return hashlib.sha256(cle.encode("utf-8")).hexdigest()


def sync_api_keys(db, source_keys: dict) -> None:
    """Cles des sources : seul le HASH est stocke. Une source sans cle configuree est desactivee."""
    for source, cle in source_keys.items():
        row = db.get(ApiKey, source)
        h = hash_key(cle) if cle else ""
        if row is None:
            db.add(ApiKey(source=source, key_hash=h, active=bool(cle)))
        else:
            row.key_hash, row.active = h, bool(cle)
    db.commit()


def _hash_ligne(prev, ts, actor, action, obj, details):
    return hashlib.sha256("|".join([prev, ts, actor, action, obj, details]).encode("utf-8")).hexdigest()


def audit(db, actor: str, action: str, obj: str, details: dict | None = None, now=None) -> AuditLog:
    """Ajoute une ligne au journal d'audit (jamais modifiee ni effacee). Chaine de hachage : bonus 6.19."""
    now = now or utcnow()
    d = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, default=str)
    with _audit_lock:
        dernier = db.scalar(select(AuditLog).order_by(AuditLog.id.desc()).limit(1))
        prev = dernier.row_hash if dernier else ""
        ligne = AuditLog(timestamp=now, actor=actor[:64], action=action[:64], object=str(obj)[:210],
                         details_json=d, prev_hash=prev,
                         row_hash=_hash_ligne(prev, now.isoformat(), actor[:64], action[:64], str(obj)[:210], d))
        db.add(ligne)
        db.commit()
    return ligne


def verify_audit_chain(db) -> bool:
    """True si aucune ligne du journal n'a ete modifiee ou supprimee."""
    prev = ""
    for l in db.scalars(select(AuditLog).order_by(AuditLog.id)):
        if l.prev_hash != prev or l.row_hash != _hash_ligne(prev, l.timestamp.isoformat(), l.actor, l.action,
                                                            l.object, l.details_json):
            return False
        prev = l.row_hash
    return True
