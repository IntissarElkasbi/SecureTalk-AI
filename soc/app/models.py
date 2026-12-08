"""Tables SQLite du SOC (guide 6.3)."""
from datetime import datetime
from typing import Optional

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from app.config import utcnow


class Base(DeclarativeBase):
    pass


class Event(Base):
    __tablename__ = "events"
    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime)              # heure de l'evenement (UTC)
    received_at: Mapped[datetime] = mapped_column(DateTime)
    effective_at: Mapped[datetime] = mapped_column(DateTime)           # = timestamp, ou received_at si horloge fausse
    clock_skew: Mapped[bool] = mapped_column(Boolean, default=False)
    source: Mapped[str] = mapped_column(String(16))
    event_type: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(10))
    actor_user_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    actor_username: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    actor_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    target_user_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    target_conversation_id: Mapped[Optional[str]] = mapped_column(String(210), nullable=True)
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    __table_args__ = (
        Index("ix_events_timestamp", "timestamp"),
        Index("ix_events_eff", "effective_at"),
        Index("ix_events_type_user", "event_type", "actor_username"),
        Index("ix_events_ip", "actor_ip"),
        Index("ix_events_type_conv", "event_type", "target_conversation_id"),
    )


class Alert(Base):
    __tablename__ = "alerts"
    alert_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    rule_id: Mapped[str] = mapped_column(String(16), index=True)
    rule_name: Mapped[str] = mapped_column(String(120))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(16), default="new")     # new triage false_positive incident resolved
    entity_type: Mapped[str] = mapped_column(String(16))               # username | ip | user | conversation | source
    entity_value: Mapped[str] = mapped_column(String(210))
    entity_user_id: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    conversation_id: Mapped[Optional[str]] = mapped_column(String(210), nullable=True)
    first_event_at: Mapped[datetime] = mapped_column(DateTime)
    last_event_at: Mapped[datetime] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    triaged_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    resolved_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    incident_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    attack_id: Mapped[str] = mapped_column(String(24), default="")
    event_ids_json: Mapped[str] = mapped_column(Text, default="[]")
    event_count: Mapped[int] = mapped_column(Integer, default=1)       # compteur de deduplication
    dedup_key: Mapped[str] = mapped_column(String(260), index=True)
    keys_json: Mapped[str] = mapped_column(Text, default="[]")         # cles de correlation (user:, ip:, conv:)
    fp_reason: Mapped[Optional[str]] = mapped_column(Text, nullable=True)


class AlertLink(Base):
    """Alertes proposees comme candidates a un meme incident (correlation, guide 6.8)."""
    __tablename__ = "alert_links"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[int] = mapped_column(Integer, index=True)
    other_alert_id: Mapped[int] = mapped_column(Integer)
    shared_key: Mapped[str] = mapped_column(String(260))
    __table_args__ = (UniqueConstraint("alert_id", "other_alert_id", name="uq_alert_link"),)


class Incident(Base):
    __tablename__ = "incidents"
    incident_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    title: Mapped[str] = mapped_column(String(200))
    severity: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(16), default="open")    # open investigating contained closed
    owner: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    closed_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    conclusion: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    closure_code: Mapped[Optional[str]] = mapped_column(String(40), nullable=True)


class IncidentAlert(Base):
    __tablename__ = "incident_alerts"
    incident_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[int] = mapped_column(Integer, primary_key=True)


class IncidentNote(Base):
    __tablename__ = "incident_notes"
    note_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(Integer, index=True)
    author: Mapped[str] = mapped_column(String(64))
    text: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class PlaybookRun(Base):
    __tablename__ = "playbook_runs"
    run_id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    playbook_id: Mapped[str] = mapped_column(String(48))
    alert_id: Mapped[int] = mapped_column(Integer, index=True)
    status: Mapped[str] = mapped_column(String(20))                    # success failed skipped pending_approval
    actions_json: Mapped[str] = mapped_column(Text, default="[]")
    started_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    finished_at: Mapped[Optional[datetime]] = mapped_column(DateTime, nullable=True)
    error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    dry_run: Mapped[bool] = mapped_column(Boolean, default=False)


class ApiKey(Base):
    """Cles des sources, stockees HACHEES (jamais en clair)."""
    __tablename__ = "api_keys"
    source: Mapped[str] = mapped_column(String(16), primary_key=True)
    key_hash: Mapped[str] = mapped_column(String(64))
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class AuditLog(Base):
    """On n'efface JAMAIS cette table. Chaque ligne contient le hash de la precedente (chaine)."""
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    object: Mapped[str] = mapped_column(String(210))
    details_json: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64), default="")
    row_hash: Mapped[str] = mapped_column(String(64), default="")


class Notification(Base):
    """notify_analyst : notification visible dans le dashboard."""
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    alert_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    message: Mapped[str] = mapped_column(Text)
    read: Mapped[bool] = mapped_column(Boolean, default=False)
