"""Cycle de vie des alertes et des incidents (guide 6.9 et 6.10)."""
import json
from datetime import datetime
from typing import Iterable, Optional

from sqlalchemy import select

from app.db import audit
from app.errors import SocError
from app.models import (Alert, AlertLink, Event, Incident, IncidentAlert, IncidentNote, PlaybookRun)

OPEN_STATUSES = ("new", "triage", "incident")
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SLA_MINUTES = {"critical": 15, "high": 60, "medium": 240, "low": 1440, "info": 1440}
CLOSURE_CODES = ("true_positive_contained", "true_positive_not_contained", "false_positive", "benign_true_positive")
INCIDENT_FLOW = ("open", "investigating", "contained", "closed")
# new -> triage -> (false_positive | incident -> resolved)
TRANSITIONS = {
    "new": {"triage", "incident"},
    "triage": {"false_positive", "incident", "resolved"},
    "incident": {"resolved"},
    "false_positive": set(),
    "resolved": set(),
}


def _iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else None


# ---------------------------------------------------------------- serialisation
def alert_to_dict(a: Alert) -> dict:
    return {
        "alert_id": a.alert_id, "rule_id": a.rule_id, "rule_name": a.rule_name, "severity": a.severity,
        "status": a.status, "entity_type": a.entity_type, "entity_value": a.entity_value,
        "entity_user_id": a.entity_user_id, "conversation_id": a.conversation_id,
        "first_event_at": _iso(a.first_event_at), "last_event_at": _iso(a.last_event_at),
        "created_at": _iso(a.created_at), "triaged_at": _iso(a.triaged_at), "resolved_at": _iso(a.resolved_at),
        "incident_id": a.incident_id, "attack_id": a.attack_id, "event_count": a.event_count,
        "event_ids": json.loads(a.event_ids_json or "[]"), "fp_reason": a.fp_reason,
    }


def event_to_dict(e: Event) -> dict:
    return {
        "event_id": e.event_id, "timestamp": _iso(e.timestamp), "received_at": _iso(e.received_at),
        "clock_skew": e.clock_skew, "source": e.source, "event_type": e.event_type, "severity": e.severity,
        "actor": {"user_id": e.actor_user_id, "username": e.actor_username, "ip": e.actor_ip},
        "target": {"user_id": e.target_user_id, "conversation_id": e.target_conversation_id},
        "details": json.loads(e.details_json or "{}"),
    }


def run_to_dict(r: PlaybookRun) -> dict:
    return {
        "run_id": r.run_id, "playbook_id": r.playbook_id, "alert_id": r.alert_id, "status": r.status,
        "actions": json.loads(r.actions_json or "[]"), "started_at": _iso(r.started_at),
        "finished_at": _iso(r.finished_at), "error": r.error, "attempts": r.attempts, "dry_run": r.dry_run,
    }


def incident_to_dict(i: Incident, alert_ids: Iterable[int] = ()) -> dict:
    return {
        "incident_id": i.incident_id, "title": i.title, "severity": i.severity, "status": i.status,
        "owner": i.owner, "created_at": _iso(i.created_at), "closed_at": _iso(i.closed_at),
        "conclusion": i.conclusion, "closure_code": i.closure_code, "alert_ids": list(alert_ids),
    }


# ---------------------------------------------------------------- alertes
def get_alert(db, alert_id: int) -> Alert:
    a = db.get(Alert, alert_id)
    if a is None:
        raise SocError(404, "ALERT_NOT_FOUND", "Alerte introuvable")
    return a


def change_status(db, alert_id: int, new_status: str, actor: str, now: datetime,
                  reason: Optional[str] = None) -> Alert:
    """Change le statut ; enregistre dans audit_log (qui, quand, ancien -> nouveau)."""
    a = get_alert(db, alert_id)
    if new_status not in TRANSITIONS:
        raise SocError(400, "INVALID_STATUS", "Statut inconnu")
    if new_status == "false_positive" and not (reason or "").strip():
        raise SocError(400, "REASON_REQUIRED", "Une raison est obligatoire pour un faux positif")
    etapes = [new_status]
    if a.status == "new" and new_status not in TRANSITIONS["new"]:
        etapes = ["triage", new_status]                      # triage implicite puis la decision
    for cible in etapes:
        if cible not in TRANSITIONS[a.status]:
            raise SocError(409, "INVALID_TRANSITION", f"Transition {a.status} -> {cible} impossible")
        ancien, a.status = a.status, cible
        if ancien == "new" and a.triaged_at is None and actor != "system":
            a.triaged_at = now
        if cible in ("false_positive", "resolved"):
            a.resolved_at = now
        if cible == "false_positive":
            a.fp_reason = reason.strip()
        db.commit()
        audit(db, actor, "alert_status", f"alert:{a.alert_id}",
              {"from": ancien, "to": cible, "reason": reason}, now)
    return a


# ---------------------------------------------------------------- incidents
def create_incident(db, title: str, alert_ids: list, owner: str, now: datetime, auto: bool = False) -> Incident:
    if not alert_ids:
        raise SocError(400, "NO_ALERTS", "Un incident contient au moins une alerte")
    alertes = []
    for aid in dict.fromkeys(alert_ids):
        a = get_alert(db, aid)
        if a.incident_id is not None or a.status not in ("new", "triage"):
            raise SocError(409, "ALERT_NOT_AVAILABLE", f"L'alerte {aid} est deja traitee ou rattachee a un incident")
        alertes.append(a)
    severite = max((a.severity for a in alertes), key=lambda s: SEV_RANK.get(s, 0))
    inc = Incident(title=(title or "").strip()[:200] or f"Incident : {alertes[0].rule_name}", severity=severite,
                   status="open", owner=owner, created_at=now)
    db.add(inc)
    db.flush()
    for a in alertes:
        db.add(IncidentAlert(incident_id=inc.incident_id, alert_id=a.alert_id))
        if a.status == "new" and not auto and a.triaged_at is None:
            a.triaged_at = now
        a.status, a.incident_id = "incident", inc.incident_id
    db.commit()
    audit(db, "system" if auto else owner, "incident_created", f"incident:{inc.incident_id}",
          {"alert_ids": [a.alert_id for a in alertes], "auto": auto}, now)
    return inc


def get_incident(db, incident_id: int) -> Incident:
    i = db.get(Incident, incident_id)
    if i is None:
        raise SocError(404, "INCIDENT_NOT_FOUND", "Incident introuvable")
    return i


def incident_alert_ids(db, incident_id: int) -> list:
    return list(db.scalars(select(IncidentAlert.alert_id).where(IncidentAlert.incident_id == incident_id)
                           .order_by(IncidentAlert.alert_id)))


def add_note(db, incident_id: int, author: str, text: str, now: datetime) -> IncidentNote:
    inc = get_incident(db, incident_id)
    if not (text or "").strip():
        raise SocError(400, "EMPTY_NOTE", "La note est vide")
    note = IncidentNote(incident_id=inc.incident_id, author=author, text=text.strip()[:4000], created_at=now)
    db.add(note)
    db.commit()
    audit(db, author, "incident_note", f"incident:{incident_id}", {"note_id": note.note_id}, now)
    return note


def set_incident_status(db, incident_id: int, status: str, actor: str, now: datetime) -> Incident:
    inc = get_incident(db, incident_id)
    if status not in INCIDENT_FLOW or status == "closed":
        raise SocError(400, "INVALID_STATUS", "Statut : investigating ou contained (utilisez close pour fermer)")
    if inc.status == "closed" or INCIDENT_FLOW.index(status) <= INCIDENT_FLOW.index(inc.status):
        raise SocError(409, "INVALID_TRANSITION", f"Transition {inc.status} -> {status} impossible")
    ancien, inc.status = inc.status, status
    db.commit()
    audit(db, actor, "incident_status", f"incident:{incident_id}", {"from": ancien, "to": status}, now)
    return inc


def close_incident(db, incident_id: int, closure_code: str, conclusion: str, actor: str, now: datetime) -> Incident:
    inc = get_incident(db, incident_id)
    if inc.status == "closed":
        raise SocError(409, "ALREADY_CLOSED", "Incident deja ferme")
    if closure_code not in CLOSURE_CODES:
        raise SocError(400, "INVALID_CLOSURE_CODE", "Code de cloture : " + ", ".join(CLOSURE_CODES))
    if len((conclusion or "").strip()) < 5:
        raise SocError(400, "CONCLUSION_REQUIRED", "Une conclusion est obligatoire pour fermer un incident")
    inc.status, inc.closed_at, inc.closure_code = "closed", now, closure_code
    inc.conclusion = conclusion.strip()[:4000]
    for aid in incident_alert_ids(db, incident_id):
        a = db.get(Alert, aid)
        if a.status == "incident":
            a.status, a.resolved_at = ("false_positive" if closure_code == "false_positive" else "resolved"), now
            if closure_code == "false_positive":
                a.fp_reason = inc.conclusion
    db.commit()
    audit(db, actor, "incident_closed", f"incident:{incident_id}", {"closure_code": closure_code}, now)
    return inc


def timeline(db, incident_id: int) -> list:
    """Chronologie construite automatiquement : evenements des alertes + playbooks + notes, tries par date."""
    ids = incident_alert_ids(db, incident_id)
    items = []
    for aid in ids:
        a = db.get(Alert, aid)
        items.append({"time": a.created_at, "kind": "alert", "text": f"Alerte #{a.alert_id} {a.rule_id} : {a.rule_name}"})
        for e in db.scalars(select(Event).where(Event.event_id.in_(json.loads(a.event_ids_json or "[]")))):
            qui = e.actor_username or e.actor_user_id or e.actor_ip or "?"
            items.append({"time": e.effective_at, "kind": "event", "text": f"{e.event_type} ({e.source}) par {qui}"})
        for r in db.scalars(select(PlaybookRun).where(PlaybookRun.alert_id == aid)):
            items.append({"time": r.started_at, "kind": "playbook",
                          "text": f"Playbook {r.playbook_id} (run #{r.run_id}) : {r.status}"})
    for n in db.scalars(select(IncidentNote).where(IncidentNote.incident_id == incident_id)):
        items.append({"time": n.created_at, "kind": "note", "text": f"[{n.author}] {n.text}"})
    items.sort(key=lambda x: x["time"])
    return [{"time": _iso(i["time"]), "kind": i["kind"], "text": i["text"]} for i in items]


def alert_detail(db, alert_id: int) -> dict:
    a = get_alert(db, alert_id)
    ids = json.loads(a.event_ids_json or "[]")
    events = db.scalars(select(Event).where(Event.event_id.in_(ids)).order_by(Event.effective_at)).all() if ids else []
    runs = db.scalars(select(PlaybookRun).where(PlaybookRun.alert_id == alert_id).order_by(PlaybookRun.run_id)).all()
    liens = db.scalars(select(AlertLink).where((AlertLink.alert_id == alert_id) | (AlertLink.other_alert_id == alert_id))).all()
    voisins = sorted({l.other_alert_id if l.alert_id == alert_id else l.alert_id for l in liens})
    return {**alert_to_dict(a), "events": [event_to_dict(e) for e in events],
            "playbook_runs": [run_to_dict(r) for r in runs], "related_alert_ids": voisins}
