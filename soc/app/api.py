"""API JSON du SOC (guide 6.14). Seul POST /soc/events utilise une cle de source ; le reste = analyste."""
import json
from datetime import datetime, timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, Header, Request
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from sqlalchemy import func, select

from app import alerts as svc
from app.alerts import SEV_RANK
from app.db import audit, verify_audit_chain
from app.errors import SocError
from app.models import Alert, AuditLog, Event, Incident, Notification, PlaybookRun

router = APIRouter()


def get_db(request: Request):
    db = request.app.state.SessionLocal()
    try:
        yield db
    finally:
        db.close()


def analyst(request: Request) -> str:
    return request.app.state.security.authenticate(request)


class AlertPatch(BaseModel):
    status: str
    reason: Optional[str] = Field(default=None, max_length=1000)


class IncidentCreate(BaseModel):
    title: str = Field(default="", max_length=200)
    alert_ids: List[int] = Field(min_length=1, max_length=50)


class NoteIn(BaseModel):
    text: str = Field(max_length=4000)


class CloseIn(BaseModel):
    closure_code: str
    conclusion: str = Field(max_length=4000)


class StatusIn(BaseModel):
    status: str


def _parse_date(texte: Optional[str]) -> Optional[datetime]:
    if not texte:
        return None
    try:
        dt = datetime.fromisoformat(texte.replace("Z", "+00:00"))
    except ValueError:
        raise SocError(400, "INVALID_FORMAT", "Date ISO 8601 invalide") from None
    return dt.astimezone(__import__("datetime").timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


# ---------------------------------------------------------------------- reception (cle de source)
@router.post("/soc/events", status_code=202)
async def receive_event(request: Request, x_api_key: Optional[str] = Header(default=None),
                        x_contract_version: Optional[str] = Header(default=None)):
    app = request.app
    ip = request.client.host if request.client else "?"
    taille = request.headers.get("content-length", "")
    raw = b""
    if taille.isdigit() and int(taille) > app.state.settings.max_body_bytes:
        raw = b"x" * (app.state.settings.max_body_bytes + 1)        # 413 apres le controle de la cle (ordre 6.4)
    else:
        async for morceau in request.stream():
            raw += morceau
            if len(raw) > app.state.settings.max_body_bytes:
                break

    def travail():
        with app.state.SessionLocal() as db:
            return app.state.collector.receive(db, x_api_key or "", raw, ip, x_contract_version)

    return await run_in_threadpool(travail)


# ---------------------------------------------------------------------- evenements
@router.get("/soc/events")
def search_events(type: Optional[str] = None, user: Optional[str] = None, ip: Optional[str] = None,
                  source: Optional[str] = None, to: Optional[str] = None, limit: int = 100,
                  from_: Optional[str] = None, db=Depends(get_db), who: str = Depends(analyst),
                  request: Request = None):
    q = select(Event)
    if type:
        q = q.where(Event.event_type == type.upper())
    if source:
        q = q.where(Event.source == source)
    if user:
        u = user.strip().lower()
        q = q.where((Event.actor_username == u) | (Event.actor_user_id == user) | (Event.target_user_id == user))
    if ip:
        q = q.where(Event.actor_ip == ip)
    debut = _parse_date(from_ or request.query_params.get("from"))
    fin = _parse_date(to)
    if debut:
        q = q.where(Event.effective_at >= debut)
    if fin:
        q = q.where(Event.effective_at <= fin)
    lignes = db.scalars(q.order_by(Event.effective_at.desc()).limit(max(1, min(limit, 1000)))).all()
    return [svc.event_to_dict(e) for e in lignes]


# ---------------------------------------------------------------------- alertes
@router.get("/soc/alerts")
def list_alerts(status: Optional[str] = None, severity: Optional[str] = None, rule: Optional[str] = None,
                db=Depends(get_db), who: str = Depends(analyst)):
    q = select(Alert)
    if status:
        q = q.where(Alert.status == status)
    if severity:
        q = q.where(Alert.severity == severity)
    if rule:
        q = q.where(Alert.rule_id == rule)
    lignes = db.scalars(q.limit(1000)).all()
    lignes.sort(key=lambda a: (-SEV_RANK.get(a.severity, 0), -a.created_at.timestamp()))
    return [svc.alert_to_dict(a) for a in lignes]


@router.get("/soc/alerts/{alert_id}")
def get_alert(alert_id: int, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    d = svc.alert_detail(db, alert_id)
    d["related_alert_ids"] = request.app.state.correlation.related(db, alert_id)
    return d


@router.patch("/soc/alerts/{alert_id}")
def patch_alert(alert_id: int, body: AlertPatch, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    a = svc.change_status(db, alert_id, body.status, who, request.app.state.settings.clock(), body.reason)
    return svc.alert_to_dict(a)


# ---------------------------------------------------------------------- incidents
@router.post("/soc/incidents", status_code=201)
def create_incident(body: IncidentCreate, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    inc = svc.create_incident(db, body.title, body.alert_ids, who, request.app.state.settings.clock())
    return svc.incident_to_dict(inc, svc.incident_alert_ids(db, inc.incident_id))


@router.get("/soc/incidents")
def list_incidents(status: Optional[str] = None, db=Depends(get_db), who: str = Depends(analyst)):
    q = select(Incident).order_by(Incident.incident_id.desc())
    if status:
        q = q.where(Incident.status == status)
    return [svc.incident_to_dict(i, svc.incident_alert_ids(db, i.incident_id)) for i in db.scalars(q)]


@router.get("/soc/incidents/{incident_id}")
def get_incident(incident_id: int, db=Depends(get_db), who: str = Depends(analyst)):
    inc = svc.get_incident(db, incident_id)
    from app.models import IncidentNote
    notes = db.scalars(select(IncidentNote).where(IncidentNote.incident_id == incident_id)
                       .order_by(IncidentNote.note_id)).all()
    return {**svc.incident_to_dict(inc, svc.incident_alert_ids(db, incident_id)),
            "timeline": svc.timeline(db, incident_id),
            "notes": [{"note_id": n.note_id, "author": n.author, "text": n.text,
                       "created_at": n.created_at.strftime("%Y-%m-%dT%H:%M:%SZ")} for n in notes]}


@router.post("/soc/incidents/{incident_id}/notes", status_code=201)
def add_note(incident_id: int, body: NoteIn, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    n = svc.add_note(db, incident_id, who, body.text, request.app.state.settings.clock())
    return {"note_id": n.note_id}


@router.post("/soc/incidents/{incident_id}/status")
def incident_status(incident_id: int, body: StatusIn, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    inc = svc.set_incident_status(db, incident_id, body.status, who, request.app.state.settings.clock())
    return svc.incident_to_dict(inc, svc.incident_alert_ids(db, incident_id))


@router.post("/soc/incidents/{incident_id}/close")
def close_incident(incident_id: int, body: CloseIn, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    inc = svc.close_incident(db, incident_id, body.closure_code, body.conclusion, who,
                             request.app.state.settings.clock())
    return svc.incident_to_dict(inc, svc.incident_alert_ids(db, incident_id))


# ---------------------------------------------------------------------- playbooks, comptes
@router.get("/soc/playbook-runs")
def list_runs(db=Depends(get_db), who: str = Depends(analyst)):
    return [svc.run_to_dict(r) for r in db.scalars(select(PlaybookRun).order_by(PlaybookRun.run_id.desc()).limit(200))]


@router.post("/soc/playbook-runs/{run_id}/approve")
def approve_run(run_id: int, request: Request, who: str = Depends(analyst)):
    return svc.run_to_dict(request.app.state.playbooks.approve(run_id, who))


@router.post("/soc/accounts/{user_id}/unlock")
def unlock_account(user_id: str, request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    return request.app.state.playbooks.unlock(db, user_id, who)


# ---------------------------------------------------------------------- indicateurs, regles, administration
@router.get("/soc/metrics")
def metrics(request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    return request.app.state.metrics.compute(db)


def rules_with_counts(request: Request, db) -> list:
    compteurs = dict(db.execute(select(Alert.rule_id, func.count()).group_by(Alert.rule_id)).all())
    return [{**{k: r.get(k) for k in ("id", "name", "type", "severity", "attack_id", "playbook", "description",
                                      "window_seconds", "count", "cooldown_seconds")},
             "alerts": compteurs.get(r["id"], 0)} for r in request.app.state.engine.rules]


@router.get("/soc/rules")
def list_rules(request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    return rules_with_counts(request, db)


@router.post("/soc/rules/reload")
def reload_rules(request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    try:
        n = request.app.state.engine.reload()
        request.app.state.playbooks.reload()
    except Exception as err:
        raise SocError(400, "INVALID_RULES", f"Fichier de regles invalide : {type(err).__name__}") from None
    audit(db, who, "rules_reload", "rules", {"rules": n}, request.app.state.settings.clock())
    return {"rules": n}


@router.post("/soc/admin/check-absence")
def check_absence(request: Request, db=Depends(get_db), who: str = Depends(analyst)):
    res = request.app.state.engine.check_absence(db)
    return {"alerts": [svc.alert_to_dict(a) for a, _ in res]}


@router.get("/soc/notifications")
def notifications(db=Depends(get_db), who: str = Depends(analyst)):
    return [{"id": n.id, "created_at": n.created_at.strftime("%Y-%m-%dT%H:%M:%SZ"), "alert_id": n.alert_id,
             "message": n.message, "read": n.read}
            for n in db.scalars(select(Notification).order_by(Notification.id.desc()).limit(100))]


@router.get("/soc/audit")
def audit_log(db=Depends(get_db), who: str = Depends(analyst)):
    lignes = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(200)).all()
    return {"chain_ok": verify_audit_chain(db),
            "entries": [{"id": l.id, "timestamp": l.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"), "actor": l.actor,
                         "action": l.action, "object": l.object, "details": json.loads(l.details_json)} for l in lignes]}
