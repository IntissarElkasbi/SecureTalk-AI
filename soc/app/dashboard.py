"""Dashboard de l'analyste (guide 6.13) : pages HTML rendues cote serveur (Jinja2, echappement automatique).

Securite : connexion par mot de passe hache, cookie de session signe (HttpOnly, SameSite=Strict),
jeton CSRF sur tous les formulaires, en-tetes de securite (CSP sans script), aucun JavaScript.
"""
import json
from typing import Optional
from urllib.parse import quote

from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select

from app import alerts as svc
from app.alerts import CLOSURE_CODES, SEV_RANK, SLA_MINUTES
from app.api import _parse_date, rules_with_counts
from app.config import SOC_DIR
from app.errors import SocError
from app.models import Alert, Event, Incident, IncidentNote, Notification, PlaybookRun
from app.security import COOKIE

router = APIRouter()
templates = Jinja2Templates(directory=str(SOC_DIR / "dashboard" / "templates"))


def mitre(attack_id: str) -> list:
    """T1110.003 -> https://attack.mitre.org/techniques/T1110/003/ (plusieurs identifiants possibles)."""
    liens = []
    for t in (attack_id or "").replace(",", "/").split("/"):
        t = t.strip()
        if t.startswith("T") and t[1:5].isdigit():
            liens.append((t, "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"))
    return liens


templates.env.filters["mitre"] = mitre


def _who(request: Request) -> Optional[str]:
    sec = request.app.state.security
    return sec.read_cookie(request.cookies.get(COOKIE)) if sec.enabled else None


def _redirect(url: str, msg: str = "", err: str = "") -> RedirectResponse:
    sep = "&" if "?" in url else "?"
    if msg:
        url += f"{sep}msg={quote(msg)}"
    elif err:
        url += f"{sep}err={quote(err)}"
    return RedirectResponse(url, status_code=303)


def _page(request: Request, nom: str, user: str, **donnees):
    sec = request.app.state.security
    cookie = request.cookies.get(COOKIE, "")
    with request.app.state.SessionLocal() as db:
        non_lues = db.scalar(select(__import__("sqlalchemy").func.count()).select_from(Notification)
                             .where(Notification.read.is_(False))) or 0
    contexte = {"request": request, "user": user, "csrf_token": sec.csrf_token(cookie), "unread": non_lues,
                "msg": request.query_params.get("msg", ""), "err": request.query_params.get("err", ""),
                "sla": SLA_MINUTES, **donnees}
    return templates.TemplateResponse(request, nom, contexte)


def _csrf_ok(request: Request, token: str) -> bool:
    return request.app.state.security.csrf_ok(request.cookies.get(COOKIE), token)


def _forbidden():
    return HTMLResponse("<h1>403</h1><p>Jeton CSRF invalide. Rechargez la page.</p>", status_code=403)


# ---------------------------------------------------------------------- connexion
@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse(request, "login.html", {"request": request, "err": request.query_params.get("err", ""),
                                                              "disabled": not request.app.state.security.enabled})


@router.post("/login")
def login(request: Request, username: str = Form(""), password: str = Form("")):
    sec = request.app.state.security
    ip = request.client.host if request.client else "?"
    if not sec.enabled:
        return _redirect("/login", err="Acces analyste desactive : definir SOC_ANALYST_PASSWORD")
    if not sec.attempt_allowed(ip):
        return _redirect("/login", err="Trop d'essais : reessayez dans une minute")
    if not sec.verify(username, password):
        sec.record_failure(ip)
        return _redirect("/login", err="Identifiants incorrects")
    rep = RedirectResponse("/", status_code=303)
    rep.set_cookie(COOKIE, sec.make_cookie(username), httponly=True, samesite="strict", max_age=8 * 3600,
                   secure=request.url.scheme == "https")      # HTTPS : le cookie ne circule jamais en clair
    return rep


@router.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    if not _csrf_ok(request, csrf):
        return _forbidden()
    rep = RedirectResponse("/login", status_code=303)
    rep.delete_cookie(COOKIE)
    return rep


# ---------------------------------------------------------------------- vue d'ensemble
@router.get("/", response_class=HTMLResponse)
def overview(request: Request):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with request.app.state.SessionLocal() as db:
        m = request.app.state.metrics.compute(db)
        notifs = db.scalars(select(Notification).order_by(Notification.id.desc()).limit(8)).all()
    pts = m["events_per_minute"]
    maxi = max(pts + [1])
    points = " ".join(f"{i * 600 / (len(pts) - 1):.1f},{78 - v * 70 / maxi:.1f}" for i, v in enumerate(pts))
    return _page(request, "overview.html", user, m=m, points=points, maxi=maxi, notifs=notifs,
                 sev_order=["critical", "high", "medium", "low"])


# ---------------------------------------------------------------------- alertes
@router.get("/alerts", response_class=HTMLResponse)
def alerts_page(request: Request, status: str = "", severity: str = "", rule: str = ""):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    q = select(Alert)
    if status:
        q = q.where(Alert.status == status)
    if severity:
        q = q.where(Alert.severity == severity)
    if rule:
        q = q.where(Alert.rule_id == rule)
    with request.app.state.SessionLocal() as db:
        lignes = db.scalars(q.limit(500)).all()
        lignes.sort(key=lambda a: (-SEV_RANK.get(a.severity, 0), -a.created_at.timestamp()))
        alertes = [svc.alert_to_dict(a) for a in lignes]
        regles = [r["id"] for r in request.app.state.engine.rules] + ["CORR001"]
    return _page(request, "alerts.html", user, alerts=alertes, f_status=status, f_severity=severity, f_rule=rule,
                 rules=regles)


@router.get("/alerts/{alert_id}", response_class=HTMLResponse)
def alert_page(alert_id: int, request: Request):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with request.app.state.SessionLocal() as db:
        try:
            d = svc.alert_detail(db, alert_id)
        except SocError:
            return HTMLResponse("<h1>404</h1><p>Alerte introuvable</p>", status_code=404)
        d["related_alert_ids"] = request.app.state.correlation.related(db, alert_id)
    return _page(request, "alert.html", user, a=d)


@router.post("/alerts/{alert_id}/status")
def alert_status(alert_id: int, request: Request, status: str = Form(...), reason: str = Form(""), csrf: str = Form("")):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not _csrf_ok(request, csrf):
        return _forbidden()
    with request.app.state.SessionLocal() as db:
        try:
            svc.change_status(db, alert_id, status, user, request.app.state.settings.clock(), reason)
        except SocError as e:
            return _redirect(f"/alerts/{alert_id}", err=e.message)
    return _redirect(f"/alerts/{alert_id}", msg="Statut mis a jour")


@router.post("/alerts/{alert_id}/incident")
def alert_incident(alert_id: int, request: Request, title: str = Form(""), csrf: str = Form("")):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not _csrf_ok(request, csrf):
        return _forbidden()
    with request.app.state.SessionLocal() as db:
        try:
            inc = svc.create_incident(db, title, [alert_id], user, request.app.state.settings.clock())
        except SocError as e:
            return _redirect(f"/alerts/{alert_id}", err=e.message)
    return _redirect(f"/incidents/{inc.incident_id}", msg="Incident cree")


# ---------------------------------------------------------------------- incidents
@router.get("/incidents", response_class=HTMLResponse)
def incidents_page(request: Request):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with request.app.state.SessionLocal() as db:
        incs = [svc.incident_to_dict(i, svc.incident_alert_ids(db, i.incident_id))
                for i in db.scalars(select(Incident).order_by(Incident.incident_id.desc()))]
    return _page(request, "incidents.html", user, incidents=incs)


@router.get("/incidents/{incident_id}", response_class=HTMLResponse)
def incident_page(incident_id: int, request: Request):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with request.app.state.SessionLocal() as db:
        try:
            inc = svc.get_incident(db, incident_id)
        except SocError:
            return HTMLResponse("<h1>404</h1><p>Incident introuvable</p>", status_code=404)
        notes = db.scalars(select(IncidentNote).where(IncidentNote.incident_id == incident_id)
                           .order_by(IncidentNote.note_id)).all()
        d = svc.incident_to_dict(inc, svc.incident_alert_ids(db, incident_id))
        chrono = svc.timeline(db, incident_id)
        notes = [{"author": n.author, "text": n.text, "created_at": n.created_at.strftime("%Y-%m-%d %H:%M:%S")}
                 for n in notes]
    return _page(request, "incident.html", user, i=d, timeline=chrono, notes=notes, codes=CLOSURE_CODES)


def _incident_action(request, incident_id, csrf, fonction, message):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not _csrf_ok(request, csrf):
        return _forbidden()
    with request.app.state.SessionLocal() as db:
        try:
            fonction(db, user, request.app.state.settings.clock())
        except SocError as e:
            return _redirect(f"/incidents/{incident_id}", err=e.message)
    return _redirect(f"/incidents/{incident_id}", msg=message)


@router.post("/incidents/{incident_id}/note")
def incident_note(incident_id: int, request: Request, text: str = Form(""), csrf: str = Form("")):
    return _incident_action(request, incident_id, csrf,
                            lambda db, u, now: svc.add_note(db, incident_id, u, text, now), "Note ajoutee")


@router.post("/incidents/{incident_id}/status")
def incident_status(incident_id: int, request: Request, status: str = Form(""), csrf: str = Form("")):
    return _incident_action(request, incident_id, csrf,
                            lambda db, u, now: svc.set_incident_status(db, incident_id, status, u, now),
                            "Statut mis a jour")


@router.post("/incidents/{incident_id}/close")
def incident_close(incident_id: int, request: Request, closure_code: str = Form(""), conclusion: str = Form(""),
                   csrf: str = Form("")):
    return _incident_action(request, incident_id, csrf,
                            lambda db, u, now: svc.close_incident(db, incident_id, closure_code, conclusion, u, now),
                            "Incident ferme")


# ---------------------------------------------------------------------- evenements, playbooks, regles
@router.get("/events", response_class=HTMLResponse)
def events_page(request: Request, type: str = "", user_f: str = "", ip: str = "", date_from: str = "", date_to: str = ""):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    q = select(Event)
    if type:
        q = q.where(Event.event_type == type.upper())
    if user_f:
        u = user_f.strip().lower()
        q = q.where((Event.actor_username == u) | (Event.actor_user_id == user_f) | (Event.target_user_id == user_f))
    if ip:
        q = q.where(Event.actor_ip == ip)
    try:
        debut, fin = _parse_date(date_from), _parse_date(date_to)
    except SocError:
        return _redirect("/events", err="Date invalide (format 2026-11-15T10:00:00Z)")
    if debut:
        q = q.where(Event.effective_at >= debut)
    if fin:
        q = q.where(Event.effective_at <= fin)
    with request.app.state.SessionLocal() as db:
        evts = [svc.event_to_dict(e) for e in db.scalars(q.order_by(Event.effective_at.desc()).limit(200))]
    for e in evts:
        e["details_txt"] = json.dumps(e["details"], ensure_ascii=False)
    return _page(request, "events.html", user, events=evts, f={"type": type, "user": user_f, "ip": ip,
                                                              "from": date_from, "to": date_to})


@router.get("/playbooks", response_class=HTMLResponse)
def playbooks_page(request: Request):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with request.app.state.SessionLocal() as db:
        runs = [svc.run_to_dict(r) for r in db.scalars(select(PlaybookRun).order_by(PlaybookRun.run_id.desc()).limit(100))]
    for r in runs:
        r["actions_txt"] = ", ".join(f"{a['type']}:{a['status']}" for a in r["actions"])
    return _page(request, "playbooks.html", user, runs=runs, playbooks=request.app.state.playbooks.playbooks,
                 dry_run=request.app.state.settings.dry_run)


@router.post("/playbooks/runs/{run_id}/approve")
def approve(run_id: int, request: Request, csrf: str = Form("")):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not _csrf_ok(request, csrf):
        return _forbidden()
    try:
        request.app.state.playbooks.approve(run_id, user)
    except SocError as e:
        return _redirect("/playbooks", err=e.message)
    return _redirect("/playbooks", msg=f"Execution #{run_id} validee et lancee")


@router.post("/playbooks/unlock")
def unlock(request: Request, user_id: str = Form(""), csrf: str = Form("")):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not _csrf_ok(request, csrf):
        return _forbidden()
    if not user_id.strip():
        return _redirect("/playbooks", err="Identifiant utilisateur requis")
    with request.app.state.SessionLocal() as db:
        try:
            request.app.state.playbooks.unlock(db, user_id.strip(), user)
        except SocError as e:
            return _redirect("/playbooks", err=e.message)
    return _redirect("/playbooks", msg=f"Compte {user_id.strip()} deverrouille")


@router.get("/rules", response_class=HTMLResponse)
def rules_page(request: Request):
    user = _who(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with request.app.state.SessionLocal() as db:
        regles = rules_with_counts(request, db)
    return _page(request, "rules.html", user, rules=regles)
