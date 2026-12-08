"""PlaybookEngine et Playbook (guide 6.11) + client du backend (commandes /internal).

Regles de securite d'un bon playbook (toutes appliquees) :
  - idempotent : un playbook ne rejoue pas deux fois sur la meme alerte (et le backend est idempotent) ;
  - journal complet : chaque execution = une ligne playbook_runs (resultat, erreur, nombre d'essais) ;
  - reversible : unlock_account (bouton "Deverrouiller" du dashboard) ;
  - garde-fous : un compte protege (admin) n'est JAMAIS verrouille automatiquement ; limite de
    verrouillages automatiques par heure (sinon un attaquant detourne le SOC en arme de deni de service) ;
    mode approval pour les actions lourdes ;
  - tolerance aux pannes : backend injoignable -> 2 nouvelles tentatives, puis status=failed + alerte analyste ;
  - mode simulation (dry_run) : rien n'est envoye au backend.
"""
import json
import logging
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from typing import Optional
from urllib.parse import quote

import httpx
import yaml
from sqlalchemy import select

from app import alerts as alerts_service
from app.alerts import SEV_RANK
from app.config import CONTRACT_VERSION
from app.db import audit
from app.errors import SocError
from app.models import Alert, Notification, PlaybookRun

log = logging.getLogger("securetalk.soc.playbooks")


class BackendError(Exception):
    def __init__(self, message, retriable):
        super().__init__(message)
        self.retriable = retriable


class BackendClient:
    """Appelle les routes /internal du backend (cle X-API-Key = INTERNAL_KEY_SOC_TO_BACKEND)."""

    def __init__(self, base_url: str, internal_key: str, client: Optional[httpx.Client] = None, timeout: float = 3.0):
        self.base_url = base_url.rstrip("/")
        self.key = internal_key
        self.client = client or httpx.Client(timeout=timeout)

    def _post(self, path: str) -> dict:
        try:
            r = self.client.post(self.base_url + path, headers={"X-API-Key": self.key,
                                                                "X-Contract-Version": CONTRACT_VERSION})
        except httpx.HTTPError as err:
            raise BackendError(f"backend injoignable ({type(err).__name__})", True) from None
        if r.status_code >= 500:
            raise BackendError(f"backend en erreur ({r.status_code})", True)
        if r.status_code >= 400:
            try:
                code = r.json().get("error", r.status_code)
            except Exception:
                code = r.status_code
            raise BackendError(f"commande refusee : HTTP {r.status_code} {code}", False)
        return r.json()

    def lock_account(self, user_id):
        return self._post(f"/internal/accounts/{quote(user_id, safe='')}/lock")

    def unlock_account(self, user_id):
        return self._post(f"/internal/accounts/{quote(user_id, safe='')}/unlock")

    def force_key_rotation(self, conversation_id):
        return self._post(f"/internal/conversations/{quote(conversation_id, safe='')}/force-rotation")

    def force_key_rotation_all(self, user_id):
        return self._post(f"/internal/accounts/{quote(user_id, safe='')}/force-rotation-all")


class PlaybookEngine:
    def __init__(self, settings, session_factory, backend: BackendClient, sleep=time.sleep):
        self.s, self.SessionLocal, self.backend, self.sleep = settings, session_factory, backend, sleep
        self.playbooks = []
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="playbook") if settings.playbook_async else None
        self.reload()

    def reload(self) -> int:
        with open(self.s.playbooks_file, encoding="utf-8") as f:
            self.playbooks = yaml.safe_load(f) or []
        return len(self.playbooks)

    def shutdown(self):
        if self._pool:
            self._pool.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------ hook du moteur de detection
    def on_alert(self, db, alert: Alert, kind: str) -> None:
        for pb in self.playbooks:
            trig = pb.get("trigger", {})
            if alert.rule_id not in trig.get("rule_ids", []):
                continue
            if SEV_RANK[alert.severity] < SEV_RANK[trig.get("min_severity", "info")]:
                continue
            if self._pool:
                self._pool.submit(self._safe_run, pb["id"], alert.alert_id)
            else:
                self._safe_run(pb["id"], alert.alert_id)

    def _safe_run(self, playbook_id, alert_id):
        try:
            self.run(playbook_id, alert_id)
        except Exception:
            log.exception("playbook %s / alerte %s : erreur inattendue", playbook_id, alert_id)

    # ------------------------------------------------------------------ execution
    def _get_pb(self, playbook_id):
        for pb in self.playbooks:
            if pb["id"] == playbook_id:
                return pb
        raise SocError(404, "PLAYBOOK_NOT_FOUND", "Playbook inconnu")

    def run(self, playbook_id: str, alert_id: int) -> Optional[int]:
        """Lance un playbook sur une alerte. Retourne le run_id (None si deja fait : idempotence)."""
        pb = self._get_pb(playbook_id)
        with self.SessionLocal() as db:
            alert = db.get(Alert, alert_id)
            if alert is None:
                return None
            deja = db.scalar(select(PlaybookRun.run_id).where(
                PlaybookRun.playbook_id == playbook_id, PlaybookRun.alert_id == alert_id,
                PlaybookRun.status.in_(("success", "pending_approval", "skipped"))))
            if deja is not None:
                return None
            now = self.s.clock()
            if pb.get("mode") == "approval":
                return self._record(db, pb, alert, "pending_approval", [], now, None,
                                    "En attente de validation de l'analyste (action lourde)").run_id
            if self._lock_in(pb) and self._auto_locks_last_hour(db, now) >= self.s.max_auto_locks_per_hour:
                return self._record(db, pb, alert, "pending_approval", [], now, None,
                                    "Limite de verrouillages automatiques atteinte : validation requise",
                                    notify=True).run_id
            return self._execute(db, pb, alert, run=None, approved=False).run_id

    def approve(self, run_id: int, analyst: str) -> PlaybookRun:
        """Valide une action en attente (mode approval) puis l'execute."""
        with self.SessionLocal() as db:
            run = db.get(PlaybookRun, run_id)
            if run is None:
                raise SocError(404, "RUN_NOT_FOUND", "Execution introuvable")
            if run.status != "pending_approval":
                raise SocError(409, "NOT_PENDING", "Cette execution n'est pas en attente de validation")
            alert = db.get(Alert, run.alert_id)
            audit(db, analyst, "playbook_approved", f"run:{run_id}", {"playbook": run.playbook_id}, self.s.clock())
            return self._execute(db, self._get_pb(run.playbook_id), alert, run=run, approved=True)

    @staticmethod
    def _lock_in(pb):
        return any(a.get("type") == "lock_account" for a in pb.get("actions", []))

    def _auto_locks_last_hour(self, db, now) -> int:
        n = 0
        for r in db.scalars(select(PlaybookRun).where(PlaybookRun.started_at >= now - timedelta(hours=1),
                                                      PlaybookRun.dry_run.is_(False))):
            for act in json.loads(r.actions_json or "[]"):
                if act.get("type") == "lock_account" and act.get("status") == "ok" and not act.get("approved"):
                    n += 1
        return n

    def _record(self, db, pb, alert, status, actions, started, finished, error, attempts=0, notify=False,
                run: Optional[PlaybookRun] = None):
        if run is None:
            run = PlaybookRun(playbook_id=pb["id"], alert_id=alert.alert_id, started_at=started)
            db.add(run)
        run.status, run.actions_json = status, json.dumps(actions, ensure_ascii=False)
        run.finished_at, run.error, run.attempts, run.dry_run = finished, error, attempts, self.s.dry_run
        db.commit()
        if notify or status == "pending_approval":
            self._notify(db, alert.alert_id, f"{pb['id']} : {error}" if error else pb["id"])
        return run

    @staticmethod
    def _notify(db, alert_id, message):
        db.add(Notification(alert_id=alert_id, message=message[:500]))
        db.commit()

    # ------------------------------------------------------------------ appel au backend avec reprises
    def _appeler(self, fn, *args):
        """Retourne (resultat, essais). Leve BackendError apres 1 + playbook_retries essais."""
        essais = 0
        while True:
            essais += 1
            try:
                return fn(*args), essais
            except BackendError as err:
                if not err.retriable or essais > self.s.playbook_retries:
                    err.attempts = essais
                    raise
                self.sleep(self.s.playbook_backoff * essais)

    def _execute(self, db, pb, alert, run, approved) -> PlaybookRun:
        started = run.started_at if run else self.s.clock()
        resultats, echec, essais_total = [], None, 0
        for action in pb.get("actions", []):
            type_ = action["type"]
            res = {"type": type_, "status": "ok", "approved": approved}
            try:
                if type_ == "notify_analyst":
                    self._notify(db, alert.alert_id, action.get("message", "Alerte a examiner")
                                 + f" (alerte #{alert.alert_id} {alert.rule_id}, {alert.entity_value})")
                elif type_ == "create_incident":
                    if alert.incident_id is None and alert.status in ("new", "triage"):
                        alerts_service.create_incident(db, f"{alert.rule_name} : {alert.entity_value}",
                                                       [alert.alert_id], "system", self.s.clock(), auto=True)
                elif type_ in ("lock_account", "unlock_account", "force_key_rotation_all"):
                    cible = alert.entity_user_id
                    res["target"] = cible
                    if not cible:
                        res.update(status="skipped", detail="aucun compte identifie (utilisateur inexistant ?)")
                        self._notify(db, alert.alert_id, f"{pb['id']} : aucun compte identifie, rien n'a ete verrouille "
                                     f"(alerte #{alert.alert_id})")
                    elif type_ == "lock_account" and not approved and self._protege(alert, cible):
                        res.update(status="skipped", detail="compte protege : jamais verrouille automatiquement")
                        self._notify(db, alert.alert_id, f"Compte protege non verrouille automatiquement : "
                                     f"{alert.entity_value} (alerte #{alert.alert_id})")
                    elif self.s.dry_run:
                        res.update(status="simulated", detail="dry_run : aucune commande envoyee")
                    else:
                        fn = {"lock_account": self.backend.lock_account, "unlock_account": self.backend.unlock_account,
                              "force_key_rotation_all": self.backend.force_key_rotation_all}[type_]
                        rep, n = self._appeler(fn, cible)
                        essais_total += n
                        res["response"] = rep
                elif type_ == "force_key_rotation":
                    cible = alert.conversation_id
                    res["target"] = cible
                    if not cible:
                        res.update(status="skipped", detail="aucune conversation identifiee")
                    elif self.s.dry_run:
                        res.update(status="simulated", detail="dry_run : aucune commande envoyee")
                    else:
                        rep, n = self._appeler(self.backend.force_key_rotation, cible)
                        essais_total += n
                        res["response"] = rep
                else:
                    res.update(status="skipped", detail="type d'action inconnu")
            except BackendError as err:
                res.update(status="failed", detail=str(err))
                essais_total += getattr(err, "attempts", 1)
                echec = str(err)
            resultats.append(res)
            if echec:
                break
        if echec:
            statut, erreur = "failed", echec
            self._notify(db, alert.alert_id, f"ECHEC du playbook {pb['id']} sur l'alerte #{alert.alert_id} : {echec}")
        else:
            actifs = [r for r in resultats if r["type"] != "notify_analyst"]
            tout_ignore = bool(actifs) and all(r["status"] == "skipped" for r in actifs)
            statut, erreur = ("skipped" if tout_ignore else "success"), None
        r = self._record(db, pb, alert, statut, resultats, started, self.s.clock(), erreur, essais_total, run=run)
        audit(db, "system" if not approved else "analyst", "playbook_run", f"run:{r.run_id}",
              {"playbook": pb["id"], "alert": alert.alert_id, "status": statut}, self.s.clock())
        return r

    def _protege(self, alert, user_id) -> bool:
        proteges = {p.lower() for p in self.s.protected_users}
        candidats = {user_id.lower(), alert.entity_value.lower()}
        candidats |= {k.split(":", 1)[1].lower() for k in json.loads(alert.keys_json or "[]") if k.startswith("name:")}
        return bool(candidats & proteges)

    # ------------------------------------------------------------------ deverrouillage manuel (reversibilite)
    def unlock(self, db, user_id: str, analyst: str) -> dict:
        if self.s.dry_run:
            rep = {"user_id": user_id, "status": "active", "simulated": True}
        else:
            try:
                rep, _ = self._appeler(self.backend.unlock_account, user_id)
            except BackendError as err:
                raise SocError(502, "BACKEND_ERROR", str(err)) from None
        audit(db, analyst, "unlock_account", f"user:{user_id}", {"dry_run": self.s.dry_run}, self.s.clock())
        return rep
