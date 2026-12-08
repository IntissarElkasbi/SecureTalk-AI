"""CorrelationEngine (guide 6.8) : une alerte seule dit "un truc bizarre", la correlation raconte "une attaque".

1. Regroupement par entite : alertes ouvertes partageant le meme username / IP / conversation
   dans les 30 dernieres minutes -> candidates a un meme incident (table alert_links).
2. Chaine d'attaque R002 -> R003 -> R005 sur des alertes liees -> alerte "Compromission probable de compte"
   (CORR001, Critical) + incident automatique.
3. Score de risque d'une entite : somme ponderee des alertes ouvertes sur 24 h (> 15 = "a surveiller").
Le moteur PROPOSE les liens ; l'analyste confirme (sauf Critical : incident "open" automatique).
"""
import json
import logging
from datetime import timedelta

from sqlalchemy import select

from app import alerts as alerts_service
from app.alerts import OPEN_STATUSES
from app.models import Alert, AlertLink

log = logging.getLogger("securetalk.soc.correlation")
CANDIDATE_WINDOW = timedelta(minutes=30)
CHAIN_WINDOW = timedelta(hours=24)
RISK_WEIGHT = {"low": 1, "medium": 3, "high": 7, "critical": 15, "info": 0}
RISK_THRESHOLD = 15
CHAIN = ("R002", "R003", "R005")


def _keys(a: Alert) -> set:
    return set(json.loads(a.keys_json or "[]"))


class CorrelationEngine:
    def __init__(self, settings):
        self.s = settings

    # ------------------------------------------------------------------ point d'entree (hook du moteur)
    def link_events(self, db, alert: Alert, kind: str = "created") -> None:
        self._candidates(db, alert)
        if alert.rule_id != "CORR001":
            self._chain(db, alert)
        if alert.severity == "critical" and alert.incident_id is None and alert.status in ("new", "triage"):
            alerts_service.create_incident(db, f"{alert.rule_name} : {alert.entity_value}", [alert.alert_id],
                                           "system", self.s.clock(), auto=True)

    # ------------------------------------------------------------------ 1. regroupement
    def _candidates(self, db, alert):
        mes_cles = _keys(alert)
        depuis = alert.created_at - CANDIDATE_WINDOW
        for autre in db.scalars(select(Alert).where(Alert.alert_id != alert.alert_id,
                                                    Alert.status.in_(OPEN_STATUSES), Alert.created_at >= depuis)):
            commun = mes_cles & _keys(autre)
            if not commun:
                continue
            a, b = sorted((alert.alert_id, autre.alert_id))
            if db.scalar(select(AlertLink.id).where(AlertLink.alert_id == a, AlertLink.other_alert_id == b)):
                continue
            db.add(AlertLink(alert_id=a, other_alert_id=b, shared_key=sorted(commun)[0]))
        db.commit()

    def related(self, db, alert_id: int) -> list:
        liens = db.scalars(select(AlertLink).where((AlertLink.alert_id == alert_id)
                                                   | (AlertLink.other_alert_id == alert_id))).all()
        return sorted({l.other_alert_id if l.alert_id == alert_id else l.alert_id for l in liens})

    # ------------------------------------------------------------------ 2. chaine d'attaque
    def _component(self, db, alert):
        depuis = alert.created_at - CHAIN_WINDOW
        candidats = {a.alert_id: a for a in db.scalars(select(Alert).where(
            Alert.created_at >= depuis, Alert.status != "false_positive", Alert.rule_id != "CORR001"))}
        composante, a_voir = {alert.alert_id: alert}, [alert]
        while a_voir:
            courante = a_voir.pop()
            for a in candidats.values():
                if a.alert_id not in composante and _keys(a) & _keys(courante):
                    composante[a.alert_id] = a
                    a_voir.append(a)
        return list(composante.values())

    def _chain(self, db, alert):
        if alert.rule_id not in CHAIN:
            return
        comp = self._component(db, alert)
        premiere = {}
        for a in sorted(comp, key=lambda x: x.created_at):
            premiere.setdefault(a.rule_id, a)
        if not all(r in premiere for r in CHAIN):
            return
        r2, r3, r5 = (premiere[r] for r in CHAIN)
        if not (r2.created_at <= r3.created_at <= r5.created_at):
            return
        cle = f"CORR001:{min(r2.alert_id, r3.alert_id, r5.alert_id)}"
        if db.scalar(select(Alert.alert_id).where(Alert.dedup_key == cle)):
            return
        ids = []
        for a in (r2, r3, r5):
            ids += json.loads(a.event_ids_json or "[]")
        cles = set().union(*(_keys(a) for a in (r2, r3, r5)))
        now = self.s.clock()
        corr = Alert(rule_id="CORR001", rule_name="Compromission probable de compte", severity="critical",
                     status="new", entity_type="username", entity_value=r3.entity_value,
                     entity_user_id=r3.entity_user_id, first_event_at=min(a.first_event_at for a in (r2, r3, r5)),
                     last_event_at=max(a.last_event_at for a in (r2, r3, r5)), created_at=now,
                     attack_id="T1110/T1078", event_ids_json=json.dumps(ids[-200:]), event_count=len(ids),
                     dedup_key=cle, keys_json=json.dumps(sorted(cles)))
        db.add(corr)
        db.commit()
        log.info("chaine d'attaque detectee : alertes %s", [a.alert_id for a in (r2, r3, r5)])
        self._candidates(db, corr)
        dispo = [a.alert_id for a in (corr, r2, r3, r5) if a.incident_id is None and a.status in ("new", "triage")]
        alerts_service.create_incident(db, f"Compromission probable de compte : {r3.entity_value}", dispo,
                                       "system", now, auto=True)

    # ------------------------------------------------------------------ 4. score de risque
    def risk_scores(self, db, now=None) -> list:
        now = now or self.s.clock()
        scores = {}
        for a in db.scalars(select(Alert).where(Alert.status.in_(OPEN_STATUSES),
                                                Alert.created_at >= now - timedelta(hours=24))):
            poids = RISK_WEIGHT.get(a.severity, 0)
            for cle in _keys(a):
                if cle.startswith(("name:", "ip:", "conv:")):
                    scores[cle] = scores.get(cle, 0) + poids
        return [{"entity": k, "score": v, "watch": v > RISK_THRESHOLD}
                for k, v in sorted(scores.items(), key=lambda kv: -kv[1]) if v > 0]
