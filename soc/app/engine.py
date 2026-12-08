"""DetectionEngine et DetectionRule (guide 6.6) : single, threshold, distinct, sequence, absence.

Les regles sont dans rules/rules.yaml (rechargeables sans redemarrer). Chaque evenement est d'abord
STOCKE, puis evaluate() compte dans la base (fenetre de temps) : methode simple et sure.
Deduplication : dedup_key = regle + entite ; pendant `cooldown_seconds` les nouveaux evenements
s'ajoutent a l'alerte existante (compteur) au lieu d'en creer une autre.
"""
import json
import logging
from datetime import datetime, timedelta
from typing import Callable, List, Optional

import yaml
from sqlalchemy import distinct, func, select

from app.alerts import OPEN_STATUSES, SEV_RANK
from app.models import Alert, Event

log = logging.getLogger("securetalk.soc.engine")

COLUMNS = {
    "actor.user_id": Event.actor_user_id, "actor.username": Event.actor_username, "actor.ip": Event.actor_ip,
    "target.user_id": Event.target_user_id, "target.conversation_id": Event.target_conversation_id,
}
MAX_LINKED_EVENTS = 200


def get_value(ev: dict, path: Optional[str]):
    """Valeur d'un champ d'un evenement normalise : 'actor.ip', 'details.reason'..."""
    if not path:
        return None
    if path.startswith("details."):
        return (ev.get("details") or {}).get(path[len("details."):])
    return ev.get(path.replace(".", "_"))


def _first(ev: dict, fields) -> Optional[str]:
    if isinstance(fields, str):
        fields = [fields]
    for f in fields or []:
        v = get_value(ev, f)
        if v:
            return v
    return None


def load_rules(path: str) -> List[dict]:
    with open(path, encoding="utf-8") as f:
        rules = yaml.safe_load(f) or []
    ids = set()
    for r in rules:
        for champ in ("id", "name", "type"):
            if champ not in r:
                raise ValueError(f"regle invalide : champ '{champ}' manquant")
        if r["id"] in ids:
            raise ValueError(f"identifiant de regle en double : {r['id']}")
        ids.add(r["id"])
        if r["type"] not in ("single", "threshold", "distinct", "sequence", "absence"):
            raise ValueError(f"{r['id']} : type inconnu")
        r.setdefault("severity", "medium")
        r.setdefault("cooldown_seconds", 300)
        r.setdefault("attack_id", "")
        r["event_types"] = list(r.get("event_types") or ([r["event_type"]] if r.get("event_type") else []))
    return rules


class DetectionEngine:
    def __init__(self, settings, rules_file: Optional[str] = None):
        self.s = settings
        self.rules_file = rules_file or settings.rules_file
        self.rules: List[dict] = []
        self.hooks: List[Callable] = []          # fonctions(db, alert, kind) : correlation, playbooks
        self.started_at = settings.clock()
        self.reload()

    def reload(self) -> int:
        self.rules = load_rules(self.rules_file)
        return len(self.rules)

    def add_hook(self, fn: Callable) -> None:
        self.hooks.append(fn)

    # ------------------------------------------------------------------ evaluation d'un evenement
    def evaluate(self, db, ev: dict) -> list:
        """Retourne [(alerte, 'created'|'updated'|'escalated'), ...] ; declenche les hooks."""
        resultats = []
        for rule in self.rules:
            if rule["type"] == "absence":
                continue
            declencheur = [rule["then"]] if rule["type"] == "sequence" else rule["event_types"]
            if ev["event_type"] not in declencheur:
                continue
            try:
                res = getattr(self, "_" + rule["type"])(db, rule, ev)
            except Exception:
                log.exception("regle %s : erreur d'evaluation", rule["id"])
                continue
            if res:
                resultats.append(res)
        for alert, kind in resultats:
            if kind in ("created", "escalated"):
                for hook in self.hooks:
                    try:
                        hook(db, alert, kind)
                    except Exception:
                        log.exception("hook en erreur pour l'alerte %s", alert.alert_id)
        return resultats

    # ------------------------------------------------------------------ fenetres de temps
    @staticmethod
    def _bornes(ev, seconds):
        fin = ev["effective_at"]
        return fin - timedelta(seconds=seconds), fin

    def _ids(self, db, types, col, value, debut, fin):
        q = (select(Event.event_id).where(Event.event_type.in_(types), col == value,
                                          Event.effective_at >= debut, Event.effective_at <= fin)
             .order_by(Event.effective_at).limit(MAX_LINKED_EVENTS))
        return list(db.scalars(q))

    def _count(self, db, types, col, value, debut, fin, distinct_col=None) -> int:
        expr = func.count(distinct(distinct_col)) if distinct_col is not None else func.count()
        return db.scalar(select(expr).where(Event.event_type.in_(types), col == value,
                                            Event.effective_at >= debut, Event.effective_at <= fin)) or 0

    # ------------------------------------------------------------------ types de regles
    def _single(self, db, rule, ev):
        for chemin, attendu in (rule.get("where") or {}).items():
            if get_value(ev, chemin) != attendu:
                return None
        entite = _first(ev, [rule.get("entity_field") or rule.get("group_by")])
        if not entite:
            return None
        return self._fire(db, rule, rule["severity"], entite, [ev["event_id"]], ev)

    def _threshold(self, db, rule, ev):
        valeur = get_value(ev, rule["group_by"])
        col = COLUMNS[rule["group_by"]]
        if not valeur:
            return None
        niveaux = rule.get("levels") or [{"count": rule["count"], "window_seconds": rule["window_seconds"],
                                          "severity": rule["severity"]}]
        retenu = None
        for niv in sorted(niveaux, key=lambda n: n["count"]):
            debut, fin = self._bornes(ev, niv["window_seconds"])
            if self._count(db, rule["event_types"], col, valeur, debut, fin) >= niv["count"]:
                retenu = niv
        if retenu is None:
            return None
        debut, fin = self._bornes(ev, retenu["window_seconds"])
        ids = self._ids(db, rule["event_types"], col, valeur, debut, fin)
        return self._fire(db, rule, retenu["severity"], valeur, ids, ev)

    def _distinct(self, db, rule, ev):
        valeur = get_value(ev, rule["group_by"])
        if not valeur or not get_value(ev, rule["distinct_field"]):
            return None
        debut, fin = self._bornes(ev, rule["window_seconds"])
        col = COLUMNS[rule["group_by"]]
        if self._count(db, rule["event_types"], col, valeur, debut, fin,
                       COLUMNS[rule["distinct_field"]]) < rule["count"]:
            return None
        ids = self._ids(db, rule["event_types"], col, valeur, debut, fin)
        return self._fire(db, rule, rule["severity"], valeur, ids, ev)

    def _sequence(self, db, rule, ev):
        """N evenements 'first' puis un evenement 'then' (declencheur), meme groupe, dans la fenetre."""
        valeur = get_value(ev, rule["group_by"])
        if not valeur:
            return None
        debut, fin = self._bornes(ev, rule["window_seconds"])
        col = COLUMNS[rule["group_by"]]
        if self._count(db, [rule["first"]], col, valeur, debut, fin) < rule["count"]:
            return None
        ids = self._ids(db, [rule["first"]], col, valeur, debut, fin)
        ids = [i for i in ids if i != ev["event_id"]][-(MAX_LINKED_EVENTS - 1):] + [ev["event_id"]]
        return self._fire(db, rule, rule["severity"], valeur, ids, ev)

    # ------------------------------------------------------------------ regle d'absence (R012)
    def check_absence(self, db, now: Optional[datetime] = None) -> list:
        """Appelee periodiquement. Alerte si une source connue n'a plus envoye de HEARTBEAT."""
        now = now or self.s.clock()
        resultats = []
        for rule in self.rules:
            if rule["type"] != "absence":
                continue
            fenetre = timedelta(seconds=rule["window_seconds"])
            for source in rule.get("sources", []):
                dernier = db.scalar(select(func.max(Event.effective_at)).where(
                    Event.event_type == rule["event_type"], Event.source == source))
                if dernier is None or now - dernier <= fenetre:
                    continue            # jamais vue (pas d'alerte) ou encore active
                ev = {"event_id": None, "effective_at": now, "details": {}}
                res = self._fire(db, rule, rule["severity"], source, [], ev, premier=dernier)
                if res:
                    resultats.append(res)
        for alert, kind in resultats:
            if kind in ("created", "escalated"):
                for hook in self.hooks:
                    try:
                        hook(db, alert, kind)
                    except Exception:
                        log.exception("hook en erreur pour l'alerte %s", alert.alert_id)
        return resultats

    # ------------------------------------------------------------------ creation / deduplication
    def _keys(self, db, ids, extra=()):
        cles = set(extra)
        if ids:
            q = select(Event.actor_user_id, Event.actor_username, Event.actor_ip,
                       Event.target_user_id, Event.target_conversation_id).where(Event.event_id.in_(ids))
            for u, n, ip, tu, conv in db.execute(q):
                for prefixe, v in (("user", u), ("name", n), ("ip", ip), ("user", tu), ("conv", conv)):
                    if v:
                        cles.add(f"{prefixe}:{v}")
        return cles

    def _fire(self, db, rule, severity, entite, ids, ev, premier: Optional[datetime] = None):
        eff = ev["effective_at"]
        cle = f"{rule['id']}:{entite}"
        existante = db.scalar(select(Alert).where(
            Alert.dedup_key == cle, Alert.status.in_(OPEN_STATUSES),
            Alert.last_event_at >= eff - timedelta(seconds=rule["cooldown_seconds"]))
            .order_by(Alert.alert_id.desc()).limit(1))
        user_id = _first(ev, rule.get("user_field")) if ev.get("event_id") else None
        conv = ev.get("target_conversation_id")
        if existante is not None:
            deja = set(json.loads(existante.event_ids_json or "[]"))
            nouveaux = [i for i in ids if i not in deja]
            kind = "none"
            if nouveaux:
                existante.event_ids_json = json.dumps((list(deja) + nouveaux)[-MAX_LINKED_EVENTS:])
                existante.event_count += len(nouveaux)
                existante.last_event_at = max(existante.last_event_at, eff)
                existante.keys_json = json.dumps(sorted(self._keys(db, nouveaux, json.loads(existante.keys_json))))
                kind = "updated"
            if SEV_RANK[severity] > SEV_RANK[existante.severity]:
                existante.severity, kind = severity, "escalated"
            if existante.entity_user_id is None and user_id:
                existante.entity_user_id = user_id
            db.commit()
            return (existante, kind) if kind != "none" else None

        debut = premier
        if ids:
            debut = db.scalar(select(func.min(Event.effective_at)).where(Event.event_id.in_(ids)))
        debut = debut or eff
        extra = {f"{'name' if rule.get('entity_type') == 'username' else rule.get('entity_type', 'x')}:{entite}"}
        alerte = Alert(
            rule_id=rule["id"], rule_name=rule["name"], severity=severity, status="new",
            entity_type=rule.get("entity_type", "username"), entity_value=str(entite)[:210],
            entity_user_id=user_id, conversation_id=conv if rule.get("entity_type") == "conversation" else None,
            first_event_at=debut, last_event_at=eff, created_at=self.s.clock(),
            attack_id=rule.get("attack_id", ""), event_ids_json=json.dumps(ids), event_count=max(1, len(ids)),
            dedup_key=cle, keys_json=json.dumps(sorted(self._keys(db, ids, extra))))
        if rule.get("entity_type") == "conversation":
            alerte.conversation_id = str(entite)
        db.add(alerte)
        db.commit()
        return alerte, "created"
