"""MetricsService (guide 6.12) : MTTD, MTTA, MTTR, taux de faux positifs, SLA, tops, sante des sources."""
import json
from collections import Counter
from datetime import timedelta
from typing import Optional

from sqlalchemy import func, select

from app.alerts import OPEN_STATUSES, SLA_MINUTES
from app.models import Alert, Event, Incident

HEARTBEAT_SOURCES = ("auth", "relay", "phishing")
EXCLUDED_FROM_MTTD = ("R012", "CORR001")      # l'absence se detecte apres 5 min par construction ; la correlation est derivee


def _avg_seconds(valeurs) -> Optional[float]:
    valeurs = list(valeurs)
    return round(sum(valeurs) / len(valeurs), 3) if valeurs else None


class MetricsService:
    def __init__(self, settings, correlation):
        self.s = settings
        self.correlation = correlation

    def compute(self, db, now=None) -> dict:
        now = now or self.s.clock()
        alertes = db.scalars(select(Alert)).all()
        mttd = _avg_seconds((a.created_at - a.first_event_at).total_seconds()
                            for a in alertes if a.rule_id not in EXCLUDED_FROM_MTTD)
        mtta = _avg_seconds((a.triaged_at - a.created_at).total_seconds() for a in alertes if a.triaged_at)
        mttr = _avg_seconds((a.resolved_at - a.created_at).total_seconds() for a in alertes if a.resolved_at)
        triees = [a for a in alertes if a.status != "new"]
        fp = [a for a in alertes if a.status == "false_positive"]
        taux_fp = round(len(fp) / len(triees), 4) if triees else None

        # SLA : % d'alertes triees dans les delais (une alerte non triee et deja hors delai compte comme manquee)
        dans, total = 0, 0
        for a in alertes:
            limite = a.created_at + timedelta(minutes=SLA_MINUTES.get(a.severity, 1440))
            if a.triaged_at is not None:
                total += 1
                dans += a.triaged_at <= limite
            elif now > limite:
                total += 1
        sla = round(dans / total, 4) if total else None

        ouvertes = [a for a in alertes if a.status in OPEN_STATUSES]
        tops_ip, tops_user = Counter(), Counter()
        for a in alertes:
            for cle in json.loads(a.keys_json or "[]"):
                if cle.startswith("ip:"):
                    tops_ip[cle[3:]] += 1
                elif cle.startswith("name:"):
                    tops_user[cle[5:]] += 1
        return {
            "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "mttd_seconds": mttd, "mtta_seconds": mtta, "mttr_seconds": mttr,
            "false_positive_rate": taux_fp, "false_positive_alerts_high": bool(taux_fp and taux_fp > 0.30),
            "sla_compliance": sla,
            "alerts_total": len(alertes),
            "alerts_by_severity": dict(Counter(a.severity for a in alertes)),
            "alerts_by_rule": dict(Counter(a.rule_id for a in alertes)),
            "open_alerts_by_severity": dict(Counter(a.severity for a in ouvertes)),
            "open_incidents": db.scalar(select(func.count()).select_from(Incident).where(Incident.status != "closed")) or 0,
            "top_ips": tops_ip.most_common(5), "top_users": tops_user.most_common(5),
            "events_per_minute": self.events_per_minute(db, now),
            "sources": self.sources_health(db, now),
            "risk": self.correlation.risk_scores(db, now)[:10],
        }

    def events_per_minute(self, db, now, minutes: int = 60) -> list:
        debut = now.replace(second=0, microsecond=0) - timedelta(minutes=minutes - 1)
        cases = [0] * minutes
        for (t,) in db.execute(select(Event.received_at).where(Event.received_at >= debut)):
            i = int((t - debut).total_seconds() // 60)
            if 0 <= i < minutes:
                cases[i] += 1
        return cases

    def sources_health(self, db, now) -> list:
        sante = []
        for source in ("auth", "relay", "crypto", "phishing", "client"):
            hb = db.scalar(select(func.max(Event.effective_at)).where(Event.source == source,
                                                                      Event.event_type == "HEARTBEAT"))
            dernier = db.scalar(select(func.max(Event.effective_at)).where(Event.source == source))
            if source in HEARTBEAT_SOURCES:
                ref = hb
                age = (now - hb).total_seconds() if hb else None
                etat = "never" if hb is None else "ok" if age <= 150 else "warn" if age <= 300 else "down"
            else:                                   # crypto / client n'envoient pas de HEARTBEAT : dernier evenement
                ref = dernier
                age = (now - dernier).total_seconds() if dernier else None
                etat = "never" if dernier is None else "ok"
            sante.append({"source": source, "last_seen": ref.strftime("%Y-%m-%dT%H:%M:%SZ") if ref else None,
                          "age_seconds": round(age) if age is not None else None, "state": etat})
        return sante
