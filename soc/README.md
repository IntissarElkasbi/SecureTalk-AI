# soc/ : Mini-SOC de SecureTalk AI (port 8002)

Collecte les evenements (metadonnees seulement), detecte les attaques (13 regles + correlation),
repond automatiquement (playbooks), et donne a l'analyste un dashboard.
Fil conducteur : **Event -> DetectionRule -> Alert -> Incident -> Playbook**.

## Installer et lancer (depuis la racine du depot)

    py -m venv .venv                                   (une seule fois)
    .venv\Scripts\activate
    python -m pip install -r backend\requirements.txt -r soc\requirements.txt
    python -m pip install -e crypto_sdk
    py soc\make_env.py                                 (cree .env : cles + mot de passe analyste, sans BOM)

    cd soc
    python -m pytest                                   (tous les tests)
    python -m uvicorn app.main:app --port 8002         (lancer le SOC)

Dashboard : http://127.0.0.1:8002/  (utilisateur `analyst`, mot de passe = `SOC_ANALYST_PASSWORD` du .env)
Documentation de l'API : http://127.0.0.1:8002/docs

## Configuration (.env a la racine du depot)
| Variable | Role |
|---|---|
| SOC_KEY_AUTH / RELAY / CRYPTO / PHISHING / CLIENT | une cle par source (header `X-API-Key`), stockees HACHEES |
| INTERNAL_KEY_SOC_TO_BACKEND | cle des commandes du SOC vers le backend (`/internal/...`) |
| SOC_ANALYST_USER / SOC_ANALYST_PASSWORD | compte de l'analyste (vide = dashboard et API analyste desactives) |
| BACKEND_URL | defaut http://127.0.0.1:8000 |
| SOC_DRY_RUN=1 | simulation : les playbooks n'envoient rien au backend |
| SOC_PROTECTED_USERS | comptes jamais verrouilles automatiquement (defaut : admin) |
| SOC_MAX_AUTO_LOCKS_PER_HOUR | defaut 5 |

## API (guide 6.14)
POST /soc/events (cle de source) · GET /soc/events · GET/PATCH /soc/alerts · POST/GET /soc/incidents,
/notes, /status, /close · POST /soc/playbook-runs/{id}/approve · POST /soc/accounts/{id}/unlock ·
GET /soc/metrics · GET /soc/rules · POST /soc/rules/reload · POST /soc/admin/check-absence ·
GET /soc/notifications · GET /soc/audit · GET /health. L'API analyste utilise HTTP Basic
(`curl -u analyst:MOTDEPASSE ...`) ou le cookie de session.

## Controles du collecteur (ordre)
cle API (401) -> taille max 16 Ko (413) -> version du contrat (400) -> JSON + source/cle (400/403) ->
format Pydantic (400) -> PrivacyGuard (400 PRIVACY_VIOLATION) -> anti-doublon (202) -> debit 200/s (429) -> normalisation.

## Regles (rules/rules.yaml, rechargeables sans redemarrer)
R001 brute force · R002 spraying · R003 brute force reussi (critique) · R004 tag invalide (medium puis high) ·
R005 rejeu · R006 phishing · R007 campagne · R008 acces non authentifie · R009 inondation · R010 echec d'echange de cles ·
R011 avertissements ignores · R012 source silencieuse · R013 usurpation d'identite. + CORR001 (chaine R002 -> R003 -> R005).
Verifiez chaque identifiant MITRE sur https://attack.mitre.org/techniques/<id>/ et citez-le dans le rapport.

## Playbooks (playbooks/playbooks.yaml)
PB_LOCK_ACCOUNT (R001, R007, R013) · PB_FORCE_ROTATION (R004/R005/R010, si gravite >= high) ·
PB_LOCK_AND_ROTATE (R003, **mode approval** : l'analyste valide dans le dashboard) · PB_NOTIFY_ANALYST.
Garde-fous : compte `admin` jamais verrouille automatiquement ; limite de verrouillages par heure ; 2 nouvelles
tentatives si le backend ne repond pas, puis `failed` + notification ; idempotence ; journal `playbook_runs` ; dry_run.

## Simulateur (simulator/attacks.py)
    python simulator\attacks.py brute_force --user alice            (mode direct : sans backend)
    python simulator\attacks.py brute_force --real --user alice     (vrais endpoints du backend)
    python simulator\attacks.py normal_traffic --minutes 5 --fast   (aucune alerte attendue)
    python simulator\attacks.py privacy_violation                   (doit etre REFUSE)
Autres : spraying, brute_then_success, replay, tag_tamper, phishing_campaign, flood, silence, unauth_burst, spoof,
key_exchange_fail, ignored_warnings. Mode --real : brute_force, brute_then_success, spraying, flood, unauth_burst, spoof.

## Securite du SOC lui-meme
Mot de passe analyste hache (Argon2) · cookie de session signe HttpOnly + SameSite=Strict · jeton CSRF sur tous les
formulaires · limitation des essais de connexion · CSP sans JavaScript, echappement automatique (XSS) · cles de sources
hachees, comparees en temps constant · journal d'audit chaine par hachage (modification detectable) · PrivacyGuard.

## Limites connues (a citer honnetement dans le rapport)
SQLite et un seul serveur · limitations de debit en memoire · pas de HTTPS (localhost) · regles de seuil fixes (pas de
comportement UEBA) · R012 ne surveille que les sources deja vues au moins une fois.

## Intégration avec le client, l'IA et le backend (état actuel)
- Les événements exacts de la fiche d'intégration (tag invalide, rotation, message bloqué, avertissements, heartbeat de l'IA) sont testés
  dans `tests\test_integration_fiche.py` ; PrivacyGuard compare les noms de champs **exactement** (jamais par sous-chaîne).
- `PACKET_REJECTED_DUPLICATE` (backend, 409) alimente R005 comme `REPLAY_DETECTED`. Scénario : `attacks.py duplicate [--real]`.
- Le simulateur utilise AES-CBC + CMAC (`tag_tamper` = `CMAC_AUTH_FAIL`).
- HTTPS / TLS 1.3 : voir `GUIDE_LANCEMENT.md` (`python tools\serve_tls.py soc`) ; cookie `Secure` et HSTS actifs en HTTPS ; `tests\test_tls13.py`.
