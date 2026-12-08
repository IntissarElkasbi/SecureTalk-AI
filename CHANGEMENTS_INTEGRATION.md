# Changements d'intégration (SOC + corrections + CMAC + TLS 1.3)

## À valider ensemble (modifications du contrat, guide 2.3 et 2.5)
1. **Nouveau type d'événement `PACKET_REJECTED_DUPLICATE`** (source `relay`, gravité `medium`) : émis par le backend quand il refuse un paquet
   déjà relayé (409). Acteur = l'expéditeur, cible = receveur + conversation, détails = `message_id`, `mode`, `counter`.
   Sans lui, le SOC ne voyait pas les rejeux (le backend refuse le doublon avant que le client puisse émettre `REPLAY_DETECTED`).
   La règle **R005** les prend en compte tous les deux.
2. **`SOC_URL`** : adresse de base (`http://127.0.0.1:8002`) **ou** complète (`.../soc/events`) : toutes les parties acceptent les deux
   (avant, le backend et l'IA attendaient l'adresse complète et le client l'adresse de base : un même `.env` cassait l'un des deux).
3. **Acteur d'une usurpation (R013)** : `actor.user_id` = le titulaire du jeton (celui qui a envoyé le faux paquet) et non la victime ;
   `details.claimed_sender_id` = l'identité usurpée. Sinon le SOC verrouillerait la victime.
4. **Variable `ALLOWED_MODES`** (backend) : `CMAC` par défaut dans `.env` ; GCM refusé en 400 `MODE_NOT_ALLOWED`.
5. Tous les services acceptent l'en-tête `X-Contract-Version: 1.0` (le SOC refuse une autre version).

## Par dossier
- **soc/** (nouveau) : collecteur, 13 règles + CORR001, playbooks, dashboard, simulateur, tests (voir soc\README.md).
- **backend/** : usurpation (acteur), jeton WebSocket masqué dans les journaux, WebSocket refusé = événement `PACKET_REJECTED_UNAUTH`,
  `PACKET_REJECTED_DUPLICATE`, `ALLOWED_MODES`, URL du SOC, HSTS en HTTPS, en-tête `X-Contract-Version`.
- **client/** : CMAC par défaut (AES-GCM caché), clé privée chiffrée en CBC + CMAC (migration automatique), URLs et certificat configurables
  (`config.py`), `wss://`, vérification système adaptée (le SOC doit verrouiller l'usurpateur).
- **ml/** : URL du SOC (base ou complète), `.env` avec BOM ou UTF-16 lu correctement.
- **tools/** (nouveau) : `make_certs.py` (autorité locale + certificat), `serve_tls.py` (TLS 1.3 imposé).
- **racine** : `demo_complet.bat`, `stop_all.bat`, `setup.bat`, `GUIDE_LANCEMENT.md`, `.gitignore` (certs).
