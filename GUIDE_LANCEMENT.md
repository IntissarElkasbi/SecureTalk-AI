# SecureTalk AI : guide de lancement (SOC + backend + IA + client, HTTP ou HTTPS / TLS 1.3)

## 1. Installer (une seule fois)
Depuis la racine du dépôt : double-clic sur `setup.bat`, ou à la main :

    python -m pip install -e crypto_sdk
    python -m pip install -r backend\requirements.txt -r ml\requirements.txt -r soc\requirements.txt -r client\requirements.txt
    python -m pip install cryptography
    python soc\make_env.py        (crée .env : clés aléatoires, sans BOM, ne remplace jamais une valeur déjà remplie)

`make_env.py` affiche le **mot de passe de l'analyste** (dashboard du SOC). Il est aussi dans `.env` (`SOC_ANALYST_PASSWORD`).
Conseil : un environnement dédié évite les conflits de versions (`py -m venv .venv`, puis `.venv\Scripts\activate`).

## 2. Lancer tout d'un coup
| Commande | Effet |
|---|---|
| `demo_complet.bat` | SOC (8002), service IA (8001), backend (8000), clients Alice et Bob, ouvre le dashboard (HTTP) |
| `demo_complet.bat tls` | pareil en **HTTPS, TLS 1.3 imposé** (crée les certificats au besoin) |
| `stop_all.bat` | libère les ports 8000, 8001 et 8002 |
| `check_all.bat` | tous les tests automatiques puis la vérification du système réel (lancer la démo avant) |

Ordre à la main (un terminal chacun) : **SOC, IA, backend, clients**.

    cd soc      && python -m uvicorn app.main:app --port 8002
    cd ml       && python -m uvicorn service.main:app --host 127.0.0.1 --port 8001
    cd backend  && python -m uvicorn app.main:app --port 8000
    cd client   && python app.py --profile alice        (et --profile bob)

Dashboard : http://127.0.0.1:8002/ (utilisateur `analyst`). Documentation de l'API du SOC : /docs.

## 3. HTTPS avec TLS 1.3
1. `python tools\make_certs.py` crée `certs\ca.pem` (autorité locale), `certs\server.pem` et `certs\server.key`
   (clés ECDSA P-256 ; la clé de l'autorité n'est jamais écrite). `certs\` est dans `.gitignore` : ne jamais l'envoyer sur GitHub.
2. Lancer chaque service avec TLS 1.3 imposé (TLS 1.2 et moins sont refusés) :

       python tools\serve_tls.py soc        (8002)
       python tools\serve_tls.py ml         (8001)
       python tools\serve_tls.py backend    (8000)

3. Dire aux clients de faire confiance à l'autorité locale et d'utiliser `https://` (c'est ce que fait `demo_complet.bat tls`) :

       set SECURETALK_CA=C:\chemin\vers\certs\ca.pem
       set SSL_CERT_FILE=C:\chemin\vers\certs\ca.pem
       set REQUESTS_CA_BUNDLE=C:\chemin\vers\certs\ca.pem
       set BACKEND_URL=https://127.0.0.1:8000
       set ML_URL=https://127.0.0.1:8001
       set SOC_URL=https://127.0.0.1:8002

   Jamais `verify=False` : ça annulerait toute la protection.
4. Navigateur (dashboard) : accepter l'alerte une fois, ou double-clic sur `certs\ca.pem` puis « Installer le certificat »
   dans « Autorités de certification racines de confiance ».
5. Vérifier : `curl --cacert certs\ca.pem --tlsv1.3 https://127.0.0.1:8000/health` doit répondre ;
   `curl --cacert certs\ca.pem --tls-max 1.2 https://127.0.0.1:8000/health` doit **échouer**.
6. Effets en HTTPS : cookie du dashboard `Secure`, en-tête `Strict-Transport-Security`, WebSocket en `wss://`.

**Important (à écrire dans le rapport) : CMAC et TLS 1.3.** Les messages sont chiffrés **par le SDK** en AES-CBC + CMAC (de bout en bout,
le backend ne peut pas les lire). TLS 1.3 protège en plus le transport (mots de passe, jetons, clés API, métadonnées). TLS 1.3 n'autorise que des
chiffrements « AEAD » (AES-GCM ou ChaCha20-Poly1305) : CBC + CMAC n'existe pas dans TLS 1.3, et Python ne permet pas de choisir la suite. Les deux couches se complètent.

## 4. CMAC partout
- Le client chiffre en **AES-CBC + CMAC** par défaut ; AES-GCM n'apparaît pas dans l'interface (`client\policy.json` : `allow_gcm`).
- Le backend refuse AES-GCM quand `ALLOWED_MODES=CMAC` (valeur écrite par `make_env.py`) : erreur 400 `MODE_NOT_ALLOWED`.
  Pour réautoriser GCM : `ALLOWED_MODES=CMAC,GCM`.
- La clé privée locale du client est chiffrée avec **AES-256-CBC + CMAC** (clé dérivée du mot de passe par scrypt) ; les anciens fichiers AES-GCM
  sont lus puis convertis automatiquement.

## 5. Démonstration du SOC (voir aussi soc\README.md)
    cd soc
    python simulator\attacks.py brute_force --real --user alice     (R001 -> le compte est verrouillé)
    python simulator\attacks.py spoof --real                        (R013 -> l'USURPATEUR est verrouillé, pas la victime)
    python simulator\attacks.py duplicate --real                    (409 -> R005 -> rotation de clé forcée)
    python simulator\attacks.py tag_tamper                          (3 tags CMAC invalides -> R004 medium puis high)
    python simulator\attacks.py phishing_campaign                   (R006 puis R007)
    python simulator\attacks.py normal_traffic --minutes 5 --fast   (aucune alerte attendue)
    python simulator\attacks.py privacy_violation                   (doit être REFUSÉ)

## 6. Variables d'environnement (`.env` à la racine, jamais dans Git)
| Variable | Utilisée par | Rôle |
|---|---|---|
| SOC_KEY_AUTH / RELAY / CRYPTO / PHISHING / CLIENT | SOC + émetteurs | une clé par source (le SOC la compare à la source déclarée) |
| INTERNAL_KEY_SOC_TO_BACKEND | SOC, backend, client (outil de test) | ordres du SOC vers `/internal/...` |
| SOC_MODE | backend, IA, client | `http` (envoie au SOC) ou `file` (écrit `events.jsonl`) |
| SOC_URL | backend, IA, client | adresse de base **ou** complète `.../soc/events` (les deux marchent partout) |
| BACKEND_URL, ML_URL | client, SOC | adresses (https:// en TLS) |
| ALLOWED_MODES | backend | `CMAC` (défaut du projet) ou `CMAC,GCM` |
| SOC_ANALYST_USER / SOC_ANALYST_PASSWORD | SOC | compte du dashboard |
| SECURETALK_CA / SSL_CERT_FILE / REQUESTS_CA_BUNDLE | tous les clients HTTPS | autorité locale (`certs\ca.pem`) |

## 7. Dépannage
| Symptôme | Solution |
|---|---|
| `Errno 10048` | port déjà pris : `stop_all.bat` |
| `CERTIFICATE_VERIFY_FAILED` | `SECURETALK_CA` / `SSL_CERT_FILE` absents ou mauvais chemin ; ou certificats recréés : relancer tous les services |
| Le client n'affiche pas d'événements au SOC | clés `.env` différentes de celles du SOC, ou `SOC_MODE=file` |
| 401 `INVALID_API_KEY` dans les journaux du client | la clé de la source (`SOC_KEY_CRYPTO` / `SOC_KEY_CLIENT`) n'est pas celle du SOC |
| Compte « verrouillé » après un test d'attaque | c'est le SOC qui répond : dashboard > Playbooks > Déverrouiller |
| 400 `MODE_NOT_ALLOWED` | un client envoie AES-GCM alors que `ALLOWED_MODES=CMAC` |
