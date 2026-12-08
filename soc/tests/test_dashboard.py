import re

from conftest import ANALYST, make_event, send
from test_rules import IP, emit, fails


def login(client, user=ANALYST[0], pwd=ANALYST[1]):
    return client.post("/login", data={"username": user, "password": pwd}, follow_redirects=False)


def csrf_de(html):
    return re.search(r'name="csrf" value="([0-9a-f]+)"', html).group(1)


def test_pages_protegees_redirigent_vers_login(client):
    for url in ("/", "/alerts", "/alerts/1", "/incidents", "/events", "/playbooks", "/rules"):
        r = client.get(url, follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/login", url


def test_login_mauvais_mot_de_passe(client):
    r = login(client, pwd="faux")
    assert r.status_code == 303 and "err=" in r.headers["location"] and "soc_session" not in r.headers.get("set-cookie", "")


def test_login_ok_cookie_securise(client):
    r = login(client)
    cookie = r.headers["set-cookie"].lower()
    assert r.status_code == 303 and "httponly" in cookie and "samesite=strict" in cookie


def test_limitation_des_essais_de_connexion(client):
    for _ in range(5):
        login(client, pwd="faux")
    r = login(client)                                  # meme avec le bon mot de passe : bloque une minute
    assert "Trop+d%27essais" in r.headers["location"] or "Trop%20d%27essais" in r.headers["location"]


def test_toutes_les_pages_s_affichent(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    login(client)
    for url in ("/", "/alerts", "/alerts/1", "/incidents", "/events", "/playbooks", "/rules",
                "/events?type=LOGIN_FAIL&user_f=alice", "/alerts?severity=high&status=new"):
        r = client.get(url)
        assert r.status_code == 200, url
    assert "R001" in client.get("/alerts").text and "attack.mitre.org/techniques/T1110/" in client.get("/alerts/1").text
    assert "T1110/003" in client.get("/rules").text


def test_en_tetes_de_securite(client):
    login(client)
    h = client.get("/").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-frame-options"] == "DENY"
    assert h["x-content-type-options"] == "nosniff"
    assert "<script" not in client.get("/").text.lower()          # aucun JavaScript


def test_xss_les_donnees_sont_echappees(client, clock):
    mechant = "<script>alert(1)</script>"
    for _ in range(5):
        send(client, make_event(clock, "LOGIN_FAIL", username=mechant, ip=IP, target_user="u_x"))
        clock.advance(1)
    login(client)
    for url in ("/events", "/alerts", "/alerts/1"):
        html = client.get(url).text
        assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html, url


def test_csrf_obligatoire_sur_les_formulaires(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    login(client)
    r = client.post("/alerts/1/status", data={"status": "triage"})
    assert r.status_code == 403
    r = client.post("/alerts/1/status", data={"status": "triage", "csrf": "faux"})
    assert r.status_code == 403
    assert client.get("/soc/alerts/1", auth=ANALYST).json()["status"] == "new"


def test_workflow_complet_dans_le_dashboard(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    login(client)
    token = csrf_de(client.get("/alerts/1").text)
    r = client.post("/alerts/1/status", data={"status": "triage", "csrf": token}, follow_redirects=False)
    assert r.status_code == 303 and "msg=" in r.headers["location"]
    r = client.post("/alerts/1/incident", data={"title": "Brute force alice", "csrf": token}, follow_redirects=False)
    assert r.headers["location"].startswith("/incidents/1")
    client.post("/incidents/1/note", data={"text": "[10:22] Verifie : 5 echecs", "csrf": token})
    page = client.get("/incidents/1").text
    assert "Verifie : 5 echecs" in page and "Chronologie" in page
    r = client.post("/incidents/1/close", data={"closure_code": "true_positive_contained", "conclusion": "Contenu.", "csrf": token},
                    follow_redirects=False)
    assert "msg=Incident+ferme" in r.headers["location"] or "msg=Incident%20ferme" in r.headers["location"]
    assert client.get("/soc/incidents/1", auth=ANALYST).json()["status"] == "closed"


def test_faux_positif_sans_raison_message_d_erreur(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    login(client)
    token = csrf_de(client.get("/alerts/1").text)
    r = client.post("/alerts/1/status", data={"status": "false_positive", "reason": "", "csrf": token}, follow_redirects=False)
    assert "err=" in r.headers["location"]


def test_validation_et_deverrouillage_dans_le_dashboard(client, clock, backend):
    fails(client, clock, 5, user="alice", target="u_alice")
    emit(client, clock, "LOGIN_SUCCESS", username="alice", user_id="u_alice", ip=IP, target_user="u_alice")
    login(client)
    page = client.get("/playbooks").text
    assert "pending_approval" in page and "Valider" in page
    token = csrf_de(page)
    run = re.search(r"/playbooks/runs/(\d+)/approve", page).group(1)
    assert client.post(f"/playbooks/runs/{run}/approve", data={"csrf": token}, follow_redirects=False).status_code == 303
    client.post("/playbooks/unlock", data={"user_id": "u_alice", "csrf": token})
    assert ("unlock", "u_alice") in backend.calls


def test_deconnexion(client):
    login(client)
    token = csrf_de(client.get("/").text)
    assert client.post("/logout", data={"csrf": token}, follow_redirects=False).status_code == 303
    client.cookies.clear()
    assert client.get("/", follow_redirects=False).status_code == 303


def test_acces_analyste_desactive_sans_mot_de_passe(tmp_path, clock, backend):
    from fastapi.testclient import TestClient
    from app.main import create_app
    from conftest import make_settings
    app = create_app(make_settings(tmp_path, clock, analyst_password=""), backend_client=backend)
    with TestClient(app) as c:
        assert c.get("/soc/alerts", auth=ANALYST).status_code == 503
        assert c.post("/login", data={"username": "analyst", "password": ""}, follow_redirects=False).status_code == 303
        assert c.get("/", follow_redirects=False).status_code == 303


def test_api_cookie_exige_csrf_pour_les_ecritures(client, clock):
    fails(client, clock, 5, user="alice", target="u_alice")
    login(client)
    r = client.patch("/soc/alerts/1", json={"status": "triage"})                  # cookie sans en-tete CSRF
    assert r.status_code == 403 and r.json()["error"] == "CSRF"
    token = csrf_de(client.get("/alerts/1").text)
    assert client.patch("/soc/alerts/1", json={"status": "triage"}, headers={"X-CSRF-Token": token}).status_code == 200
