@echo off
REM ============================================================================
REM  SecureTalk AI : lance TOUT (SOC, service IA, backend, 2 clients) et ouvre le dashboard.
REM    demo_complet.bat         HTTP simple (local)
REM    demo_complet.bat tls     HTTPS avec TLS 1.3 IMPOSE
REM  A placer a la racine du depot. Si tu utilises .venv, active-le AVANT (.venv\Scripts\activate).
REM ============================================================================
setlocal
cd /d "%~dp0"
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8000,8001,8002 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }"
timeout /t 2 /nobreak >nul
if not exist ".env" python soc\make_env.py
if /i "%~1"=="tls" goto tls

:http
set PROTO=http
start "SOC" cmd /k "cd /d %~dp0soc && python -m uvicorn app.main:app --port 8002"
timeout /t 3 /nobreak >nul
start "IA" cmd /k "cd /d %~dp0ml && python -m uvicorn service.main:app --host 127.0.0.1 --port 8001"
start "Backend" cmd /k "cd /d %~dp0backend && python -m uvicorn app.main:app --port 8000"
goto clients

:tls
set PROTO=https
if not exist "certs\ca.pem" python tools\make_certs.py
set "SECURETALK_CA=%~dp0certs\ca.pem"
set "SSL_CERT_FILE=%~dp0certs\ca.pem"
set "REQUESTS_CA_BUNDLE=%~dp0certs\ca.pem"
set "BACKEND_URL=https://127.0.0.1:8000"
set "ML_URL=https://127.0.0.1:8001"
set "SOC_URL=https://127.0.0.1:8002"
start "SOC (TLS 1.3)" cmd /k "cd /d %~dp0 && python tools\serve_tls.py soc"
timeout /t 3 /nobreak >nul
start "IA (TLS 1.3)" cmd /k "cd /d %~dp0 && python tools\serve_tls.py ml"
start "Backend (TLS 1.3)" cmd /k "cd /d %~dp0 && python tools\serve_tls.py backend"

:clients
timeout /t 6 /nobreak >nul
start "Client Alice" cmd /k "cd /d %~dp0client && python app.py --profile alice"
start "Client Bob" cmd /k "cd /d %~dp0client && python app.py --profile bob"
start "" %PROTO%://127.0.0.1:8002/
