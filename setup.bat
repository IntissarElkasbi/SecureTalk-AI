@echo off
REM Installation (une seule fois) : SDK, backend, service IA, SOC, client + fichier .env (cles aleatoires).
cd /d "%~dp0"
python -m pip install -e crypto_sdk
python -m pip install -r backend\requirements.txt
python -m pip install -r ml\requirements.txt
python -m pip install -r soc\requirements.txt
python -m pip install -r client\requirements.txt
python -m pip install cryptography
python soc\make_env.py
pause
