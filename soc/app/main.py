"""Point d'entree du SOC : py -m uvicorn app.main:app --port 8002   (depuis le dossier soc/)"""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from app import api, dashboard
from app.collector import EventCollector
from app.config import SOC_DIR, Settings
from app.correlation import CorrelationEngine
from app.db import init_db, make_engine, make_session_factory, sync_api_keys
from app.engine import DetectionEngine
from app.errors import SocError
from app.metrics import MetricsService
from app.playbooks import BackendClient, PlaybookEngine
from app.security import AnalystSecurity

log = logging.getLogger("securetalk.soc")


async def _absence_loop(app, interval):
    """Tache periodique : regle R012 (source silencieuse)."""
    while True:
        await asyncio.sleep(interval)
        try:
            def travail():
                with app.state.SessionLocal() as db:
                    app.state.engine.check_absence(db)
            await run_in_threadpool(travail)
        except Exception:
            log.exception("verification des sources silencieuses impossible")


def create_app(settings=None, backend_client=None, sleep=None):
    settings = settings or Settings.from_env()

    @asynccontextmanager
    async def lifespan(app):
        tache = asyncio.create_task(_absence_loop(app, settings.absence_check_seconds)) \
            if settings.absence_check_seconds > 0 else None
        yield
        if tache:
            tache.cancel()
        app.state.playbooks.shutdown()

    app = FastAPI(title="SecureTalk Mini-SOC", version="1.0", lifespan=lifespan)
    engine_db = make_engine(settings.database_url)
    init_db(engine_db)
    SessionLocal = make_session_factory(engine_db)
    with SessionLocal() as db:
        sync_api_keys(db, settings.source_keys)
    app.state.settings, app.state.SessionLocal = settings, SessionLocal
    app.state.security = AnalystSecurity(settings)
    detection = DetectionEngine(settings)
    correlation = CorrelationEngine(settings)
    backend = backend_client or BackendClient(settings.backend_url, settings.internal_key)
    kwargs = {"sleep": sleep} if sleep else {}
    playbooks = PlaybookEngine(settings, SessionLocal, backend, **kwargs)
    detection.add_hook(correlation.link_events)       # 1) regrouper / correler   2) repondre
    detection.add_hook(playbooks.on_alert)
    app.state.engine, app.state.correlation, app.state.playbooks = detection, correlation, playbooks
    app.state.collector = EventCollector(settings, detection)
    app.state.metrics = MetricsService(settings, correlation)

    @app.exception_handler(SocError)
    async def soc_error(request: Request, exc: SocError):
        return JSONResponse(status_code=exc.status, content={"error": exc.code, "message": exc.message})

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        champs = sorted({".".join(str(x) for x in e["loc"] if x not in ("body", "query", "path")) or "requete"
                         for e in exc.errors()})
        return JSONResponse(status_code=400, content={"error": "INVALID_FORMAT",
                                                      "message": "Champs invalides : " + ", ".join(champs)})

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        codes = {404: "NOT_FOUND", 405: "METHOD_NOT_ALLOWED"}
        return JSONResponse(status_code=exc.status_code,
                            content={"error": codes.get(exc.status_code, "HTTP_ERROR"), "message": str(exc.detail)})

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception):
        log.exception("erreur interne")
        return JSONResponse(status_code=500, content={"error": "INTERNAL_ERROR", "message": "Erreur interne"})

    @app.get("/health")
    def health():
        return {"status": "ok", "service": "soc", "rules": len(detection.rules)}

    @app.middleware("http")
    async def entetes_securite(request: Request, call_next):
        reponse = await call_next(request)
        reponse.headers.setdefault("X-Content-Type-Options", "nosniff")
        reponse.headers.setdefault("X-Frame-Options", "DENY")
        reponse.headers.setdefault("Referrer-Policy", "no-referrer")
        if request.url.scheme == "https":                       # HSTS : le navigateur refusera HTTP pendant 1 an
            reponse.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        if not request.url.path.startswith(("/soc/", "/docs", "/openapi", "/redoc")):
            reponse.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self'; frame-ancestors 'none'")
            reponse.headers.setdefault("Cache-Control", "no-store")
        return reponse

    app.mount("/static", StaticFiles(directory=str(SOC_DIR / "dashboard" / "static")), name="static")
    app.include_router(api.router)
    app.include_router(dashboard.router)
    return app


def __getattr__(nom):             # `app` n'est cree qu'a la demande d'uvicorn (pas a l'import des tests)
    if nom == "app":
        globals()["app"] = create_app()
        return globals()["app"]
    raise AttributeError(nom)
