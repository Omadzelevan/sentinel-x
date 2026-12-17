"""SENTINEL X backend application factory."""

from __future__ import annotations

import asyncio
import logging
import uuid
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import APIRouter, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import update
from starlette.middleware.gzip import GZipMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.routes import admin, auth, devices, monitor, remote, security, system
from app.core.config import Settings, get_settings
from app.core.errors import not_found, register_exception_handlers
from app.core.logging import configure_logging
from app.core.rate_limit import client_ip, get_limiter
from app.db import Database
from app.models import Agent, Device, DeviceStatus
from app.services.bootstrap import ensure_bootstrap_admin
from app.services.retention import retention_loop
from app.services.ws_tickets import WsTicketStore
from app.websocket import ws_agent, ws_dashboard, ws_device
from app.websocket.hub import ConnectionManager

logger = logging.getLogger("sentinel.app")

API_RATE_LIMIT_PER_MINUTE = 600


@asynccontextmanager
async def _lifespan(app: FastAPI):
    settings: Settings = app.state.settings
    configure_logging("DEBUG" if settings.debug else "INFO")

    db = Database(settings.database_url)
    app.state.db = db
    app.state.hub = ConnectionManager()
    app.state.ws_tickets = WsTicketStore(settings.ws_ticket_ttl_seconds)
    app.state.scan_cooldowns = {}

    if settings.auto_create_schema:
        db.create_all()

    with db.session() as session:
        ensure_bootstrap_admin(session, settings)
        # A previous process may have died while peers were connected.
        session.execute(update(Device).where(Device.status == DeviceStatus.ONLINE).values(status=DeviceStatus.OFFLINE))
        session.execute(update(Agent).where(Agent.status == DeviceStatus.ONLINE).values(status=DeviceStatus.OFFLINE))
        session.commit()

    retention_task: asyncio.Task | None = None
    if settings.retention_enabled:
        retention_task = asyncio.create_task(retention_loop(app), name="retention-purge")

    logger.info(
        "%s %s starting (env=%s, db=%s, tls=%s)",
        settings.app_name,
        settings.app_version,
        settings.environment,
        settings.database_url.split("?")[0],
        bool(settings.tls_certfile),
    )
    try:
        yield
    finally:
        if retention_task is not None:
            retention_task.cancel()
            with suppress(asyncio.CancelledError):
                await retention_task
        db.dispose()
        logger.info("backend stopped")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    app = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description=(
            "Authorised laboratory platform for network monitoring and consented remote "
            "administration. All active testing is constrained to the configured lab allowlist."
        ),
        docs_url="/docs" if settings.docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.docs_enabled else None,
        lifespan=_lifespan,
    )
    app.state.settings = settings
    register_exception_handlers(app)

    # ------------------------------------------------------------------ middleware
    if settings.allowed_host_list != ["*"]:
        app.add_middleware(TrustedHostMiddleware, allowed_hosts=settings.allowed_host_list)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"],
        max_age=600,
    )
    app.add_middleware(GZipMiddleware, minimum_size=1024)

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        request.state.request_id = request.headers.get("x-request-id") or uuid.uuid4().hex
        if settings.rate_limit_enabled and not settings.is_test and request.url.path.startswith(
            settings.api_prefix
        ):
            limiter = get_limiter("api.global", API_RATE_LIMIT_PER_MINUTE, 60)
            allowed, retry = limiter.check(client_ip(request))
            if not allowed:
                return JSONResponse(
                    {"error": {"code": "rate_limited", "message": "Too many requests",
                               "request_id": request.state.request_id}},
                    status_code=429,
                    headers={"Retry-After": str(retry)},
                )
        response = await call_next(request)
        response.headers["X-Request-ID"] = request.state.request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        if request.url.path.startswith(settings.api_prefix):
            response.headers["Cache-Control"] = "no-store"
        return response

    # ------------------------------------------------------------------ routes
    api = APIRouter(prefix=settings.api_prefix)
    api.include_router(auth.router)
    api.include_router(devices.router)
    api.include_router(monitor.router)
    api.include_router(remote.router)
    api.include_router(security.router)
    api.include_router(admin.router)
    api.include_router(system.router)
    app.include_router(api)

    app.include_router(ws_agent.router)
    app.include_router(ws_device.router)
    app.include_router(ws_dashboard.router)

    dashboard_index = _mount_dashboard(app, settings)
    app.state.dashboard_index = dashboard_index

    @app.get("/", include_in_schema=False)
    async def root():
        if dashboard_index is not None:
            return FileResponse(dashboard_index, headers={"Cache-Control": "no-cache"})
        return {
            "service": settings.app_name,
            "version": settings.app_version,
            "docs": "/docs" if settings.docs_enabled else None,
            "dashboard": "/" if dashboard_index is not None else None,
        }

    return app


def _mount_dashboard(app: FastAPI, settings: Settings) -> str | None:
    """Serve a built dashboard (``dashboard/dist``) with SPA history fallback.

    Disabled unless ``SENTINEL_DASHBOARD_DIST`` points at a directory containing
    ``index.html``. API, docs and WebSocket paths are never shadowed.
    """
    if not settings.dashboard_dist:
        return None
    dist = Path(settings.dashboard_dist).expanduser().resolve()
    index_file = dist / "index.html"
    if not index_file.is_file():
        logger.warning(
            "dashboard_dist '%s' has no index.html; serving API only", settings.dashboard_dist
        )
        return None

    assets = dist / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets)), name="dashboard-assets")

    reserved_prefixes = ("api/", "ws/", "docs", "openapi.json", "redoc")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def dashboard_spa(full_path: str):
        if full_path == "api" or full_path == "ws" or full_path.startswith(reserved_prefixes):
            raise not_found("Resource")
        if full_path:
            candidate = (dist / full_path).resolve()
            if candidate.is_relative_to(dist) and candidate.is_file():
                return FileResponse(candidate)
        return FileResponse(index_file, headers={"Cache-Control": "no-cache"})

    logger.info("serving dashboard from %s", dist)
    return str(index_file)


app = create_app()
