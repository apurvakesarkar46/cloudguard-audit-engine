"""FastAPI application entrypoint for CloudGuard Audit."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api import routes_audits, routes_auth, routes_meta
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import get_session_factory, init_db
from app.services.auth_service import seed_demo_user_if_enabled

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    init_db(settings.database_url)
    with get_session_factory()() as db:
        seed_demo_user_if_enabled(db, settings)
    logger.info("CloudGuard Audit v%s started (env=%s)", settings.app_version, settings.app_env)
    yield
    logger.info("CloudGuard Audit shutting down.")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="CloudGuard Audit API",
        version=settings.app_version,
        description=(
            "Defensive automated cloud configuration security audit engine. "
            "Validates JSON/YAML snapshots deterministically with evidence and "
            "actionable remediation guidance. Does NOT guarantee security or compliance."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        # Never leak stack traces or internal filesystem paths to API clients.
        logger.exception("Unhandled server exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal error occurred. Please try again."},
        )

    app.include_router(routes_auth.router)
    app.include_router(routes_meta.router)
    app.include_router(routes_audits.router)
    return app


app = create_app()
