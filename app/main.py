from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from .config import get_settings
from .db import init_db
from .errors import AuthError
from .routers import admin, auth, me


@asynccontextmanager
async def lifespan(app: FastAPI):
    if get_settings().auto_create_tables:
        init_db()
    yield


app = FastAPI(
    title="Membership Space IAM - session revocation service",
    version="1.0.0",
    lifespan=lifespan,
)
app.include_router(auth.router)
app.include_router(me.router)
app.include_router(admin.router)


@app.exception_handler(AuthError)
async def auth_error_handler(request: Request, exc: AuthError) -> JSONResponse:
    return JSONResponse({"code": exc.code, "message": exc.message}, status_code=exc.status_code)


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    detail = exc.detail
    if isinstance(detail, dict) and "code" in detail:
        return JSONResponse(detail, status_code=exc.status_code)
    return JSONResponse(
        {"code": f"HTTP_{exc.status_code}", "message": str(detail)},
        status_code=exc.status_code,
    )


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        {"code": "VALIDATION_ERROR", "message": "request payload is invalid", "errors": exc.errors()},
        status_code=422,
    )


@app.get("/healthz")
def healthz() -> dict:
    settings = get_settings()
    return {
        "status": "ok",
        "app_env": settings.app_env,
        # Surface the backend actually in use: in-memory is a development
        # fallback only, and production startup already refuses it.
        "session_store": "redis" if settings.redis_url else "memory",
    }
