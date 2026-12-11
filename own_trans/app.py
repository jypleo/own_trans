import hashlib
import logging
import secrets
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from .errors import ConfigError
from .service import SubscriptionService
from .settings import Settings
from .upstream import Provider


def create_app(settings=None, provider=None, *, start_background=True):
    settings = settings or Settings.from_env()
    service = SubscriptionService(settings, provider or Provider(settings))
    # httpx INFO logs contain the full upstream subscription URL. Silence them.
    logging.getLogger("httpx").setLevel(logging.CRITICAL)
    logging.getLogger("httpcore").setLevel(logging.CRITICAL)

    @asynccontextmanager
    async def lifespan(app):
        if start_background:
            service.start()
        yield
        service.stop()

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.service = service

    @app.middleware("http")
    async def security_headers(request, call_next):
        try:
            response = await call_next(request)
        except Exception:
            # No stack trace or request URL in the default error handler.
            response = JSONResponse({"error": "internal_error"}, status_code=500)
        response.headers["Cache-Control"] = "no-store, private"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    def authorized(request):
        # Fail closed on ambiguous credentials (duplicates, or query + header).
        tokens = request.query_params.getlist("token")
        header = request.headers.get("Authorization")
        if len(tokens) > 1 or (tokens and header):
            return False
        supplied = tokens[0] if tokens else ""
        if header:
            if not header.startswith("Bearer "):
                return False
            supplied = header[7:]
        if not supplied or len(supplied) > 4096:
            return False
        return secrets.compare_digest(
            hashlib.sha256(supplied.encode()).digest(), hashlib.sha256(settings.token.encode()).digest()
        )

    def denied():
        return JSONResponse(
            {"error": "unauthorized"}, status_code=401, headers={"WWW-Authenticate": "Bearer"}
        )

    @app.get("/healthz")
    def health():
        return {"status": "ok"}

    @app.get("/status")
    def status(request: Request):
        if not authorized(request):
            return denied()
        return service.status()

    @app.get("/subscription.yaml")
    def subscription(request: Request):
        if not authorized(request):
            return denied()
        try:
            body, degraded = service.get()
        except ConfigError as error:
            return JSONResponse({"error": str(error)}, status_code=503, headers={"Retry-After": "60"})
        return Response(
            body,
            media_type="application/yaml",
            headers={
                "Content-Disposition": 'inline; filename="subscription.yaml"',
                "X-Subscription-Degraded": "true" if degraded else "false",
            },
        )

    return app
