from contextlib import asynccontextmanager
import logging
import time
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.config import get_settings
from app.database import Base, SessionLocal, engine, ensure_audit_append_only_triggers
from app.integrations.metrics_exporter import HTTP_ERROR_COUNT, HTTP_REQUEST_COUNT, HTTP_REQUEST_DURATION
from app.services.seed_service import seed_database

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing database tables and seeding initial data...")
    Base.metadata.create_all(bind=engine)
    ensure_audit_append_only_triggers()
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        version="1.0.0",
        description="A Policy-Driven AI Framework for Autonomous Incident Response in Cloud-Native Systems",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list + ["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.middleware("http")
    async def prometheus_http_middleware(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        duration = time.perf_counter() - start
        path = request.url.path
        if path != "/metrics":
            HTTP_REQUEST_COUNT.labels(method=request.method, path=path, status=str(response.status_code)).inc()
            HTTP_REQUEST_DURATION.labels(method=request.method, path=path).observe(duration)
            if response.status_code >= 400:
                HTTP_ERROR_COUNT.labels(method=request.method, path=path, status=str(response.status_code)).inc()
        return response

    app.include_router(router)
    return app


app = create_app()
