"""NetShield FastAPI application entry point."""

import structlog
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import close_db
from app.dependencies import close_redis
from app.core.exceptions import register_exception_handlers
from app.api import auth, traffic, alerts, threats, dashboard, pcap, websocket

structlog.configure(
    processors=[
        structlog.stdlib.filter_by_level,
        structlog.stdlib.add_logger_name,
        structlog.stdlib.add_log_level,
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.stdlib.BoundLogger,
    context_class=dict,
    logger_factory=structlog.stdlib.LoggerFactory(),
    cache_logger_on_first_use=True,
)

logger = structlog.get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage startup and shutdown events."""
    logger.info("starting_netshield", version="1.0.0", env=settings.APP_ENV)

    # Startup: preload ML models if available
    try:
        from app.ml.ensemble_classifier import EnsembleClassifier
        from app.ml.autoencoder import AnomalyAutoencoder

        classifier = EnsembleClassifier()
        if classifier.load(settings.MODEL_ENSEMBLE_PATH):
            app.state.classifier = classifier
            logger.info("ensemble_model_loaded")
        else:
            app.state.classifier = None
            logger.warning("ensemble_model_not_found", path=settings.MODEL_ENSEMBLE_PATH)

        autoencoder = AnomalyAutoencoder()
        if autoencoder.load(settings.MODEL_AUTOENCODER_PATH):
            app.state.autoencoder = autoencoder
            logger.info("autoencoder_loaded")
        else:
            app.state.autoencoder = None
            logger.warning("autoencoder_not_found", path=settings.MODEL_AUTOENCODER_PATH)
    except Exception as e:
        logger.warning("model_load_skipped", reason=str(e))
        app.state.classifier = None
        app.state.autoencoder = None

    yield

    # Shutdown
    logger.info("shutting_down_netshield")
    await close_db()
    await close_redis()


app = FastAPI(
    title="NetShield API",
    description="ML-Powered Network Intrusion Detection System",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/api/docs" if settings.DEBUG else None,
    redoc_url="/api/redoc" if settings.DEBUG else None,
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Exception handlers
register_exception_handlers(app)

# Route registration
app.include_router(auth.router, prefix="/api/auth", tags=["Authentication"])
app.include_router(traffic.router, prefix="/api/traffic", tags=["Traffic"])
app.include_router(alerts.router, prefix="/api/alerts", tags=["Alerts"])
app.include_router(threats.router, prefix="/api/threats", tags=["Threats"])
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["Dashboard"])
app.include_router(pcap.router, prefix="/api/pcap", tags=["PCAP Analysis"])
app.include_router(websocket.router, prefix="/ws", tags=["WebSocket"])


@app.get("/api/health")
async def health_check():
    """Basic health check endpoint."""
    return {
        "status": "healthy",
        "version": "1.0.0",
        "models": {
            "classifier": app.state.classifier is not None,
            "autoencoder": app.state.autoencoder is not None,
        },
    }
