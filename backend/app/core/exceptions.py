"""Custom exception classes and global exception handlers."""

from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
import structlog

logger = structlog.get_logger(__name__)


class NetShieldError(Exception):
    """Base exception for NetShield application errors."""

    def __init__(self, message: str, status_code: int = 500, detail: str = None):
        self.message = message
        self.status_code = status_code
        self.detail = detail or message
        super().__init__(self.message)


class AuthenticationError(NetShieldError):
    """Raised on authentication failures."""

    def __init__(self, message: str = "Authentication failed"):
        super().__init__(message, status_code=401)


class AuthorizationError(NetShieldError):
    """Raised when a user lacks permission for an action."""

    def __init__(self, message: str = "Insufficient permissions"):
        super().__init__(message, status_code=403)


class ResourceNotFoundError(NetShieldError):
    """Raised when a requested resource does not exist."""

    def __init__(self, resource: str = "Resource", identifier: str = ""):
        msg = f"{resource} not found"
        if identifier:
            msg = f"{resource} '{identifier}' not found"
        super().__init__(msg, status_code=404)


class ValidationError(NetShieldError):
    """Raised on input validation failures outside Pydantic."""

    def __init__(self, message: str = "Validation error"):
        super().__init__(message, status_code=422)


class CaptureError(NetShieldError):
    """Raised when packet capture encounters an error."""

    def __init__(self, message: str = "Capture error"):
        super().__init__(message, status_code=500)


class ModelError(NetShieldError):
    """Raised when an ML model operation fails."""

    def __init__(self, message: str = "Model error"):
        super().__init__(message, status_code=500)


class KafkaError(NetShieldError):
    """Raised on Kafka connectivity or produce/consume failures."""

    def __init__(self, message: str = "Kafka error"):
        super().__init__(message, status_code=503)


def register_exception_handlers(app: FastAPI) -> None:
    """Attach global exception handlers to the FastAPI application."""

    @app.exception_handler(NetShieldError)
    async def netshield_error_handler(request: Request, exc: NetShieldError):
        logger.error(
            "application_error",
            error_type=type(exc).__name__,
            message=exc.message,
            path=str(request.url),
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": type(exc).__name__, "message": exc.detail},
        )

    @app.exception_handler(Exception)
    async def generic_error_handler(request: Request, exc: Exception):
        logger.exception(
            "unhandled_error",
            error_type=type(exc).__name__,
            message=str(exc),
            path=str(request.url),
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "InternalServerError", "message": "An unexpected error occurred"},
        )
