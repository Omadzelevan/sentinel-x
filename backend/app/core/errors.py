"""Structured application errors and exception handlers.

Every error leaves the API in the same shape so the dashboard can render it:

    {"error": {"code": "invalid_credentials", "message": "...", "details": null}}
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("sentinel.errors")

_STATUS_CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    405: "method_not_allowed",
    409: "conflict",
    413: "payload_too_large",
    415: "unsupported_media_type",
    422: "validation_error",
    423: "locked",
    429: "rate_limited",
    500: "internal_error",
    503: "service_unavailable",
    504: "gateway_timeout",
}


class AppError(Exception):
    """Domain error carrying an HTTP status and a stable machine-readable code."""

    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        details: Any = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message
        self.details = details
        self.headers = headers

    def to_payload(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message, "details": self.details}}


def unauthorized(message: str = "Authentication required") -> AppError:
    return AppError(401, "unauthorized", message, headers={"WWW-Authenticate": "Bearer"})


def forbidden(message: str = "Insufficient permissions") -> AppError:
    return AppError(403, "forbidden", message)


def not_found(resource: str = "Resource") -> AppError:
    return AppError(404, "not_found", f"{resource} not found")


def conflict(message: str) -> AppError:
    return AppError(409, "conflict", message)


def bad_request(message: str, code: str = "bad_request", details: Any = None) -> AppError:
    return AppError(400, code, message, details=details)


def agent_offline(agent_id: str | None = None) -> AppError:
    return AppError(
        503,
        "agent_offline",
        "The Windows agent is not connected" + (f" ({agent_id})" if agent_id else ""),
    )


def agent_timeout(method: str) -> AppError:
    return AppError(504, "agent_timeout", f"The agent did not answer '{method}' in time")


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def register_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError) -> JSONResponse:
        payload = exc.to_payload()
        payload["error"]["request_id"] = _request_id(request)
        return JSONResponse(payload, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        details = []
        for err in exc.errors():
            loc = [str(part) for part in err.get("loc", ()) if part != "body"]
            details.append({"field": ".".join(loc) or "body", "message": err.get("msg", "invalid value")})
        return JSONResponse(
            {
                "error": {
                    "code": "validation_error",
                    "message": "Request validation failed",
                    "details": details,
                    "request_id": _request_id(request),
                }
            },
            status_code=422,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = _STATUS_CODES.get(exc.status_code, "http_error")
        detail = exc.detail if isinstance(exc.detail, str) else "Request failed"
        return JSONResponse(
            {
                "error": {
                    "code": code,
                    "message": detail,
                    "details": None,
                    "request_id": _request_id(request),
                }
            },
            status_code=exc.status_code,
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error on %s %s (%s)", request.method, request.url.path, _request_id(request))
        # Never leak internals (paths, SQL, stack traces) to the client.
        return JSONResponse(
            {
                "error": {
                    "code": "internal_error",
                    "message": "Internal server error",
                    "details": None,
                    "request_id": _request_id(request),
                }
            },
            status_code=500,
        )
