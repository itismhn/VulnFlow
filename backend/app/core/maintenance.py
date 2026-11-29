"""Coordinate GUI restores with API requests and workers on the shared storage volume."""

import fcntl
from pathlib import Path
from typing import Any

from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.core.config import settings


def gate_path() -> Path:
    settings.storage_dir.mkdir(parents=True, exist_ok=True)
    return settings.storage_dir / ".maintenance.lock"


def generation() -> str:
    try:
        return (settings.storage_dir / ".data-generation").read_text()
    except FileNotFoundError:
        return ""


class MaintenanceMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        # Status uses a short-lived capability issued to the requesting admin;
        # it deliberately needs no database session while the DB is replaced.
        if scope["type"] != "http" or scope["path"] == "/api/v1/backups/restore-status":
            await self.app(scope, receive, send)
            return
        with gate_path().open("a+b") as gate:
            try:
                fcntl.flock(gate, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                response = JSONResponse(
                    {"detail": "A backup restore is in progress. Please try again shortly."},
                    status_code=503,
                    headers={"Retry-After": "5", "Cache-Control": "no-store"},
                )
                await response(scope, receive, send)
                return
            scope.setdefault("state", {})["maintenance_gate"] = gate
            await self.app(scope, receive, send)


def exclusive(request_state: Any) -> None:
    """Upgrade this request's lock, refusing if any request or worker is still active."""
    fcntl.flock(request_state.maintenance_gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
