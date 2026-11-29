"""Full backups (database + stored files). Admin only: an archive holds everything, password hashes included."""

import fcntl
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app.core.audit import audit
from app.core.config import settings
from app.core.deps import DB, require
from app.core.maintenance import exclusive, gate_path
from app.core.permissions import Perm
from app.core.security import create_token, decode_token
from app.models import User
from app.services import backup

router = APIRouter(tags=["backups"])
Admin = Annotated[User, Depends(require(Perm.SETTINGS_MANAGE))]


class BackupOut(BaseModel):
    name: str
    kind: str
    size_bytes: int
    created_at: datetime
    version: str | None = None
    counts: dict[str, int] = {}
    files: int | None = None


class BackupList(BaseModel):
    items: list[BackupOut]
    running_since: datetime | None
    last_run: dict[str, Any] | None
    directory: str
    last_restore: dict[str, Any] | None


class RestoreIn(BaseModel):
    confirmation: str


class RestoreStatusIn(BaseModel):
    token: str = Field(max_length=2048)


def _get(name: str) -> backup.BackupInfo:
    try:
        path = backup.backup_file(name)
    except FileNotFoundError:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Backup not found") from None
    return next(b for b in backup.list_backups() if b.name == path.name)


@router.get("/backups", response_model=BackupList)
def list_backups(_: Admin) -> BackupList:
    return BackupList(
        items=[
            BackupOut(
                name=b.name,
                kind=b.kind,
                size_bytes=b.size_bytes,
                created_at=b.created_at,
                version=b.manifest.get("version"),
                counts=b.manifest.get("counts", {}),
                files=b.manifest.get("files"),
            )
            for b in backup.list_backups()
        ],
        running_since=backup.running_since(),
        last_run=backup.last_run(),
        directory=str(settings.backup_path),
        last_restore=backup.restore_status(),
    )


@router.post("/backups/restore-status")
def restore_status(body: RestoreStatusIn) -> dict[str, Any]:
    payload = decode_token(body.token, "restore")
    current = backup.restore_status()
    if not payload or not current or payload["sub"] != current["id"]:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Restore status token is invalid or expired")
    if current["state"] == "running":
        with gate_path().open("a+b") as gate:
            try:
                fcntl.flock(gate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                # Completion may have been recorded between our read and acquiring
                # the lock. Re-read before declaring a running operation interrupted.
                latest = backup.restore_status()
                if not latest or latest["id"] != current["id"]:
                    raise HTTPException(status.HTTP_403_FORBIDDEN, "Restore status is no longer available")
                current = latest
                if current["state"] != "running":
                    return current
                # The API process was stopped before background work completed.
                current.update(
                    state="failed",
                    stage="Restore interrupted",
                    error="The server stopped during restore. Check the server logs and the safety backup before trying again.",
                )
                backup.record_restore(current)
                backup.release_lock()
    return current


@router.post("/backups/{name}/restore", status_code=202)
def restore_backup(
    name: str, body: RestoreIn, request: Request, user: Admin, db: DB, background: BackgroundTasks
) -> dict[str, str]:
    _get(name)
    if body.confirmation != "RESTORE":
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Type RESTORE to confirm replacing all data")
    try:
        exclusive(request.state)
    except BlockingIOError:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Other requests or jobs are active. Wait for them to finish and try again.",
        ) from None
    if not backup.acquire_lock():
        raise HTTPException(status.HTTP_409_CONFLICT, "A backup is already running")
    try:
        operation = uuid.uuid4().hex
        audit(
            db, "backup.restore_requested", request=request, user=user, entity_type="backup", entity_id=name
        )
        db.commit()
        db.close()  # Never keep the request's session open while replacing its database.
        backup.record_restore(
            {
                "id": operation,
                "name": name,
                "state": "running",
                "stage": "Preparing restore…",
                "safety_backup": None,
                "error": "",
            }
        )
        background.add_task(backup.run_gui_restore, name, operation)
        return {"token": create_token(operation, "restore", timedelta(hours=24))}
    except Exception:
        backup.release_lock()
        raise


@router.post("/backups", status_code=202)
def start_backup(request: Request, user: Admin, db: DB) -> dict[str, str]:
    from app.workers.tasks import create_backup_task

    if not backup.acquire_lock():
        raise HTTPException(status.HTTP_409_CONFLICT, "A backup is already running")
    audit(db, "backup.requested", request=request, user=user, entity_type="backup")
    db.commit()
    try:
        create_backup_task.delay("manual", locked=True)
    except Exception:
        backup.release_lock()
        raise
    return {"status": "queued"}


@router.get("/backups/{name}/download")
def download_backup(name: str, request: Request, user: Admin, db: DB) -> FileResponse:
    info = _get(name)
    audit(db, "backup.downloaded", request=request, user=user, entity_type="backup", entity_id=info.name)
    db.commit()
    return FileResponse(backup.backup_file(info.name), media_type="application/gzip", filename=info.name)


@router.delete("/backups/{name}", status_code=204)
def delete_backup(name: str, request: Request, user: Admin, db: DB) -> None:
    info = _get(name)
    backup.backup_file(info.name).unlink(missing_ok=True)
    audit(db, "backup.deleted", request=request, user=user, entity_type="backup", entity_id=info.name)
    db.commit()
