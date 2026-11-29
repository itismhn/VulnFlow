import fcntl
import io
import json
import shutil
import tarfile
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.core.config import settings
from app.core.db import SessionLocal
from app.core.maintenance import gate_path
from app.core.storage import scan_file_path
from app.models import AppSetting, AuditLog, Network, RefreshToken, ReportJob, Scan
from app.models.enums import Role
from app.services import backup
from tests.conftest import ApiClient, login, make_user

pytestmark = pytest.mark.skipif(
    shutil.which("pg_dump") is None and settings.pg_bin_dir is None, reason="no pg_dump"
)


@pytest.fixture(autouse=True)
def _empty_backup_dir() -> Iterator[None]:
    yield
    shutil.rmtree(settings.backup_path, ignore_errors=True)


def test_backup_api_flow(admin_client: ApiClient) -> None:
    admin_client.post("/api/v1/networks", json={"name": "Core", "cidr": "10.10.0.0/16"})
    scan_file_path("a" * 64).write_text("<NessusClientData_v2/>")

    assert admin_client.post("/api/v1/backups").status_code == 202  # runs inline in tests
    body = admin_client.get("/api/v1/backups").json()
    assert body["running_since"] is None
    assert body["last_run"]["ok"] is True
    [item] = body["items"]
    assert item["kind"] == "manual"
    assert item["counts"]["users"] == 1
    assert item["files"] >= 1  # storage is shared with other tests

    r = admin_client.get(f"/api/v1/backups/{item['name']}/download")
    assert r.status_code == 200
    with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tar:
        names = tar.getnames()
    assert names[0] == "manifest.json"
    assert "database.dump" in names
    assert f"storage/scans/{'a' * 64}.nessus" in names

    assert admin_client.get("/api/v1/backups/..%2F..%2Fetc%2Fpasswd/download").status_code == 404
    assert admin_client.delete(f"/api/v1/backups/{item['name']}").status_code == 204
    assert admin_client.get("/api/v1/backups").json()["items"] == []
    with SessionLocal() as s:
        actions = set(s.scalars(select(AuditLog.action)))
    assert {"backup.requested", "backup.created", "backup.downloaded", "backup.deleted"} <= actions


def test_backup_is_admin_only(client: ApiClient) -> None:
    make_user("ana", Role.ANALYST)
    login(client, "ana")
    assert client.get("/api/v1/backups").status_code == 403
    assert client.post("/api/v1/backups").status_code == 403


def test_second_backup_while_running_is_refused(admin_client: ApiClient) -> None:
    assert backup.acquire_lock()
    try:
        assert admin_client.post("/api/v1/backups").status_code == 409
        assert admin_client.get("/api/v1/backups").json()["running_since"] is not None
    finally:
        backup.release_lock()


def test_restore_replaces_data_and_files(admin_client: ApiClient) -> None:
    from app.services.reporting.assets import asset_path

    admin_client.post("/api/v1/networks", json={"name": "Core", "cidr": "10.10.0.0/16"})
    kept = scan_file_path("b" * 64)
    kept.write_text("original")
    report_asset = asset_path("d" * 64 + ".png")
    report_asset.write_bytes(b"report logo")
    with SessionLocal() as s:
        info = backup.create_backup(s)
    archive = settings.backup_path / info.name

    # Changes after the backup: all of them must be undone
    admin_client.post("/api/v1/networks", json={"name": "Later", "cidr": "10.20.0.0/16"})
    kept.unlink()
    report_asset.unlink()
    scan_file_path("c" * 64).write_text("added later")
    admin_client.cookies.clear()

    manifest = backup.restore_backup(archive)

    assert manifest["counts"]["users"] == 1
    with SessionLocal() as s:
        assert [n.name for n in s.scalars(select(Network))] == ["Core"]
        assert s.scalar(select(RefreshToken.id).where(RefreshToken.revoked_at.is_(None))) is None
        assert s.scalar(select(AuditLog.id).where(AuditLog.action == "backup.restored"))
    assert kept.read_text() == "original"
    assert report_asset.read_bytes() == b"report logo"
    assert not scan_file_path("c" * 64).exists()


def test_restore_rejects_unsafe_archives(tmp_path) -> None:
    bad = tmp_path / "bad.tar.gz"
    with tarfile.open(bad, "w:gz") as tar:
        for name, data in (
            ("manifest.json", json.dumps({"format": 1, "db_revision": ""}).encode()),
            ("database.dump", b""),
            ("../../evil", b"x"),
        ):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))
    with pytest.raises(backup.BackupError, match="Unexpected entry"):
        backup.restore_backup(bad, force=True)


def test_restore_refuses_backup_from_newer_version(tmp_path) -> None:
    newer = tmp_path / "newer.tar.gz"
    with tarfile.open(newer, "w:gz") as tar:
        data = json.dumps({"format": 1, "db_revision": "9999"}).encode()
        entry = tarfile.TarInfo("manifest.json")
        entry.size = len(data)
        tar.addfile(entry, io.BytesIO(data))
    with pytest.raises(backup.BackupError, match="newer VulnFlow"):
        backup.restore_backup(newer)


def test_schedule_and_retention() -> None:
    make_user()
    with SessionLocal() as s:
        assert not backup.scheduled_due(s)  # off by default
        s.add(AppSetting(key="backup_schedule", value="daily"))
        s.add(AppSetting(key="backup_keep", value=2))
        s.commit()
        assert backup.scheduled_due(s)

    with SessionLocal() as s:
        manual = backup.create_backup(s, "manual").name
    names = [backup.run_backup("scheduled").name for _ in range(3)]
    assert len(set(names)) == 3  # same-second runs don't overwrite each other

    remaining = [b.name for b in backup.list_backups()]
    # The oldest scheduled one is pruned; manual backups are never pruned
    assert sorted(remaining) == sorted([manual, *names[1:]])

    with SessionLocal() as s:
        assert not backup.scheduled_due(s)
        assert backup.scheduled_due(s, now=datetime.now(UTC) + timedelta(days=1))


def test_gui_restore_saves_current_data_and_ends_sessions(admin_client: ApiClient) -> None:
    admin_client.post("/api/v1/networks", json={"name": "Original", "cidr": "10.1.0.0/16"})
    with SessionLocal() as db:
        db.add(Scan(name="Unfinished import", filename="scan.nessus", sha256="9" * 64, file_path="old"))
        db.add(ReportJob(name="Unfinished report", format="pdf"))
        db.commit()
        original = backup.create_backup(db)
    admin_client.post("/api/v1/networks", json={"name": "Later", "cidr": "10.2.0.0/16"})
    response = admin_client.post(f"/api/v1/backups/{original.name}/restore", json={"confirmation": "RESTORE"})
    assert response.status_code == 202, response.text
    token = response.json()["token"]
    result = admin_client.post("/api/v1/backups/restore-status", json={"token": token})
    assert result.status_code == 200
    state = result.json()
    assert state["state"] == "done", state
    safety = backup.backup_file(state["safety_backup"])
    assert safety.name != original.name
    with SessionLocal() as db:
        assert list(db.scalars(select(Network.name))) == ["Original"]
        assert db.scalar(select(RefreshToken.id).where(RefreshToken.revoked_at.is_(None))) is None
        assert db.scalar(select(Scan.status)) == "failed"
        assert db.scalar(select(ReportJob.status)) == "failed"
    assert admin_client.get("/api/v1/backups").status_code == 401
    login(admin_client)
    assert admin_client.get("/api/v1/backups").json()["last_restore"]["state"] == "done"
    backup.restore_backup(safety)
    with SessionLocal() as db:
        assert sorted(db.scalars(select(Network.name))) == ["Later", "Original"]
        assert db.scalar(select(AuditLog.id).where(AuditLog.action == "backup.restore_requested"))


def test_gui_restore_requires_admin_and_confirmation(admin_client: ApiClient) -> None:
    with SessionLocal() as db:
        info = backup.create_backup(db)
    url = f"/api/v1/backups/{info.name}/restore"
    assert admin_client.post(url, json={"confirmation": "yes"}).status_code == 400
    assert backup.restore_status() is None
    make_user("analyst", Role.ANALYST)
    login(admin_client, "analyst")
    assert admin_client.post(url, json={"confirmation": "RESTORE"}).status_code == 403


def test_gui_restore_refuses_active_work(admin_client: ApiClient) -> None:
    with SessionLocal() as db:
        info = backup.create_backup(db)
    with gate_path().open("a+b") as busy:
        fcntl.flock(busy, fcntl.LOCK_SH)
        response = admin_client.post(f"/api/v1/backups/{info.name}/restore", json={"confirmation": "RESTORE"})
    assert response.status_code == 409
    assert backup.restore_status() is None
    assert backup.acquire_lock()
    try:
        response = admin_client.post(f"/api/v1/backups/{info.name}/restore", json={"confirmation": "RESTORE"})
        assert response.status_code == 409
    finally:
        backup.release_lock()


def test_maintenance_blocks_requests_but_status_needs_capability(admin_client: ApiClient) -> None:
    from app.core.security import create_token

    backup.record_restore({"id": "operation", "state": "running", "stage": "Restoring database…"})
    token = create_token("operation", "restore", timedelta(minutes=5))
    with gate_path().open("a+b") as gate:
        fcntl.flock(gate, fcntl.LOCK_EX)
        assert admin_client.get("/api/v1/networks").status_code == 503
        assert admin_client.post("/api/v1/backups/restore-status", json={"token": token}).status_code == 200
        assert admin_client.post("/api/v1/backups/restore-status", json={"token": "bad"}).status_code == 403
        access = create_token("operation", "access", timedelta(minutes=5))
        assert admin_client.post("/api/v1/backups/restore-status", json={"token": access}).status_code == 403
    assert admin_client.get("/api/v1/networks").status_code == 200


def test_failed_gui_restore_keeps_data_and_releases_locks(admin_client: ApiClient, monkeypatch) -> None:
    with SessionLocal() as db:
        info = backup.create_backup(db)

    def fail_snapshot(*args, **kwargs):
        raise backup.BackupError("No space for safety backup")

    monkeypatch.setattr(backup, "create_backup", fail_snapshot)
    response = admin_client.post(f"/api/v1/backups/{info.name}/restore", json={"confirmation": "RESTORE"})
    state = admin_client.post(
        "/api/v1/backups/restore-status", json={"token": response.json()["token"]}
    ).json()
    assert state["state"] == "failed"
    assert "No space" in state["error"]
    assert backup.running_since() is None
    assert admin_client.get("/api/v1/backups").status_code == 200


def test_worker_discards_jobs_from_before_restore() -> None:
    from app.core.maintenance import generation
    from app.workers.tasks import expire_risk_task

    old = generation()
    (settings.storage_dir / ".data-generation").write_text("restored")
    try:
        result = expire_risk_task.apply(headers={"data_generation": old})
        assert result.state == "IGNORED"
        assert expire_risk_task.delay().state == "SUCCESS"
    finally:
        (settings.storage_dir / ".data-generation").write_text(old)


def test_interrupted_restore_is_reported_and_unlocks_backups(admin_client: ApiClient) -> None:
    from app.core.security import create_token

    backup.record_restore({"id": "interrupted", "state": "running"})
    assert backup.acquire_lock()
    token = create_token("interrupted", "restore", timedelta(minutes=5))
    response = admin_client.post("/api/v1/backups/restore-status", json={"token": token})
    assert response.json()["state"] == "failed"
    assert response.json()["stage"] == "Restore interrupted"
    assert backup.running_since() is None


def test_restore_sql_failure_rolls_back_live_database(admin_client: ApiClient, monkeypatch) -> None:
    admin_client.post("/api/v1/networks", json={"name": "Keep me", "cidr": "10.9.0.0/16"})
    with SessionLocal() as db:
        info = backup.create_backup(db)
    real_run = backup._run

    def corrupt_sql(cmd, env):
        real_run(cmd, env)
        if "--file" in cmd and "pg_restore" in cmd[0]:
            from pathlib import Path

            with Path(cmd[cmd.index("--file") + 1]).open("a") as sql:
                sql.write("\nSELECT * FROM nonexistent_restore_test_table;\n")

    monkeypatch.setattr(backup, "_run", corrupt_sql)
    with pytest.raises(backup.BackupError, match="psql failed"):
        backup.restore_backup(backup.backup_file(info.name), force=True)
    with SessionLocal() as db:
        assert list(db.scalars(select(Network.name))) == ["Keep me"]
