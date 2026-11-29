import fcntl
from typing import Any

from celery import Celery, Task
from celery.exceptions import Ignore
from celery.schedules import crontab

from app.core.config import settings
from app.core.maintenance import gate_path, generation


class MaintenanceTask(Task):
    def apply_async(self, *args: Any, **kwargs: Any) -> Any:
        kwargs["headers"] = dict(kwargs.get("headers") or {})
        kwargs["headers"].setdefault("data_generation", generation())
        return super().apply_async(*args, **kwargs)

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        with gate_path().open("a+b") as gate:
            try:
                fcntl.flock(gate, fcntl.LOCK_SH | fcntl.LOCK_NB)
            except BlockingIOError:
                raise self.retry(countdown=5, max_retries=None) from None
            # Queued jobs refer to IDs in the old database. Never run them against
            # restored records that happen to reuse those IDs.
            queued_generation = (self.request.headers or {}).get("data_generation", "")
            if not self.request.called_directly and queued_generation != generation():
                raise Ignore()
            return super().__call__(*args, **kwargs)


celery = Celery("vulnflow", broker=settings.redis_url, backend=settings.redis_url, task_cls=MaintenanceTask)
celery.conf.update(
    task_always_eager=settings.task_always_eager,
    task_eager_propagates=False,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_track_started=True,
    imports=("app.workers.tasks",),
    timezone="UTC",
    beat_schedule={
        # Expire risk acceptances shortly after midnight, and clean up old audit rows
        "daily-maintenance": {"task": "maintenance.daily", "schedule": crontab(minute=5, hour=0)},
        # Catch acceptances that expired while the worker was down
        "hourly-risk-expiry": {"task": "maintenance.expire_risk", "schedule": crontab(minute=17)},
        # Runs every night; the backup_schedule setting decides whether a backup is due
        "nightly-backup": {"task": "backup.scheduled", "schedule": crontab(minute=30, hour=1)},
    },
)
