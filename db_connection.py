"""SQLite connection that never stays stuck in a transaction after "database is locked".

Python's sqlite3 opens a transaction by itself before an INSERT, UPDATE or DELETE. If that statement then fails
because another process holds the write lock past the busy timeout, the transaction stays open. From then on the
connection keeps reading the same old snapshot of the database, and every later write from it fails straight away
with "database is locked" (SQLite cannot upgrade an out-of-date snapshot to a write). Nothing recovers until the
process restarts, and the write-ahead log grows without bound because it cannot be checkpointed past that snapshot.

On 2026-11-21 this froze the dashboard API for 29 hours: dashboard login codes were refused and the status page
showed the bot and email as down (it was reading a 29-hour-old heartbeat).

Rolling back on a lock or busy error ends the failed transaction, so the next statement starts fresh. Other
OperationalErrors are left alone: schema upgrades deliberately catch errors such as "duplicate column name" in the
middle of a transaction and carry on.
"""

from __future__ import annotations

import logging
import sqlite3
from typing import Any

logger = logging.getLogger(__name__)


def _is_lock_error(error: sqlite3.OperationalError) -> bool:
    text = str(error).casefold()
    return "locked" in text or "busy" in text


class RollbackOnLockConnection(sqlite3.Connection):
    def _recover(self, error: sqlite3.OperationalError) -> None:
        if not _is_lock_error(error) or not self.in_transaction:
            return
        try:
            self.rollback()
            logger.warning("sqlite_transaction_rolled_back_after_lock_error error=%s", error)
        except sqlite3.Error:
            logger.warning("sqlite_rollback_after_lock_error_failed", exc_info=True)

    def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        try:
            return super().execute(*args, **kwargs)
        except sqlite3.OperationalError as error:
            self._recover(error)
            raise

    def executemany(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        try:
            return super().executemany(*args, **kwargs)
        except sqlite3.OperationalError as error:
            self._recover(error)
            raise

    def executescript(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        try:
            return super().executescript(*args, **kwargs)
        except sqlite3.OperationalError as error:
            self._recover(error)
            raise

    def commit(self) -> None:
        try:
            super().commit()
        except sqlite3.OperationalError as error:
            self._recover(error)
            raise
