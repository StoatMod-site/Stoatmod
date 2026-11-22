"""SQLite connection that never stays stuck in a transaction, and says where a stuck one came from.

Python's sqlite3 opens a transaction by itself before an INSERT, UPDATE or DELETE and keeps it open until someone
commits. Two things go wrong with that in a long-running async process that shares one connection:

* A write that fails because another process holds the lock past the busy timeout leaves its transaction open. The
  connection then keeps reading the same old snapshot and every later write from it fails straight away with
  "database is locked" until the process restarts (the write-ahead log also grows without bound). On 2026-11-21
  this froze the dashboard API for 29 hours: dashboard login codes were refused and the status page showed the bot
  and email as down because it was reading a 29-hour-old heartbeat.
* A write that is never committed (a helper that leaves the commit to its caller, or an error between a write and
  its commit) keeps the database write lock until something else happens to commit. Meanwhile every other process
  waits, and gives up after its busy timeout. That is what made the dashboard API's write fail in the first place.

RollbackOnLockConnection fixes the first and makes the second visible and short:

* a statement or commit that fails with a lock or busy error rolls the transaction back;
* each transaction remembers when and where it started, statements slower than SLOW_STATEMENT_SECONDS are logged
  with their origin, and end_stale_transaction() (run every few seconds by guard_transactions()) commits a
  transaction that has been open across awaits for too long, logging where it started so the code can be fixed.
  Committing (not rolling back) keeps today's outcome for those writes: a later commit would have made them
  permanent anyway; it only stops them holding the lock in the meantime.

Other OperationalErrors are left alone: schema upgrades deliberately catch errors such as "duplicate column name" in
the middle of a transaction and carry on.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
import time
import traceback
from typing import Any

logger = logging.getLogger(__name__)

SLOW_STATEMENT_SECONDS = 5.0
STALE_TRANSACTION_SECONDS = 10.0
GUARD_INTERVAL_SECONDS = 2.0
_HERE = os.path.abspath(__file__)


def _is_lock_error(error: sqlite3.OperationalError) -> bool:
    text = str(error).casefold()
    return "locked" in text or "busy" in text


def _origin() -> str:
    """The few calling frames outside this module, newest first, as file:line function."""
    frames = []
    for frame in reversed(traceback.extract_stack(limit=12)[:-2]):
        if os.path.abspath(frame.filename) == _HERE:
            continue
        frames.append(f"{os.path.basename(frame.filename)}:{frame.lineno} {frame.name}")
        if len(frames) == 4:
            break
    return " <- ".join(frames)


class RollbackOnLockConnection(sqlite3.Connection):
    _tx_started: float | None = None
    _tx_origin: str = ""

    def _recover(self, error: sqlite3.OperationalError) -> None:
        if not _is_lock_error(error) or not self.in_transaction:
            return
        try:
            self.rollback()
            logger.warning("sqlite_transaction_rolled_back_after_lock_error error=%s origin=%s", error, self._tx_origin)
        except sqlite3.Error:
            logger.warning("sqlite_rollback_after_lock_error_failed", exc_info=True)

    def _run(self, method: Any, *args: Any, **kwargs: Any) -> Any:
        was_open = self.in_transaction
        started = time.monotonic()
        try:
            result = method(*args, **kwargs)
        except sqlite3.OperationalError as error:
            if not was_open and self.in_transaction:
                self._tx_origin = _origin()  # the failing statement opened it
            self._recover(error)
            raise
        finally:
            elapsed = time.monotonic() - started
            if elapsed >= SLOW_STATEMENT_SECONDS:
                logger.warning("sqlite_slow_statement seconds=%.1f origin=%s", elapsed, _origin())
        if not was_open and self.in_transaction:
            self._tx_started = time.monotonic()
            self._tx_origin = _origin()
        return result

    def execute(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._run(super().execute, *args, **kwargs)

    def executemany(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._run(super().executemany, *args, **kwargs)

    def executescript(self, *args: Any, **kwargs: Any) -> sqlite3.Cursor:
        return self._run(super().executescript, *args, **kwargs)

    def commit(self) -> None:
        try:
            super().commit()
        except sqlite3.OperationalError as error:
            self._recover(error)
            raise
        self._tx_started = None

    def rollback(self) -> None:
        super().rollback()
        self._tx_started = None

    def transaction_age(self) -> float | None:
        """Seconds the current transaction has been open, or None when there is none."""
        if not self.in_transaction:
            return None
        if self._tx_started is None:  # opened before tracking started (or by a raw cursor)
            self._tx_started = time.monotonic()
        return time.monotonic() - self._tx_started

    def end_stale_transaction(self, max_age: float = STALE_TRANSACTION_SECONDS) -> bool:
        """Commit a transaction that has stayed open longer than max_age. True if one was ended."""
        age = self.transaction_age()
        if age is None or age < max_age:
            return False
        origin = self._tx_origin or "unknown"
        try:
            self.commit()
            logger.warning("sqlite_stale_transaction_committed seconds=%.1f origin=%s", age, origin)
        except sqlite3.Error as error:
            try:
                self.rollback()
            except sqlite3.Error:
                pass
            logger.warning("sqlite_stale_transaction_rolled_back seconds=%.1f origin=%s error=%s", age, origin, error)
        return True


async def guard_transactions(connection: Any, *, interval: float = GUARD_INTERVAL_SECONDS,
                             max_age: float = STALE_TRANSACTION_SECONDS) -> None:
    """Run forever: end transactions left open across awaits. Only sees them between awaits, which is the point:
    a transaction still open when the event loop gets here is holding the lock while the process does other work."""
    end = getattr(connection, "end_stale_transaction", None)
    if end is None:
        return
    while True:
        await asyncio.sleep(interval)
        try:
            end(max_age)
        except Exception:  # noqa: BLE001 - the guard must never stop
            logger.warning("sqlite_transaction_guard_failed", exc_info=True)


_guards: dict[int, asyncio.Task] = {}


def start_guard(connection: Any) -> None:
    """Start guard_transactions() for this connection once per process (safe to call on every reconnect)."""
    task = _guards.get(id(connection))
    if task is None or task.done():
        _guards[id(connection)] = asyncio.get_running_loop().create_task(
            guard_transactions(connection), name="sqlite-transaction-guard")


async def stop_guard(connection: Any) -> None:
    task = _guards.pop(id(connection), None)
    if task is not None:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def write_probe(connection: Any, *, timeout_ms: int = 2000, stuck_after: float = 3 * STALE_TRANSACTION_SECONDS) -> str | None:
    """Check that this connection can take the write lock right now. None when healthy, otherwise the problem.

    A transaction this connection already has open is only a problem once it has outlived the guard several times
    over (the guard should have ended it); a fresh one is someone else's work in progress and is left alone."""
    age = connection.transaction_age() if hasattr(connection, "transaction_age") else None
    if age is not None:
        return f"a transaction has been open for {int(age)} seconds" if age >= stuck_after else None
    previous = connection.execute("PRAGMA busy_timeout").fetchone()[0]
    try:
        connection.execute(f"PRAGMA busy_timeout={int(timeout_ms)}")
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("ROLLBACK")
    except sqlite3.OperationalError as error:
        if connection.in_transaction:
            connection.rollback()
        return f"cannot take the write lock: {error}"
    finally:
        connection.execute(f"PRAGMA busy_timeout={int(previous)}")
    return None
