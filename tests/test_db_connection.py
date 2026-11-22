import asyncio
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import db_connection
from db_connection import RollbackOnLockConnection, guard_transactions, write_probe
from database import ModerationDatabase


class LockRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "moderation.db")
        self.database = ModerationDatabase(self.path)
        self.database.connection.execute("CREATE TABLE IF NOT EXISTS probe (value TEXT)")
        self.database.connection.commit()
        self.database.connection.execute("PRAGMA busy_timeout=50")
        self.other = sqlite3.connect(self.path, timeout=0.05, isolation_level=None)

    def tearDown(self) -> None:
        self.other.close()
        self.database.connection.close()
        self.temp.cleanup()

    def test_the_moderation_database_uses_the_recovering_connection(self) -> None:
        self.assertIsInstance(self.database.connection, RollbackOnLockConnection)

    def test_a_write_that_times_out_on_a_lock_does_not_leave_the_connection_stuck(self) -> None:
        connection = self.database.connection
        self.other.execute("BEGIN IMMEDIATE")  # another process holds the write lock
        with self.assertRaises(sqlite3.OperationalError):
            connection.execute("INSERT INTO probe VALUES ('blocked')")
        self.assertFalse(connection.in_transaction)

        # The other process finishes and writes something new.
        self.other.execute("INSERT INTO probe VALUES ('fresh')")
        self.other.execute("COMMIT")

        # The connection sees the new data (no frozen snapshot) and can write again.
        self.assertEqual([row[0] for row in connection.execute("SELECT value FROM probe")], ["fresh"])
        connection.execute("INSERT INTO probe VALUES ('after')")
        connection.commit()
        self.assertEqual(self.other.execute("SELECT count(*) FROM probe").fetchone()[0], 2)

    def test_a_lock_error_reports_the_statement_that_failed(self) -> None:
        self.other.execute("BEGIN IMMEDIATE")
        try:
            with self.assertLogs("db_connection", "WARNING") as logs, self.assertRaises(sqlite3.OperationalError):
                self.database.connection.execute("INSERT INTO probe VALUES ('blocked')")
        finally:
            self.other.execute("ROLLBACK")
        self.assertIn("test_a_lock_error_reports_the_statement_that_failed", logs.output[0])

    def test_a_plain_connection_stays_stuck_which_is_the_bug_this_prevents(self) -> None:
        plain = sqlite3.connect(self.path, timeout=0.05)
        try:
            self.other.execute("BEGIN IMMEDIATE")
            with self.assertRaises(sqlite3.OperationalError):
                plain.execute("INSERT INTO probe VALUES ('blocked')")
            self.assertTrue(plain.in_transaction)
        finally:
            plain.close()
            self.other.execute("ROLLBACK")

    def test_other_operational_errors_keep_the_transaction(self) -> None:
        connection = self.database.connection
        connection.execute("INSERT INTO probe VALUES ('kept')")
        with self.assertRaises(sqlite3.OperationalError):
            connection.execute("SELECT * FROM no_such_table")
        self.assertTrue(connection.in_transaction)  # schema upgrades rely on carrying on after such errors
        connection.commit()
        self.assertEqual(self.other.execute("SELECT value FROM probe").fetchone()[0], "kept")

    def test_a_transaction_remembers_where_it_started(self) -> None:
        connection = self.database.connection
        self.assertIsNone(connection.transaction_age())
        connection.execute("INSERT INTO probe VALUES ('x')")
        self.assertIn("test_a_transaction_remembers_where_it_started", connection._tx_origin)
        self.assertGreaterEqual(connection.transaction_age(), 0)
        connection.commit()
        self.assertIsNone(connection.transaction_age())

    def test_a_stale_transaction_is_committed_and_reported_with_its_origin(self) -> None:
        connection = self.database.connection
        connection.execute("INSERT INTO probe VALUES ('forgotten')")
        self.assertFalse(connection.end_stale_transaction(max_age=60))  # still young
        with self.assertLogs("db_connection", "WARNING") as logs:
            self.assertTrue(connection.end_stale_transaction(max_age=0))
        self.assertFalse(connection.in_transaction)
        self.assertIn("test_a_stale_transaction_is_committed", logs.output[0])
        self.assertEqual(self.other.execute("SELECT value FROM probe").fetchone()[0], "forgotten")

    def test_slow_statements_are_logged_with_their_origin(self) -> None:
        with patch.object(db_connection, "SLOW_STATEMENT_SECONDS", 0.0), self.assertLogs("db_connection", "WARNING") as logs:
            self.database.connection.execute("SELECT 1")
        self.assertIn("sqlite_slow_statement", logs.output[0])
        self.assertIn("test_slow_statements_are_logged", logs.output[0])

    def test_the_write_probe(self) -> None:
        connection = self.database.connection
        self.assertIsNone(write_probe(connection))
        self.other.execute("BEGIN IMMEDIATE")
        try:
            self.assertIn("cannot take the write lock", write_probe(connection, timeout_ms=20))
        finally:
            self.other.execute("ROLLBACK")
        self.assertFalse(connection.in_transaction)
        self.assertEqual(connection.execute("PRAGMA busy_timeout").fetchone()[0], 50)  # restored
        connection.execute("INSERT INTO probe VALUES ('young')")
        self.assertIsNone(write_probe(connection))  # someone's work in progress, not a fault
        self.assertIn("open for", write_probe(connection, stuck_after=0))
        connection.rollback()


class GuardTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_guard_runs_one_guard_per_connection(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = ModerationDatabase(str(Path(directory) / "moderation.db"))
            try:
                db_connection.start_guard(database.connection)
                first = db_connection._guards[id(database.connection)]
                db_connection.start_guard(database.connection)  # e.g. after a gateway reconnect
                self.assertIs(db_connection._guards[id(database.connection)], first)
                first.cancel()
                await asyncio.gather(first, return_exceptions=True)
            finally:
                db_connection._guards.pop(id(database.connection), None)
                database.connection.close()

    async def test_the_guard_ends_a_transaction_left_open_across_awaits(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            database = ModerationDatabase(str(Path(directory) / "moderation.db"))
            connection = database.connection
            connection.execute("CREATE TABLE IF NOT EXISTS probe (value TEXT)")
            connection.commit()
            guard = asyncio.create_task(guard_transactions(connection, interval=0.01, max_age=0.05))
            try:
                with self.assertLogs("db_connection", "WARNING"):
                    connection.execute("INSERT INTO probe VALUES ('left open')")
                    await asyncio.sleep(0.3)
                self.assertFalse(connection.in_transaction)
            finally:
                guard.cancel()
                await asyncio.gather(guard, return_exceptions=True)
                connection.close()


if __name__ == "__main__":
    unittest.main()
