import sqlite3
import tempfile
import unittest
from pathlib import Path

from db_connection import RollbackOnLockConnection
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


if __name__ == "__main__":
    unittest.main()
