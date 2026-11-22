import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

import db_connection
from api.server import DATABASE_KEY, create_app


class DatabaseHealthTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.temp.name) / "api.db")
        self.client = TestClient(TestServer(create_app(self.path)))
        await self.client.start_server()
        self.connection = self.client.app[DATABASE_KEY].connection

    async def asyncTearDown(self):
        await self.client.close()
        self.temp.cleanup()

    async def test_the_guard_runs_while_the_api_runs(self):
        self.assertIn(id(self.connection), db_connection._guards)

    async def test_health_reports_a_connection_stuck_in_an_old_transaction(self):
        self.assertEqual((await self.client.get("/api/health")).status, 200)
        self.connection.execute("CREATE TABLE IF NOT EXISTS probe (value TEXT)")
        self.connection.commit()
        self.connection.execute("INSERT INTO probe VALUES ('stuck')")
        self.connection._tx_started = time.monotonic() - 120  # as if it had been left open two minutes ago
        response = await self.client.get("/api/health")
        self.assertEqual(response.status, 503)
        self.assertEqual((await response.json())["database"], "stuck")
        self.connection.rollback()
        self.assertEqual((await self.client.get("/api/health")).status, 200)

    async def test_the_database_check_is_only_for_this_machine(self):
        self.assertEqual((await self.client.get("/api/health/database")).status, 200)
        proxied = await self.client.get("/api/health/database", headers={"X-Forwarded-For": "198.51.100.7"})
        self.assertEqual(proxied.status, 404)

    async def test_the_database_check_fails_while_the_write_lock_cannot_be_taken(self):
        other = sqlite3.connect(self.path, isolation_level=None)
        try:
            other.execute("BEGIN IMMEDIATE")
            self.assertEqual((await self.client.get("/api/health/database")).status, 503)
        finally:
            other.execute("ROLLBACK")
            other.close()
        self.assertEqual((await self.client.get("/api/health/database")).status, 200)
        self.assertFalse(self.connection.in_transaction)


if __name__ == "__main__":
    unittest.main()
