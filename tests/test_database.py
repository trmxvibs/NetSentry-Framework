import os
import sqlite3
import tempfile
import unittest
from werkzeug.security import check_password_hash

from database_setup import init_db


class TestDatabaseSetup(unittest.TestCase):
    def test_init_db_creates_tables_and_hashed_admin(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = os.path.join(tmpdir, "test_netsentry.db")
            init_db(db_path)

            self.assertTrue(os.path.exists(db_path))
            conn = sqlite3.connect(db_path)
            tables = {
                row[0]
                for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                ).fetchall()
            }
            self.assertIn("scans", tables)
            self.assertIn("users", tables)

            row = conn.execute(
                "SELECT username, password FROM users WHERE username='admin'"
            ).fetchone()
            conn.close()

            self.assertIsNotNone(row)
            self.assertNotEqual(row[1], "password")
            self.assertTrue(check_password_hash(row[1], "password"))


if __name__ == "__main__":
    unittest.main()
