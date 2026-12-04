#database-setup
#Date-13/12/2025
#Author- Lokesh Kumar
#github - @trmxvibs
#Madeinindia

import os
import sqlite3
from werkzeug.security import generate_password_hash

DB_NAME = os.environ.get("NETSENTRY_DB_PATH", "netsentry.db")


def init_db(db_path=None):
    """Initialize the SQLite database tables and default admin account."""
    target_db = db_path or DB_NAME
    try:
        conn = sqlite3.connect(target_db)
        cursor = conn.cursor()

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                domain TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                status TEXT DEFAULT 'Pending',
                result TEXT
            )
        ''')

        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                password TEXT NOT NULL
            )
        ''')

        admin = cursor.execute("SELECT 1 FROM users WHERE username='admin'").fetchone()
        if not admin:
            hashed_pw = generate_password_hash("password")
            cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", ('admin', hashed_pw))
            print("[+] Default User Created: admin / password (SECURE HASH)")

        conn.commit()
        conn.close()
        print(f"[+] Database '{target_db}' initialized successfully.")
    except Exception as e:
        print(f"[-] Database Error: {e}")


if __name__ == "__main__":
    init_db()
