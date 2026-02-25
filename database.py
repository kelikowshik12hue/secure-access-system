import os
import sqlite3
from werkzeug.security import generate_password_hash

# keep the path in one place and allow overrides via environment
DATABASE_PATH = os.environ.get("SECURE_DB", "security.db")


def get_connection():
    """Create a connection with a sensible row factory and type parsing."""
    conn = sqlite3.connect(DATABASE_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_connection() as conn:
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE,
                password TEXT,
                role TEXT
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT,
                ip TEXT,
                role TEXT,
                event_type TEXT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS blocked_entities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT,
                value TEXT,
                expires_at DATETIME,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)

        conn.commit()

        # migration: add role column to security_logs if it's missing
        try:
            cursor.execute("ALTER TABLE security_logs ADD COLUMN role TEXT")
            conn.commit()
        except sqlite3.OperationalError:
            # already has column or database empty
            pass


def add_default_users():
    with get_connection() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("admin", generate_password_hash("admin123"), "admin"),
            )
            cursor.execute(
                "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                ("user", generate_password_hash("user123"), "user"),
            )
        except sqlite3.IntegrityError:
            # users already exist – ignore
            pass
        conn.commit()
