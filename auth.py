
import os
import sqlite3

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)

DATABASE = os.path.join("reports", "users.db")


def init_auth_db():
    os.makedirs("reports", exist_ok=True)

    with sqlite3.connect(DATABASE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE COLLATE NOCASE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)


def create_user(username, password):
    username = username.strip()

    if len(username) < 3:
        return False, "Username must have at least 3 characters."

    if len(password) < 8:
        return False, "Password must have at least 8 characters."

    try:
        with sqlite3.connect(DATABASE) as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, generate_password_hash(password))
            )

        return True, "Account created successfully."

    except sqlite3.IntegrityError:
        return False, "Username already exists."


def verify_user(username, password):
    with sqlite3.connect(DATABASE) as conn:
        result = conn.execute(
            "SELECT password_hash FROM users WHERE username = ?",
            (username.strip(),)
        ).fetchone()

    if result and check_password_hash(result[0], password):
        return True

    return False
